// Copyright (c) 2026 cheig; GPL-3.0.
// Wireshark configuration is process-wide. Only the active session can mutate it.
#include "layanalyzer/internal/Common.h"
#include "layanalyzer/internal/EngineState.h"
#include "layanalyzer/session/WiresharkSession.h"
#include <epan/disabled_protos.h>
#include <epan/prefs.h>
#include <epan/uat-int.h>
#include <arpa/inet.h>

namespace {
struct Decoder {
  std::string label;
  bool enabled;
  bool by_default;
};
using Decoders = std::map<std::string, Decoder>;

void collect_heuristic(const char*, heur_dtbl_entry_t* entry, void* data) {
  if (!entry || !entry->short_name) return;
  const std::string name(entry->short_name);
  // These four are owned by the existing RTP preference and scanner.
  if (name == "rtp_udp" || name == "rtp_stun" || name == "rtp_classicstun" || name == "rtp_rtsp") return;
  (*static_cast<Decoders*>(data))["h:" + name] = {
      entry->display_name ? entry->display_name : name, entry->enabled, entry->enabled_by_default};
}

Decoders decoders() {
  Decoders result;
  void* cookie = nullptr;
  for (int id = proto_get_first_protocol(&cookie); id >= 0; id = proto_get_next_protocol(&cookie)) {
    auto* protocol = find_protocol_by_id(id);
    if (!protocol || !proto_can_toggle_protocol(id) || proto_is_pino(protocol)) continue;
    const char* name = proto_get_protocol_filter_name(id);
    if (!name || !*name) continue;
    result[std::string("p:") + name] = {proto_get_protocol_long_name(protocol),
        proto_is_protocol_enabled(protocol), proto_is_protocol_enabled_by_default(protocol)};
  }
  dissector_all_heur_tables_foreach_table([](const char* name, heur_dissector_list*, void* data) {
    heur_dissector_table_foreach(name, collect_heuristic, data);
  }, &result, nullptr);
  return result;
}

bool change_decoder(const std::string& key, bool enabled) {
  const char* name = key.c_str() + 2;
  if (key[0] == 'h') return enabled ? proto_enable_heuristic_by_name(name) : proto_disable_heuristic_by_name(name);
  return enabled ? proto_enable_proto_by_name(name) : proto_disable_proto_by_name(name);
}

bool set_bool_pref(const char* name, bool enabled) {
  std::string arg = std::string(name) + (enabled ? ":TRUE" : ":FALSE");
  char* error = nullptr;
  const bool ok = prefs_set_pref(&arg[0], &error) == PREFS_SET_OK;
  g_free(error);
  return ok;
}

bool read_input(JNIEnv* env, jstring input, size_t max, std::string& out) {
  if (!input || env->GetStringUTFLength(input) > max) return false;
  const char* text = env->GetStringUTFChars(input, nullptr);
  if (!text) return false;
  out.assign(text);
  env->ReleaseStringUTFChars(input, text);
  return true;
}

// Only locally constructed, validated records reach the UAT parser. Never save a
// Wireshark preferences file or forward a parser error that may quote a key.
bool replace_table(uat_t* table, const std::vector<std::string>& rows) {
  if (!table) return false;
  uat_clear(table);
  if (rows.empty() && table->post_update_cb) table->post_update_cb();
  for (const auto& row : rows) {
    char* error = nullptr;
    const unsigned before = *table->nrows_p;
    const bool ok = uat_load_str(table, row.c_str(), &error);
    g_free(error);
    if (!ok || *table->nrows_p != before + 1) return false;
  }
  return true;
}

bool hex_key(const std::string& text, size_t size) {
  return text.size() == size && text.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
}

bool records(const json& rows, std::vector<std::string>& wifi, std::vector<std::string>& esp) {
  if (!rows.is_array() || rows.size() > 32) return false;
  for (const auto& row : rows) {
    if (!row.is_array() || (row.size() != 1 && row.size() != 5)) return false;
    for (const auto& cell : row) if (!cell.is_string()) return false;
    const auto fields = row.get<std::vector<std::string>>();
    if (fields.size() == 1) {
      if (!hex_key(fields[0], 64)) return false;
      wifi.push_back("\"wpa-psk\",\"" + fields[0] + "\"");
      continue;
    }
    const auto& src = fields[0];
    const auto& dst = fields[1];
    const auto& spi = fields[2];
    const auto& key = fields[3];
    const auto& auth = fields[4];
    const int family = src.find(':') == std::string::npos ? AF_INET : AF_INET6;
    unsigned char buf[16];
    if (src.find('\0') != std::string::npos || dst.find('\0') != std::string::npos ||
        inet_pton(family, src.c_str(), buf) != 1 || inet_pton(family, dst.c_str(), buf) != 1 ||
        !hex_key(spi, 8) || spi == "00000000" ||
        !(hex_key(key, 32) || hex_key(key, 48) || hex_key(key, 64)) ||
        !(hex_key(auth, 40) || hex_key(auth, 64))) return false;
    const std::string mac = auth.size() == 40 ? "HMAC-SHA-1-96 [RFC2404]" : "HMAC-SHA-256-128 [RFC4868]";
    esp.push_back(std::string(family == AF_INET ? "\"IPv4\"" : "\"IPv6\"") +
        ",\"" + src + "\",\"" + dst + "\",\"0x" + spi + "\",\"AES-CBC [RFC3602]\",\"0x" + key +
        "\",\"" + mac + "\",\"0x" + auth + "\",\"32-bit\",\"0\"");
  }
  return true;
}

bool install_keys(const std::vector<std::string>& wifi, const std::vector<std::string>& esp) {
  auto* keys = uat_get_table_by_name("WEP and WPA Decryption Keys");
  auto* sas = uat_get_table_by_name("ESP SAs");
  if (!keys || !sas) return false;
  const bool wifi_ok = replace_table(keys, wifi);
  const bool esp_ok = replace_table(sas, esp);
  // The independent ESP NULL preference is left untouched.
  const bool decode = set_bool_pref("esp.enable_encryption_decode", !esp.empty());
  const bool check = set_bool_pref("esp.enable_authentication_check", !esp.empty());
  return wifi_ok && esp_ok && decode && check;
}
}  // namespace

void clear_protocol_keys_locked(WiresharkSession* session) {
  if (session && !session->protobuf_directory.empty()) {
    replace_table(uat_get_table_by_name("Protobuf Search Paths"), {});
    session->protobuf_directory.clear();
  }
  if (session && session->protocol_keys) {
    install_keys({}, {});
    session->protocol_keys = false;
  }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_protocolCatalog(JNIEnv* env, jobject) {
  json rows = json::array();
  {
    std::shared_lock<std::shared_mutex> lock(g_native_mutex);
    if (!engine_registry_ready_locked()) return env->NewStringUTF("[]");
    for (const auto& item : decoders()) {
      const auto& d = item.second;
      rows.push_back({item.first, d.label, d.by_default, d.enabled});
    }
  }
  return new_java_string(env, dump_json(rows));
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_layanalyzer_NativeEngine_setProtocolSettings(
    JNIEnv* env, jobject, jlong handle, jstring encoded, jboolean relative,
    jboolean checksum, jboolean desegment, jstring directory) {
  std::string input, path;
  if (!read_input(env, encoded, 512 * 1024, input) || !read_input(env, directory, 512, path)) return false;
  auto flags = json::parse(input, nullptr, false);
  if (!flags.is_object()) return false;
  if (!path.empty()) {
    struct stat st{};
    if (path.find("/no_backup/protobuf/") == std::string::npos || path.find("..") != std::string::npos ||
        path.find_first_not_of("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos ||
        stat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
  }
  RuntimeExclusiveGuard guard;
  auto* session = find_session_locked(handle);
  if (!session || !session->epan) return false;
  const auto catalog = decoders();
  for (auto it = flags.begin(); it != flags.end(); ++it) {
    if (!it.value().is_boolean() || !catalog.count(it.key())) return false;
  }
  if (session->protobuf_directory != path) {
    std::vector<std::string> rows;
    if (!path.empty()) rows.push_back("\"" + path + "\",\"TRUE\"");
    auto* paths = uat_get_table_by_name("Protobuf Search Paths");
    if (!replace_table(paths, rows)) {
      // replace_table clears the current rows before the UAT parser runs.
      // Make sure rollback reinstalls the previous path even if it was nonempty.
      replace_table(paths, {});
      session->protobuf_directory.clear();
      return false;
    }
    session->protobuf_directory = path;
  }
  if (!set_bool_pref("tcp.relative_sequence_numbers", relative) || !set_bool_pref("tcp.check_checksum", checksum) ||
      !set_bool_pref("tcp.desegment_tcp_streams", desegment)) return false;
  prefs_apply(prefs_find_module("tcp"));
  for (const auto& item : catalog) {
    const bool enable = flags.value(item.first, item.second.by_default);
    if (enable != item.second.enabled && !change_decoder(item.first, enable)) return false;
  }
  return reset_dissection_state();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_layanalyzer_NativeEngine_setProtocolKeys(JNIEnv* env, jobject, jlong handle, jstring encoded) {
  std::string input;
  if (!read_input(env, encoded, 16384, input)) return false;
  std::vector<std::string> wifi, esp;
  if (!records(json::parse(input, nullptr, false), wifi, esp)) return false;
  RuntimeExclusiveGuard guard;
  auto* session = find_session_locked(handle);
  if (!session || !session->epan) return false;
  const bool ok = install_keys(wifi, esp);
  if (!ok) install_keys({}, {});
  session->protocol_keys = ok && (!wifi.empty() || !esp.empty());
  return reset_dissection_state() && ok;
}
