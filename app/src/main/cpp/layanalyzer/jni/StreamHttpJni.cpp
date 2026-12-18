// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

// Follow Stream and HTTP object JNI endpoints.
#include "layanalyzer/internal/Common.h"
#include "layanalyzer/internal/EngineState.h"
#include "layanalyzer/internal/TextUtils.h"
#include "layanalyzer/session/WiresharkSession.h"
#include "layanalyzer/projection/ProtocolProjection.h"
#include "layanalyzer/stream/HttpObjectCallbacks.h"
#include "layanalyzer/projection/TreeFieldReader.h"

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_followStream(JNIEnv *env,
                                                       jobject /* this */,
                                                       jlong sessionPtr,
                                                       jint packetIndex,
                                                       jstring jProtocol) {
  auto session = acquire_session(sessionPtr);
  json root;
  root["records"] = json::array();
  if (!session || !session->wth || !session->epan) {
    root["error"] = "No capture is open.";
    return new_java_string(env, dump_json(root));
  }
  std::string protocol = "tcp";
  if (jProtocol) {
    const char *protocolChars = env->GetStringUTFChars(jProtocol, nullptr);
    if (!protocolChars) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      root["error"] = "Failed to read stream protocol.";
      return new_java_string(env, dump_json(root));
    }
    protocol = lowercase_copy(protocolChars);
    env->ReleaseStringUTFChars(jProtocol, protocolChars);
  }
  std::string streamField = protocol == "udp" ? "udp.stream" : "tcp.stream";
  std::string payloadField = protocol == "udp" ? "udp.payload" : "tcp.payload";

  int streamId = -1;
  std::string client;
  {
    std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
    DissectedFrame selected;
    if (!dissect_frame(session, packetIndex, TRUE, FALSE, nullptr, selected)) {
      root["error"] = "Unable to dissect selected packet.";
      return new_java_string(env, dump_json(root));
    }
    streamId = find_stream_id(selected.edt->tree, streamField);
    if (streamId < 0) {
      root["error"] = "Selected packet does not expose a " + protocol + " stream.";
      return new_java_string(env, dump_json(root));
    }
    client = address_text(&selected.edt->pi.src,
                          session->name_resolution_enabled) + ":" +
             std::to_string(selected.edt->pi.srcport);
  }

  root["protocol"] = protocol;
  root["streamId"] = streamId;
  root["error"] = "";
  root["scope"] = "current filtered packet set";

  uint64_t cancel_generation = current_cancel_generation();
  std::vector<int> visible_frames = snapshot_visible_frames(session);
  bool direction_known = false;
  if (protocol == "tcp") {
    for (int frame_idx : visible_frames) {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      DissectedFrame frame;
      if (!dissect_frame(session, frame_idx, TRUE, FALSE, nullptr, frame) ||
          find_stream_id(frame.edt->tree, streamField) != streamId) continue;
      if (find_boolean_field(frame.edt->tree, "tcp.flags.syn") &&
          !find_boolean_field(frame.edt->tree, "tcp.flags.ack")) {
        packet_info *pinfo = &frame.edt->pi;
        client = address_text(&pinfo->src, session->name_resolution_enabled) + ":" +
                 std::to_string(pinfo->srcport);
        direction_known = true;
        break;
      }
    }
  }
  root["directionKnown"] = direction_known;
  root["truncated"] = false;
  // 限制单次 Follow Stream 累计载荷与记录数，避免超大流导致 OOM。
  constexpr size_t kMaxFollowStreamBytes = 2u * 1024u * 1024u;
  constexpr size_t kMaxFollowStreamRecords = 8192u;
  size_t accumulated_bytes = 0;
  for (int i : visible_frames) {
    if (long_operation_cancelled(cancel_generation)) {
      root["error"] = "Operation cancelled.";
      break;
    }
    bool reached_cap = false;
    {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      DissectedFrame frame;
      if (!dissect_frame(session, i, TRUE, FALSE, nullptr, frame)) continue;
      if (find_stream_id(frame.edt->tree, streamField) != streamId) continue;
      packet_info *pinfo = &frame.edt->pi;
      std::string source = address_text(&pinfo->src, session->name_resolution_enabled) + ":" + std::to_string(pinfo->srcport);
      std::string dest = address_text(&pinfo->dst, session->name_resolution_enabled) + ":" + std::to_string(pinfo->destport);
      std::vector<guint8> bytes;
      bool hasPayload = append_payload_bytes(frame.edt->tree, payloadField, bytes);
      if (!hasPayload) {
        const guint8 *data = ws_buffer_start_ptr(&frame.rec.data);
        size_t length = packet_data_length(&frame.rec, &frame.rec.data);
        if (data && length > 0) bytes.assign(data, data + length);
      }
      if (root["records"].size() >= kMaxFollowStreamRecords ||
          accumulated_bytes >= kMaxFollowStreamBytes ||
          (accumulated_bytes > 0 &&
           accumulated_bytes + bytes.size() > kMaxFollowStreamBytes)) {
        root["truncated"] = true;
        reached_cap = true;
      } else {
        accumulated_bytes += bytes.size();
        json record;
        record["frameNumber"] = i + 1;
        record["direction"] = direction_known ? (source == client ? "client" : "server") : "unknown";
        record["source"] = source;
        record["destination"] = dest;
        record["length"] = static_cast<int>(bytes.size());
        record["payload"] = hasPayload;
        record["ascii"] = bytes_to_ascii(bytes);
        record["text"] = bytes_to_utf8_text(bytes);
        record["hex"] = bytes_to_hex(bytes);
        root["records"].push_back(record);
      }
    }
    if (reached_cap) break;
    yield_to_interactive_reads(session);
  }
  return new_java_string(env, dump_json(root));
}

void http_object_list_add_entry(void *gui_data,
                                export_object_entry_t *entry) {
  auto *session = static_cast<WiresharkSession *>(gui_data);
  if (!session || !entry) {
    if (entry) eo_free_entry(entry);
    return;
  }
  std::lock_guard<std::mutex> object_lock(session->http_objects_mutex);
  session->http_objects.push_back(entry);
}

export_object_entry_t *http_object_list_get_entry(void *gui_data, int row) {
  auto *session = static_cast<WiresharkSession *>(gui_data);
  if (!session || row < 0) {
    return nullptr;
  }
  std::lock_guard<std::mutex> object_lock(session->http_objects_mutex);
  if (row >= static_cast<int>(session->http_objects.size())) {
    return nullptr;
  }
  return session->http_objects[row];
}

namespace {

// Walk each protocol or HTTP/2 frame subtree separately. Only epan decodes HPACK.
struct WebFrames {
  json rows = json::array();
  size_t remaining = 4 << 20;
  bool limited = false;

  void visit(proto_node *root, const FieldIndex &packet, int frame, double epoch) {
    for (auto *child = root->first_child; child && !limited; child = child->next) {
      auto *field = PITEM_FINFO(child);
      const char *key = field && field->hfinfo ? field->hfinfo->abbrev : nullptr;
      const bool h2 = key && strcmp(key, "http2.stream") == 0;
      const bool ws = key && strcmp(key, "websocket") == 0;
      if (!h2 && !ws && (!key || strcmp(key, "http") != 0)) {
        if (child->first_child) visit(child, packet, frame, epoch);
        continue;
      }
      FieldIndex fields(child);
      const int tcp = packet.integer({"tcp.stream"});
      const int stream = fields.integer({"http2.streamid"});
      if (tcp < 0 || (h2 && stream <= 0)) continue;
      json values = json::object();
      bool clipped = false;
      auto strings = [&](const char *name, const char *key) {
        for (auto *f : fields.values[name]) {
          if (!f->value) continue;
          if (values[key].size() >= 128 || f->length > 8192) { clipped = true; break; }
          const auto *str = fvalue_type_ftenum(f->value) == FT_STRING ? fvalue_get_string(f->value) : nullptr;
          std::string value = str ? str : get_filter_value(f);
          if (value.size() > 8192) { clipped = true; break; }
          values[key].push_back(value);
        }
      };
      strings(h2 ? "http2.headers.method" : "http.request.method", "method");
      strings(h2 ? "http2.headers.path" : "http.request.uri", "path");
      strings(h2 ? "http2.headers.authority" : "http.host", "host");
      strings(h2 ? "http2.headers.scheme" : "http.request.full_uri", "scheme");
      strings("http2.header.name", "names");
      strings("http2.header.value", "values");
      strings("http.request.line", "headers");
      strings("http.response.line", "headers");
      const char *payload = ws ? "websocket.payload.text" : h2 ? "http2.data.data" : "http.file_data";
      for (auto *f : fields.values[payload]) {
        if (ws && f->value && fvalue_type_ftenum(f->value) == FT_STRING) {
          const char *text = fvalue_get_string(f->value);
          if (!text || strlen(text) > 256 * 1024) { clipped = true; break; }
          auto *encoded = g_base64_encode(reinterpret_cast<const guchar *>(text), strlen(text));
          values["body"] = encoded;
          g_free(encoded);
          break;
        }
        if (!f->value || fvalue_type_ftenum(f->value) != FT_BYTES) continue;
        const size_t length = fvalue_get_bytes_size(f->value);
        if (!length) continue;
        if (length > 256 * 1024) { clipped = true; break; }
        auto *data = static_cast<const guchar *>(fvalue_get_bytes_data(f->value));
        auto *encoded = g_base64_encode(data, length);
        values["body"] = encoded;
        g_free(encoded);
        break;
      }
      const int status = fields.integer({"http.response.code", "http2.headers.status"});
      if (!ws && !clipped && status < 0 && values.empty()) continue;
      json row = {{"frame",frame},{"epoch",epoch},{"tcp",tcp},{"stream",stream},
                  {"source",packet.integer({"tcp.srcport"})},{"tls",packet.values.count("tls") > 0},
                  {"request",fields.integer({"http.request_in"})},{"status",status},
                  {"opcode",fields.integer({"websocket.opcode"})},{"masked",fields.boolean("websocket.mask")},
                  {"clipped",clipped},{"data",std::move(values)}};
      const size_t size = dump_json(row).size();
      if (size > remaining || rows.size() >= 4096) { limited = true; return; }
      remaining -= size;
      rows.push_back(std::move(row));
    }
  }
};

// True when the frame's protocol tree contains `abbrev` as the protocol item
// itself or as the prefix of one of its fields ("http2" or "http2.*"). Lets the
// scan tell an HTTP/2 capture from an HTTP/1 one without a second dissection.
bool tree_has_protocol(proto_node *node, const char *abbrev) {
  if (!node || !abbrev) return false;
  const size_t length = strlen(abbrev);
  for (proto_node *current = node->first_child; current; current = current->next) {
    field_info *finfo = PITEM_FINFO(current);
    const char *name = (finfo && finfo->hfinfo) ? finfo->hfinfo->abbrev : nullptr;
    if (name) {
      if (strcmp(name, abbrev) == 0) return true;
      if (strncmp(name, abbrev, length) == 0 && name[length] == '.') return true;
    }
    if (tree_has_protocol(current, abbrev)) return true;
  }
  return false;
}

/**
 * Registers one Wireshark export-object tap for the duration of a scan and
 * removes it on every exit path, including exceptions and early returns.
 * register_tap_listener()/remove_tap_listener() take session->dissect_mutex the
 * same way the RTP payload extractor does, so a concurrent dissection cannot
 * race tap teardown. The export-object reset callback runs before registration
 * so a rescan never inherits the previous scan's intermediate state and cannot
 * duplicate entries.
 *
 * The export-object tap only fires from epan_dissect_run_with_taps(); the scan
 * below must use dissect_frame_with_taps(), never plain dissect_frame().
 */
class ExportObjectTap {
 public:
  ExportObjectTap(WiresharkSession *session, register_eo_t *export_eo,
                  export_object_list_t *list)
      : session_(session), list_(list) {
    export_object_gui_reset_cb reset = get_eo_reset_func(export_eo);
    if (reset) reset();
    std::unique_lock<std::mutex> lock(session_->dissect_mutex);
    GString *error = register_tap_listener(
        get_eo_tap_listener_name(export_eo), list_, nullptr, 0, nullptr,
        get_eo_packet_func(export_eo), nullptr, nullptr);
    if (error) {
      error_ = (error->str && error->str[0])
                   ? error->str
                   : "Unable to register the HTTP export tap.";
      g_string_free(error, TRUE);
      return;
    }
    registered_ = true;
  }
  ~ExportObjectTap() { remove(); }
  ExportObjectTap(const ExportObjectTap &) = delete;
  ExportObjectTap &operator=(const ExportObjectTap &) = delete;

  bool registered() const { return registered_; }
  const std::string &error() const { return error_; }
  void remove() {
    if (!registered_) return;
    std::unique_lock<std::mutex> lock(session_->dissect_mutex);
    if (registered_) {
      registered_ = false;
      remove_tap_listener(list_);
    }
  }

 private:
  WiresharkSession *session_;
  export_object_list_t *list_;
  bool registered_ = false;
  std::string error_;
};

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_getHttpObjects(JNIEnv *env,
                                                         jobject /* this */,
                                                         jlong sessionPtr) {
  auto session = acquire_session(sessionPtr);
  json root = {{"schemaVersion", 1},
               {"success", false},
               {"errorCode", nullptr},
               {"error", ""},
               {"scope", "complete_capture"},
               {"objects", json::array()},
               {"http2Present", false},
               {"http2Supported", false},
               {"incomplete", false},
               {"unavailableReason", nullptr}};
  if (!session || !session->wth || !session->epan) {
    root["errorCode"] = "NOT_READY";
    root["error"] = "No capture is open.";
    return new_java_string(env, dump_json(root));
  }

  register_eo_t *http_export = get_eo_by_name("http");
  if (!http_export) {
    root["errorCode"] = "UNSUPPORTED";
    root["error"] =
        "HTTP object export is not available in this Wireshark build.";
    return new_java_string(env, dump_json(root));
  }
  // HTTP/2 has its own export-object tap. Register it beside HTTP/1 so both
  // object families are collected during the same ordered dissection pass.
  register_eo_t *http2_export = get_eo_by_name("http2");

  // 串行化进程全局 tap 扫描；扫描期间不持有 http_objects_mutex，避免 tap 回调重入死锁。
  std::lock_guard<std::mutex> tap_lock(session->tap_scan_mutex);
  {
    std::lock_guard<std::mutex> object_lock(session->http_objects_mutex);
    clear_http_objects(session);
  }

  export_object_list_t object_list;
  object_list.add_entry = http_object_list_add_entry;
  object_list.get_entry = http_object_list_get_entry;
  object_list.gui_data = session;

  ExportObjectTap tap(session, http_export, &object_list);
  if (!tap.registered()) {
    root["errorCode"] = "UNSUPPORTED";
    root["error"] = tap.error();
    return new_java_string(env, dump_json(root));
  }
  auto h2_list = object_list;  // tap identity must be unique per registration
  std::unique_ptr<ExportObjectTap> http2_tap;
  if (http2_export) {
    http2_tap = std::make_unique<ExportObjectTap>(session, http2_export, &h2_list);
  }
  const bool http2_supported = http2_tap && http2_tap->registered();
  root["http2Supported"] = http2_supported;

  // The scan always feeds the complete capture, in frame order, so TCP/TLS and
  // HTTP reassembly see every segment even when a display filter hides some.
  // The response declares scope=complete_capture so a filtered view is never
  // presented as if it were the whole result, nor the reverse.
  const uint64_t cancel_generation = current_cancel_generation();
  WebFrames web;
  bool http2_present = false;
  bool cancelled = false;
  for (size_t frame_idx = 0; frame_idx < session->frame_offsets.size();
       ++frame_idx) {
    if (session->closed.load() || long_operation_cancelled(cancel_generation)) {
      cancelled = true;
      break;
    }
    {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      DissectedFrame frame;
      // Must be the with_taps entry: plain dissect_frame() never pushes the tap
      // queue, so the export-object callback would silently never fire.
      if (!dissect_frame_with_taps(session, static_cast<int>(frame_idx), TRUE,
                                   FALSE, nullptr, frame)) {
        continue;
      }
      if (!web.limited && (tree_has_protocol(frame.edt->tree, "http") ||
          tree_has_protocol(frame.edt->tree, "http2") || tree_has_protocol(frame.edt->tree, "websocket"))) {
        FieldIndex fields(frame.edt->tree);
        web.visit(frame.edt->tree, fields, static_cast<int>(frame_idx + 1),
                  nstime_to_sec(&frame.edt->pi.abs_ts));
      }
      if (!http2_present)
        http2_present = tree_has_protocol(frame.edt->tree, "http2");
    }
    yield_to_interactive_reads(session);
  }
  if (http2_tap) http2_tap->remove();
  tap.remove();

  std::lock_guard<std::mutex> object_lock(session->http_objects_mutex);
  if (cancelled) {
    // Never publish a partial object set: a later getHttpObjectPayload() by
    // index would then read entries the caller never saw completed.
    clear_http_objects(session);
    root["errorCode"] = "CANCELLED";
    root["error"] = "Operation cancelled.";
    return new_java_string(env, dump_json(root));
  }
  root["http2Present"] = http2_present;
  root["webFrames"] = std::move(web.rows);
  root["webLimited"] = web.limited;

  for (int index = 0; index < static_cast<int>(session->http_objects.size());
       ++index) {
    export_object_entry_t *entry = session->http_objects[index];
    if (!entry) continue;
    std::string filename = entry->filename ? entry->filename : "";
    if (filename.empty()) {
      filename = "http-object-" + std::to_string(entry->pkt_num) + "-" +
                 std::to_string(index + 1);
    }
    root["objects"].push_back({
        {"id", index},
        {"frameNumber", entry->pkt_num},
        {"hostname", entry->hostname ? entry->hostname : ""},
        {"contentType", entry->content_type ? entry->content_type : ""},
        {"filename", filename},
        {"size", entry->payload_len},
    });
  }

  if (root["objects"].empty()) {
    if (http2_present && !http2_supported) {
      // Do not turn an HTTP/2 capture into a successful empty result when this
      // Wireshark build has no HTTP/2 export tap.
      root["errorCode"] = "UNSUPPORTED";
      root["error"] = "HTTP/2 export objects are not supported by this "
                         "Wireshark build.";
      root["unavailableReason"] = "HTTP2_UNSUPPORTED";
    } else {
      root["success"] = true;
      root["error"] = "";
    }
  } else {
    root["success"] = true;
    root["error"] = "";
    if (http2_present && !http2_supported) {
      // HTTP/1 objects were extracted, but HTTP/2 objects could not be scanned.
      root["incomplete"] = true;
      root["unavailableReason"] = "HTTP2_UNSUPPORTED";
    }
  }
  return new_java_string(env, dump_json(root));
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_example_layanalyzer_NativeEngine_getHttpObjectPayload(
    JNIEnv *env, jobject /* this */, jlong sessionPtr, jint objectIndex) {
  auto session = acquire_session(sessionPtr);
  if (!session) return env->NewByteArray(0);

  std::unique_lock<std::mutex> object_lock(session->http_objects_mutex);
  if (objectIndex < 0 ||
      objectIndex >= static_cast<int>(session->http_objects.size())) {
    return env->NewByteArray(0);
  }
  export_object_entry_t *entry = session->http_objects[objectIndex];
  if (!entry || !entry->payload_data || entry->payload_len == 0 ||
      entry->payload_len > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
    return env->NewByteArray(0);
  }
  jsize length = static_cast<jsize>(entry->payload_len);
  jbyteArray result = env->NewByteArray(length);
  if (result) {
    env->SetByteArrayRegion(result, 0, length,
                            reinterpret_cast<const jbyte *>(entry->payload_data));
  }
  return result;
}
