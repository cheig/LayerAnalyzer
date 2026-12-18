// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

// Engine lifecycle JNI endpoints: process initialization, cleanup, version,
// c-ares Android bootstrap, Wireshark report callbacks and the packet
// provider functions shared with every epan session.
#include "layanalyzer/internal/Common.h"
#include "layanalyzer/internal/EngineState.h"
#include <epan/dissectors/packet-rlc-lte.h>
#include <epan/proto_data.h>
#include <epan/register.h>
#include <epan/timestamp.h>
#include "layanalyzer/session/WiresharkSession.h"

static const char *kNativeBuildMarker = "core-correlation-20260804-01";

// Upper PDU adapter for the LTE AM/SRB context retained in CELL-S08 archives.
static int dissect_layanalyzer_rlc_lte_am_srb(tvbuff_t *tvb, packet_info *pinfo,
                                             proto_tree *tree, void *) {
  constexpr int header_bytes = 5;
  const guint length = tvb_captured_length(tvb);
  if (length < header_bytes + 2 || tvb_reported_length(tvb) != length ||
      length - header_bytes > G_MAXUINT16 || tvb_get_uint8(tvb, 0) != 1) {
    return 0;
  }
  const guint8 direction = tvb_get_uint8(tvb, 1);
  const guint8 bearer = tvb_get_uint8(tvb, 2);
  const guint16 radio = tvb_get_ntohs(tvb, 3);
  if (direction > DIRECTION_DOWNLINK || bearer < 1 || bearer > 2 || radio == 0) {
    return 0;
  }
  const int proto_id = proto_get_id_by_filter_name("rlc-lte");
  auto *context = static_cast<rlc_lte_info *>(p_get_proto_data(wmem_file_scope(), pinfo, proto_id, 0));
  if (!context) {
    context = wmem_new0(wmem_file_scope(), rlc_lte_info);
    context->rlcMode = RLC_AM_MODE;
    context->sequenceNumberLength = AM_SN_LENGTH_10_BITS;
    context->direction = direction;
    context->channelType = CHANNEL_TYPE_SRB;
    context->channelId = bearer;
    context->ueid = radio; // Capture-local dissection scope.
    context->pduLength = static_cast<guint16>(length - header_bytes);
    p_add_proto_data(wmem_file_scope(), pinfo, proto_id, 0, context);
  }
  call_dissector(find_dissector("rlc-lte"), tvb_new_subset_remaining(tvb, header_bytes), pinfo, tree);
  return static_cast<int>(length);
}

static void wslog_writer(const char *domain, enum ws_log_level level,
                         const char *file, long line, const char *func,
                         const char *fatal_msg, ws_log_manifest_t *mft,
                         const char *user_format, va_list user_ap,
                         void *user_data) {
  (void)file;
  (void)line;
  (void)func;
  (void)mft;
  (void)user_data;

  int android_level = 4; // INFO
  if (level >= LOG_LEVEL_ERROR) {
    android_level = 6; // ERROR
  } else if (level >= LOG_LEVEL_WARNING) {
    android_level = 5; // WARN
  } else if (level >= LOG_LEVEL_DEBUG) {
    android_level = 3; // DEBUG
  }
  const char *tag = domain ? domain : "Wireshark";
  if (user_format) {
    __android_log_vprint(android_level, tag, user_format, user_ap);
  } else if (fatal_msg) {
    __android_log_print(android_level, tag, "%s", fatal_msg);
  }
}

static void wslog_vcmdarg_err(const char *format, va_list ap) {
  __android_log_vprint(6, "Wireshark-Init", format, ap);
}

static void glib_log_handler(const gchar *log_domain, GLogLevelFlags log_level,
                             const gchar *message, gpointer user_data) {
  (void)user_data;
  int android_level = 3; // DEBUG
  if (log_level & (G_LOG_LEVEL_ERROR | G_LOG_LEVEL_CRITICAL)) {
    android_level = 6; // ERROR
  } else if (log_level & G_LOG_LEVEL_WARNING) {
    android_level = 5; // WARN
  } else if (log_level & G_LOG_LEVEL_INFO) {
    android_level = 4; // INFO
  }
  __android_log_print(android_level, log_domain ? log_domain : "GLib", "%s",
                      message);
}

// Global JavaVM reference
static JavaVM *gJvm = nullptr;

static void release_jni_refs(JavaVM *vm) {
  if (!vm) return;
  JNIEnv *env = nullptr;
  if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK ||
      !env) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_jni_ref_mutex);
  if (g_packet_summary_class) {
    env->DeleteGlobalRef(g_packet_summary_class);
    g_packet_summary_class = nullptr;
    g_packet_summary_ctor = nullptr;
  }
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  (void)reserved;
  gJvm = vm;
  LOGI("Native build marker: %s", kNativeBuildMarker);

#if defined(ANDROID) || defined(__ANDROID__)
  ares_library_init_jvm(vm);
  LOGI("ares_library_init_jvm called");
#else
  LOGW("c-ares Android JVM init not available - DNS resolution may fail");
#endif

  return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
  (void)reserved;
  release_jni_refs(vm);
  gJvm = nullptr;
}

// Wireshark reporting callbacks
static void vreport_failure_cb(const char *msg_format, va_list ap) {
  __android_log_vprint(6, TAG, msg_format, ap);
}

static void vreport_warning_cb(const char *msg_format, va_list ap) {
  __android_log_vprint(5, TAG, msg_format, ap);
}

// Typed reports omit filenames and err_info: both can contain user data.
static void report_open_failure_cb(const char *, int err, bool for_writing) {
  LOGE("Wireshark Open Failure (error %d, writing %d)", err, (int)for_writing);
}

static void report_read_failure_cb(const char *, int err) {
  LOGE("Wireshark Read Failure (error %d)", err);
}

static void report_write_failure_cb(const char *, int err) {
  LOGE("Wireshark Write Failure (error %d)", err);
}

static void report_rename_failure_cb(const char *, const char *, int err) {
  LOGE("Wireshark Rename Failure (error %d)", err);
}

static void report_cfile_open_failure_cb(const char *, int err, char *) {
  LOGE("Wireshark Capture Open Failure (error %d)", err);
}

static void report_cfile_dump_open_failure_cb(const char *, int err, char *, int) {
  LOGE("Wireshark Capture Dump Open Failure (error %d)", err);
}

static void report_cfile_read_failure_cb(const char *, int err, char *) {
  LOGE("Wireshark Capture Read Failure (error %d)", err);
}

static void report_cfile_write_failure_cb(const char *, const char *, int err,
                                          char *, uint64_t, int) {
  LOGE("Wireshark Capture Write Failure (error %d)", err);
}

static void report_cfile_close_failure_cb(const char *, int err, char *) {
  LOGE("Wireshark Capture Close Failure (error %d)", err);
}

static const report_message_routines layanalyzer_report_routines = {
    vreport_failure_cb,
    vreport_warning_cb,
    report_open_failure_cb,
    report_read_failure_cb,
    report_write_failure_cb,
    report_rename_failure_cb,
    report_cfile_open_failure_cb,
    report_cfile_dump_open_failure_cb,
    report_cfile_read_failure_cb,
    report_cfile_write_failure_cb,
    report_cfile_close_failure_cb};

// Helper function to create directory
static void make_dir(const char *path) { mkdir(path, 0755); }

// Helper to set environment variable
static void set_env_var(const char *key, const char *value) {
  if (setenv(key, value, 1) != 0) {
    LOGE("Failed to set env var: %s=%s", key, value);
  }
}

static bool local_file_exists(const char *path) {
  struct stat st;
  return stat(path, &st) == 0;
}

static bool engine_registry_ready = false;  // Protected by g_native_mutex.

bool engine_registry_ready_locked() {
  return engine_registry_ready;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_layanalyzer_NativeEngine_initEngine(JNIEnv *env,
                                                     jobject /* this */,
                                                     jstring jAppDataDir) {
  if (!jAppDataDir) {
    LOGE("initEngine: jAppDataDir is null");
    return JNI_FALSE;
  }
  const char *appDataDir = env->GetStringUTFChars(jAppDataDir, 0);
  if (!appDataDir) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    LOGE("initEngine: GetStringUTFChars failed");
    return JNI_FALSE;
  }
  std::string dataPath(appDataDir);
  env->ReleaseStringUTFChars(jAppDataDir, appDataDir);

  std::unique_lock<std::mutex> runtime_lock(g_runtime_exclusive_mutex);
  std::unique_lock<std::shared_mutex> lifetime_lock(g_native_mutex);
  if (engine_registry_ready) {
    return JNI_TRUE;
  }

  {
    std::lock_guard<std::mutex> lease_lock(g_lease_mutex);
    g_engine_shutting_down = false;
  }

  LOGI("Initializing Wireshark engine");

  std::string wsDataPath = dataPath + "/wireshark-data";
  std::string cachePath = dataPath + "/cache";
  std::string configPath = dataPath + "/config";

  make_dir(wsDataPath.c_str());
  make_dir(cachePath.c_str());
  make_dir(configPath.c_str());

  std::string diameterDictionary = wsDataPath + "/diameter/dictionary.xml";

  set_env_var("WIRESHARK_DATA_DIR", wsDataPath.c_str());
  set_env_var("WIRESHARK_PLUGIN_DIR", (wsDataPath + "/plugins").c_str());
  set_env_var("XDG_CACHE_HOME", cachePath.c_str());
  set_env_var("XDG_CONFIG_HOME", configPath.c_str());
  set_env_var("HOME", dataPath.c_str());

  // configuration_init() queries started_with_special_privs(), whose state is
  // established by init_process_policies(). Reversing these calls makes
  // wsutil deliberately abort the process.
  init_process_policies();

  char *configError = configuration_init("LayerAnalyzer", "wireshark");
  if (configError) {
    LOGW("Wireshark configuration_init failed: %s", configError);
    g_free(configError);
  }
  set_persconffile_dir(configPath.c_str());
  set_persdatafile_dir(dataPath.c_str());
  LOGI("Wireshark data dir: %s (diameter dictionary: %s)",
       get_datafile_dir("WIRESHARK") ? get_datafile_dir("WIRESHARK") : "unknown",
       local_file_exists(diameterDictionary.c_str()) ? "present" : "missing");

  init_report_message("LayerAnalyzer", &layanalyzer_report_routines);

  ws_log_init_with_writer(wslog_writer, wslog_vcmdarg_err, nullptr);
  ws_log_set_level(LOG_LEVEL_WARNING);

  bool init_success = true;

  g_log_set_default_handler(glib_log_handler, nullptr);

  wtap_init(false, "WIRESHARK", nullptr, 0);

  epan_app_data_t app_data{};
  app_data.env_var_prefix = "WIRESHARK";
  app_data.col_fmt = nullptr;
  app_data.num_cols = 0;
  app_data.register_func = register_all_protocols;
  app_data.handoff_func = register_all_protocol_handoffs;
  app_data.tap_reg_listeners = nullptr;
  bool result = epan_init(nullptr, nullptr, false, &app_data);
  if (!result) {
    LOGE("epan_init returned false");
    init_success = false;
  } else {
    if (find_dissector("rlc-lte")) {
      register_dissector("layeranalyzer-rlc-lte-am-srb", dissect_layanalyzer_rlc_lte_am_srb, -1);
    }
    epan_load_settings();
    // Do not infer a null cipher from packets marked as ciphered.
    char eps_pref[] = "nas-eps.null_decipher:FALSE";
    char five_gs_pref[] = "nas-5gs.null_decipher:FALSE";
    for (char *pref : {eps_pref, five_gs_pref}) {
      char *error = nullptr;
      if (prefs_set_pref(pref, &error) != PREFS_SET_OK) {
        LOGW("Could not disable NAS null-cipher inference for %s", pref);
      }
      g_free(error);
    }
    // Wireshark leaves this process-global enum as TS_SECONDS_NOT_SET when
    // embedded. Column formatting asserts if it is not initialized.
    timestamp_set_seconds_type(TS_SECONDS_DEFAULT);
    apply_name_resolution_flags(true);
    proto_initialize_all_prefixes();
  }

  engine_registry_ready = init_success;
  LOGI("Wireshark engine initialization %s",
       init_success ? "SUCCESS" : "FAILED");

  return static_cast<jboolean>(init_success);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_getVersion(JNIEnv *env,
                                                     jobject /* this */) {
  std::shared_lock<std::shared_mutex> lifetime_lock(g_native_mutex);
  const char *version = epan_get_version();
  return new_java_string(env, version ? version : "Unknown");
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_layanalyzer_NativeEngine_cleanup(JNIEnv *env,
                                                  jobject /* this */) {
  (void)env;
  // Serialize cleanup with process-wide Decode As/name-resolution updates.
  // epan_cleanup must never run concurrently with those Wireshark mutations.
  std::unique_lock<std::mutex> runtime_lock(g_runtime_exclusive_mutex);
  {
    std::unique_lock<std::shared_mutex> lifetime_lock(g_native_mutex);
    engine_registry_ready = false;
    {
      std::lock_guard<std::mutex> lease_lock(g_lease_mutex);
      g_engine_shutting_down = true;
    }
    close_all_sessions_locked();
  }
  // Do not hold the registry lock while waiting: a lease destructor may need
  // to publish its decrement and notify this condition variable.
  {
    std::unique_lock<std::mutex> lease_lock(g_lease_mutex);
    g_lease_cv.wait(lease_lock, [] { return g_active_session_leases == 0; });
  }
  epan_cleanup();
  wtap_cleanup();
  LOGI("epan_cleanup and wtap_cleanup called");
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_layanalyzer_NativeEngine_initCaresAndroid(
    JNIEnv *env, jobject /* this */, jobject connectivityManager) {
  (void)env;

#if defined(ANDROID) || defined(__ANDROID__)
  if (connectivityManager == nullptr) {
    LOGE("initCaresAndroid: ConnectivityManager is null");
    return JNI_FALSE;
  }

  LOGI("Calling ares_library_init_android...");
  int status = ares_library_init_android(connectivityManager);
  if (status != ARES_SUCCESS) {
    LOGE("ares_library_init_android failed: %s", ares_strerror(status));
    return JNI_FALSE;
  }
  LOGI("ares_library_init_android succeeded");
  return JNI_TRUE;
#else
  (void)connectivityManager;
  LOGW("c-ares Android init not available in this build");
  return JNI_FALSE;
#endif
}

// ========== packet_provider_funcs implementation ==========

static const nstime_t *provider_get_frame_ts(struct packet_provider_data *prov,
                                             uint32_t frame_num) {
  (void)prov;
  (void)frame_num;
  return nullptr;
}

static const char *
provider_get_interface_name(struct packet_provider_data *prov,
                            uint32_t interface_id, unsigned section_number) {
  (void)section_number;
  auto *session = reinterpret_cast<WiresharkSession *>(prov);
  if (!session || interface_id >= session->interface_names.size()) {
    return "unknown";
  }
  const std::string &name = session->interface_names[interface_id];
  return name.empty() ? "unknown" : name.c_str();
}

static const char *
provider_get_interface_description(struct packet_provider_data *prov,
                                   uint32_t interface_id,
                                   unsigned section_number) {
  (void)section_number;
  auto *session = reinterpret_cast<WiresharkSession *>(prov);
  if (!session || interface_id >= session->interface_descriptions.size()) {
    return "Unknown Interface";
  }
  const std::string &description = session->interface_descriptions[interface_id];
  return description.empty() ? "Unknown Interface" : description.c_str();
}

static wtap_block_t
provider_get_modified_block(struct packet_provider_data *prov,
                            const frame_data *fd) {
  (void)prov;
  (void)fd;
  return nullptr;
}

const struct packet_provider_funcs layanalyzer_provider_funcs = {
    provider_get_frame_ts,
    nullptr,  // get_start_ts
    nullptr,  // get_end_ts
    provider_get_interface_name,
    provider_get_interface_description,
    provider_get_modified_block,
    nullptr,  // get_process_id
    nullptr,  // get_process_name
    nullptr,  // get_process_uuid
    nullptr,  // get_process_path
    nullptr,  // get_process_cmdline
    nullptr,  // get_process_parent_id
    nullptr,  // get_process_user_id
    nullptr,  // get_process_user_name
    nullptr,  // get_process_start_time
    nullptr,  // find_process_info
};
