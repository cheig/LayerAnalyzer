// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

// Query JNI endpoints: scoped temporary-filter queries, summary cache stats,
// display filter validation/application and packet search.
#include "layanalyzer/internal/Common.h"
#include "layanalyzer/internal/EngineState.h"
#include "layanalyzer/internal/TextUtils.h"
#include "layanalyzer/session/WiresharkSession.h"
#include "layanalyzer/projection/ProtocolProjection.h"

static const char *kScopedQueryVersion = "native-scoped-v1";

class ScopedDFilter {
 public:
  explicit ScopedDFilter(WiresharkSession *session) : session_(session) {}
  ~ScopedDFilter() {
    if (!filter_) return;
    std::unique_lock<std::mutex> dissect_lock(session_->dissect_mutex);
    dfilter_free(filter_);
  }

  ScopedDFilter(const ScopedDFilter &) = delete;
  ScopedDFilter &operator=(const ScopedDFilter &) = delete;

  void reset(dfilter_t *filter) {
    filter_ = filter;
  }

  dfilter_t *get() const { return filter_; }

 private:
  WiresharkSession *session_;
  dfilter_t *filter_ = nullptr;
};

struct ScopedDfError {
  df_error_t *value = nullptr;
  ScopedDfError() = default;
  ~ScopedDfError() { df_error_free(&value); }
  ScopedDfError(const ScopedDfError &) = delete;
  ScopedDfError &operator=(const ScopedDfError &) = delete;
};

/**
 * Query summaries against a temporary filter without touching the session's
 * active_filter, filtered_frames or filter_request_generation.
 */
extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_queryPacketSummaries(
    JNIEnv *env, jobject /* this */, jlong sessionPtr, jstring jFilter,
    jint start, jint count) {
  auto session = acquire_session(sessionPtr);
  json result = {
      {"success", false},
      {"error", ""},
      {"items", json::array()},
      {"offset", start},
      {"returned", 0},
      {"total", 0},
      {"truncated", false},
      {"cancelled", false},
      {"queryVersion", kScopedQueryVersion},
  };

  if (!session || !session->wth || !session->epan) {
    result["error"] = "No capture is open.";
    return new_java_string(env, dump_json(result));
  }
  if (start < 0 || count <= 0) {
    result["error"] = "Invalid pagination.";
    return new_java_string(env, dump_json(result));
  }

  const int boundedCount = std::min(static_cast<int>(count), 100);
  result["offset"] = start;

  std::string filter;
  if (jFilter) {
    const char *filterChars = env->GetStringUTFChars(jFilter, nullptr);
    if (!filterChars) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      result["error"] = "Failed to read display filter.";
      return new_java_string(env, dump_json(result));
    }
    filter = filterChars;
    env->ReleaseStringUTFChars(jFilter, filterChars);
  }
  filter = trim_copy(filter);

  dfilter_t *compiled = nullptr;
  ScopedDfError errorMessage;
  bool compiledOk = true;
  if (!filter.empty()) {
    std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
    compiledOk = dfilter_compile(filter.c_str(), &compiled, &errorMessage.value);
  }
  ScopedDFilter scopedFilter(session);
  scopedFilter.reset(compiled);
  if (!compiledOk) {
    result["error"] = std::string(
        (errorMessage.value && errorMessage.value->msg) ? errorMessage.value->msg : "Invalid display filter.");
    return new_java_string(env, dump_json(result));
  }

  const int frameCount = static_cast<int>(session->frame_offsets.size());
  const uint64_t cancelGeneration = current_cancel_generation();
  const int64_t pageEnd = static_cast<int64_t>(start) + boundedCount;
  json items = json::array();

  // An unfiltered query is an index lookup, not a full-capture scan.  The old
  // implementation walked every frame merely to calculate totalMatches.
  if (!scopedFilter.get()) {
    const int first = std::min(start, frameCount);
    const int last = std::min(frameCount, static_cast<int>(pageEnd));
    for (int frameIdx = first; frameIdx < last; ++frameIdx) {
      if (long_operation_cancelled(cancelGeneration)) {
        result["error"] = "Operation cancelled.";
        result["cancelled"] = true;
        return new_java_string(env, dump_json(result));
      }
      CachedPacketSummary summary =
          get_or_build_packet_summary(session, frameIdx);
      append_packet_summary_json(items, frameIdx, summary);
      yield_to_interactive_reads(session);
    }
    result["success"] = true;
    result["total"] = frameCount;
    result["returned"] = static_cast<int>(items.size());
    result["truncated"] = static_cast<int64_t>(start) +
                           static_cast<int64_t>(items.size()) < frameCount;
    result["items"] = std::move(items);
    return new_java_string(env, dump_json(result));
  }

  const uint64_t visibilityGeneration =
      session->filter_request_generation.load(std::memory_order_relaxed);
  std::shared_ptr<const std::vector<int>> cachedMatches;
  {
    std::lock_guard<std::mutex> query_cache_lock(
        session->scoped_query_cache_mutex);
    if (session->scoped_query_cache_filter == filter &&
        session->scoped_query_cache_visibility_generation ==
            visibilityGeneration) {
      cachedMatches = session->scoped_query_cache_matches;
    }
  }
  if (cachedMatches) {
    // The expensive filter traversal was already completed by an earlier
    // page request. Only materialize the requested summaries now.
    const int totalMatches = static_cast<int>(cachedMatches->size());
    const int first = std::min(start, totalMatches);
    const int last = std::min(totalMatches, static_cast<int>(pageEnd));
    for (int position = first; position < last; ++position) {
      if (long_operation_cancelled(cancelGeneration)) {
        result["error"] = "Operation cancelled.";
        result["cancelled"] = true;
        return new_java_string(env, dump_json(result));
      }
      const int frameIdx = (*cachedMatches)[position];
      CachedPacketSummary summary =
          get_or_build_packet_summary(session, frameIdx);
      append_packet_summary_json(items, frameIdx, summary);
      yield_to_interactive_reads(session);
    }
    result["success"] = true;
    result["total"] = totalMatches;
    result["returned"] = static_cast<int>(items.size());
    result["truncated"] = static_cast<int64_t>(start) +
                           static_cast<int64_t>(items.size()) < totalMatches;
    result["items"] = std::move(items);
    return new_java_string(env, dump_json(result));
  }

  const std::vector<int> visibleFrames = snapshot_visible_frames(session);
  int totalMatches = 0;
  auto matchedFrames = std::make_shared<std::vector<int>>();
  matchedFrames->reserve(std::min<size_t>(visibleFrames.size(), 4096));
  for (int frameIdx : visibleFrames) {
    if (long_operation_cancelled(cancelGeneration)) {
      result["error"] = "Operation cancelled.";
      result["cancelled"] = true;
      return new_java_string(env, dump_json(result));
    }

    const bool maybeInPage = totalMatches >= start &&
                             static_cast<int64_t>(totalMatches) < pageEnd;
    bool matched = false;
    CachedPacketSummary summary;
    bool cached = maybeInPage && load_cached_packet_summary(session, frameIdx, summary);
    {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      DissectedFrame frame;
      const bool setupColumns = maybeInPage && !cached;
      if (dissect_frame(session, frameIdx, TRUE, FALSE, setupColumns,
                        scopedFilter.get(), frame) &&
          dfilter_apply_edt(scopedFilter.get(), frame.edt)) {
        matched = true;
        if (maybeInPage && !cached &&
            populate_packet_summary(session, frameIdx, frame, summary)) {
          store_cached_packet_summary(session, frameIdx, summary);
        }
      }
    }
    if (matched) {
      matchedFrames->push_back(frameIdx);
      if (totalMatches >= start &&
          static_cast<int64_t>(totalMatches) < pageEnd &&
          summary.valid) {
        items.push_back({
            {"frameNumber", frameIdx + 1},
            {"time", summary.timestamp},
            {"interfaceId", summary.interface_id},
            {"interfaceName", summary.interface_name},
            {"source", summary.source},
            {"destination", summary.destination},
            {"protocol", summary.protocol},
            {"length", summary.length},
            {"sourcePort", summary.source_port},
            {"destinationPort", summary.destination_port},
            {"info", summary.info},
        });
      }
      totalMatches++;
    }
    yield_to_interactive_reads(session);
  }

  result["success"] = true;
  result["total"] = totalMatches;
  result["returned"] = static_cast<int>(items.size());
  result["truncated"] = static_cast<int64_t>(start) +
                         static_cast<int64_t>(items.size()) < totalMatches;
  result["items"] = std::move(items);
  if (!long_operation_cancelled(cancelGeneration) &&
      session->filter_request_generation.load(std::memory_order_relaxed) ==
          visibilityGeneration) {
    std::lock_guard<std::mutex> query_cache_lock(
        session->scoped_query_cache_mutex);
    session->scoped_query_cache_filter = filter;
    session->scoped_query_cache_visibility_generation = visibilityGeneration;
    session->scoped_query_cache_matches = std::move(matchedFrames);
  }
  return new_java_string(env, dump_json(result));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_getSummaryCacheStats(JNIEnv *env,
                                                               jobject /* this */,
                                                               jlong sessionPtr) {
  auto session = acquire_session(sessionPtr);
  json result;
  if (!session) {
    result["frames"] = 0;
    result["valid"] = 0;
    result["hits"] = 0;
    result["misses"] = 0;
    result["evictions"] = 0;
    return new_java_string(env, dump_json(result));
  }

  std::lock_guard<std::mutex> cache_lock(session->summary_cache_mutex);
  int valid = 0;
  for (const auto &entry : session->summary_cache) {
    if (entry.second.valid) valid++;
  }
  result["frames"] = static_cast<int>(session->frame_offsets.size());
  result["valid"] = valid;
  result["hits"] = session->summary_cache_hits;
  result["misses"] = session->summary_cache_misses;
  result["evictions"] = session->summary_cache_evictions;
  result["entries"] = static_cast<int>(session->summary_cache.size());
  result["bytes"] = static_cast<uint64_t>(session->summary_cache_bytes);
  return new_java_string(env, dump_json(result));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_validateDisplayFilter(JNIEnv *env,
                                                                jobject /* this */,
                                                                jlong sessionPtr,
                                                                jstring jFilter) {
  auto session = acquire_session(sessionPtr);
  if (!session || !session->wth || !session->epan) {
    json result = {{"success", false}, {"error", "No capture is open."}};
    return new_java_string(env, dump_json(result));
  }

  std::string filter;
  if (jFilter) {
    const char *filter_chars = env->GetStringUTFChars(jFilter, nullptr);
    if (!filter_chars) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      json result = {{"success", false}, {"error", "Failed to read display filter."}};
      return new_java_string(env, dump_json(result));
    }
    filter = filter_chars;
    env->ReleaseStringUTFChars(jFilter, filter_chars);
  }
  if (filter.empty()) {
    json result = {{"success", true}, {"error", ""}};
    return new_java_string(env, dump_json(result));
  }

  dfilter_t *compiled_filter = nullptr;
  df_error_t *error_message = nullptr;
  bool compiled = false;
  {
    std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
    compiled = dfilter_compile(filter.c_str(), &compiled_filter, &error_message);
    if (compiled_filter) dfilter_free(compiled_filter);
  }
  std::string error = compiled ? "" : ((error_message && error_message->msg) ? error_message->msg : "Invalid display filter.");
  df_error_free(&error_message);
  json result = {{"success", compiled}, {"error", error}};
  return new_java_string(env, dump_json(result));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_applyDisplayFilter(JNIEnv *env,
                                                             jobject /* this */,
                                                             jlong sessionPtr,
                                                             jstring jFilter) {
  PERF_FILTER_START();
  auto session = acquire_session(sessionPtr);
  if (!session || !session->wth || !session->epan) {
    json result = {{"success", false}, {"error", "No capture is open."}, {"count", 0}};
    PERF_FILTER_RESULT(no_session, 0, -1);
    return new_java_string(env, dump_json(result));
  }

  const int total_frames = static_cast<int>(session->frame_offsets.size());
  std::string filter;
  if (jFilter) {
    const char *filterChars = env->GetStringUTFChars(jFilter, nullptr);
    if (!filterChars) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      json result = {{"success", false}, {"error", "Failed to read display filter."},
                     {"count", visible_frame_count(session)}};
      PERF_FILTER_RESULT(invalid_filter, total_frames, -1);
      return new_java_string(env, dump_json(result));
    }
    filter = filterChars;
    env->ReleaseStringUTFChars(jFilter, filterChars);
  }
  uint64_t filter_request_generation = 0;
  {
    std::unique_lock<std::shared_mutex> state_lock(session->state_mutex);
    filter_request_generation =
        session->filter_request_generation.fetch_add(1, std::memory_order_relaxed) + 1;
  }
  // A new visibility generation invalidates any previously materialized
  // scoped-query result, even if the temporary filter text is unchanged.
  invalidate_scoped_query_cache(session);

  if (filter.empty()) {
    std::unique_lock<std::shared_mutex> state_lock(session->state_mutex);
    if (session->filter_request_generation.load(std::memory_order_relaxed) !=
        filter_request_generation) {
      int current_count = session->active_filter.empty()
                              ? static_cast<int>(session->frame_offsets.size())
                              : static_cast<int>(session->filtered_frames.size());
      json result = {{"success", false}, {"error", "Operation cancelled."},
                     {"count", current_count}};
      PERF_FILTER_RESULT(cancelled, total_frames, -1);
      return new_java_string(env, dump_json(result));
    }
    const bool filter_changed = !session->active_filter.empty();
    ++session->visible_revision;
    session->active_filter.clear();
    session->filter_error.clear();
    session->filtered_frames.clear();
    if (filter_changed) clear_cached_packet_summaries(session);
    json result = {{"success", true}, {"error", ""},
                   {"count", total_frames}};
    PERF_FILTER_RESULT(cleared, total_frames, total_frames);
    return new_java_string(env, dump_json(result));
  }

  dfilter_t *df = nullptr;
  df_error_t *err_msg = nullptr;
  bool compiled = false;
  {
    std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
    compiled = dfilter_compile(filter.c_str(), &df, &err_msg);
  }
  if (!compiled) {
    std::string error = (err_msg && err_msg->msg) ? err_msg->msg : "Invalid display filter.";
    int current_count = 0;
    {
      std::unique_lock<std::shared_mutex> state_lock(session->state_mutex);
      if (session->filter_request_generation.load(std::memory_order_relaxed) ==
          filter_request_generation) {
        session->filter_error = error;
      }
      current_count = session->active_filter.empty()
                          ? static_cast<int>(session->frame_offsets.size())
                          : static_cast<int>(session->filtered_frames.size());
    }
    json result = {{"success", false}, {"error", error},
                   {"count", current_count}};
    df_error_free(&err_msg);
    PERF_FILTER_RESULT(invalid_filter, total_frames, -1);
    return new_java_string(env, dump_json(result));
  }

  uint64_t cancel_generation = current_cancel_generation();
  std::vector<int> matches;
  for (int i = 0; i < total_frames; ++i) {
    if (long_operation_cancelled(cancel_generation) ||
        session->filter_request_generation.load(std::memory_order_relaxed) !=
            filter_request_generation) {
      {
        std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
        dfilter_free(df);
      }
      json result = {{"success", false}, {"error", "Operation cancelled."},
                     {"count", visible_frame_count(session)}};
      PERF_FILTER_RESULT(cancelled, total_frames, -1);
      return new_java_string(env, dump_json(result));
    }
    {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      DissectedFrame frame;
      if (dissect_frame(session, i, TRUE, FALSE, FALSE, df, frame) &&
          (!df || dfilter_apply_edt(df, frame.edt))) {
        matches.push_back(i);
      }
    }
    yield_to_interactive_reads(session);
  }

  {
    std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
    dfilter_free(df);
  }
  int match_count = static_cast<int>(matches.size());
  int current_count = 0;
  bool cancelled = false;
  {
    std::unique_lock<std::shared_mutex> state_lock(session->state_mutex);
    cancelled = long_operation_cancelled(cancel_generation) ||
                session->filter_request_generation.load(std::memory_order_relaxed) !=
                    filter_request_generation;
    if (cancelled) {
      current_count = session->active_filter.empty()
                          ? static_cast<int>(session->frame_offsets.size())
                          : static_cast<int>(session->filtered_frames.size());
    } else {
      const bool filter_changed = session->active_filter != filter;
      ++session->visible_revision;
      session->active_filter = filter;
      session->filter_error.clear();
      session->filtered_frames = std::move(matches);
      if (filter_changed) clear_cached_packet_summaries(session);
    }
  }
  if (cancelled) {
    json result = {{"success", false}, {"error", "Operation cancelled."},
                   {"count", current_count}};
    PERF_FILTER_RESULT(cancelled, total_frames, -1);
    return new_java_string(env, dump_json(result));
  }
  json result = {{"success", true}, {"error", ""},
                  {"count", match_count}};
  PERF_FILTER_RESULT(applied, total_frames, match_count);
  return new_java_string(env, dump_json(result));
}

extern "C" JNIEXPORT jint JNICALL
Java_com_example_layanalyzer_NativeEngine_getFilteredFrameCount(JNIEnv *env,
                                                                jobject /* this */,
                                                                jlong sessionPtr) {
  (void)env;
  auto session = acquire_session(sessionPtr);
  return visible_frame_count(session);
}

extern "C" JNIEXPORT jintArray JNICALL
Java_com_example_layanalyzer_NativeEngine_searchPackets(JNIEnv *env,
                                                        jobject /* this */,
                                                        jlong sessionPtr,
                                                        jstring jMode,
                                                        jstring jQuery) {
  auto session = acquire_session(sessionPtr);
  if (!session || !session->wth || !session->epan) return env->NewIntArray(0);
  std::string mode = "text";
  if (jMode) {
    const char *modeChars = env->GetStringUTFChars(jMode, nullptr);
    if (!modeChars) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      return env->NewIntArray(0);
    }
    mode = modeChars;
    env->ReleaseStringUTFChars(jMode, modeChars);
  }
  std::string query;
  if (jQuery) {
    const char *queryChars = env->GetStringUTFChars(jQuery, nullptr);
    if (!queryChars) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      return env->NewIntArray(0);
    }
    query = queryChars;
    env->ReleaseStringUTFChars(jQuery, queryChars);
  }

  uint64_t search_request_generation =
      session->search_request_generation.fetch_add(1, std::memory_order_relaxed) + 1;
  uint64_t cancel_generation = current_cancel_generation();
  std::vector<int> results;
  std::vector<int> visible_frames = snapshot_visible_frames(session);
  if (!query.empty() && mode == "number") {
    const int frame_number = atoi(query.c_str());
    const int physical_index = frame_number - 1;
    bool visible = false;
    if (frame_number > 0 &&
        physical_index < static_cast<int>(session->frame_offsets.size())) {
      std::shared_lock<std::shared_mutex> state_lock(session->state_mutex);
      visible = session->active_filter.empty() ||
                std::binary_search(session->filtered_frames.begin(),
                                   session->filtered_frames.end(),
                                   physical_index);
    }
    if (visible) results.push_back(frame_number);
  } else if (!query.empty()) {
    std::vector<guint8> hexNeedle = mode == "hex" ? parse_hex_query(query) : std::vector<guint8>();
    for (int frameIdx : visible_frames) {
      if (long_operation_cancelled(cancel_generation) ||
          session->search_request_generation.load(std::memory_order_relaxed) !=
              search_request_generation) {
        break;
      }
      bool createTree = mode == "field";
      bool matched = false;
      {
        std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
        DissectedFrame frame;
        if (!dissect_frame(session, frameIdx, createTree, TRUE, nullptr, frame)) {
          continue;
        }
        if (mode == "hex") {
          matched = bytes_contain(ws_buffer_start_ptr(&frame.rec.data),
                                  packet_data_length(&frame.rec, &frame.rec.data),
                                  hexNeedle);
        } else if (mode == "field") {
          matched = tree_contains_text(frame.edt->tree, query);
        } else {
          matched = contains_case_insensitive(
              frame_search_text(session, frameIdx, frame), query);
        }
      }
      if (matched) results.push_back(frameIdx + 1);
      yield_to_interactive_reads(session);
    }
  }

  if (long_operation_cancelled(cancel_generation) ||
      session->search_request_generation.load(std::memory_order_relaxed) !=
          search_request_generation) {
    results.clear();
  }
  jintArray array = env->NewIntArray(static_cast<jsize>(results.size()));
  if (array && !results.empty()) {
    env->SetIntArrayRegion(array, 0, static_cast<jsize>(results.size()), results.data());
  }
  return array;
}
