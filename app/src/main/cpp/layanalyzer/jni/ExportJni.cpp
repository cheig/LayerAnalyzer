// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

// Visible-capture pcap export JNI endpoint.
#include "layanalyzer/internal/Common.h"
#include "layanalyzer/internal/EngineState.h"
#include "layanalyzer/session/WiresharkSession.h"
#include "layanalyzer/export/PcapMerge.h"

// A display filter can match only the final frame of a reassembled PDU.
// Export its dependencies too, otherwise reopening the capture loses that
// PDU (and protocol state such as the SDP which identifies subsequent RTP).
// Work on an export-local snapshot so the UI filter and statistics stay intact.
static bool include_reassembly_dependencies(WiresharkSession *session,
                                            std::vector<int> &frames,
                                            uint64_t cancel_generation,
                                            std::string &error) {
  const size_t total_frames = session->frame_offsets.size();
  if (frames.size() == total_frames) return true;

  std::vector<uint8_t> included(total_frames, 0);
  for (int index : frames) included[index] = 1;

  // Walk newly discovered frames as well: a TCP segment may itself have been
  // reassembled from IP fragments. The bitmap also prevents duplicates/cycles.
  for (size_t cursor = 0; cursor < frames.size(); ++cursor) {
    if (session->closed.load() || long_operation_cancelled(cancel_generation)) {
      error = "Operation cancelled.";
      return false;
    }
    {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      DissectedFrame frame;
      // Filtering has already dissected the capture. Revisit with a visible
      // tree so Wireshark emits its protocol-independent dependent_frames list.
      if (!dissect_frame(session, frames[cursor], TRUE, FALSE, nullptr, frame)) {
        error = "Unable to read packet reassembly dependencies.";
        return false;
      }
      if (frame.edt->pi.fd && frame.edt->pi.fd->dependent_frames) {
        GHashTableIter iter;
        gpointer key = nullptr;
        g_hash_table_iter_init(&iter, frame.edt->pi.fd->dependent_frames);
        while (g_hash_table_iter_next(&iter, &key, nullptr)) {
          const uint32_t number = GPOINTER_TO_UINT(key);
          if (number == 0 || number > total_frames) continue;
          const int index = static_cast<int>(number - 1);
          if (!included[index]) {
            included[index] = 1;
            frames.push_back(index);
          }
        }
      }
    }
    yield_to_interactive_reads(session);
  }
  std::sort(frames.begin(), frames.end());
  return true;
}

// Timeline export keeps the original PCAPNG block bytes and metadata on the
// Kotlin side. Return the same ordered selection used by classic export.
extern "C" JNIEXPORT jintArray JNICALL
Java_com_example_layanalyzer_NativeEngine_timelineExportIndices(
    JNIEnv *env, jobject /* this */, jlong sessionPtr, jint maxFrames) {
  auto session = acquire_session(sessionPtr);
  if (!session || !session->wth || maxFrames <= 0 ||
      session->frame_offsets.size() > static_cast<size_t>(maxFrames)) return nullptr;
  auto frames = snapshot_visible_frames(session);
  std::string error;
  if (frames.empty() || !include_reassembly_dependencies(
          session, frames, current_cancel_generation(), error)) return nullptr;
  auto array = env->NewIntArray(static_cast<jsize>(frames.size()));
  if (array) env->SetIntArrayRegion(array, 0, static_cast<jsize>(frames.size()), frames.data());
  return array;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_exportVisibleCapture(
    JNIEnv *env, jobject /* this */, jlong sessionPtr, jstring jOutputPath) {
  auto session = acquire_session(sessionPtr);
  json result = {{"success", false}, {"count", 0}, {"error", ""}};
  if (!session || !session->wth) {
    result["error"] = "No capture is open.";
    return new_java_string(env, dump_json(result));
  }
  std::vector<int> export_frames = snapshot_visible_frames(session);
  const int count = static_cast<int>(export_frames.size());
  if (count <= 0) {
    result["error"] = "No packets are available to export.";
    return new_java_string(env, dump_json(result));
  }

  std::string output_path;
  if (jOutputPath) {
    const char *path_chars = env->GetStringUTFChars(jOutputPath, nullptr);
    if (path_chars) {
      output_path = path_chars;
      env->ReleaseStringUTFChars(jOutputPath, path_chars);
    } else if (env->ExceptionCheck()) {
      env->ExceptionClear();
    }
  }
  if (output_path.empty()) {
    result["error"] = "An output path is required.";
    return new_java_string(env, dump_json(result));
  }

  const uint64_t cancel_generation = current_cancel_generation();
  std::string dependency_error;
  if (!include_reassembly_dependencies(session, export_frames, cancel_generation,
                                       dependency_error)) {
    result["error"] = dependency_error;
    return new_java_string(env, dump_json(result));
  }

  int first_index = export_frames.front();
  int err = 0;
  gchar *err_info = nullptr;
  int first_encap = WTAP_ENCAP_UNKNOWN;
  {
    std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
    FrameRead first;
    if (!wtap_seek_read(session->wth, session->frame_offsets[first_index],
                        &first.rec, &err, &err_info)) {
      result["error"] = err_info ? err_info : "Unable to read the first packet.";
      g_free(err_info);
      return new_java_string(env, dump_json(result));
    }
    prepare_packet_record(session->wth, &first.rec);
    first_encap = first.rec.rec_header.packet_header.pkt_encap;
  }
  int link_type = link_type_for_encapsulation(first_encap);
  if (link_type < 0) {
    result["error"] =
        "The capture encapsulation cannot be represented as classic pcap.";
    return new_java_string(env, dump_json(result));
  }
  uint32_t snapshot_length = wtap_snapshot_length(session->wth);
  if (snapshot_length == 0) snapshot_length = 65535;

  FILE *output = fopen(output_path.c_str(), "wb");
  if (!output) {
    result["error"] = "Unable to open the output file.";
    return new_java_string(env, dump_json(result));
  }
  bool ok = write_le32(output, 0xa1b2c3d4u) && write_le16(output, 2) &&
            write_le16(output, 4) && write_le32(output, 0) &&
            write_le32(output, 0) && write_le32(output, snapshot_length) &&
            write_le32(output, static_cast<uint32_t>(link_type));
  int exported = 0;
  for (int frame_index : export_frames) {
    if (!ok) break;
    if (session->closed.load() || long_operation_cancelled(cancel_generation)) {
      result["error"] = "Operation cancelled.";
      ok = false;
      break;
    }
    std::vector<guint8> packet_bytes;
    guint captured_length = 0;
    guint original_length = 0;
    int64_t seconds = 0;
    int32_t micros = 0;
    err = 0;
    err_info = nullptr;
    {
      std::unique_lock<std::mutex> dissect_lock(session->dissect_mutex);
      FrameRead frame;
      if (!wtap_seek_read(session->wth, session->frame_offsets[frame_index],
                          &frame.rec, &err, &err_info)) {
        result["error"] = err_info ? err_info : "Unable to read a packet.";
        g_free(err_info);
        ok = false;
      } else {
        prepare_packet_record(session->wth, &frame.rec);
        int frame_encap = frame.rec.rec_header.packet_header.pkt_encap;
        if (frame_encap != first_encap) {
          result["error"] =
              "Mixed link-layer encapsulations cannot be exported as classic pcap.";
          ok = false;
        }
        captured_length = packet_data_length(&frame.rec, &frame.rec.data);
        original_length = frame.rec.rec_header.packet_header.len;
        const guint8 *data = ws_buffer_start_ptr(&frame.rec.data);
        if (data && captured_length > 0) {
          packet_bytes.assign(data, data + captured_length);
        }
        if (frame.rec.presence_flags & WTAP_HAS_TS) {
          seconds = std::max<int64_t>(0, frame.rec.ts.secs);
          micros = std::max<int32_t>(0, frame.rec.ts.nsecs / 1000);
          if (session->clock.export_shift) {
            const auto shifted = session->clock.apply(session->capture_nanos[frame_index]);
            if (shifted < 0 || shifted / 1000000000 > UINT32_MAX) {
              ok = false;
              break;
            }
            seconds = shifted / 1000000000;
            micros = (shifted % 1000000000) / 1000;
          }
        }
      }
    }
    if (!ok) break;
    ok = write_le32(output, static_cast<uint32_t>(seconds)) &&
         write_le32(output, static_cast<uint32_t>(micros)) &&
         write_le32(output, captured_length) &&
         write_le32(output, original_length) &&
         (captured_length == 0 ||
          fwrite(packet_bytes.data(), 1, captured_length, output) ==
              captured_length);
    if (ok) exported++;
    yield_to_interactive_reads(session);
  }
  if (fflush(output) != 0 || ferror(output)) ok = false;
  if (fclose(output) != 0) ok = false;
  if (!ok) {
    if (result["error"].get<std::string>().empty()) {
      result["error"] = "Unable to write the output capture.";
    }
    remove(output_path.c_str());
  } else {
    result["success"] = true;
    result["count"] = exported;
  }
  return new_java_string(env, dump_json(result));
}

static std::vector<std::string> read_java_string_array(JNIEnv *env, jobjectArray jArray) {
  std::vector<std::string> out;
  if (!jArray) return out;
  const jsize len = env->GetArrayLength(jArray);
  out.reserve(static_cast<size_t>(std::max<jsize>(0, len)));
  for (jsize i = 0; i < len; ++i) {
    auto jItem = static_cast<jstring>(env->GetObjectArrayElement(jArray, i));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      if (jItem) env->DeleteLocalRef(jItem);
      out.clear();
      return out;
    }
    if (jItem) {
      const char *chars = env->GetStringUTFChars(jItem, nullptr);
      if (chars) {
        out.emplace_back(chars);
        env->ReleaseStringUTFChars(jItem, chars);
      } else {
        if (env->ExceptionCheck()) env->ExceptionClear();
        out.emplace_back("");
      }
      env->DeleteLocalRef(jItem);
    } else {
      out.emplace_back("");
    }
  }
  return out;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_inspectCapturesForMerge(
    JNIEnv *env, jobject /* this */, jobjectArray jInputPaths) {
  const std::vector<std::string> input_paths = read_java_string_array(env, jInputPaths);
  const json result = layanalyzer::exporter::inspect_captures_for_merge(input_paths);
  return new_java_string(env, dump_json(result));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_layanalyzer_NativeEngine_mergeCaptures(
    JNIEnv *env, jobject /* this */, jobjectArray jInputPaths, jstring jOutputPath,
    jboolean appendMode, jboolean stripSecrets, jobject progressCallback) {
  const std::vector<std::string> input_paths = read_java_string_array(env, jInputPaths);
  std::string output_path;
  if (jOutputPath) {
    const char *chars = env->GetStringUTFChars(jOutputPath, nullptr);
    if (chars) {
      output_path = chars;
      env->ReleaseStringUTFChars(jOutputPath, chars);
    } else if (env->ExceptionCheck()) {
      env->ExceptionClear();
    }
  }

  jmethodID progress_method = nullptr;
  if (progressCallback) {
    jclass callback_cls = env->GetObjectClass(progressCallback);
    if (callback_cls) {
      progress_method = env->GetMethodID(callback_cls, "onProgress", "(II)Z");
      env->DeleteLocalRef(callback_cls);
    }
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      progress_method = nullptr;
    }
  }

  std::function<bool(int, int)> progress_cb;
  if (progressCallback && progress_method) {
    progress_cb = [&](int packets_merged, int total_files) -> bool {
      jboolean keep_going = env->CallBooleanMethod(
          progressCallback, progress_method,
          static_cast<jint>(packets_merged), static_cast<jint>(total_files));
      if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
      }
      return keep_going != JNI_FALSE;
    };
  }

  const json result = layanalyzer::exporter::merge_captures(
      input_paths, output_path, appendMode != JNI_FALSE,
      stripSecrets != JNI_FALSE, progress_cb);
  return new_java_string(env, dump_json(result));
}
