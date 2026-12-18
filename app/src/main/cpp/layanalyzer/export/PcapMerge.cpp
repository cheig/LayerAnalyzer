// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#include "layanalyzer/export/PcapMerge.h"
#include "layanalyzer/internal/EngineState.h"
#include "layanalyzer/internal/TextUtils.h"
#include "layanalyzer/session/WiresharkSession.h"
#include <wiretap/merge.h>
#include <wiretap/wtap.h>
#include <wiretap/wtap_opttypes.h>
#include <wsutil/file_compressed.h>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace layanalyzer::exporter {

namespace {

constexpr uint32_t kPcapngShbBlockType = 0x0A0D0D0Au;
constexpr uint32_t kPcapngDsbBlockType = 0x0000000Au;
constexpr uint32_t kPcapngByteOrderMagic = 0x1A2B3C4Du;
constexpr uint64_t kMaxPcapngBlocks = 5000000ULL;

uint32_t read_u32(const uint8_t *bytes, bool little_endian) {
  if (little_endian) {
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
  }
  return (static_cast<uint32_t>(bytes[0]) << 24) |
         (static_cast<uint32_t>(bytes[1]) << 16) |
         (static_cast<uint32_t>(bytes[2]) << 8) |
         static_cast<uint32_t>(bytes[3]);
}

bool ends_with_ci(const std::string &value, const std::string &suffix) {
  if (value.size() < suffix.size()) return false;
  return lowercase_copy(value.substr(value.size() - suffix.size())) ==
         lowercase_copy(suffix);
}

bool is_classic_pcap_path(const std::string &path) {
  return ends_with_ci(path, ".pcap") && !ends_with_ci(path, ".pcapng");
}

std::string canonical_or_raw(const std::string &path) {
  char resolved[PATH_MAX];
  if (realpath(path.c_str(), resolved) != nullptr) {
    return std::string(resolved);
  }
  return path;
}

bool file_has_pcapng_dsb(const std::string &path) {
  FILE *fp = fopen(path.c_str(), "rb");
  if (!fp) return false;

  uint8_t header[12];
  if (fread(header, 1, sizeof(header), fp) != sizeof(header)) {
    fclose(fp);
    return false;
  }
  if (read_u32(header, true) != kPcapngShbBlockType) {
    fclose(fp);
    return false;
  }

  struct stat st {};
  if (fstat(fileno(fp), &st) != 0 || st.st_size < 28) {
    fclose(fp);
    return false;
  }
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);

  if (fseeko(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return false;
  }

  bool little_endian = true;
  uint64_t offset = 0;
  for (uint64_t block_idx = 0;
       block_idx < kMaxPcapngBlocks && offset + 12 <= file_size; ++block_idx) {
    if (fseeko(fp, static_cast<off_t>(offset), SEEK_SET) != 0) break;
    uint8_t block_hdr[12];
    if (fread(block_hdr, 1, 8, fp) != 8) break;

    const uint32_t raw_type_le = read_u32(block_hdr, true);
    if (raw_type_le == kPcapngShbBlockType) {
      if (fread(block_hdr + 8, 1, 4, fp) != 4) break;
      if (read_u32(block_hdr + 8, true) == kPcapngByteOrderMagic) {
        little_endian = true;
      } else if (read_u32(block_hdr + 8, false) == kPcapngByteOrderMagic) {
        little_endian = false;
      } else {
        break;
      }
    }

    const uint32_t block_type = read_u32(block_hdr, little_endian);
    const uint32_t total_len = read_u32(block_hdr + 4, little_endian);
    if (total_len < 12 || (total_len % 4) != 0 ||
        offset + static_cast<uint64_t>(total_len) > file_size) {
      break;
    }

    if (block_type == kPcapngDsbBlockType) {
      fclose(fp);
      return true;
    }
    offset += static_cast<uint64_t>(total_len);
  }

  fclose(fp);
  return false;
}

bool copy_exact_bytes(FILE *in, FILE *out, uint64_t remaining) {
  uint8_t buf[65536];
  while (remaining > 0) {
    const size_t chunk =
        static_cast<size_t>(std::min<uint64_t>(remaining, sizeof(buf)));
    if (fread(buf, 1, chunk, in) != chunk) return false;
    if (fwrite(buf, 1, chunk, out) != chunk) return false;
    remaining -= chunk;
  }
  return true;
}

bool strip_pcapng_dsb_blocks(const std::string &src_path,
                             const std::string &dst_path,
                             bool &stripped_any,
                             std::string &error) {
  stripped_any = false;
  FILE *in = fopen(src_path.c_str(), "rb");
  if (!in) {
    error = "Unable to open merged capture for secret stripping.";
    return false;
  }
  struct stat st {};
  if (fstat(fileno(in), &st) != 0 || st.st_size < 28) {
    fclose(in);
    error = "Invalid merged PCAPNG file size.";
    return false;
  }
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);

  FILE *out = fopen(dst_path.c_str(), "wb");
  if (!out) {
    fclose(in);
    error = "Unable to create stripped PCAPNG output.";
    return false;
  }

  bool ok = true;
  bool little_endian = true;
  uint64_t offset = 0;
  for (uint64_t block_idx = 0;
       block_idx < kMaxPcapngBlocks && offset < file_size; ++block_idx) {
    if (offset + 12 > file_size) {
      ok = false;
      error = "Truncated PCAPNG block header.";
      break;
    }
    uint8_t block_hdr[12];
    if (fread(block_hdr, 1, 8, in) != 8) {
      ok = false;
      error = "Failed reading PCAPNG block header.";
      break;
    }

    size_t hdr_bytes_read = 8;
    const uint32_t raw_type_le = read_u32(block_hdr, true);
    if (raw_type_le == kPcapngShbBlockType) {
      if (fread(block_hdr + 8, 1, 4, in) != 4) {
        ok = false;
        error = "Failed reading PCAPNG section header magic.";
        break;
      }
      hdr_bytes_read = 12;
      if (read_u32(block_hdr + 8, true) == kPcapngByteOrderMagic) {
        little_endian = true;
      } else if (read_u32(block_hdr + 8, false) == kPcapngByteOrderMagic) {
        little_endian = false;
      } else {
        ok = false;
        error = "Invalid PCAPNG byte-order magic.";
        break;
      }
    }

    const uint32_t block_type = read_u32(block_hdr, little_endian);
    const uint32_t total_len = read_u32(block_hdr + 4, little_endian);
    if (total_len < 12 || (total_len % 4) != 0 ||
        offset + static_cast<uint64_t>(total_len) > file_size) {
      ok = false;
      error = "Invalid PCAPNG block length.";
      break;
    }

    const uint64_t remaining =
        static_cast<uint64_t>(total_len) - static_cast<uint64_t>(hdr_bytes_read);
    if (block_type == kPcapngDsbBlockType) {
      stripped_any = true;
      if (fseeko(in, static_cast<off_t>(remaining), SEEK_CUR) != 0) {
        ok = false;
        error = "Failed skipping DSB block.";
        break;
      }
    } else {
      if (fwrite(block_hdr, 1, hdr_bytes_read, out) != hdr_bytes_read ||
          !copy_exact_bytes(in, out, remaining)) {
        ok = false;
        error = "Failed copying PCAPNG block.";
        break;
      }
    }
    offset += static_cast<uint64_t>(total_len);
  }

  if (ok && offset != file_size) {
    ok = false;
    error = "PCAPNG block scan exceeded maximum block limit.";
  }

  if (fflush(out) != 0 || ferror(out)) ok = false;
  if (fclose(out) != 0) ok = false;
  fclose(in);
  if (!ok) {
    remove(dst_path.c_str());
    if (error.empty()) error = "Failed stripping PCAPNG DSB blocks.";
  }
  return ok;
}

struct InspectSummary {
  bool valid = false;
  bool mixed_encapsulations = false;
  bool has_secrets = false;
  std::string recommended_extension = "pcapng";
  int64_t total_bytes = 0;
  int single_encap = WTAP_ENCAP_UNKNOWN;
  std::vector<std::string> encapsulation_names;
  std::string error;
};

InspectSummary inspect_inputs_internal(const std::vector<std::string> &input_paths) {
  InspectSummary summary;
  if (input_paths.size() < 2) {
    summary.error = "At least two capture files are required to merge.";
    return summary;
  }

  std::set<std::string> seen_paths;
  std::set<int> global_encaps;
  bool all_classic_pcap_inputs = true;

  for (const std::string &path : input_paths) {
    if (path.empty()) {
      summary.error = "Empty capture path is not allowed.";
      return summary;
    }
    const std::string canonical = canonical_or_raw(path);
    if (!seen_paths.insert(canonical).second) {
      summary.error = "Duplicate capture path in merge list.";
      return summary;
    }

    struct stat st {};
    if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
      summary.error = "Capture file is missing or unreadable: " + path;
      return summary;
    }
    summary.total_bytes += static_cast<int64_t>(st.st_size);
    if (!is_classic_pcap_path(path)) {
      all_classic_pcap_inputs = false;
    }
    if (!summary.has_secrets && file_has_pcapng_dsb(path)) {
      summary.has_secrets = true;
    }

    int err = 0;
    gchar *err_info = nullptr;
    wtap *wth = wtap_open_offline(path.c_str(), WTAP_TYPE_AUTO, &err, &err_info,
                                  false, "LAYANALYZER");
    if (!wth) {
      summary.error = err_info ? std::string(err_info)
                               : ("Unable to open capture: " + path);
      g_free(err_info);
      return summary;
    }

    std::set<int> file_encaps;
    const int file_encap = wtap_file_encap(wth);
    if (file_encap != WTAP_ENCAP_UNKNOWN &&
        file_encap != WTAP_ENCAP_PER_PACKET) {
      file_encaps.insert(file_encap);
      global_encaps.insert(file_encap);
    }

    wtapng_iface_descriptions_t *idb_info = wtap_file_get_idb_info(wth);
    if (idb_info && idb_info->interface_data) {
      for (guint i = 0; i < idb_info->interface_data->len; ++i) {
        wtap_block_t block =
            g_array_index(idb_info->interface_data, wtap_block_t, i);
        if (!block) continue;
        auto *mand = static_cast<wtapng_if_descr_mandatory_t *>(
            wtap_block_get_mandatory_data(block));
        if (mand && mand->wtap_encap != WTAP_ENCAP_UNKNOWN &&
            mand->wtap_encap != WTAP_ENCAP_PER_PACKET) {
          file_encaps.insert(mand->wtap_encap);
          global_encaps.insert(mand->wtap_encap);
        }
      }
    }
    g_free(idb_info);
    wtap_close(wth);

    if (file_encap == WTAP_ENCAP_PER_PACKET && file_encaps.size() != 1) {
      summary.mixed_encapsulations = true;
    }
    if (file_encaps.empty() && file_encap == WTAP_ENCAP_UNKNOWN) {
      summary.error = "Unsupported or unknown link-layer encapsulation.";
      return summary;
    }
  }

  if (global_encaps.size() > 1) {
    summary.mixed_encapsulations = true;
  }

  for (int encap : global_encaps) {
    const char *name = wtap_encap_name(encap);
    summary.encapsulation_names.emplace_back(name ? name : "unknown");
  }
  if (summary.mixed_encapsulations) {
    summary.recommended_extension = "pcapng";
    summary.single_encap = WTAP_ENCAP_PER_PACKET;
  } else if (global_encaps.size() == 1) {
    summary.single_encap = *global_encaps.begin();
    const bool can_write_pcap = wtap_dump_can_write_encap(
        wtap_pcap_file_type_subtype(), summary.single_encap);
    summary.recommended_extension =
        (all_classic_pcap_inputs && can_write_pcap) ? "pcap" : "pcapng";
  } else {
    summary.recommended_extension = "pcapng";
  }

  summary.valid = true;
  return summary;
}

struct MergeCallbackContext {
  int total_files = 0;
  int packets_merged = 0;
  uint64_t cancel_generation = 0;
  bool aborted = false;
  const std::function<bool(int, int)> *progress_cb = nullptr;
};

bool on_merge_progress(merge_event event, int num,
                       const merge_in_file_t /* in_files */[],
                       const unsigned /* in_file_count */, void *data) {
  (void)num;
  auto *ctx = static_cast<MergeCallbackContext *>(data);
  if (!ctx) return false;
  if (long_operation_cancelled(ctx->cancel_generation)) {
    ctx->aborted = true;
    return true;
  }
  if (event == MERGE_EVENT_RECORD_WAS_READ) {
    ctx->packets_merged += 1;
    if (ctx->progress_cb && *ctx->progress_cb &&
        (ctx->packets_merged == 1 || (ctx->packets_merged % 256) == 0)) {
      const bool keep_going =
          (*ctx->progress_cb)(ctx->packets_merged, ctx->total_files);
      if (!keep_going) {
        ctx->aborted = true;
        return true;
      }
    }
  } else if (ctx->progress_cb && *ctx->progress_cb &&
             (event == MERGE_EVENT_READY_TO_MERGE ||
              event == MERGE_EVENT_DONE)) {
    const bool keep_going =
        (*ctx->progress_cb)(ctx->packets_merged, ctx->total_files);
    if (!keep_going) {
      ctx->aborted = true;
      return true;
    }
  }
  return false;
}

void cleanup_merge_files(const std::string &tmp_path,
                         const std::string &strip_tmp_path,
                         const std::string &output_path,
                         bool remove_output) {
  if (!tmp_path.empty()) remove(tmp_path.c_str());
  if (!strip_tmp_path.empty()) remove(strip_tmp_path.c_str());
  if (remove_output && !output_path.empty()) remove(output_path.c_str());
}

}  // namespace

json inspect_captures_for_merge(const std::vector<std::string> &input_paths) {
  auto engine_activity = acquire_engine_activity();
  if (!engine_activity.active()) {
    return {{"valid", false},
            {"mixedEncapsulations", false},
            {"hasSecrets", false},
            {"recommendedExtension", "pcapng"},
            {"totalBytes", 0},
            {"encapsulations", json::array()},
            {"error", "Wireshark engine is shutting down."}};
  }
  const InspectSummary s = inspect_inputs_internal(input_paths);
  return {{"valid", s.valid},
          {"mixedEncapsulations", s.mixed_encapsulations},
          {"hasSecrets", s.has_secrets},
          {"recommendedExtension", s.recommended_extension},
          {"totalBytes", s.total_bytes},
          {"encapsulations", s.encapsulation_names},
          {"error", s.error}};
}

json merge_captures(const std::vector<std::string> &input_paths,
                    const std::string &output_path,
                    bool append_mode,
                    bool strip_secrets,
                    const std::function<bool(int, int)> &progress_cb) {
  json result = {{"success", false},
                 {"outputPath", ""},
                 {"packetCount", 0},
                 {"mixedEncapsulations", false},
                 {"strippedSecrets", false},
                 {"format", ""},
                 {"error", ""}};

  auto engine_activity = acquire_engine_activity();
  if (!engine_activity.active()) {
    result["error"] = "Wireshark engine is shutting down.";
    return result;
  }

  if (output_path.empty()) {
    result["error"] = "Output path is required.";
    return result;
  }

  const InspectSummary summary = inspect_inputs_internal(input_paths);
  result["mixedEncapsulations"] = summary.mixed_encapsulations;
  if (!summary.valid) {
    result["error"] = summary.error;
    return result;
  }

  const std::string canonical_out = canonical_or_raw(output_path);
  for (const std::string &in_path : input_paths) {
    if (canonical_or_raw(in_path) == canonical_out) {
      result["error"] = "Output path must not match an input file.";
      return result;
    }
  }

  const bool requested_pcap = is_classic_pcap_path(output_path);
  if (summary.mixed_encapsulations && requested_pcap) {
    result["error"] =
        "Mixed link-layer encapsulations require .pcapng output.";
    return result;
  }

  int file_type = wtap_pcapng_file_type_subtype();
  idb_merge_mode idb_mode = summary.mixed_encapsulations
                                ? IDB_MERGE_MODE_NONE
                                : IDB_MERGE_MODE_ALL_SAME;
  std::string format_name = "pcapng";

  if (!summary.mixed_encapsulations && requested_pcap) {
    const int pcap_type = wtap_pcap_file_type_subtype();
    if (summary.single_encap == WTAP_ENCAP_UNKNOWN ||
        !wtap_dump_can_write_encap(pcap_type, summary.single_encap)) {
      result["error"] =
          "Input link-layer encapsulation cannot be written as classic .pcap; use .pcapng.";
      return result;
    }
    file_type = pcap_type;
    idb_mode = IDB_MERGE_MODE_NONE;
    format_name = "pcap";
  }

  const std::string tmp_path = output_path + ".tmp";
  const std::string strip_tmp_path = output_path + ".strip.tmp";
  cleanup_merge_files(tmp_path, strip_tmp_path, output_path, false);

  std::vector<const char *> c_inputs;
  c_inputs.reserve(input_paths.size());
  for (const std::string &p : input_paths) c_inputs.push_back(p.c_str());

  MergeCallbackContext cb_ctx;
  cb_ctx.total_files = static_cast<int>(input_paths.size());
  cb_ctx.cancel_generation = current_cancel_generation();
  cb_ctx.progress_cb = &progress_cb;

  merge_progress_callback_t cb{};
  cb.callback_func = on_merge_progress;
  cb.data = &cb_ctx;

  LOGI("Merging %zu capture files (append=%d, format=%s, stripSecrets=%d)",
       c_inputs.size(), append_mode ? 1 : 0, format_name.c_str(),
       strip_secrets ? 1 : 0);

  const bool merged_ok = merge_files(
      tmp_path.c_str(), file_type, c_inputs.data(),
      static_cast<unsigned>(c_inputs.size()), true, append_mode, idb_mode, 0,
      "LayerAnalyzer", "LAYANALYZER", &cb, WS_FILE_UNCOMPRESSED);

  if (!merged_ok || cb_ctx.aborted ||
      long_operation_cancelled(cb_ctx.cancel_generation)) {
    cleanup_merge_files(tmp_path, strip_tmp_path, output_path, true);
    result["error"] = (cb_ctx.aborted ||
                       long_operation_cancelled(cb_ctx.cancel_generation))
                          ? "Merge operation cancelled."
                          : "Failed to merge capture files.";
    return result;
  }

  bool stripped_any = false;
  std::string publish_src = tmp_path;
  if (format_name == "pcapng" && strip_secrets &&
      (summary.has_secrets || file_has_pcapng_dsb(tmp_path))) {
    std::string strip_err;
    if (!strip_pcapng_dsb_blocks(tmp_path, strip_tmp_path, stripped_any,
                                 strip_err)) {
      cleanup_merge_files(tmp_path, strip_tmp_path, output_path, true);
      result["error"] = strip_err;
      return result;
    }
    remove(tmp_path.c_str());
    publish_src = strip_tmp_path;
  }

  if (rename(publish_src.c_str(), output_path.c_str()) != 0) {
    cleanup_merge_files(tmp_path, strip_tmp_path, output_path, true);
    result["error"] = "Failed to finalize merged capture output.";
    return result;
  }

  result["success"] = true;
  result["outputPath"] = output_path;
  result["packetCount"] = cb_ctx.packets_merged;
  result["strippedSecrets"] = stripped_any;
  result["format"] = format_name;
  return result;
}

}  // namespace layanalyzer::exporter
