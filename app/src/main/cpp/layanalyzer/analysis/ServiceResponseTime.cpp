// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#include "layanalyzer/analysis/ServiceResponseTime.h"
#include "layanalyzer/projection/ProtocolProjection.h"
#include "layanalyzer/projection/TreeFieldReader.h"
#include <deque>

namespace {

struct LatencySample {
  double ms = 0.0;
  int frame_number = 0;
};

struct ProcedureBucket {
  std::string procedure;
  std::string filter;
  std::vector<LatencySample> samples;
};

double percentile_sorted(const std::vector<double> &sorted, double p) {
  if (sorted.empty()) return 0.0;
  if (sorted.size() == 1) return sorted.front();
  const double pos = p * static_cast<double>(sorted.size() - 1);
  const size_t lo = static_cast<size_t>(std::floor(pos));
  const size_t hi = static_cast<size_t>(std::ceil(pos));
  if (lo == hi) return sorted[lo];
  const double frac = pos - static_cast<double>(lo);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * frac;
}

std::string dns_qtype_name(int qtype) {
  switch (qtype) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 255: return "ANY";
    default: return "Type " + std::to_string(qtype);
  }
}

std::string dns_opcode_name(int opcode) {
  switch (opcode) {
    case 0: return "Query";
    case 1: return "IQuery";
    case 2: return "Status";
    case 4: return "Notify";
    case 5: return "Update";
    default: return "Opcode " + std::to_string(opcode);
  }
}

std::string diameter_cmd_name(int code) {
  switch (code) {
    case 257: return "CER/CEA (257)";
    case 258: return "RAR/RAA (258)";
    case 272: return "CCR/CCA (272)";
    case 274: return "ASR/ASA (274)";
    case 275: return "STR/STA (275)";
    case 280: return "DWR/DWA (280)";
    case 282: return "DPR/DPA (282)";
    case 300: return "UAR/UAA (300)";
    case 301: return "SAR/SAA (301)";
    case 302: return "LIR/LIA (302)";
    case 303: return "MAR/MAA (303)";
    case 304: return "RTR/RTA (304)";
    case 305: return "PPR/PPA (305)";
    case 316: return "ULR/ULA (316)";
    case 318: return "AIR/AIA (318)";
    case 319: return "IDR/IDA (319)";
    case 320: return "DSR/DSA (320)";
    case 321: return "PUR/PUA (321)";
    case 322: return "RSR/RSA (322)";
    case 323: return "NOR/NOA (323)";
    default: return "Cmd " + std::to_string(code);
  }
}

std::string sanitize_filter_literal(const std::string &value) {
  std::string out;
  out.reserve(value.size());
  for (unsigned char ch : value) {
    if (ch == '"' || ch == '\\') out.push_back('\\');
    if (ch >= 32 && ch != 127) out.push_back(static_cast<char>(ch));
  }
  return out;
}

double frame_timestamp_sec(const WiresharkSession *session, int frame_idx,
                           const DissectedFrame &frame) {
  if (frame.rec.presence_flags & WTAP_HAS_TS) {
    return static_cast<double>(frame.rec.ts.secs) +
           static_cast<double>(frame.rec.ts.nsecs) / 1e9;
  }
  if (frame_idx >= 0 && frame_idx < static_cast<int>(session->capture_nanos.size())) {
    return static_cast<double>(session->capture_nanos[frame_idx]) / 1e9;
  }
  return 0.0;
}

std::string normalized_pair_key(const packet_info &pi) {
  std::string src = address_text(&pi.net_src, false);
  if (src.empty()) src = address_text(&pi.src, false);
  std::string dst = address_text(&pi.net_dst, false);
  if (dst.empty()) dst = address_text(&pi.dst, false);
  std::string a = src + ":" + std::to_string(pi.srcport);
  std::string b = dst + ":" + std::to_string(pi.destport);
  return a <= b ? (a + "|" + b) : (b + "|" + a);
}

json build_protocol_table_json(const std::string &protocol,
                               const std::map<std::string, ProcedureBucket> &buckets) {
  static constexpr const char *kHistLabels[5] = {
      "<10ms", "10-50ms", "50-200ms", "200ms-1s", ">1s"
  };
  int hist_counts[5] = {0, 0, 0, 0, 0};

  std::vector<double> all_ms;
  double all_sum = 0.0;
  json procs_json = json::array();

  // 先汇总为有序列表（按 count 降序，其次 procedure 名称）
  std::vector<const ProcedureBucket *> ordered;
  ordered.reserve(buckets.size());
  for (const auto &kv : buckets) {
    if (!kv.second.samples.empty()) ordered.push_back(&kv.second);
  }
  std::sort(ordered.begin(), ordered.end(), [](const ProcedureBucket *a, const ProcedureBucket *b) {
    if (a->samples.size() != b->samples.size()) return a->samples.size() > b->samples.size();
    return a->procedure < b->procedure;
  });

  for (const ProcedureBucket *bucket : ordered) {
    std::vector<double> vals;
    vals.reserve(bucket->samples.size());
    double sum = 0.0;
    double max_ms = -1.0;
    int max_frame = 0;

    for (const auto &s : bucket->samples) {
      vals.push_back(s.ms);
      all_ms.push_back(s.ms);
      sum += s.ms;
      all_sum += s.ms;
      if (s.ms > max_ms) {
        max_ms = s.ms;
        max_frame = s.frame_number;
      }
      if (s.ms < 10.0) ++hist_counts[0];
      else if (s.ms < 50.0) ++hist_counts[1];
      else if (s.ms < 200.0) ++hist_counts[2];
      else if (s.ms < 1000.0) ++hist_counts[3];
      else ++hist_counts[4];
    }

    std::sort(vals.begin(), vals.end());
    procs_json.push_back({
        {"procedure", bucket->procedure},
        {"count", static_cast<int>(vals.size())},
        {"minMs", vals.front()},
        {"maxMs", vals.back()},
        {"avgMs", sum / static_cast<double>(vals.size())},
        {"p50Ms", percentile_sorted(vals, 0.50)},
        {"p95Ms", percentile_sorted(vals, 0.95)},
        {"maxFrameNumber", max_frame},
        {"filter", bucket->filter}
    });
  }

  json histogram_json = json::array();
  for (int i = 0; i < 5; ++i) {
    histogram_json.push_back({{"label", kHistLabels[i]}, {"count", hist_counts[i]}});
  }

  double min_ms = 0.0, max_ms = 0.0, avg_ms = 0.0, p50_ms = 0.0, p95_ms = 0.0;
  if (!all_ms.empty()) {
    std::sort(all_ms.begin(), all_ms.end());
    min_ms = all_ms.front();
    max_ms = all_ms.back();
    avg_ms = all_sum / static_cast<double>(all_ms.size());
    p50_ms = percentile_sorted(all_ms, 0.50);
    p95_ms = percentile_sorted(all_ms, 0.95);
  }

  return {
      {"protocol", protocol},
      {"totalTransactions", static_cast<int>(all_ms.size())},
      {"minMs", min_ms},
      {"maxMs", max_ms},
      {"avgMs", avg_ms},
      {"p50Ms", p50_ms},
      {"p95Ms", p95_ms},
      {"histogram", std::move(histogram_json)},
      {"procedures", std::move(procs_json)}
  };
}

}  // namespace

json build_service_response_time(WiresharkSession *session,
                                 const std::function<bool()> &cancelled) {
  if (!session || !session->wth || !session->epan) {
    return {{"error", "No capture is open."}};
  }

  const std::vector<int> visible_frames = snapshot_visible_frames(session);

  std::map<std::string, ProcedureBucket> dns_buckets;
  std::map<std::string, ProcedureBucket> http_buckets;
  std::map<std::string, ProcedureBucket> sip_buckets;
  std::map<std::string, ProcedureBucket> diameter_buckets;

  // 回退配对表（当 Wireshark 未生成 dns.time / http.time / diameter.resp_time 或 SIP 时使用）
  struct PendingReq {
    double ts = 0.0;
    std::string proc;
    std::string filter;
  };
  std::unordered_map<int, PendingReq> dns_by_frame;
  std::unordered_map<std::string, PendingReq> dns_by_key;
  std::unordered_map<int, PendingReq> http_by_frame;
  std::unordered_map<std::string, std::deque<PendingReq>> http_by_stream;

  struct SipPending {
    double ts = 0.0;
    std::string method;
    bool completed = false;
  };
  std::unordered_map<std::string, SipPending> sip_pending;
  std::unordered_map<std::string, PendingReq> diameter_pending;

  auto record_sample = [](std::map<std::string, ProcedureBucket> &map,
                          const std::string &proc, const std::string &filter,
                          double ms, int frame_number) {
    if (ms < 0.0 || !std::isfinite(ms)) return;
    auto &bucket = map[proc];
    if (bucket.procedure.empty()) {
      bucket.procedure = proc;
      bucket.filter = filter;
    }
    bucket.samples.push_back({ms, frame_number});
  };

  for (int frame_idx : visible_frames) {
    if (cancelled()) return {{"cancelled", true}};

    {
      std::unique_lock<std::mutex> lock(session->dissect_mutex);
      DissectedFrame frame;
      if (!dissect_frame(session, frame_idx, TRUE, FALSE, nullptr, frame)) {
        continue;
      }

      const packet_info &pi = frame.edt->pi;
      const double ts = frame_timestamp_sec(session, frame_idx, frame);
      const int frame_num = frame_idx + 1;
      FieldIndex fields(frame.edt->tree);

      // 1. DNS
      const bool has_dns = fields.values.count("dns") != 0 ||
                           fields.values.count("dns.id") != 0 ||
                           fields.values.count("dns.flags.response") != 0;
      if (has_dns) {
        const bool is_resp = fields.boolean("dns.flags.response");
        const int qtype = fields.integer({"dns.qry.type"}, -1);
        const int opcode = fields.integer({"dns.flags.opcode"}, 0);
        std::string proc = qtype >= 0 ? dns_qtype_name(qtype) : dns_opcode_name(opcode);
        std::string filter = qtype >= 0
            ? ("dns.qry.type == " + std::to_string(qtype))
            : ("dns.flags.opcode == " + std::to_string(opcode));
        std::string dns_id;
        fields.find({"dns.id"}, dns_id);
        const std::string key = normalized_pair_key(pi) + "|" + dns_id;

        if (!is_resp) {
          if (dns_by_frame.size() < 50000) {
            dns_by_frame[frame_num] = {ts, proc, filter};
          }
          if (!dns_id.empty() && dns_by_key.size() < 50000) {
            dns_by_key[key] = {ts, proc, filter};
          }
        } else {
          double ms = -1.0;
          const double dns_time_sec = fields.real({"dns.time"}, -1.0);
          if (dns_time_sec >= 0.0 && std::isfinite(dns_time_sec)) {
            ms = dns_time_sec * 1000.0;
          } else {
            const int req_frame = fields.integer({"dns.response_to"}, -1);
            auto it_frame = req_frame > 0 ? dns_by_frame.find(req_frame) : dns_by_frame.end();
            if (it_frame != dns_by_frame.end()) {
              ms = (ts - it_frame->second.ts) * 1000.0;
              if (qtype < 0) {
                proc = it_frame->second.proc;
                filter = it_frame->second.filter;
              }
            } else if (!dns_id.empty()) {
              auto it_key = dns_by_key.find(key);
              if (it_key != dns_by_key.end()) {
                ms = (ts - it_key->second.ts) * 1000.0;
                if (qtype < 0) {
                  proc = it_key->second.proc;
                  filter = it_key->second.filter;
                }
                dns_by_key.erase(it_key);
              }
            }
          }
          if (ms >= 0.0) {
            record_sample(dns_buckets, proc, filter, ms, frame_num);
          }
        }
      }

      // 2. HTTP / HTTP2
      const bool has_http = fields.values.count("http") != 0 ||
                            fields.values.count("http2") != 0 ||
                            fields.values.count("http.request.method") != 0 ||
                            fields.values.count("http.response.code") != 0 ||
                            fields.values.count("http2.headers.method") != 0 ||
                            fields.values.count("http2.headers.status") != 0;
      if (has_http) {
        std::string method;
        const bool is_h2 = fields.values.count("http2.headers.method") != 0 ||
                           fields.values.count("http2.headers.status") != 0 ||
                           fields.values.count("http2.streamid") != 0;
        fields.find({"http.request.method", "http2.headers.method"}, method);
        const int status = fields.integer({"http.response.code", "http2.headers.status"}, -1);
        const bool is_req = !method.empty() && status < 0;
        const bool is_resp = status >= 0 || fields.values.count("http.response") != 0;

        const int tcp_stream = fields.integer({"tcp.stream"}, -1);
        const int h2_stream = fields.integer({"http2.streamid"}, -1);
        const std::string stream_key = (tcp_stream >= 0 ? std::to_string(tcp_stream) : normalized_pair_key(pi)) +
                                       ":" + std::to_string(h2_stream);

        if (is_req) {
          const std::string upper_method = uppercase_copy(trim_copy(method));
          const std::string escaped = sanitize_filter_literal(upper_method);
          const std::string filter = is_h2
              ? ("http2.headers.method == \"" + escaped + "\"")
              : ("http.request.method == \"" + escaped + "\"");
          if (http_by_frame.size() < 50000) {
            http_by_frame[frame_num] = {ts, upper_method, filter};
          }
          if (http_by_stream.size() < 50000) {
            http_by_stream[stream_key].push_back({ts, upper_method, filter});
          }
        } else if (is_resp) {
          std::string resp_method;
          fields.find({"http.request_method", "http.request.method", "http2.headers.method"}, resp_method);
          resp_method = uppercase_copy(trim_copy(resp_method));
          std::string filter;
          if (!resp_method.empty()) {
            const std::string escaped = sanitize_filter_literal(resp_method);
            filter = is_h2
                ? ("http2.headers.method == \"" + escaped + "\"")
                : ("http.request.method == \"" + escaped + "\"");
          }

          double ms = -1.0;
          const double http_time_sec = fields.real({"http.time"}, -1.0);
          const int req_frame = fields.integer({"http.request_in"}, -1);
          if (req_frame > 0) {
            auto it_req = http_by_frame.find(req_frame);
            if (it_req != http_by_frame.end()) {
              if (resp_method.empty()) {
                resp_method = it_req->second.proc;
                filter = it_req->second.filter;
              }
              if (http_time_sec < 0.0) {
                ms = (ts - it_req->second.ts) * 1000.0;
              }
            }
          }
          if (http_time_sec >= 0.0 && std::isfinite(http_time_sec)) {
            ms = http_time_sec * 1000.0;
          } else if (ms < 0.0) {
            auto it_stream = http_by_stream.find(stream_key);
            if (it_stream != http_by_stream.end() && !it_stream->second.empty()) {
              const auto front = it_stream->second.front();
              it_stream->second.pop_front();
              if (resp_method.empty()) {
                resp_method = front.proc;
                filter = front.filter;
              }
              ms = (ts - front.ts) * 1000.0;
            }
          }

          if (ms >= 0.0) {
            if (resp_method.empty()) {
              resp_method = "OTHER";
              filter = is_h2 ? "http2" : "http";
            }
            record_sample(http_buckets, resp_method, filter, ms, frame_num);
          }
        }
      }

      // 3. SIP
      const bool has_sip = fields.values.count("sip") != 0 ||
                           fields.values.count("sip.call-id") != 0 ||
                           fields.values.count("sip.method") != 0 ||
                           fields.values.count("sip.status-code") != 0;
      if (has_sip) {
        std::string call_id, cseq_seq, cseq_method, via_branch, req_method;
        fields.find({"sip.call-id", "sip.call_id"}, call_id);
        fields.find({"sip.cseq.seq", "sip.cseq.number"}, cseq_seq);
        fields.find({"sip.cseq.method"}, cseq_method);
        fields.find({"sip.via.branch"}, via_branch);
        fields.find({"sip.method"}, req_method);
        const int status_code = fields.integer({"sip.status-code"}, -1);

        const std::string method_norm = uppercase_copy(trim_copy(
            !cseq_method.empty() ? cseq_method : req_method));
        if (!call_id.empty() && !cseq_seq.empty() && !method_norm.empty()) {
          const std::string tx_key = lowercase_copy(trim_copy(call_id)) + "|" +
                                     trim_copy(cseq_seq) + "|" + method_norm + "|" +
                                     lowercase_copy(trim_copy(via_branch));
          const std::string fallback_key = lowercase_copy(trim_copy(call_id)) + "|" +
                                           trim_copy(cseq_seq) + "|" + method_norm + "|";

          if (status_code < 0 && !req_method.empty()) {
            if (sip_pending.size() < 50000) {
              sip_pending.emplace(tx_key, SipPending{ts, method_norm, false});
            }
          } else if (status_code >= 200) {
            auto it = sip_pending.find(tx_key);
            if (it == sip_pending.end() && !via_branch.empty()) {
              it = sip_pending.find(fallback_key);
            }
            if (it != sip_pending.end() && !it->second.completed) {
              const double ms = (ts - it->second.ts) * 1000.0;
              it->second.completed = true;
              if (ms >= 0.0 && std::isfinite(ms)) {
                const std::string escaped = sanitize_filter_literal(method_norm);
                record_sample(sip_buckets, method_norm,
                              "sip.CSeq.method == \"" + escaped + "\"", ms, frame_num);
              }
            }
          }
        }
      }

      // 4. Diameter
      const bool has_diameter = fields.values.count("diameter") != 0 ||
                                fields.values.count("diameter.cmd.code") != 0;
      if (has_diameter) {
        const int cmd_code = fields.integer({"diameter.cmd.code", "diameter.command_code"}, -1);
        const bool is_req = fields.boolean("diameter.flags.request");
        std::string hbh, e2e;
        fields.find({"diameter.hopbyhopid"}, hbh);
        fields.find({"diameter.endtoendid"}, e2e);
        const std::string diam_key = normalized_pair_key(pi) + "|" + hbh + "|" + e2e + "|" + std::to_string(cmd_code);

        if (is_req) {
          if (!hbh.empty() && diameter_pending.size() < 50000) {
            const std::string proc = cmd_code >= 0 ? diameter_cmd_name(cmd_code) : "Unknown";
            const std::string filter = cmd_code >= 0
                ? ("diameter.cmd.code == " + std::to_string(cmd_code))
                : "diameter";
            diameter_pending[diam_key] = {ts, proc, filter};
          }
        } else {
          double ms = -1.0;
          const double resp_time_sec = fields.real({"diameter.resp_time"}, -1.0);
          if (resp_time_sec >= 0.0 && std::isfinite(resp_time_sec)) {
            ms = resp_time_sec * 1000.0;
          } else if (!hbh.empty()) {
            auto it = diameter_pending.find(diam_key);
            if (it != diameter_pending.end()) {
              ms = (ts - it->second.ts) * 1000.0;
              diameter_pending.erase(it);
            }
          }
          if (ms >= 0.0) {
            const std::string proc = cmd_code >= 0 ? diameter_cmd_name(cmd_code) : "Unknown";
            const std::string filter = cmd_code >= 0
                ? ("diameter.cmd.code == " + std::to_string(cmd_code))
                : "diameter";
            record_sample(diameter_buckets, proc, filter, ms, frame_num);
          }
        }
      }
    }
    yield_to_interactive_reads(session);
  }

  if (cancelled()) return {{"cancelled", true}};

  json tables = json::array();
  tables.push_back(build_protocol_table_json("DNS", dns_buckets));
  tables.push_back(build_protocol_table_json("HTTP", http_buckets));
  tables.push_back(build_protocol_table_json("SIP", sip_buckets));
  tables.push_back(build_protocol_table_json("Diameter", diameter_buckets));

  int total_transactions = 0;
  for (const auto &table : tables) {
    total_transactions += table["totalTransactions"].get<int>();
  }

  return {
      {"totalTransactions", total_transactions},
      {"tables", std::move(tables)}
  };
}
