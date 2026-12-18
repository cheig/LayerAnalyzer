// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#include "layanalyzer/analysis/RecipeMetrics.h"
#include "layanalyzer/projection/ProtocolProjection.h"
#include "layanalyzer/projection/TreeFieldReader.h"
#include <deque>
#include <iomanip>
#include <sstream>

namespace layanalyzer::analysis {

namespace {

constexpr size_t kMaxRepFrames = 8;

void push_rep_frame(std::vector<int> &frames, int frame_num) {
  if (frame_num <= 0 || frames.size() >= kMaxRepFrames) return;
  if (std::find(frames.begin(), frames.end(), frame_num) == frames.end()) {
    frames.push_back(frame_num);
  }
}

double frame_ts_sec(const WiresharkSession *session, int frame_idx,
                    const DissectedFrame &frame) {
  if (frame.rec.presence_flags & WTAP_HAS_TS) {
    return static_cast<double>(frame.rec.ts.secs) +
           static_cast<double>(frame.rec.ts.nsecs) / 1e9;
  }
  if (frame_idx >= 0 &&
      frame_idx < static_cast<int>(session->capture_nanos.size())) {
    return static_cast<double>(session->capture_nanos[frame_idx]) / 1e9;
  }
  return 0.0;
}

double round_to_2(double val) { return std::round(val * 100.0) / 100.0; }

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

json make_metric(const std::string &unit, double value,
                 const std::vector<int> &frames,
                 const std::map<std::string, int> &distribution = {}) {
  json dist = json::object();
  for (const auto &kv : distribution) dist[kv.first] = kv.second;
  return {{"value", round_to_2(value)},
          {"unit", unit},
          {"reason", nullptr},
          {"frames", frames},
          {"distribution", dist}};
}

json make_missing(const std::string &unit, const std::string &reason,
                  const std::map<std::string, int> &distribution = {}) {
  json dist = json::object();
  for (const auto &kv : distribution) dist[kv.first] = kv.second;
  return {{"value", nullptr},
          {"unit", unit},
          {"reason", reason},
          {"frames", json::array()},
          {"distribution", dist}};
}

std::string tls_alert_label(int level, int desc) {
  std::string level_str = level == 1 ? "warning" : (level == 2 ? "fatal" : "level_" + std::to_string(level));
  std::string desc_str;
  switch (desc) {
    case 0: desc_str = "close_notify"; break;
    case 10: desc_str = "unexpected_message"; break;
    case 20: desc_str = "bad_record_mac"; break;
    case 21: desc_str = "decryption_failed"; break;
    case 22: desc_str = "record_overflow"; break;
    case 40: desc_str = "handshake_failure"; break;
    case 42: desc_str = "bad_certificate"; break;
    case 43: desc_str = "unsupported_certificate"; break;
    case 44: desc_str = "certificate_revoked"; break;
    case 45: desc_str = "certificate_expired"; break;
    case 46: desc_str = "certificate_unknown"; break;
    case 47: desc_str = "illegal_parameter"; break;
    case 48: desc_str = "unknown_ca"; break;
    case 49: desc_str = "access_denied"; break;
    case 50: desc_str = "decode_error"; break;
    case 51: desc_str = "decrypt_error"; break;
    case 70: desc_str = "protocol_version"; break;
    case 71: desc_str = "insufficient_security"; break;
    case 80: desc_str = "internal_error"; break;
    case 90: desc_str = "user_canceled"; break;
    case 109: desc_str = "missing_extension"; break;
    case 112: desc_str = "unrecognized_name"; break;
    case 116: desc_str = "certificate_required"; break;
    case 120: desc_str = "no_application_protocol"; break;
    default: desc_str = "alert_" + std::to_string(desc); break;
  }
  if (level >= 0 && desc >= 0) {
    return level_str + "(" + std::to_string(level) + ")/" + desc_str + "(" +
           std::to_string(desc) + ")";
  }
  if (desc >= 0) return desc_str + "(" + std::to_string(desc) + ")";
  return "tls_alert";
}

std::string dns_rcode_label(int rcode) {
  switch (rcode) {
    case 0: return "0 (NOERROR)";
    case 1: return "1 (FORMERR)";
    case 2: return "2 (SERVFAIL)";
    case 3: return "3 (NXDOMAIN)";
    case 4: return "4 (NOTIMP)";
    case 5: return "5 (REFUSED)";
    default: return std::to_string(rcode);
  }
}

std::string nas_5g_mm_cause_name(int cause) {
  switch (cause) {
    case 3: return "Illegal UE";
    case 5: return "PEI not accepted";
    case 6: return "Illegal ME";
    case 7: return "5GS services not allowed";
    case 9: return "UE identity cannot be derived";
    case 10: return "Implicitly de-registered";
    case 11: return "PLMN not allowed";
    case 12: return "Tracking area not allowed";
    case 13: return "Roaming not allowed in TA";
    case 15: return "No suitable cells in TA";
    case 20: return "MAC failure";
    case 21: return "Synch failure";
    case 22: return "Congestion";
    case 23: return "UE security capabilities mismatch";
    case 27: return "N1 mode not allowed";
    case 28: return "Restricted service area";
    case 62: return "No network slices available";
    case 95: return "Semantically incorrect message";
    default: return "";
  }
}

std::string nas_sm_cause_name(int cause) {
  switch (cause) {
    case 26: return "Insufficient resources";
    case 27: return "Missing or unknown DNN/APN";
    case 28: return "Unknown PDU session/PDP type";
    case 29: return "User authentication failed";
    case 31: return "Request rejected, unspecified";
    case 32: return "Service option not supported";
    case 33: return "Requested service option not subscribed";
    case 38: return "Network failure";
    case 50: return "PDU session type IPv4 only allowed";
    case 51: return "PDU session type IPv6 only allowed";
    case 67: return "Insufficient resources for specific slice and DNN";
    default: return "";
  }
}

std::string format_cause_label(const std::string &domain, int cause) {
  std::string name;
  if (domain == "5GMM" || domain == "EMM") name = nas_5g_mm_cause_name(cause);
  else name = nas_sm_cause_name(cause);
  if (cause < 0) return domain + " unknown";
  if (name.empty()) return domain + " #" + std::to_string(cause);
  return domain + " #" + std::to_string(cause) + " (" + name + ")";
}

std::string internal_pair_key(const packet_info &pi) {
  // 仅用于进程内事务配对，绝不写入输出 JSON。
  std::string src = address_text(&pi.net_src, false);
  if (src.empty()) src = address_text(&pi.src, false);
  std::string dst = address_text(&pi.net_dst, false);
  if (dst.empty()) dst = address_text(&pi.dst, false);
  std::string a = src + ":" + std::to_string(pi.srcport);
  std::string b = dst + ":" + std::to_string(pi.destport);
  return a <= b ? (a + "|" + b) : (b + "|" + a);
}

json compute_web_https(WiresharkSession *session,
                       const std::function<bool()> &cancelled,
                       bool &was_cancelled) {
  struct TcpSynState {
    bool has_syn = false;
    double syn_ts = 0.0;
    int syn_frame = 0;
    bool done = false;
  };
  struct TlsHsState {
    bool has_ch = false;
    double ch_ts = 0.0;
    int ch_frame = 0;
    bool has_sh = false;
    bool has_finished = false;
    double approx_ts = -1.0;
    int approx_frame = 0;
  };
  struct PendingHttpReq {
    double ts = 0.0;
    int frame = 0;
  };

  std::unordered_map<int, TcpSynState> syn_states;
  std::unordered_map<int, TlsHsState> tls_states;
  std::unordered_map<int, std::deque<PendingHttpReq>> http_reqs;

  bool saw_tcp_syn = false;
  std::vector<double> syn_rtt_samples;
  std::vector<int> syn_rtt_frames;

  bool saw_tls = false;
  std::vector<double> tls_hs_samples;
  std::vector<int> tls_hs_frames;
  int tls_alert_count = 0;
  std::vector<int> tls_alert_frames;
  std::map<std::string, int> tls_alert_dist;

  bool saw_http_req = false;
  bool saw_http_resp = false;
  std::vector<double> http_ttfb_samples;
  std::vector<int> http_ttfb_frames;
  int http_err_count = 0;
  std::vector<int> http_err_frames;
  std::map<std::string, int> http_err_dist;

  const int total_frames = static_cast<int>(session->frame_offsets.size());
  for (int idx = 0; idx < total_frames; ++idx) {
    if (session->closed.load() || cancelled()) {
      was_cancelled = true;
      return json::object();
    }
    {
      std::unique_lock<std::mutex> lock(session->dissect_mutex);
      DissectedFrame frame;
      if (dissect_frame(session, idx, TRUE, FALSE, nullptr, frame)) {
        const double ts = frame_ts_sec(session, idx, frame);
        const int frame_num = idx + 1;
        FieldIndex fields(frame.edt->tree);

        const int tcp_stream = fields.integer({"tcp.stream"}, -1);
        if (tcp_stream >= 0 &&
            (fields.values.count("tcp.flags.syn") != 0 ||
             fields.values.count("tcp.analysis.initial_rtt") != 0)) {
          const bool syn = fields.boolean("tcp.flags.syn");
          const bool ack = fields.boolean("tcp.flags.ack");
          auto &st = syn_states[tcp_stream];
          if (syn && !ack) {
            saw_tcp_syn = true;
            if (!st.has_syn && !st.done) {
              st.has_syn = true;
              st.syn_ts = ts;
              st.syn_frame = frame_num;
            }
          } else if (syn && ack && !st.done) {
            saw_tcp_syn = true;
            const double init_rtt = fields.real({"tcp.analysis.initial_rtt"}, -1.0);
            if (st.has_syn && ts >= st.syn_ts && std::isfinite(ts)) {
              syn_rtt_samples.push_back((ts - st.syn_ts) * 1000.0);
              push_rep_frame(syn_rtt_frames, st.syn_frame);
              push_rep_frame(syn_rtt_frames, frame_num);
              st.done = true;
            } else if (init_rtt >= 0.0 && std::isfinite(init_rtt)) {
              syn_rtt_samples.push_back(init_rtt * 1000.0);
              push_rep_frame(syn_rtt_frames, frame_num);
              st.done = true;
            }
          }
        }

        const bool has_tls_nodes =
            fields.values.count("tls") != 0 ||
            fields.values.count("tls.handshake.type") != 0 ||
            fields.values.count("tls.record.content_type") != 0 ||
            fields.values.count("tls.alert_message") != 0 ||
            fields.values.count("tls.alert_message.desc") != 0;
        if (has_tls_nodes) {
          saw_tls = true;
          if (fields.values.count("tls.alert_message") != 0 ||
              fields.values.count("tls.alert_message.desc") != 0 ||
              fields.values.count("tls.alert_message.level") != 0) {
            ++tls_alert_count;
            push_rep_frame(tls_alert_frames, frame_num);
            const int lvl = fields.integer({"tls.alert_message.level"}, -1);
            const int desc = fields.integer({"tls.alert_message.desc"}, -1);
            tls_alert_dist[tls_alert_label(lvl, desc)] += 1;
          }

          if (tcp_stream >= 0) {
            auto &hs = tls_states[tcp_stream];
            std::vector<std::string> hs_types;
            fields.collect({"tls.handshake.type"}, hs_types, 16);
            for (const std::string &t : hs_types) {
              char *end = nullptr;
              const long code = strtol(t.c_str(), &end, 0);
              if (end == t.c_str()) continue;
              if (code == 1 && !hs.has_ch && !hs.has_finished) {
                hs.has_ch = true;
                hs.ch_ts = ts;
                hs.ch_frame = frame_num;
              } else if (code == 2 && hs.has_ch) {
                hs.has_sh = true;
              } else if (code == 20 && hs.has_ch && !hs.has_finished &&
                         ts >= hs.ch_ts && std::isfinite(ts)) {
                hs.has_finished = true;
                tls_hs_samples.push_back((ts - hs.ch_ts) * 1000.0);
                push_rep_frame(tls_hs_frames, hs.ch_frame);
                push_rep_frame(tls_hs_frames, frame_num);
              }
            }
            if (hs.has_ch && hs.has_sh && !hs.has_finished && hs.approx_ts < 0.0) {
              std::vector<std::string> rec_types;
              fields.collect({"tls.record.content_type"}, rec_types, 16);
              for (const std::string &rt : rec_types) {
                if (rt == "23") {
                  if (ts >= hs.ch_ts && std::isfinite(ts)) {
                    hs.approx_ts = ts;
                    hs.approx_frame = frame_num;
                  }
                  break;
                }
              }
            }
          }
        }

        const bool has_http_req = fields.values.count("http.request.method") != 0 ||
                                  fields.values.count("http.request") != 0;
        const int http_code = fields.integer({"http.response.code"}, -1);
        const bool has_http_resp =
            http_code >= 100 || fields.values.count("http.response") != 0;
        if (has_http_req) {
          saw_http_req = true;
          if (tcp_stream >= 0) {
            auto &q = http_reqs[tcp_stream];
            if (q.size() < 64) q.push_back({ts, frame_num});
          }
        }
        if (has_http_resp) {
          saw_http_resp = true;
          const double http_time = fields.real({"http.time"}, -1.0);
          if (http_time >= 0.0 && std::isfinite(http_time)) {
            http_ttfb_samples.push_back(http_time * 1000.0);
            push_rep_frame(http_ttfb_frames, frame_num);
            if (tcp_stream >= 0) {
              auto it = http_reqs.find(tcp_stream);
              if (it != http_reqs.end() && !it->second.empty()) {
                it->second.pop_front();
              }
            }
          } else if (tcp_stream >= 0) {
            auto it = http_reqs.find(tcp_stream);
            if (it != http_reqs.end() && !it->second.empty()) {
              const PendingHttpReq req = it->second.front();
              it->second.pop_front();
              if (ts >= req.ts && std::isfinite(ts)) {
                http_ttfb_samples.push_back((ts - req.ts) * 1000.0);
                push_rep_frame(http_ttfb_frames, req.frame);
                push_rep_frame(http_ttfb_frames, frame_num);
              }
            }
          }
          if (http_code >= 400 && http_code <= 599) {
            ++http_err_count;
            push_rep_frame(http_err_frames, frame_num);
            http_err_dist[std::to_string(http_code)] += 1;
          }
        }
      }
    }
    yield_to_interactive_reads(session);
  }

  for (const auto &kv : tls_states) {
    const auto &hs = kv.second;
    if (hs.has_ch && !hs.has_finished && hs.approx_ts >= hs.ch_ts) {
      tls_hs_samples.push_back((hs.approx_ts - hs.ch_ts) * 1000.0);
      push_rep_frame(tls_hs_frames, hs.ch_frame);
      push_rep_frame(tls_hs_frames, hs.approx_frame);
    }
  }

  auto avg = [](const std::vector<double> &v) {
    double s = 0.0;
    for (double x : v) s += x;
    return s / static_cast<double>(v.size());
  };

  json metrics = json::object();
  if (!syn_rtt_samples.empty()) {
    metrics["tcp_syn_rtt_ms"] = make_metric("ms", avg(syn_rtt_samples), syn_rtt_frames);
  } else {
    metrics["tcp_syn_rtt_ms"] =
        make_missing("ms", saw_tcp_syn ? "incomplete" : "unavailable");
  }

  if (!tls_hs_samples.empty()) {
    metrics["tls_handshake_ms"] = make_metric("ms", avg(tls_hs_samples), tls_hs_frames);
  } else {
    metrics["tls_handshake_ms"] =
        make_missing("ms", saw_tls ? "incomplete" : "unavailable");
  }

  if (!http_ttfb_samples.empty()) {
    metrics["http_ttfb_ms"] = make_metric("ms", avg(http_ttfb_samples), http_ttfb_frames);
  } else {
    metrics["http_ttfb_ms"] =
        make_missing("ms", (saw_http_req || saw_http_resp) ? "incomplete" : "unavailable");
  }

  if (saw_http_resp) {
    metrics["http_4xx_5xx_count"] =
        make_metric("count", static_cast<double>(http_err_count), http_err_frames, http_err_dist);
  } else {
    metrics["http_4xx_5xx_count"] =
        make_missing("count", saw_http_req ? "incomplete" : "unavailable");
  }

  if (saw_tls) {
    metrics["tls_alert_count"] =
        make_metric("count", static_cast<double>(tls_alert_count), tls_alert_frames, tls_alert_dist);
  } else {
    metrics["tls_alert_count"] = make_missing("count", "unavailable");
  }

  json summary_lines = json::array();
  if (!http_err_dist.empty()) {
    summary_lines.push_back({{"key", "http_4xx_5xx_distribution"}, {"distribution", http_err_dist}});
  }
  if (!tls_alert_dist.empty()) {
    summary_lines.push_back({{"key", "tls_alert_distribution"}, {"distribution", tls_alert_dist}});
  }

  return {{"metrics", metrics}, {"summaryLines", summary_lines}};
}

json compute_dns_quality(WiresharkSession *session,
                         const std::function<bool()> &cancelled,
                         bool &was_cancelled) {
  struct DnsPending {
    double ts = 0.0;
    int frame = 0;
  };
  struct DnsRttSample {
    double ms = 0.0;
    int frame = 0;
  };

  std::unordered_map<int, DnsPending> by_frame;
  std::unordered_map<std::string, DnsPending> by_key;

  int total_queries = 0;
  int total_responses = 0;
  int noerror_count = 0;
  int nxdomain_count = 0;
  int servfail_count = 0;
  std::vector<int> noerror_frames;
  std::vector<int> nxdomain_frames;
  std::vector<int> servfail_frames;
  std::map<std::string, int> rcode_dist;
  std::vector<DnsRttSample> rtt_samples;

  const int total_frames = static_cast<int>(session->frame_offsets.size());
  for (int idx = 0; idx < total_frames; ++idx) {
    if (session->closed.load() || cancelled()) {
      was_cancelled = true;
      return json::object();
    }
    {
      std::unique_lock<std::mutex> lock(session->dissect_mutex);
      DissectedFrame frame;
      if (dissect_frame(session, idx, TRUE, FALSE, nullptr, frame)) {
        const double ts = frame_ts_sec(session, idx, frame);
        const int frame_num = idx + 1;
        FieldIndex fields(frame.edt->tree);
        const bool has_dns = fields.values.count("dns") != 0 ||
                             fields.values.count("dns.id") != 0 ||
                             fields.values.count("dns.flags.response") != 0;
        if (has_dns) {
          const bool is_resp = fields.boolean("dns.flags.response");
          std::string dns_id;
          fields.find({"dns.id"}, dns_id);
          const std::string key = internal_pair_key(frame.edt->pi) + "|" + dns_id;
          if (!is_resp) {
            ++total_queries;
            if (by_frame.size() < 50000) by_frame[frame_num] = {ts, frame_num};
            if (!dns_id.empty() && by_key.size() < 50000) by_key[key] = {ts, frame_num};
          } else {
            ++total_responses;
            const int rcode = fields.integer({"dns.flags.rcode"}, 0);
            rcode_dist[dns_rcode_label(rcode)] += 1;
            if (rcode == 0) {
              ++noerror_count;
              push_rep_frame(noerror_frames, frame_num);
            } else if (rcode == 3) {
              ++nxdomain_count;
              push_rep_frame(nxdomain_frames, frame_num);
            } else if (rcode == 2) {
              ++servfail_count;
              push_rep_frame(servfail_frames, frame_num);
            }

            double ms = -1.0;
            const double dns_time = fields.real({"dns.time"}, -1.0);
            if (dns_time >= 0.0 && std::isfinite(dns_time)) {
              ms = dns_time * 1000.0;
            } else {
              const int req_frame = fields.integer({"dns.response_to"}, -1);
              auto it_f = req_frame > 0 ? by_frame.find(req_frame) : by_frame.end();
              if (it_f != by_frame.end() && ts >= it_f->second.ts) {
                ms = (ts - it_f->second.ts) * 1000.0;
              } else if (!dns_id.empty()) {
                auto it_k = by_key.find(key);
                if (it_k != by_key.end() && ts >= it_k->second.ts) {
                  ms = (ts - it_k->second.ts) * 1000.0;
                }
              }
            }
            if (ms >= 0.0 && std::isfinite(ms)) {
              rtt_samples.push_back({ms, frame_num});
            }
          }
        }
      }
    }
    yield_to_interactive_reads(session);
  }

  json metrics = json::object();
  const bool any_dns = (total_queries > 0 || total_responses > 0);
  if (!any_dns) {
    metrics["dns_success_rate_pct"] = make_missing("%", "unavailable");
    metrics["dns_nxdomain_pct"] = make_missing("%", "unavailable");
    metrics["dns_servfail_pct"] = make_missing("%", "unavailable");
    metrics["dns_rtt_p50_ms"] = make_missing("ms", "unavailable");
    metrics["dns_rtt_p95_ms"] = make_missing("ms", "unavailable");
    return {{"metrics", metrics}, {"summaryLines", json::array()}};
  }

  const int denom_queries = total_queries > 0 ? total_queries : total_responses;
  if (total_responses > 0) {
    const double success_pct =
        std::min(100.0, static_cast<double>(noerror_count) * 100.0 /
                            static_cast<double>(denom_queries));
    metrics["dns_success_rate_pct"] =
        make_metric("%", success_pct, noerror_frames, rcode_dist);
    metrics["dns_nxdomain_pct"] = make_metric(
        "%",
        static_cast<double>(nxdomain_count) * 100.0 /
            static_cast<double>(total_responses),
        nxdomain_frames);
    metrics["dns_servfail_pct"] = make_metric(
        "%",
        static_cast<double>(servfail_count) * 100.0 /
            static_cast<double>(total_responses),
        servfail_frames);
  } else {
    metrics["dns_success_rate_pct"] = make_missing("%", "incomplete");
    metrics["dns_nxdomain_pct"] = make_missing("%", "incomplete");
    metrics["dns_servfail_pct"] = make_missing("%", "incomplete");
  }

  if (!rtt_samples.empty()) {
    std::sort(rtt_samples.begin(), rtt_samples.end(),
              [](const DnsRttSample &a, const DnsRttSample &b) {
                return a.ms < b.ms;
              });
    std::vector<double> vals;
    vals.reserve(rtt_samples.size());
    for (const auto &s : rtt_samples) vals.push_back(s.ms);
    const double p50 = percentile_sorted(vals, 0.50);
    const double p95 = percentile_sorted(vals, 0.95);

    std::vector<int> p50_frames;
    const size_t mid = rtt_samples.size() / 2;
    for (size_t offset = 0; offset < 4 && mid + offset < rtt_samples.size(); ++offset) {
      push_rep_frame(p50_frames, rtt_samples[mid + offset].frame);
    }
    std::vector<int> p95_frames;
    for (auto it = rtt_samples.rbegin(); it != rtt_samples.rend() && p95_frames.size() < kMaxRepFrames; ++it) {
      push_rep_frame(p95_frames, it->frame);
    }
    metrics["dns_rtt_p50_ms"] = make_metric("ms", p50, p50_frames);
    metrics["dns_rtt_p95_ms"] = make_metric("ms", p95, p95_frames);
  } else {
    metrics["dns_rtt_p50_ms"] = make_missing("ms", "incomplete");
    metrics["dns_rtt_p95_ms"] = make_missing("ms", "incomplete");
  }

  json summary_lines = json::array();
  if (!rcode_dist.empty()) {
    summary_lines.push_back({{"key", "dns_rcode_distribution"}, {"distribution", rcode_dist}});
  }
  return {{"metrics", metrics}, {"summaryLines", summary_lines}};
}

json compute_cellular_signaling(WiresharkSession *session,
                                const std::function<bool()> &cancelled,
                                bool &was_cancelled) {
  struct PendingEvent {
    bool active = false;
    double ts = 0.0;
    int frame = 0;
  };

  PendingEvent pending_rrc;
  PendingEvent pending_reg;
  PendingEvent pending_pdu;
  std::unordered_map<int, PendingEvent> pending_pdu_by_pti;

  bool saw_rrc = false;
  bool saw_nas = false;
  bool saw_reg = false;
  bool saw_pdu = false;

  std::vector<double> rrc_samples;
  std::vector<int> rrc_frames;
  std::vector<double> reg_samples;
  std::vector<int> reg_frames;
  std::vector<double> pdu_samples;
  std::vector<int> pdu_frames;

  int reject_count = 0;
  std::vector<int> reject_frames;
  std::map<std::string, int> cause_dist;

  auto has_any_field = [](const FieldIndex &fields,
                          std::initializer_list<const char *> names) {
    for (const char *n : names) {
      if (fields.values.count(n) != 0) return true;
    }
    return false;
  };

  const int total_frames = static_cast<int>(session->frame_offsets.size());
  for (int idx = 0; idx < total_frames; ++idx) {
    if (session->closed.load() || cancelled()) {
      was_cancelled = true;
      return json::object();
    }
    {
      std::unique_lock<std::mutex> lock(session->dissect_mutex);
      DissectedFrame frame;
      if (dissect_frame(session, idx, TRUE, FALSE, nullptr, frame)) {
        const double ts = frame_ts_sec(session, idx, frame);
        const int frame_num = idx + 1;
        FieldIndex fields(frame.edt->tree);

        const bool frame_is_rrc =
            fields.values.count("lte-rrc") != 0 ||
            fields.values.count("nr-rrc") != 0 ||
            has_any_field(fields, {"lte-rrc.rrcconnectionrequest_element",
                                   "lte-rrc.rrcconnectionsetup_element",
                                   "lte-rrc.rrcconnectionsetupcomplete_element",
                                   "nr-rrc.rrcsetuprequest_element",
                                   "nr-rrc.rrcsetup_element",
                                   "nr-rrc.rrcsetupcomplete_element"});
        if (frame_is_rrc) {
          saw_rrc = true;
          if (has_any_field(fields, {"lte-rrc.rrcconnectionrequest_element",
                                     "lte-rrc.rrcconnectionrequest",
                                     "nr-rrc.rrcsetuprequest_element",
                                     "nr-rrc.rrcsetuprequest"})) {
            pending_rrc = {true, ts, frame_num};
          } else if (pending_rrc.active &&
                     has_any_field(fields,
                                   {"lte-rrc.rrcconnectionsetupcomplete_element",
                                    "lte-rrc.rrcconnectionsetupcomplete",
                                    "nr-rrc.rrcsetupcomplete_element",
                                    "nr-rrc.rrcsetupcomplete"})) {
            if (ts >= pending_rrc.ts && std::isfinite(ts)) {
              rrc_samples.push_back((ts - pending_rrc.ts) * 1000.0);
              push_rep_frame(rrc_frames, pending_rrc.frame);
              push_rep_frame(rrc_frames, frame_num);
            }
            pending_rrc.active = false;
          } else if (pending_rrc.active &&
                     has_any_field(fields, {"lte-rrc.rrcconnectionsetup_element",
                                            "lte-rrc.rrcconnectionsetup",
                                            "nr-rrc.rrcsetup_element",
                                            "nr-rrc.rrcsetup"})) {
            if (ts >= pending_rrc.ts && std::isfinite(ts)) {
              // 若后续还有 SetupComplete，暂只保存 Setup 作备选；当前若未等来 Complete 也可记录
              rrc_samples.push_back((ts - pending_rrc.ts) * 1000.0);
              push_rep_frame(rrc_frames, pending_rrc.frame);
              push_rep_frame(rrc_frames, frame_num);
              pending_rrc.active = false;
            }
          }
        }

        // NAS-5GS (3GPP TS 24.501)
        const int nas5g_mm = fields.integer({"nas-5gs.mm.message_type"}, -1);
        const int nas5g_sm = fields.integer({"nas-5gs.sm.message_type"}, -1);
        // NAS-EPS (3GPP TS 24.301)
        const int naseps_emm = fields.integer({"nas_eps.nas_msg_emm_type"}, -1);
        const int naseps_esm = fields.integer({"nas_eps.nas_msg_esm_type"}, -1);

        if (nas5g_mm >= 0 || nas5g_sm >= 0 || naseps_emm >= 0 || naseps_esm >= 0 ||
            fields.values.count("nas-5gs") != 0 ||
            fields.values.count("nas_eps") != 0) {
          saw_nas = true;
        }

        // Registration / Attach
        if (nas5g_mm == 0x41 || naseps_emm == 0x41) {
          saw_reg = true;
          pending_reg = {true, ts, frame_num};
        } else if (nas5g_mm == 0x42 || nas5g_mm == 0x43 ||
                   naseps_emm == 0x42 || naseps_emm == 0x43) {
          saw_reg = true;
          if (pending_reg.active && ts >= pending_reg.ts && std::isfinite(ts)) {
            reg_samples.push_back((ts - pending_reg.ts) * 1000.0);
            push_rep_frame(reg_frames, pending_reg.frame);
            push_rep_frame(reg_frames, frame_num);
            pending_reg.active = false;
          }
        }

        // PDU Session Establishment / PDN Connectivity
        const int pti_5g = fields.integer({"nas-5gs.sm.pti"}, -1);
        const int pti_eps = fields.integer({"nas_eps.nas_msg_esm_pti"}, -1);
        const int pti = pti_5g >= 0 ? pti_5g : pti_eps;
        if (nas5g_sm == 0xc1 || naseps_esm == 0xd0) {
          saw_pdu = true;
          if (pti >= 0) pending_pdu_by_pti[pti] = {true, ts, frame_num};
          else pending_pdu = {true, ts, frame_num};
        } else if (nas5g_sm == 0xc2 || naseps_esm == 0xc1 || naseps_esm == 0xc2) {
          saw_pdu = true;
          if (pti >= 0 && pending_pdu_by_pti[pti].active) {
            const auto &req = pending_pdu_by_pti[pti];
            if (ts >= req.ts && std::isfinite(ts)) {
              pdu_samples.push_back((ts - req.ts) * 1000.0);
              push_rep_frame(pdu_frames, req.frame);
              push_rep_frame(pdu_frames, frame_num);
            }
            pending_pdu_by_pti[pti].active = false;
          } else if (pending_pdu.active && ts >= pending_pdu.ts && std::isfinite(ts)) {
            pdu_samples.push_back((ts - pending_pdu.ts) * 1000.0);
            push_rep_frame(pdu_frames, pending_pdu.frame);
            push_rep_frame(pdu_frames, frame_num);
            pending_pdu.active = false;
          }
        }

        // Reject detection & sanitized Cause Code distribution
        if (nas5g_mm == 0x44 || nas5g_mm == 0x4e) {
          ++reject_count;
          push_rep_frame(reject_frames, frame_num);
          const int cause = fields.integer({"nas-5gs.mm.cause"}, -1);
          cause_dist[format_cause_label("5GMM", cause)] += 1;
          pending_reg.active = false;
        }
        if (nas5g_sm == 0xc3 || nas5g_sm == 0xd2 || nas5g_sm == 0xd4) {
          ++reject_count;
          push_rep_frame(reject_frames, frame_num);
          const int cause = fields.integer({"nas-5gs.sm.cause"}, -1);
          cause_dist[format_cause_label("5GSM", cause)] += 1;
          if (pti >= 0) pending_pdu_by_pti[pti].active = false;
          pending_pdu.active = false;
        }
        if (naseps_emm == 0x44 || naseps_emm == 0x4b || naseps_emm == 0x4e) {
          ++reject_count;
          push_rep_frame(reject_frames, frame_num);
          const int cause = fields.integer({"nas_eps.emm.cause"}, -1);
          cause_dist[format_cause_label("EMM", cause)] += 1;
          pending_reg.active = false;
        }
        if (naseps_esm == 0xd1 || naseps_esm == 0xc3 || naseps_esm == 0xd3) {
          ++reject_count;
          push_rep_frame(reject_frames, frame_num);
          const int cause = fields.integer({"nas_eps.esm.cause"}, -1);
          cause_dist[format_cause_label("ESM", cause)] += 1;
          if (pti >= 0) pending_pdu_by_pti[pti].active = false;
          pending_pdu.active = false;
        }
      }
    }
    yield_to_interactive_reads(session);
  }

  auto avg = [](const std::vector<double> &v) {
    double s = 0.0;
    for (double x : v) s += x;
    return s / static_cast<double>(v.size());
  };

  json metrics = json::object();
  if (!rrc_samples.empty()) {
    metrics["rrc_setup_ms"] = make_metric("ms", avg(rrc_samples), rrc_frames);
  } else {
    metrics["rrc_setup_ms"] =
        make_missing("ms", pending_rrc.active ? "incomplete" : (saw_rrc ? "unavailable" : "unavailable"));
  }

  if (!reg_samples.empty()) {
    metrics["nas_registration_ms"] = make_metric("ms", avg(reg_samples), reg_frames);
  } else {
    metrics["nas_registration_ms"] =
        make_missing("ms", saw_reg ? "incomplete" : "unavailable");
  }

  if (!pdu_samples.empty()) {
    metrics["pdu_session_ms"] = make_metric("ms", avg(pdu_samples), pdu_frames);
  } else {
    metrics["pdu_session_ms"] =
        make_missing("ms", saw_pdu ? "incomplete" : "unavailable");
  }

  if (saw_nas || saw_rrc) {
    metrics["nas_reject_count"] = make_metric(
        "count", static_cast<double>(reject_count), reject_frames, cause_dist);
  } else {
    metrics["nas_reject_count"] = make_missing("count", "unavailable");
  }

  json summary_lines = json::array();
  if (!cause_dist.empty()) {
    summary_lines.push_back({{"key", "nas_reject_causes"}, {"distribution", cause_dist}});
  }
  return {{"metrics", metrics}, {"summaryLines", summary_lines}};
}

}  // namespace

json build_recipe_metrics(WiresharkSession *session,
                          const std::string &recipe_id,
                          const std::function<bool()> &cancelled) {
  if (!session || !session->wth || !session->epan) {
    return {{"error", "No capture is open."}, {"cancelled", false}};
  }

  bool was_cancelled = false;
  json body;
  if (recipe_id == "web-https-v1") {
    body = compute_web_https(session, cancelled, was_cancelled);
  } else if (recipe_id == "dns-quality-v1") {
    body = compute_dns_quality(session, cancelled, was_cancelled);
  } else if (recipe_id == "cellular-signaling-v1") {
    body = compute_cellular_signaling(session, cancelled, was_cancelled);
  } else {
    return {{"error", "Unsupported recipe id: " + recipe_id}, {"cancelled", false}};
  }

  if (was_cancelled) {
    return {{"cancelled", true}};
  }

  return {{"schemaVersion", 1},
          {"recipeId", recipe_id},
          {"engine", "layeranalyzer.recipe/1"},
          {"inputScope", "whole-capture"},
          {"physicalFrameCount", static_cast<int>(session->frame_offsets.size())},
          {"cancelled", false},
          {"error", ""},
          {"metrics", body["metrics"]},
          {"summaryLines", body["summaryLines"]}};
}

}  // namespace layanalyzer::analysis
