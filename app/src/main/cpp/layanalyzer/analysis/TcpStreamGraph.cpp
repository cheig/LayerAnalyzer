// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#include "layanalyzer/analysis/TcpStreamGraph.h"
#include "layanalyzer/projection/ProtocolProjection.h"
#include "layanalyzer/projection/TreeFieldReader.h"
#include "layanalyzer/session/ScopedDFilter.h"
#include <epan/prefs.h>
#include <epan/prefs-int.h>

namespace {

struct Endpoint {
  std::string addr;
  uint32_t port = 0;

  bool operator==(const Endpoint &other) const {
    return port == other.port && addr == other.addr;
  }
  bool operator!=(const Endpoint &other) const { return !(*this == other); }

  std::string label() const {
    if (addr.empty()) return "";
    if (addr.find(':') != std::string::npos) {
      return "[" + addr + "]:" + std::to_string(port);
    }
    return addr + ":" + std::to_string(port);
  }
};

struct RawSample {
  int frame_number = 0;
  double rel_time = 0.0;
  uint64_t seq = 0;
  int len = 0;
  int64_t window_bytes = 0;
  int64_t bytes_in_flight = 0;
  int scale_factor = -1;
  double rtt_ms = -1.0;
  std::string anomaly_kind;
  bool from_a = true;
};

struct LttbPoint {
  size_t index = 0;
  double x = 0.0;
  double y = 0.0;
};

// Largest-Triangle-Three-Buckets 降采样，保留首尾与几何显著拐点。
std::vector<size_t> downsample_lttb(const std::vector<LttbPoint> &points,
                                    size_t threshold) {
  const size_t n = points.size();
  std::vector<size_t> selected;
  if (n == 0) return selected;
  if (threshold >= n || threshold < 3) {
    selected.reserve(n);
    for (size_t i = 0; i < n; ++i) selected.push_back(i);
    return selected;
  }

  selected.reserve(threshold);
  selected.push_back(0);

  const double every = static_cast<double>(n - 2) / static_cast<double>(threshold - 2);
  size_t a = 0;
  for (size_t i = 0; i < threshold - 2; ++i) {
    double avg_x = 0.0;
    double avg_y = 0.0;
    size_t avg_range_start = static_cast<size_t>(std::floor((i + 1) * every)) + 1;
    size_t avg_range_end = static_cast<size_t>(std::floor((i + 2) * every)) + 1;
    avg_range_end = std::min(avg_range_end, n);
    const size_t avg_count = avg_range_end > avg_range_start ? (avg_range_end - avg_range_start) : 1;
    for (size_t j = avg_range_start; j < avg_range_end; ++j) {
      avg_x += points[j].x;
      avg_y += points[j].y;
    }
    avg_x /= static_cast<double>(avg_count);
    avg_y /= static_cast<double>(avg_count);

    size_t range_offs = static_cast<size_t>(std::floor(i * every)) + 1;
    size_t range_to = static_cast<size_t>(std::floor((i + 1) * every)) + 1;
    range_to = std::min(range_to, n - 1);

    const double ax = points[a].x;
    const double ay = points[a].y;
    double max_area = -1.0;
    size_t next_a = range_offs;
    for (size_t j = range_offs; j < range_to; ++j) {
      const double area = std::abs(
          (ax - avg_x) * (points[j].y - ay) -
          (ax - points[j].x) * (avg_y - ay));
      if (area > max_area) {
        max_area = area;
        next_a = j;
      }
    }
    selected.push_back(next_a);
    a = next_a;
  }
  selected.push_back(n - 1);
  return selected;
}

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

bool read_relative_seq_pref() {
  module_t *tcp_mod = prefs_find_module("tcp");
  if (!tcp_mod) return true;
  pref_t *pref = prefs_find_preference(tcp_mod, "relative_sequence_numbers");
  if (!pref) return true;
  return prefs_get_bool_value(pref, pref_current);
}

Endpoint extract_src_endpoint(const packet_info &pi) {
  std::string addr = address_text(&pi.net_src, false);
  if (addr.empty()) addr = address_text(&pi.src, false);
  return {std::move(addr), pi.srcport};
}

Endpoint extract_dst_endpoint(const packet_info &pi) {
  std::string addr = address_text(&pi.net_dst, false);
  if (addr.empty()) addr = address_text(&pi.dst, false);
  return {std::move(addr), pi.destport};
}

}  // namespace

json build_tcp_stream_graph(WiresharkSession *session, int stream_index,
                            int direction, int max_points,
                            const std::string &selection,
                            const std::function<bool()> &cancelled) {
  if (!session || !session->wth || !session->epan) {
    return {{"error", "No capture is open."}};
  }
  if (stream_index < 0 && selection.empty()) {
    return {{"error", "Missing TCP stream selector."}};
  }

  const int bounded_max_points = max_points <= 0 ? 800 : std::clamp(max_points, 64, 1000);
  const int target_direction = direction == 1 ? 1 : 0;

  std::string filter_expr = stream_index >= 0
      ? ("tcp.stream == " + std::to_string(stream_index))
      : selection;

  ScopedDFilter filter(session);
  {
    std::lock_guard<std::mutex> lock(session->dissect_mutex);
    ScopedDfError error;
    dfilter_t *compiled = nullptr;
    if (!dfilter_compile(filter_expr.c_str(), &compiled, &error.value) || !compiled) {
      return {{"error", "Invalid TCP stream filter."}};
    }
    filter.reset(compiled);
  }

  bool relative_seq_enabled = read_relative_seq_pref();
  bool observed_relative_diff = false;
  bool has_captured_loss = false;
  bool saw_pure_syn = false;
  bool saw_syn_ack = false;

  int locked_stream = stream_index;
  Endpoint ep_a, ep_b;
  bool have_endpoints = false;
  bool have_client_decision = false;
  bool client_is_a = true;
  int total_frames = 0;

  std::vector<RawSample> samples;
  const int total_count = static_cast<int>(session->frame_offsets.size());
  const int64_t capture_start_ns = session->capture_nanos.empty() ? 0 : session->capture_nanos.front();

  for (int frame_idx = 0; frame_idx < total_count; ++frame_idx) {
    if (cancelled()) return {{"cancelled", true}};

    bool matched = false;
    RawSample sample;
    Endpoint src_ep, dst_ep;
    bool is_pure_syn = false;
    bool is_syn_ack = false;
    int frame_stream = -1;

    {
      std::unique_lock<std::mutex> lock(session->dissect_mutex);
      DissectedFrame frame;
      if (!dissect_frame(session, frame_idx, TRUE, TRUE, filter.get(), frame)) {
        return {{"error", "Failed to read TCP frame."}};
      }
      if (dfilter_apply_edt(filter.get(), frame.edt)) {
        const packet_info &pi = frame.edt->pi;
        if (pi.ptype == PT_TCP) {
          FieldIndex fields(frame.edt->tree);
          frame_stream = fields.integer({"tcp.stream"});
          if (frame_stream >= 0 && (locked_stream < 0 || frame_stream == locked_stream)) {
            if (locked_stream < 0) locked_stream = frame_stream;
            matched = true;

            src_ep = extract_src_endpoint(pi);
            dst_ep = extract_dst_endpoint(pi);

            const long double delta_ns = frame_idx < static_cast<int>(session->capture_nanos.size())
                ? static_cast<long double>(session->capture_nanos[frame_idx]) - capture_start_ns
                : 0.0L;
            sample.frame_number = frame_idx + 1;
            sample.rel_time = static_cast<double>(delta_ns / 1e9L);

            const int64_t seq_val = fields.uint64({"tcp.seq"}, -1);
            const int64_t seq_raw = fields.uint64({"tcp.seq_raw"}, -1);
            if (seq_val >= 0 && seq_raw >= 0 && seq_val != seq_raw) {
              observed_relative_diff = true;
            }
            sample.seq = seq_val >= 0 ? static_cast<uint64_t>(seq_val)
                                      : (seq_raw >= 0 ? static_cast<uint64_t>(seq_raw) : 0ULL);
            sample.len = std::max(0, fields.integer({"tcp.len"}, 0));

            const int64_t win_scaled = fields.uint64({"tcp.window_size"}, -1);
            const int64_t win_raw = fields.uint64({"tcp.window_size_value"}, -1);
            sample.window_bytes = win_scaled >= 0 ? win_scaled : std::max<int64_t>(0, win_raw);
            sample.scale_factor = fields.integer({"tcp.window_size_scalefactor"}, -1);
            sample.bytes_in_flight = std::max<int64_t>(0, fields.uint64({"tcp.analysis.bytes_in_flight"}, 0));

            const double rtt_sec = fields.real({"tcp.analysis.ack_rtt"}, -1.0);
            if (rtt_sec >= 0.0 && std::isfinite(rtt_sec)) {
              sample.rtt_ms = rtt_sec * 1000.0;
            }

            const bool syn = fields.boolean("tcp.flags.syn");
            const bool ack = fields.boolean("tcp.flags.ack");
            const bool rst = fields.boolean("tcp.flags.reset");
            is_pure_syn = syn && !ack;
            is_syn_ack = syn && ack;

            const bool lost = fields.boolean("tcp.analysis.lost_segment") ||
                              fields.boolean("tcp.analysis.ack_lost_segment");
            const uint32_t wire_len = frame.rec.rec_header.packet_header.len;
            const uint32_t cap_len = frame.rec.rec_header.packet_header.caplen;
            if (lost || cap_len < wire_len) {
              has_captured_loss = true;
            }

            const bool retrans = fields.boolean("tcp.analysis.retransmission") ||
                                 fields.boolean("tcp.analysis.fast_retransmission") ||
                                 fields.boolean("tcp.analysis.spurious_retransmission");
            const bool ooo = fields.boolean("tcp.analysis.out_of_order");
            const bool zero_win = fields.boolean("tcp.analysis.zero_window") ||
                                  (!rst && win_raw == 0);
            const bool has_sack = fields.values.count("tcp.options.sack") != 0 ||
                                  fields.values.count("tcp.options.sack_le") != 0 ||
                                  fields.values.count("tcp.options.sack_re") != 0;

            if (rst) sample.anomaly_kind = "reset";
            else if (retrans) sample.anomaly_kind = "retransmission";
            else if (ooo) sample.anomaly_kind = "out_of_order";
            else if (zero_win) sample.anomaly_kind = "zero_window";
            else if (has_sack) sample.anomaly_kind = "sack";
          }
        }
      }
    }
    yield_to_interactive_reads(session);

    if (!matched) continue;

    ++total_frames;
    if (!have_endpoints) {
      ep_a = src_ep;
      ep_b = dst_ep;
      have_endpoints = true;
    }
    const bool from_a = (src_ep == ep_a);
    sample.from_a = from_a;

    if (is_pure_syn && !saw_pure_syn) {
      saw_pure_syn = true;
      client_is_a = from_a;
      have_client_decision = true;
    } else if (is_syn_ack && !saw_pure_syn && !saw_syn_ack) {
      saw_syn_ack = true;
      if (!have_client_decision) {
        client_is_a = !from_a;
      }
    }

    samples.push_back(std::move(sample));
  }

  if (cancelled()) return {{"cancelled", true}};

  if (locked_stream < 0 || total_frames == 0) {
    return {{"error", "No TCP stream frames found."}};
  }

  if (!relative_seq_enabled && observed_relative_diff) {
    relative_seq_enabled = true;
  }

  const Endpoint &client_ep = client_is_a ? ep_a : ep_b;
  const Endpoint &server_ep = client_is_a ? ep_b : ep_a;
  const bool want_from_a = (target_direction == 0) ? client_is_a : !client_is_a;

  // 收集目标方向的报文样本与 RTT 样本（优先采用对端 ACK 上的 ack_rtt，以反映选定方向发送报文的往返时延）。
  std::vector<const RawSample *> dir_samples;
  std::vector<const RawSample *> rtt_reverse;
  std::vector<const RawSample *> rtt_same;
  dir_samples.reserve(samples.size());

  for (const auto &s : samples) {
    if (s.from_a == want_from_a) {
      dir_samples.push_back(&s);
      if (s.rtt_ms >= 0.0) rtt_same.push_back(&s);
    } else {
      if (s.rtt_ms >= 0.0) rtt_reverse.push_back(&s);
    }
  }

  const std::vector<const RawSample *> &rtt_source =
      !rtt_reverse.empty() ? rtt_reverse : rtt_same;

  bool downsampled = false;

  // 1. Stevens + Anomalies
  json stevens_json = json::array();
  json anomalies_json = json::array();
  if (!dir_samples.empty()) {
    std::vector<LttbPoint> pts;
    pts.reserve(dir_samples.size());
    for (size_t i = 0; i < dir_samples.size(); ++i) {
      pts.push_back({i, dir_samples[i]->rel_time, static_cast<double>(dir_samples[i]->seq)});
      if (!dir_samples[i]->anomaly_kind.empty() && anomalies_json.size() < 400) {
        anomalies_json.push_back({
            {"frameNumber", dir_samples[i]->frame_number},
            {"relTimeSec", dir_samples[i]->rel_time},
            {"seq", dir_samples[i]->seq},
            {"kind", dir_samples[i]->anomaly_kind}
        });
      }
    }
    if (pts.size() > static_cast<size_t>(bounded_max_points)) downsampled = true;
    const auto indices = downsample_lttb(pts, static_cast<size_t>(bounded_max_points));
    for (size_t idx : indices) {
      const RawSample *s = dir_samples[idx];
      stevens_json.push_back({
          {"frameNumber", s->frame_number},
          {"relTimeSec", s->rel_time},
          {"seq", s->seq},
          {"len", s->len}
      });
    }
  }

  // 2. Throughput (滑动时间窗口)
  json throughput_json = json::array();
  if (!dir_samples.empty()) {
    const double t0 = dir_samples.front()->rel_time;
    const double duration = std::max(0.0, dir_samples.back()->rel_time - t0);
    const double win_sec = std::clamp(duration / 40.0, 0.05, 1.0);

    struct TpEntry {
      int frame_number;
      double rel_time;
      double bps;
      double avg_bps;
    };
    std::vector<TpEntry> tp_raw;
    tp_raw.reserve(dir_samples.size());
    std::vector<LttbPoint> tp_pts;
    tp_pts.reserve(dir_samples.size());

    size_t left = 0;
    int64_t win_bytes = 0;
    int64_t total_bytes = 0;

    for (size_t i = 0; i < dir_samples.size(); ++i) {
      const RawSample *s = dir_samples[i];
      win_bytes += s->len;
      total_bytes += s->len;
      while (left < i && (s->rel_time - dir_samples[left]->rel_time) > win_sec) {
        win_bytes -= dir_samples[left]->len;
        ++left;
      }
      const double span = std::max(win_sec, s->rel_time - dir_samples[left]->rel_time);
      const double bps = static_cast<double>(win_bytes) * 8.0 / span;
      const double elapsed = std::max(0.001, s->rel_time - t0);
      const double avg_bps = i == 0 ? bps : (static_cast<double>(total_bytes) * 8.0 / elapsed);
      tp_raw.push_back({s->frame_number, s->rel_time, bps, avg_bps});
      tp_pts.push_back({i, s->rel_time, bps});
    }

    if (tp_pts.size() > static_cast<size_t>(bounded_max_points)) downsampled = true;
    const auto indices = downsample_lttb(tp_pts, static_cast<size_t>(bounded_max_points));
    for (size_t idx : indices) {
      const auto &e = tp_raw[idx];
      throughput_json.push_back({
          {"frameNumber", e.frame_number},
          {"relTimeSec", e.rel_time},
          {"bps", e.bps},
          {"avgBps", e.avg_bps}
      });
    }
  }

  // 3. RTT (全量计算分位数 + 降采样序列)
  json rtt_json = json::array();
  json rtt_summary = {
      {"count", 0}, {"minMs", 0.0}, {"maxMs", 0.0},
      {"avgMs", 0.0}, {"p50Ms", 0.0}, {"p95Ms", 0.0}
  };
  if (!rtt_source.empty()) {
    std::vector<double> all_rtt;
    all_rtt.reserve(rtt_source.size());
    std::vector<LttbPoint> rtt_pts;
    rtt_pts.reserve(rtt_source.size());
    double sum_ms = 0.0;
    for (size_t i = 0; i < rtt_source.size(); ++i) {
      const double ms = rtt_source[i]->rtt_ms;
      all_rtt.push_back(ms);
      sum_ms += ms;
      rtt_pts.push_back({i, rtt_source[i]->rel_time, ms});
    }
    std::sort(all_rtt.begin(), all_rtt.end());
    rtt_summary = {
        {"count", static_cast<int>(all_rtt.size())},
        {"minMs", all_rtt.front()},
        {"maxMs", all_rtt.back()},
        {"avgMs", sum_ms / static_cast<double>(all_rtt.size())},
        {"p50Ms", percentile_sorted(all_rtt, 0.50)},
        {"p95Ms", percentile_sorted(all_rtt, 0.95)}
    };
    if (rtt_pts.size() > static_cast<size_t>(bounded_max_points)) downsampled = true;
    const auto indices = downsample_lttb(rtt_pts, static_cast<size_t>(bounded_max_points));
    for (size_t idx : indices) {
      const RawSample *s = rtt_source[idx];
      rtt_json.push_back({
          {"frameNumber", s->frame_number},
          {"relTimeSec", s->rel_time},
          {"rttMs", s->rtt_ms}
      });
    }
  }

  // 4. Window
  json window_json = json::array();
  if (!dir_samples.empty()) {
    std::vector<LttbPoint> win_pts;
    win_pts.reserve(dir_samples.size());
    for (size_t i = 0; i < dir_samples.size(); ++i) {
      win_pts.push_back({i, dir_samples[i]->rel_time, static_cast<double>(dir_samples[i]->window_bytes)});
    }
    if (win_pts.size() > static_cast<size_t>(bounded_max_points)) downsampled = true;
    const auto indices = downsample_lttb(win_pts, static_cast<size_t>(bounded_max_points));
    for (size_t idx : indices) {
      const RawSample *s = dir_samples[idx];
      window_json.push_back({
          {"frameNumber", s->frame_number},
          {"relTimeSec", s->rel_time},
          {"windowBytes", s->window_bytes},
          {"bytesInFlight", s->bytes_in_flight},
          {"scaleFactor", s->scale_factor}
      });
    }
  }

  return {
      {"streamIndex", locked_stream},
      {"direction", target_direction},
      {"clientEndpoint", client_ep.label()},
      {"serverEndpoint", server_ep.label()},
      {"totalFrames", total_frames},
      {"directionFrames", static_cast<int>(dir_samples.size())},
      {"relativeSeqEnabled", relative_seq_enabled},
      {"hasCapturedLoss", has_captured_loss},
      {"missingHandshake", !saw_pure_syn},
      {"downsampled", downsampled},
      {"stevens", std::move(stevens_json)},
      {"anomalies", std::move(anomalies_json)},
      {"throughput", std::move(throughput_json)},
      {"rtt", std::move(rtt_json)},
      {"rttSummary", std::move(rtt_summary)},
      {"window", std::move(window_json)}
  };
}
