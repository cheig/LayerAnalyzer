// Licensed under GNU GPL version 3; see LICENSE.
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace layanalyzer::sctp {

struct Budget {
  size_t tsns = 65536;
  size_t heartbeats = 4096;
  size_t streams = 32768;
  bool truncated = false;
};

struct Endpoint {
  int port = -1;
  int inbound = -1;
  int outbound = -1;
  uint32_t tag = 0;  // Incoming Verification Tag, as advertised by this endpoint.
  std::set<std::string> addresses;
  std::set<uint16_t> streams;
  std::set<int64_t> tsns;

  void address(const std::string &value, Budget &budget) {
    if (value.empty() || addresses.count(value)) return;
    if (addresses.size() < 32) addresses.insert(value);
    else budget.truncated = true;
  }

  // Extend relative to the highest observation, including late packets from the prior epoch.
  int64_t extend(uint32_t raw) const {
    if (tsns.empty()) return raw;
    const int64_t high = *tsns.rbegin();
    const uint32_t diff = raw - static_cast<uint32_t>(high);
    return high + diff - (diff >= 0x80000000u ? (int64_t{1} << 32) : 0);
  }

  int64_t missing() const {
    return tsns.empty() ? 0 : *tsns.rbegin() - *tsns.begin() + 1 - static_cast<int64_t>(tsns.size());
  }
};

struct Association {
  int first_frame = 0, first_abort = 0, first_retransmission = 0;
  int64_t retransmissions = 0, gap_events = 0, timeouts = 0;
  std::array<Endpoint, 2> endpoints;
  std::map<std::string, int64_t> chunks;
  std::vector<int> anomalies;
  std::set<uint32_t> tags;
  static constexpr double kHeartbeatSeconds = 30.0;
  struct Pending { int frame; double time; };
  std::multimap<std::pair<int, std::string>, Pending> pending;

  // Address changes are expected on a multi-homed association. Prefer the port pair
  // and peer's tag. A mirrored ABORT tag must never swap known endpoint addresses.
  int direction(int src_port, int dst_port, uint32_t tag, const std::string &src,
                const std::string &dst, Budget &budget) {
    auto &a = endpoints[0];
    auto &b = endpoints[1];
    if (tag != 0) {
      if (tags.size() < 8 || tags.count(tag)) tags.insert(tag);
      else budget.truncated = true;
    }
    int side = 0;
    if (a.port < 0) {
      a.port = src_port;
      b.port = dst_port;
    } else if (a.port != b.port) {
      side = src_port == b.port ? 1 : 0;
    } else if (b.addresses.count(src) || a.addresses.count(dst)) {
      side = 1;
    } else if (a.addresses.count(src) || b.addresses.count(dst)) {
      side = 0;
    } else if (tag && a.tag != b.tag && (tag == a.tag || tag == b.tag)) {
      side = tag == a.tag ? 1 : 0;
    } else if (tag && ((a.tag == 0) != (b.tag == 0))) {
      side = a.tag == 0 ? 1 : 0;
    } else {
      budget.truncated = true;
      return -1;
    }
    auto &sender = endpoints[side];
    auto &receiver = endpoints[1 - side];
    sender.address(src, budget);
    receiver.address(dst, budget);
    if (!receiver.tag) receiver.tag = tag;
    return side;
  }

  void anomaly(int frame, Budget &budget) {
    if (!anomalies.empty() && anomalies.back() == frame) return;
    if (anomalies.size() < 64) anomalies.push_back(frame);
    else budget.truncated = true;
  }

  void retransmit(int frame, Budget &budget) {
    if (!first_retransmission) first_retransmission = frame;
    ++retransmissions;
    anomaly(frame, budget);
  }

  void data(int side, uint32_t raw, int frame, Budget &budget) {
    auto &sender = endpoints[side];
    const int64_t tsn = sender.extend(raw);
    if (sender.tsns.count(tsn)) return retransmit(frame, budget);
    if (!budget.tsns) { budget.truncated = true; return; }
    if (!sender.tsns.empty() && tsn > *sender.tsns.rbegin() + 1) {
      ++gap_events;
      anomaly(frame, budget);
    }
    --budget.tsns;
    sender.tsns.insert(tsn);
  }

  void heartbeat(int side, bool ack, const std::string &token, double time, int frame, Budget &budget) {
    if (ack) {
      const auto it = pending.find({1 - side, token});
      if (it == pending.end() || time < it->second.time) return;
      if (time - it->second.time >= kHeartbeatSeconds) timeout(it->second, budget);
      pending.erase(it);
      ++budget.heartbeats;
    } else {
      // Retire expired requests before admitting a new one on long-running traces.
      for (auto it = pending.begin(); it != pending.end();) {
        if (time - it->second.time >= kHeartbeatSeconds) {
          timeout(it->second, budget);
          it = pending.erase(it);
          ++budget.heartbeats;
        } else ++it;
      }
      if (pending.size() >= 64 || !budget.heartbeats) { budget.truncated = true; return; }
      pending.emplace(std::make_pair(side, token), Pending{frame, time});
      --budget.heartbeats;
    }
  }

  void timeout(const Pending &request, Budget &budget) {
    ++timeouts;
    anomaly(request.frame, budget);
  }

  void finish(double end, Budget &budget) {
    for (const auto &item : pending) {
      if (end - item.second.time >= kHeartbeatSeconds) timeout(item.second, budget);
    }
    budget.heartbeats += pending.size();
    pending.clear();
    std::sort(anomalies.begin(), anomalies.end());
    anomalies.erase(std::unique(anomalies.begin(), anomalies.end()), anomalies.end());
  }
};

}  // namespace layanalyzer::sctp
