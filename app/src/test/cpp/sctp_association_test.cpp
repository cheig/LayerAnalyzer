// Licensed under GNU GPL version 3; see LICENSE.
#include "layanalyzer/analysis/SctpAssociation.h"
#include <cassert>

using layanalyzer::sctp::Association;
using layanalyzer::sctp::Budget;

int main() {
  Budget budget;
  Association assoc;
  assert(assoc.direction(36412, 36412, 0, "A1", "B1", budget) == 0);
  assoc.endpoints[0].tag = 123;
  assert(assoc.direction(36412, 36412, 123, "B2", "A2", budget) == 1);
  assoc.endpoints[1].tag = 456;
  assert(assoc.direction(36412, 36412, 456, "A3", "B3", budget) == 0);
  assert(assoc.endpoints[0].addresses.size() == 3);
  assert(assoc.endpoints[1].addresses.count("B2"));
  assoc.data(0, 0xfffffffe, 3, budget);
  assoc.data(0, 0, 3, budget);
  assert(assoc.gap_events == 1 && assoc.endpoints[0].missing() == 1);
  assoc.data(0, 0xffffffff, 4, budget);
  assoc.data(1, 0, 5, budget);
  assoc.data(1, 0xffffffff, 5, budget);
  assert(assoc.endpoints[0].missing() == 0 && assoc.endpoints[1].missing() == 0);
  assert(assoc.retransmissions == 0);
  const int side = assoc.direction(36412, 36412, 456, "A2", "B1", budget);
  assoc.data(side, 0, 6, budget);
  assert(assoc.retransmissions == 1 && assoc.first_retransmission == 6);
  assoc.heartbeat(0, false, "1", 10, 7, budget);
  assoc.heartbeat(0, false, "2", 11, 8, budget);
  assoc.heartbeat(0, true, "1", 12, 9, budget);   // Wrong direction.
  assoc.heartbeat(1, true, "2", 13, 10, budget);
  assoc.heartbeat(0, false, "3", 15, 11, budget);
  assoc.heartbeat(1, true, "3", 46, 12, budget);  // Late acknowledgement.
  assoc.heartbeat(0, false, "4", 47, 13, budget);
  assoc.finish(48, budget);
  assert(assoc.timeouts == 2 && assoc.pending.empty() && budget.heartbeats == 4096);
  assert(assoc.anomalies == std::vector<int>({3, 6, 7, 11}));
  assert(!budget.truncated);
  budget.tsns = 0;
  assoc.data(0, 5, 14, budget);
  assert(budget.truncated && assoc.endpoints[0].missing() == 0);
  for (int i = 0; i < 100; ++i) {
    assoc.endpoints[0].address(std::to_string(i), budget);
    assoc.heartbeat(0, false, "token", 50, 15 + i, budget);
    assoc.anomaly(15 + i, budget);
  }
  assert(assoc.endpoints[0].addresses.size() == 32);
  assert(assoc.pending.size() == 64 && assoc.anomalies.size() == 64);
}
