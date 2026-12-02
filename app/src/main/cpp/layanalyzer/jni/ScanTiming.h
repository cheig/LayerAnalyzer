// Copyright (c) 2026 cheig; GPL-3.0.
#pragma once

// Local to the Statistics and Expert scans. In uninstrumented builds keep the
// original call expression, with no probe object or wrapper even at -O0.
#if LA_SCAN_TIMING
#include <chrono>

namespace layanalyzer::diagnostics {
template<class Clock = std::chrono::steady_clock>
struct ScanTiming {
  static auto now() { return Clock::now(); }
  typename Clock::duration wait{}, call{};
  unsigned locks = 0, attempted = 0, completed = 0;

  void acquired(typename Clock::time_point start, bool owns_lock) {
    if (!owns_lock) return;
    wait += now() - start;
    ++locks;
  }

  template<class Dissect>
  bool measure(Dissect dissect) {
    ++attempted;
    const auto start = now();
    const bool ok = dissect();
    call += now() - start;
    completed += ok;
    return ok;
  }
};
}  // namespace layanalyzer::diagnostics

#define SCAN_DIAG(...) __VA_ARGS__
#define SCAN_DISSECT(expr) scan.measure([&] { return (expr); })
#else
#define SCAN_DIAG(...)
#define SCAN_DISSECT(expr) (expr)
#endif
