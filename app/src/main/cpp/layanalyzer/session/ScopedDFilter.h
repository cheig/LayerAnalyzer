#pragma once
#include "layanalyzer/session/WiresharkSession.h"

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
