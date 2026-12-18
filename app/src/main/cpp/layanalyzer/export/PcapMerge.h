// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#pragma once

#include "layanalyzer/internal/Common.h"
#include <functional>
#include <string>
#include <vector>

namespace layanalyzer::exporter {

json inspect_captures_for_merge(const std::vector<std::string> &input_paths);

json merge_captures(const std::vector<std::string> &input_paths,
                    const std::string &output_path,
                    bool append_mode,
                    bool strip_secrets,
                    const std::function<bool(int, int)> &progress_cb);

}  // namespace layanalyzer::exporter
