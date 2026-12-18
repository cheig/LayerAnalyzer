// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#pragma once

#include "layanalyzer/session/WiresharkSession.h"
#include <functional>
#include <string>

namespace layanalyzer::analysis {

json build_recipe_metrics(WiresharkSession *session,
                          const std::string &recipe_id,
                          const std::function<bool()> &cancelled);

}  // namespace layanalyzer::analysis
