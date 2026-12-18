// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

#pragma once
#include "layanalyzer/session/WiresharkSession.h"
#include <functional>

json build_cellular_rrc_metrics(WiresharkSession *session, int max_samples,
                                int max_events,
                                const std::function<bool()> &cancelled);
