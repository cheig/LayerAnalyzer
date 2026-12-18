#pragma once
#include "layanalyzer/session/WiresharkSession.h"
#include <functional>

json build_flow_graph(WiresharkSession *session, const std::string &mode,
                      int max_nodes, int max_events, const std::string &selection,
                      const std::function<bool()> &cancelled);
