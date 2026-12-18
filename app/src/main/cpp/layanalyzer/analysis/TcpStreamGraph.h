#pragma once
#include "layanalyzer/session/WiresharkSession.h"
#include <functional>

json build_tcp_stream_graph(WiresharkSession *session, int stream_index,
                            int direction, int max_points,
                            const std::string &selection,
                            const std::function<bool()> &cancelled);
