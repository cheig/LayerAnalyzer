#pragma once
#include "layanalyzer/session/WiresharkSession.h"
#include <functional>

json build_service_response_time(WiresharkSession *session,
                                 const std::function<bool()> &cancelled);
