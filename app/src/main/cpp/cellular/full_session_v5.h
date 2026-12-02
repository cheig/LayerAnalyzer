#pragma once

#include "full_session.h"
#include <stdint.h>

int backend_full_config_source(uint16_t numeric_source_id, int enable);
struct full_cleanup backend_full_close(void);
int cellular_full_session_v5(int control, int output, uint32_t session_id, uint16_t backend);
