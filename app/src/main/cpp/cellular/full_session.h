#pragma once
#include "session.h"
#include "subscription_catalog.generated.h"

#if CELLULAR_DISABLE_IMS
#define FULL_AVAILABLE_MASK 0x001bu
#else
#define FULL_AVAILABLE_MASK 0x001fu
#endif
#define FULL_MAX_RECORD CELLULAR_SUBSCRIPTION_MAX_RECORD_BYTES
#define FULL_MAX_FRAME CELLULAR_SUBSCRIPTION_MAX_IPC_FRAME_BYTES
#define FULL_QUEUE_RECORDS CELLULAR_SUBSCRIPTION_QUEUE_MAX_RECORDS
#define FULL_QUEUE_BYTES CELLULAR_SUBSCRIPTION_QUEUE_MAX_BYTES
#define FULL_CAPTURE_SECONDS CELLULAR_SUBSCRIPTION_CAPTURE_MAX_SECONDS

enum { FULL_CODE_COUNT = 11 };
struct full_code { uint32_t bit; uint16_t code; };
extern const struct full_code full_codes[FULL_CODE_COUNT];
enum full_cleanup_status { FULL_NOT_NEEDED, FULL_OK, FULL_FAILED, FULL_UNKNOWN };
struct full_cleanup { uint8_t release, deinit; int quiescent; };

int backend_full_config(unsigned slot, int enable);
struct full_cleanup backend_full_close(void);
int cellular_full_session(int control, int output, uint32_t session_id, uint16_t backend);
