#pragma once
#include <stdint.h>

enum { LTE = 1, IMS = 2, DCI_OK = 1001 };
typedef void (*dci_callback)(uint8_t *, int);

// One client per helper process. close also unwinds a partially successful open.
int backend_open(dci_callback log);
int backend_config(int profile_bit, int enable);
int backend_close(void);
// A process runs exactly one session; no vendor state is reused after cleanup.
int cellular_session(int control, int output, uint32_t session_id);
