#include "full_session.h"
#include "subscription_selection.h"
#include <dlfcn.h>
#include <signal.h>
#include <stddef.h>

static int client = -1, initialized, registered;
static unsigned char (*deinit)(void);
static int (*release)(int *), (*config)(int, int, uint16_t *, int);
static void ignore_event(uint8_t *p, int n) { (void)p; (void)n; }

#define RESOLVE(fn, name) do { *(void **)(&fn) = dlsym(lib, name); if (!fn) return -1; } while (0)

int backend_open(dci_callback log) {
    if (!CELLULAR_VENDOR_ACCEPTANCE) return -1;
    void *lib = dlopen("/vendor/lib64/libdiag.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) return -1;
    unsigned char (*init)(void *);
    int (*reg)(int *, uint16_t *, int, void *), (*support)(int, uint16_t *);
    int (*stream)(int, dci_callback, dci_callback);
    RESOLVE(init, "Diag_LSM_Init"); RESOLVE(deinit, "Diag_LSM_DeInit");
    RESOLVE(reg, "diag_register_dci_client"); RESOLVE(support, "diag_get_dci_support_list_proc");
    RESOLVE(stream, "diag_register_dci_stream_proc"); RESOLVE(config, "diag_log_stream_config");
    RESOLVE(release, "diag_release_dci_client");
    const struct cellular_subscription_backend *backend =
        &cellular_subscription_backends[CELLULAR_BACKEND_INDEX_VENDOR_DCI_LOG];
    uint16_t modem = backend->processor_mask, mask = 0;
    int sig = SIGUSR1;
    if (!(initialized = init(NULL))) return -1;
    if (reg(&client, &modem, backend->processor_index, &sig) != DCI_OK) return -1;
    registered = 1;
    if (support(backend->processor_index, &mask) != DCI_OK || !(mask & backend->processor_mask)) return -1;
    return stream(client, log, ignore_event) == DCI_OK ? 0 : -1;
}

int backend_config(int bit, int enable) {
    uint16_t code = bit == LTE ? 0xb0c0 : 0x156e;
    return config(client, enable, &code, 1);
}

#if CELLULAR_EPS_ACCEPTANCE
// Fixed validation matrix; there is no caller-provided DIAG code.
int eps_config(unsigned slot, int enable) {
    extern const uint16_t eps_codes[4];
    if (slot >= 4) return -1;
    uint16_t code = eps_codes[slot];
    return config(client, enable, &code, 1);
}
#endif

int backend_full_config(unsigned slot, int enable) {
    if (slot >= FULL_CODE_COUNT || !(full_codes[slot].bit & FULL_AVAILABLE_MASK) || !registered) return -1;
    uint16_t code = full_codes[slot].code;
    return config(client, enable, &code, 1);
}

int backend_full_config_source(uint16_t numeric_source_id, int enable) {
    const struct cellular_subscription_source *source = cellular_subscription_find(numeric_source_id);
    if (!registered || !source || !source->requestable || source->backend_index != CELLULAR_BACKEND_INDEX_VENDOR_DCI_LOG)
        return -1;
    uint16_t code = source->code;
    return config(client, enable, &code, 1);
}

struct full_cleanup backend_full_close(void) {
    struct full_cleanup result = {FULL_NOT_NEEDED, FULL_NOT_NEEDED, 1};
    if (registered) result.release = release(&client) == DCI_OK ? FULL_OK : FULL_FAILED;
    if (initialized) result.deinit = deinit() ? FULL_OK : FULL_FAILED;
    result.quiescent = result.release != FULL_FAILED && result.deinit != FULL_FAILED;
    return result;
}

int backend_close(void) {
    return backend_full_close().quiescent ? 0 : -1;
}
