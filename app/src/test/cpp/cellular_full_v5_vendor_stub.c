#include "full_session_v5.h"
#include <assert.h>
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Replace only the OEM library; the v5 helper and its vendor adapter are real. */
static char handle;
static unsigned char init(void *unused) { assert(!unused); return 1; }
static unsigned char deinit(void) { return 1; }
static int reg(int *client, uint16_t *mask, int processor, void *sig) {
    assert(*mask == 2 && processor == 0 && *(int *)sig == SIGUSR1);
    *client = 42;
    return DCI_OK;
}
static int support(int processor, uint16_t *mask) {
    assert(processor == 0);
    *mask = 2;
    return DCI_OK;
}
static int stream(int client, dci_callback log, dci_callback event) {
    assert(client == 42 && log && event);
    return DCI_OK;
}
static int config(int client, int enable, uint16_t *codes, int count) {
    assert(client == 42 && count == 1);
    fprintf(stderr, "%s %04x\n", enable ? "subscribe" : "unsubscribe", codes[0]);
    return codes[0] == 0xb062 ? -77 : DCI_OK;
}
static int release(int *client) { assert(*client == 42); return DCI_OK; }

void *__wrap_dlopen(const char *name, int flags) {
    assert(!strcmp(name, "/vendor/lib64/libdiag.so") && flags == (RTLD_NOW | RTLD_LOCAL));
    return &handle;
}

void *__wrap_dlsym(void *lib, const char *name) {
    assert(lib == &handle);
#define SYMBOL(symbol, fn) if (!strcmp(name, symbol)) return (void *)fn
    SYMBOL("Diag_LSM_Init", init);
    SYMBOL("Diag_LSM_DeInit", deinit);
    SYMBOL("diag_register_dci_client", reg);
    SYMBOL("diag_get_dci_support_list_proc", support);
    SYMBOL("diag_register_dci_stream_proc", stream);
    SYMBOL("diag_log_stream_config", config);
    SYMBOL("diag_release_dci_client", release);
#undef SYMBOL
    return NULL;
}

int main(void) {
    return cellular_full_session_v5(STDIN_FILENO, STDOUT_FILENO, 0x12345678, 1);
}
