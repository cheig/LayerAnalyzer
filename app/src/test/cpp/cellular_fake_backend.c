#include "../../main/cpp/cellular/session.h"
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// Test-only binary. No environment/scenario hooks are linked into the APK helper.
static dci_callback callback;
static int inject_fd, mode;
static atomic_int done;
static pthread_t worker;
static int worker_started;

static void record(int command) {
    if (command == 'S') {
        // Length-prefixed synthetic DCI envelope, test binary only.
        uint8_t p[2048];
        if (read(inject_fd, p, 2) != 2) abort();
        int size = p[0] + (p[1] << 8);
        if (size > (int)sizeof(p) || read(inject_fd, p, size) != size) abort();
        callback(p, size);
        return;
    }
    if (command == 'L') {
        // Large enough to stall the 4096-byte test pipe, small enough to encapsulate.
        uint8_t large[32768] = {0, 0x80, 0xc0, 0xb0};
        large[12] = 30; large[26] = 3;
        large[31] = (sizeof(large) - 36) & 255; large[32] = (sizeof(large) - 36) >> 8;
        callback(large, sizeof(large));
        return;
    }
    uint8_t p[40] = {40, 0, 0xc0, 0xb0};
    p[12] = 30; p[26] = 3; p[31] = 4;
    p[36] = 1; p[37] = 2; p[38] = 3; p[39] = 4;
    if (command == 'I') { p[2] = 0x6e; p[3] = 0x15; }
    if (command == 'B') p[12] = 29;
    if (command == 'X') p[2] = 0xff;
    callback(p, sizeof(p));
    memset(p, 0xee, sizeof(p)); // Callback must own the queued bytes.
}

static void *inject(void *unused) {
    (void)unused;
    while (!atomic_load(&done)) {
        struct pollfd fd = { .fd = inject_fd, .events = POLLIN };
        if (poll(&fd, 1, 20) <= 0) continue;
        unsigned char command;
        if (read(inject_fd, &command, 1) != 1) break;
        int n = command == 'Q' ? 10000 : 1;
        for (int i = 0; i < n; ++i) record(command == 'Q' ? 'R' : command);
        fprintf(stderr, "injected %c\n", command);
        fflush(stderr);
    }
    return NULL;
}

int backend_open(dci_callback cb) {
    fprintf(stderr, "open\n");
    callback = cb;
    if (mode == 1) return -1;
    worker_started = pthread_create(&worker, NULL, inject, NULL) == 0;
    return worker_started ? 0 : -1;
}

int backend_config(int bit, int enable) {
    fprintf(stderr, "%s %d\n", enable ? "subscribe" : "unsubscribe", bit);
    if (enable && (mode == 2 || (mode == 3 && bit == IMS) || (mode == 6 && bit == LTE))) return 1002;
    if (!enable && mode == 4) return 1002;
    return DCI_OK;
}

int backend_close(void) {
    atomic_store(&done, 1);
    if (worker_started) pthread_join(worker, NULL);
    fprintf(stderr, "close\n");
    return mode == 5 ? -1 : 0;
}

int main(int argc, char **argv) {
    if (argc != 3) return 11;
    mode = atoi(argv[1]); inject_fd = atoi(argv[2]);
    setvbuf(stderr, NULL, _IONBF, 0);
    return cellular_session(0, 1, 0x12345678);
}
