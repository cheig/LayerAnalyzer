#include "../../main/cpp/cellular/full_session.h"
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static dci_callback callback;
static int inject_fd, mode, worker_started;
static pthread_t worker;
static atomic_int done;
static void exact(void *p, size_t n) {
    while (n) {
        ssize_t size = read(inject_fd, p, n);
        if (size <= 0) abort();
        p = (uint8_t *)p + size; n -= (size_t)size;
    }
}
static void simple(void) {
    uint8_t bytes[40] = {40, 0, 0xc0, 0xb0};
    bytes[12] = 30; bytes[26] = 99;
    callback(bytes, sizeof(bytes));
    memset(bytes, 0xee, sizeof(bytes));
}
static void *inject(void *unused) {
    (void)unused;
    while (!atomic_load(&done)) {
        struct pollfd fd = { .fd = inject_fd, .events = POLLIN };
        if (poll(&fd, 1, 20) <= 0) continue;
        uint8_t command;
        if (read(inject_fd, &command, 1) != 1) break;
        if (command == 'R') {
            uint8_t prefix[4]; exact(prefix, 4);
            unsigned size = prefix[0] | (unsigned)prefix[1] << 8 | (unsigned)prefix[2] << 16 | (unsigned)prefix[3] << 24;
            if (size > 65536) abort();
            uint8_t bytes[65536]; exact(bytes, size);
            callback(bytes, (int)size);
            memset(bytes, 0xee, size);
        } else if (command == 'U') callback(NULL, 40);
        else if (command == 'N') callback(NULL, -1);
        else if (command == 'Q') for (int i = 0; i < 10000; ++i) simple();
        else simple();
        fprintf(stderr, "injected %c\n", command);
    }
    return NULL;
}
int backend_open(dci_callback cb) {
    callback = cb; fprintf(stderr, "open\n");
    if (mode == 1) return -1;
    if (mode == 6) { struct timespec t = {0, 200000000}; nanosleep(&t, NULL); }
    if (mode == 7) for (;;) pause();
    worker_started = pthread_create(&worker, NULL, inject, NULL) == 0;
    return worker_started ? 0 : -1;
}
int backend_full_config(unsigned index, int enable) {
    if (index >= FULL_CODE_COUNT || !(full_codes[index].bit & FULL_AVAILABLE_MASK)) abort();
    fprintf(stderr, "%s %u\n", enable ? "subscribe" : "unsubscribe", full_codes[index].code);
    if (mode == 3) simple();
    if (enable && mode == 2) return 1002;
    if (enable && mode == 9 && (index == 2 || index == 5)) return 1002;
    if (!enable && mode == 4) return 1002;
    return DCI_OK;
}
struct full_cleanup backend_full_close(void) {
    if (mode == 8) for (;;) pause();
    atomic_store(&done, 1);
    if (worker_started) pthread_join(worker, NULL);
    fprintf(stderr, "close\n");
    return (struct full_cleanup){mode == 1 ? FULL_NOT_NEEDED : mode == 5 ? FULL_FAILED : FULL_OK,
        FULL_OK, mode != 5};
}
int main(int argc, char **argv) {
    if (argc != 3) return 11;
    mode = atoi(argv[1]); inject_fd = atoi(argv[2]);
    setvbuf(stderr, NULL, _IONBF, 0);
    return cellular_full_session(0, 1, 0x12345678, 2);
}
