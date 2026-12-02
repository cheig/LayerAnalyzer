#include "full_session_v5.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>

static _Atomic(dci_callback) callback;
static unsigned fail_id;
static int event_fd;
static unsigned burst_size;

static void burst_record(dci_callback log, unsigned code, unsigned size) {
    static uint8_t record[CELLULAR_SUBSCRIPTION_MAX_RECORD_BYTES];
    record[0] = size & 255; record[1] = size >> 8;
    record[2] = code & 255; record[3] = code >> 8;
    log(record, (int)size);
}

int backend_open(dci_callback log) { atomic_store(&callback, log); return 0; }
int backend_full_config_source(uint16_t id, int enable) {
    fprintf(stderr, "%s %u\n", enable ? "subscribe" : "unsubscribe", id);
    if (enable && id == fail_id) return 1002;
    if (enable && id == 41 && burst_size) {
        /* Earlier subscriptions are active; the writer has not started draining. */
        dci_callback log = atomic_load(&callback);
        unsigned high = burst_size == 40 ? 97 : 48;
        unsigned priority = burst_size == 40 ? 33 : 17;
        for (unsigned i = 0; i < high; ++i) burst_record(log, 0x4135, burst_size);
        for (unsigned i = 0; i < priority; ++i) burst_record(log, i % 2 ? 0x7130 : 0xb0c0, burst_size);
    }
    return DCI_OK;
}
struct full_cleanup backend_full_close(void) {
    fprintf(stderr, "close\n");
    return (struct full_cleanup){FULL_OK, FULL_OK, 1};
}

static int read_exact(int fd, uint8_t *bytes, size_t size) {
    while (size) {
        ssize_t n = read(fd, bytes, size);
        if (n <= 0) return 0;
        bytes += n; size -= (size_t)n;
    }
    return 1;
}

static void *inject_events(void *unused) {
    (void)unused;
    for (;;) {
        uint8_t command;
        if (!read_exact(event_fd, &command, 1) || command == 'Q') return NULL;
        if (command != 'R') return NULL;
        uint8_t length_bytes[4];
        if (!read_exact(event_fd, length_bytes, sizeof(length_bytes))) return NULL;
        unsigned size = (unsigned)length_bytes[0] | (unsigned)length_bytes[1] << 8 |
            (unsigned)length_bytes[2] << 16 | (unsigned)length_bytes[3] << 24;
        if (size < 4 || size > CELLULAR_SUBSCRIPTION_MAX_RECORD_BYTES) return NULL;
        uint8_t *record = malloc(size);
        if (!record) return NULL;
        if (!read_exact(event_fd, record, size)) { free(record); return NULL; }
        dci_callback log = atomic_load(&callback);
        if (log) log(record, (int)size);
        free(record);
    }
}

int main(int argc, char **argv) {
    if (argc != 4) return 10;
    fail_id = (unsigned)strtoul(argv[1], NULL, 10);
    event_fd = atoi(argv[2]);
    burst_size = (unsigned)strtoul(argv[3], NULL, 10);
    if (burst_size != 0 && burst_size != 40 && burst_size != CELLULAR_SUBSCRIPTION_MAX_RECORD_BYTES) return 10;
    pthread_t thread;
    if (pthread_create(&thread, NULL, inject_events, NULL)) return 11;
    int result = cellular_full_session_v5(STDIN_FILENO, STDOUT_FILENO, 0x12345678, 1);
    pthread_cancel(thread);
    pthread_join(thread, NULL);
    return result;
}
