#include <assert.h>
#include <stdio.h>
#include <time.h>
static int clock_fails;
static int test_clock(clockid_t clock, struct timespec *t) {
    return clock_fails ? -1 : clock_gettime(clock, t);
}
#define clock_gettime test_clock
#include "../../main/cpp/cellular/full_session.c"
#undef clock_gettime

int backend_open(dci_callback cb) { (void)cb; return 0; }
int backend_full_config(unsigned slot, int enable) { (void)slot; (void)enable; return DCI_OK; }
struct full_cleanup backend_full_close(void) { return (struct full_cleanup){FULL_OK, FULL_OK, 1}; }

static void reset(void) {
    head = queued = used_bytes = tail = 0;
    assigned = emitted_id = peak_records = peak_bytes = 0;
    atomic_store(&fatal, 0); atomic_store(&active, 1);
    atomic_store(&callbacks, 0); atomic_store(&unassignable, 0); atomic_store(&excluded, 0);
    for (unsigned i = 0; i < FULL_CODE_COUNT; ++i)
        for (unsigned j = 0; j < NUM_COUNTS; ++j) atomic_store(&counts[i][j], 0);
    backend_id = 2;
}
static void *concurrent_receive(void *unused) {
    (void)unused;
    uint8_t raw[40] = {40, 0, 0xc0, 0xb0};
    for (int i = 0; i < 2000; ++i) log_record(raw, sizeof(raw));
    return NULL;
}
int main(void) {
    uint8_t raw[65536] = {0}; put(raw, 65535, 2); put(raw + 2, 0xb0c0, 2);
    reset();
    log_record(NULL, 40); log_record(raw, -1); log_record(raw, 3);
    log_record(raw, 65536);
    atomic_store(&active, 0); log_record(raw, 65536); atomic_store(&active, 1);
    pthread_mutex_lock(&queue_lock); log_record(raw, 40); pthread_mutex_unlock(&queue_lock);
    assert(atomic_load(&callbacks) == 6 && atomic_load(&unassignable) == 3 && atomic_load(&excluded) == 1);
    assert(assigned == 0 && atomic_load(&counts[0][OVERSIZE]) == 1 && atomic_load(&counts[0][CONTENTION]) == 1);
    for (unsigned i = 0; i < 129; ++i) log_record(raw, 40);
    assert(queued == 128 && assigned == 129 && used_bytes == 128 * 72);
    assert(atomic_load(&counts[0][RECORD_LIMIT]) == 1);
    assert(atomic_load(&counts[0][BYTE_LIMIT]) == 0);
    cancel_queue(); assert(atomic_load(&counts[0][CANCELLED]) == 128);
    reset();
    for (unsigned i = 0; i < 65; ++i) log_record(raw, 65535);
    assert(queued == 63 && assigned == 65 && peak_bytes == 63 * 65567);
    assert(atomic_load(&counts[0][BYTE_LIMIT]) == 2 && atomic_load(&counts[0][RECORD_LIMIT]) == 0);
    cancel_queue();
    reset();
    for (unsigned i = 0; i < 128; ++i) log_record(raw, 32736);
    assert(queued == 128 && used_bytes == FULL_QUEUE_BYTES);
    log_record(raw, 40);
    assert(atomic_load(&counts[0][RECORD_LIMIT]) == 1 && atomic_load(&counts[0][BYTE_LIMIT]) == 0);
    reset();
    tail = FULL_QUEUE_BYTES - 20;
    raw[39] = 0xab; log_record(raw, 40); raw[39] = 0;
    assert(pool[51] == 0xab && slots[0].offset == FULL_QUEUE_BYTES - 20);
    assert(get(pool + FULL_QUEUE_BYTES - 20, 8) == 1);
    assert(get(pool + FULL_QUEUE_BYTES - 4, 2) == 0xb0c0);
    assert(get(pool + FULL_QUEUE_BYTES - 2, 2) == 1);
    reset();
    put(raw, 4, 2); log_record(raw, 4);
    assert(queued == 1 && slots[0].size == 36 && get(pool + 18, 2) == 1);
    reset();
    assigned = INT64_MAX; log_record(raw, 4);
    assert(atomic_load(&fatal) == COUNTER_OVERFLOW && assigned == INT64_MAX);
    reset();
    atomic_store(&callbacks, INT64_MAX); log_record(NULL, 0);
    assert(atomic_load(&fatal) == COUNTER_OVERFLOW && atomic_load(&callbacks) == INT64_MAX);
    reset();
    pthread_t producers[4];
    for (unsigned i = 0; i < 4; ++i) assert(!pthread_create(&producers[i], NULL, concurrent_receive, NULL));
    for (unsigned i = 0; i < 4; ++i) assert(!pthread_join(producers[i], NULL));
    assert(atomic_load(&callbacks) == 8000 && atomic_load(&counts[0][TARGET]) == 8000);
    assert(assigned == atomic_load(&counts[0][RECORD_LIMIT]) + queued);
    assert(8000 == assigned + atomic_load(&counts[0][CONTENTION]));
    uint64_t previous_time = 0;
    for (unsigned i = 0; i < queued; ++i) {
        assert(get(pool + slots[i].offset, 8) == i + 1);
        uint64_t time = get(pool + slots[i].offset + 8, 8);
        assert(time >= previous_time); previous_time = time;
    }
    struct writer broken = {.fd = -1, .session = 1};
    assert(drain_one(&broken) && broken.broken);
    cancel_queue();
    assert(atomic_load(&counts[0][WRITE_FAILED]) == 1 && atomic_load(&counts[0][CANCELLED]) == 127);
    assert(atomic_load(&counts[0][EMITTED]) == 0 && emitted_id == 0);
    reset();
    clock_fails = 1; log_record(raw, 4);
    assert(atomic_load(&fatal) == CLOCK_ERROR);
    puts("full receive limits, ownership, contention, overflow, clock: PASS");
    return 0;
}
