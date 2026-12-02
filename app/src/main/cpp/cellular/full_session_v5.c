#include "full_session_v5.h"
#include "subscription_selection.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { READY = 0x10, CAPABILITY, LOG_RECORD, COUNTERS, ERROR_FRAME, END, START = 0x80, STOP };
enum { USER_STOP = 1, PARENT_EOF, SIGNALLED, BACKEND_ERROR, BAD_CONTROL, OUTPUT_ERROR,
       TIME_LIMIT, STORAGE_ERROR, QUOTA, APP_SHUTDOWN, INVALID_IPC, CLOCK_ERROR, COUNTER_OVERFLOW };
enum { TARGET, OVERSIZE, CONTENTION, RECORD_LIMIT, BYTE_LIMIT, ENQUEUED, EMITTED, WRITE_FAILED, CANCELLED, NUM_COUNTS };
enum { MAX_SOURCES = CELLULAR_SUBSCRIPTION_MAX_SOURCES, MAX_RECORD = CELLULAR_SUBSCRIPTION_MAX_RECORD_BYTES,
       MAX_FRAME = CELLULAR_SUBSCRIPTION_MAX_IPC_FRAME_BYTES, QUEUE_RECORDS = CELLULAR_SUBSCRIPTION_QUEUE_MAX_RECORDS,
       QUEUE_BYTES = CELLULAR_SUBSCRIPTION_QUEUE_MAX_BYTES, CAPTURE_SECONDS = CELLULAR_SUBSCRIPTION_CAPTURE_MAX_SECONDS };
enum { SUBSCRIPTION_SETUP_SECONDS = 120 };
enum { HIGH_RECORDS = QUEUE_RECORDS - 32, HIGH_BYTES = QUEUE_BYTES - 1024 * 1024 };

struct request_entry {
    const struct cellular_subscription_source *source;
    atomic_uint_fast64_t counts[NUM_COUNTS];
    atomic_int active;
};
static struct request_entry request[MAX_SOURCES];
static unsigned request_count;
static atomic_uint_fast64_t callbacks, unassignable, excluded;
static atomic_int fatal;
static volatile sig_atomic_t interrupted;
static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t pool[QUEUE_BYTES];
struct slot { uint32_t offset, size; unsigned request_index; uint64_t id; };
static struct slot slots[QUEUE_RECORDS];
static unsigned head, queued, used_bytes, tail;
static unsigned high_records, high_bytes;
static uint64_t assigned, emitted_id, peak_records, peak_bytes;
static uint16_t backend_id;

static void put(uint8_t *p, uint64_t v, unsigned n) { for (unsigned i = 0; i < n; ++i, v >>= 8) p[i] = (uint8_t)v; }
static uint64_t get(const uint8_t *p, unsigned n) { uint64_t v = 0; for (unsigned i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8 * i); return v; }
static int increment(atomic_uint_fast64_t *counter) {
    uint_fast64_t value = atomic_load(counter);
    do { if (value >= INT64_MAX) { atomic_store(&fatal, COUNTER_OVERFLOW); return 0; } }
    while (!atomic_compare_exchange_weak(counter, &value, value + 1));
    return 1;
}
static int increment_row(unsigned index, unsigned field) {
    uint_fast64_t value = atomic_load(&request[index].counts[field]);
    do { if (value >= INT64_MAX) { atomic_store(&fatal, COUNTER_OVERFLOW); return 0; } }
    while (!atomic_compare_exchange_weak(&request[index].counts[field], &value, value + 1));
    return 1;
}
static uint64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_BOOTTIME, &t) || t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1000000000 ||
        (uint64_t)t.tv_sec > (INT64_MAX - 1000000000ULL) / 1000000000ULL) {
        atomic_store(&fatal, CLOCK_ERROR); return 0;
    }
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}
static void interrupt(int sig) { (void)sig; interrupted = 1; }
static int same_backend(const struct cellular_subscription_source *source, uint16_t backend) {
    /* Wire backend IDs are one-based indices in the generated backend table. */
    return (unsigned)source->backend_index + 1u == backend;
}
static int find_request_code(uint16_t code) {
    for (unsigned i = 0; i < request_count; ++i)
        if (request[i].source->code == code && atomic_load(&request[i].active)) return (int)i;
    return -1;
}
static int source_available(const struct cellular_subscription_source *source, uint16_t backend) {
    if (!source || !source->requestable || !same_backend(source, backend)) return 0;
#if CELLULAR_DISABLE_IMS
    if (strcmp(source->rat, "ims") == 0) return 0;
#endif
    return 1;
}
static int is_available(uint16_t id, uint16_t backend) {
    return source_available(cellular_subscription_find(id), backend);
}
static unsigned available_ids(uint16_t *out, uint16_t backend) {
    unsigned count = 0;
    for (unsigned i = 0; i < CELLULAR_SUBSCRIPTION_SOURCE_COUNT; ++i) {
        const struct cellular_subscription_source *source = &cellular_subscription_sources[i];
        if (source_available(source, backend)) out[count++] = source->numeric_source_id;
    }
    return count;
}
static void pool_write(const uint8_t *p, unsigned n) {
    unsigned first = n < QUEUE_BYTES - tail ? n : QUEUE_BYTES - tail;
    memcpy(pool + tail, p, first); memcpy(pool, p + first, n - first); tail = (tail + n) % QUEUE_BYTES;
}
static int high_volume(unsigned index) {
    return request[index].source->rate_class == CELLULAR_RATE_HIGH_VOLUME;
}
static void log_record(uint8_t *p, int length) {
    increment(&callbacks);
    if (!p || length < 4) { increment(&unassignable); return; }
    int index = find_request_code((uint16_t)get(p + 2, 2));
    if (index < 0) { increment(&excluded); return; }
    increment_row((unsigned)index, TARGET);
    if (length > MAX_RECORD) { increment_row((unsigned)index, OVERSIZE); return; }
    if (pthread_mutex_trylock(&queue_lock)) { increment_row((unsigned)index, CONTENTION); return; }
    if (assigned == INT64_MAX) { atomic_store(&fatal, COUNTER_OVERFLOW); pthread_mutex_unlock(&queue_lock); return; }
    uint64_t id = ++assigned, timestamp = now_ns();
    unsigned size = 32u + (unsigned)length;
    int high = high_volume((unsigned)index);
    if (queued == QUEUE_RECORDS || (high && high_records == HIGH_RECORDS))
        increment_row((unsigned)index, RECORD_LIMIT);
    else if (size > QUEUE_BYTES - used_bytes || (high && size > HIGH_BYTES - high_bytes))
        increment_row((unsigned)index, BYTE_LIMIT);
    else {
        uint8_t meta[32] = {0};
        put(meta, id, 8); put(meta + 8, timestamp, 8); put(meta + 16, request[index].source->code, 2);
        put(meta + 18, length < 12 || get(p, 2) != (unsigned)length, 2);
        put(meta + 20, backend_id, 2); /* radio/source identity is unknown */
        put(meta + 24, request[index].source->numeric_source_id, 2); put(meta + 28, (unsigned)length, 4);
        slots[(head + queued) % QUEUE_RECORDS] = (struct slot){tail, size, (unsigned)index, id};
        pool_write(meta, sizeof(meta)); pool_write(p, (unsigned)length);
        ++queued; used_bytes += size;
        if (high) { ++high_records; high_bytes += size; }
        if (queued > peak_records) peak_records = queued;
        if (used_bytes > peak_bytes) peak_bytes = used_bytes;
        increment_row((unsigned)index, ENQUEUED);
    }
    pthread_mutex_unlock(&queue_lock);
}

struct writer { int fd, broken; uint32_t session; uint64_t sequence, cleanup_deadline; };
static void write_part(struct writer *w, const uint8_t *p, size_t size, uint64_t deadline) {
    while (!w->broken && size) {
        uint64_t time = now_ns(); if (atomic_load(&fatal) == CLOCK_ERROR || time >= deadline) break;
        ssize_t n = write(w->fd, p, size);
        if (n > 0) { p += n; size -= (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd fd = {.fd = w->fd, .events = POLLOUT};
            int ms = (int)((deadline - time) / 1000000ULL);
            int rc = poll(&fd, 1, ms < 25 ? ms : 25);
            if (rc > 0 && (fd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
            continue;
        }
        break;
    }
    if (size) w->broken = 1;
}
static void frame(struct writer *w, int type, const uint8_t *p, unsigned size) {
    if (w->broken) return;
    if (size > MAX_FRAME - 24 || w->sequence >= INT64_MAX) { atomic_store(&fatal, COUNTER_OVERFLOW); w->broken = 1; return; }
    uint8_t h[24] = {'L','C','I','P',5,(uint8_t)type};
    put(h + 8, w->session, 4); put(h + 12, w->sequence++, 8); put(h + 20, size, 4);
    uint64_t deadline = now_ns() + 10000000000ULL;
    if (w->cleanup_deadline && deadline > w->cleanup_deadline) deadline = w->cleanup_deadline;
    write_part(w, h, sizeof(h), deadline); write_part(w, p, size, deadline);
}
static int drain_one(struct writer *w) {
    uint8_t bytes[32 + MAX_RECORD];
    pthread_mutex_lock(&queue_lock);
    if (!queued) { pthread_mutex_unlock(&queue_lock); return 0; }
    struct slot s = slots[head]; unsigned first = s.size < QUEUE_BYTES - s.offset ? s.size : QUEUE_BYTES - s.offset;
    memcpy(bytes, pool + s.offset, first); memcpy(bytes + first, pool, s.size - first);
    head = (head + 1) % QUEUE_RECORDS; --queued; used_bytes -= s.size;
    if (high_volume(s.request_index)) { --high_records; high_bytes -= s.size; }
    pthread_mutex_unlock(&queue_lock);
    frame(w, LOG_RECORD, bytes, s.size);
    increment_row(s.request_index, w->broken ? WRITE_FAILED : EMITTED);
    if (!w->broken) emitted_id = s.id;
    return 1;
}
static void cancel_queue(void) {
    pthread_mutex_lock(&queue_lock);
    while (queued) { increment_row(slots[head].request_index, CANCELLED); head = (head + 1) % QUEUE_RECORDS; --queued; }
    used_bytes = high_records = high_bytes = 0; pthread_mutex_unlock(&queue_lock);
}

enum { NO_COMMAND = 0, START_COMMAND = -1 };
struct control {
    int fd, started; uint32_t session; uint64_t sequence; unsigned used, size;
    uint8_t bytes[24 + 40 + 2 * MAX_SOURCES];
};
static int command(struct control *c, int timeout, uint16_t backend) {
    struct pollfd fd = {.fd = c->fd, .events = POLLIN}; int rc = poll(&fd, 1, timeout);
    if (!rc || (rc < 0 && errno == EINTR)) return NO_COMMAND;
    if (rc < 0) return BAD_CONTROL;
    unsigned need = c->used < 24 ? 24 : c->size;
    ssize_t n = read(c->fd, c->bytes + c->used, need - c->used);
    if (!n) return c->used ? BAD_CONTROL : PARENT_EOF;
    if (n < 0) return errno == EINTR ? NO_COMMAND : BAD_CONTROL;
    c->used += (unsigned)n; if (c->used < need) return NO_COMMAND;
    uint8_t *b = c->bytes;
    if (need == 24) {
        unsigned size = (unsigned)get(b + 20, 4);
        if (memcmp(b, "LCIP", 4) || b[4] != 5 || get(b + 6, 2) || get(b + 8, 4) != c->session ||
            get(b + 12, 8) != c->sequence || c->sequence >= INT64_MAX ||
            !((b[5] == START && !c->started && size >= 40 && size <= 40 + 2 * MAX_SOURCES) ||
              (b[5] == STOP && size == 4))) return BAD_CONTROL;
        c->size = 24 + size; return NO_COMMAND;
    }
    c->used = 0; ++c->sequence;
    if (b[5] == STOP) {
        unsigned stop = (unsigned)get(b + 24, 2);
        static const int reasons[] = {0, USER_STOP, STORAGE_ERROR, QUOTA, APP_SHUTDOWN, INVALID_IPC};
        return get(b + 26, 2) || stop < 1 || stop > 5 ? BAD_CONTROL : reasons[stop];
    }
    unsigned count = (unsigned)get(b + 60, 2);
    if (get(b + 24, 4) != CELLULAR_SUBSCRIPTION_CATALOG_VERSION ||
        memcmp(b + 28, cellular_subscription_catalog_sha256, 32) || count == 0 || count > MAX_SOURCES ||
        get(b + 62, 2) != 1 || c->size != 24 + 40 + count * 2) return BAD_CONTROL;
    request_count = 0;
    uint16_t previous = 0;
    uint16_t selected[MAX_SOURCES];
    for (unsigned i = 0; i < count; ++i) {
        uint16_t id = (uint16_t)get(b + 64 + 2 * i, 2);
        if (!id || id <= previous || !is_available(id, backend)) return BAD_CONTROL;
        previous = id;
        selected[i] = id;
    }
    uint16_t available[MAX_SOURCES];
    unsigned available_count = available_ids(available, backend);
    struct cellular_subscription_request resolved;
    if (cellular_subscription_resolve(selected, count, available, available_count, &resolved) != CELLULAR_SELECTION_OK ||
        resolved.requested_count != count || memcmp(resolved.requested_ids, selected, count * sizeof(uint16_t)))
        return BAD_CONTROL;
    for (unsigned i = 0; i < count; ++i) {
        const struct cellular_subscription_source *source = cellular_subscription_find(selected[i]);
        request[request_count].source = source;
        for (unsigned j = 0; j < NUM_COUNTS; ++j) atomic_store(&request[request_count].counts[j], 0);
        atomic_store(&request[request_count].active, 0);
        ++request_count;
    }
    c->started = 1; return START_COMMAND;
}
static void error_frame(struct writer *w, unsigned code, unsigned phase, unsigned source_id) {
    uint8_t bytes[8] = {0}; put(bytes, code, 2); put(bytes + 2, phase, 2); put(bytes + 4, source_id, 2);
    frame(w, ERROR_FRAME, bytes, sizeof(bytes));
}
static void emit_ready(struct writer *w, uint16_t backend) {
    uint16_t ids[MAX_SOURCES]; unsigned count = available_ids(ids, backend);
    uint8_t bytes[68 + 2 * MAX_SOURCES] = {0};
    put(bytes, backend, 2); put(bytes + 2, 1, 2); put(bytes + 4, CELLULAR_SUBSCRIPTION_CATALOG_VERSION, 4);
    memcpy(bytes + 8, cellular_subscription_catalog_sha256, 32); put(bytes + 40, count, 2);
    for (unsigned i = 0; i < count; ++i) put(bytes + 44 + 2 * i, ids[i], 2);
    unsigned p = 44 + 2 * count;
    put(bytes + p, MAX_RECORD, 4); put(bytes + p + 4, MAX_FRAME, 4); put(bytes + p + 8, QUEUE_RECORDS, 4);
    put(bytes + p + 12, QUEUE_BYTES, 4); put(bytes + p + 16, CAPTURE_SECONDS, 4);
    put(bytes + p + 20, MAX_SOURCES, 2);
    frame(w, READY, bytes, p + 24);
}
static void emit_capability(struct writer *w, const int *results) {
    uint8_t bytes[8 + 12 * MAX_SOURCES] = {0};
    put(bytes, CELLULAR_SUBSCRIPTION_CATALOG_VERSION, 4); put(bytes + 4, request_count, 2);
    for (unsigned i = 0; i < request_count; ++i) {
        uint8_t *row = bytes + 8 + 12 * i;
        put(row, request[i].source->numeric_source_id, 2); put(row + 2, request[i].source->code, 2);
        row[4] = results[i] == DCI_OK ? 1 : (results[i] == 0 ? 0 : 2);
        put(row + 8, (uint32_t)results[i], 4);
    }
    frame(w, CAPABILITY, bytes, 8 + 12 * request_count);
}
static void emit_counters(struct writer *w, int started, int counters_valid) {
    uint8_t bytes[64 + 80 * MAX_SOURCES] = {0}; unsigned n = started ? request_count : 0;
    put(bytes, n, 2); put(bytes + 8, atomic_load(&callbacks), 8); put(bytes + 16, atomic_load(&unassignable), 8);
    put(bytes + 24, atomic_load(&excluded), 8);
    pthread_mutex_lock(&queue_lock);
    put(bytes + 32, assigned, 8); put(bytes + 40, emitted_id, 8); put(bytes + 48, peak_records, 8); put(bytes + 56, peak_bytes, 8);
    pthread_mutex_unlock(&queue_lock);
    for (unsigned i = 0; i < n; ++i) {
        uint8_t *row = bytes + 64 + 80 * i; put(row, request[i].source->numeric_source_id, 2);
        for (unsigned j = 0; j < NUM_COUNTS; ++j) put(row + 8 + 8 * j, atomic_load(&request[i].counts[j]), 8);
    }
    (void)counters_valid;
    frame(w, COUNTERS, bytes, 64 + 80 * n);
}

int cellular_full_session_v5(int control_fd, int output, uint32_t session_id, uint16_t backend) {
    if (!session_id || backend == 0 || backend > CELLULAR_SUBSCRIPTION_BACKEND_COUNT) return 23;
    backend_id = backend; signal(SIGPIPE, SIG_IGN); signal(SIGTERM, interrupt); signal(SIGHUP, interrupt);
    signal(SIGALRM, SIG_DFL); alarm(15);
    int flags = fcntl(output, F_GETFL); if (flags < 0 || fcntl(output, F_SETFL, flags | O_NONBLOCK) < 0) return 23;
    struct writer w = {.fd = output, .session = session_id}; struct control c = {.fd = control_fd, .session = session_id};
    emit_ready(&w, backend);
    int why = 0, opened = 0, open_failed = 0; int results[MAX_SOURCES] = {0};
    uint64_t deadline = now_ns() + 14000000000ULL;
    while (!w.broken && !interrupted && !atomic_load(&fatal) && now_ns() < deadline) {
        int cmd = command(&c, 25, backend); if (cmd == START_COMMAND) break; if (cmd) { why = cmd; break; }
    }
    if (!c.started) goto finish;
    alarm(SUBSCRIPTION_SETUP_SECONDS);
    if (!why && !w.broken && !interrupted && !atomic_load(&fatal)) {
        opened = 1; if (backend_open(log_record)) { why = BACKEND_ERROR; open_failed = 1; }
    }
    for (unsigned i = 0; i < request_count; ++i) {
        if (!opened || why || interrupted || atomic_load(&fatal)) continue;
        int cmd = command(&c, 0, backend);
        if (cmd) { why = cmd == START_COMMAND ? BAD_CONTROL : cmd; continue; }
        while (c.used && !why && !interrupted && !atomic_load(&fatal)) {
            cmd = command(&c, 25, backend); if (cmd) why = cmd == START_COMMAND ? BAD_CONTROL : cmd;
        }
        if (why || interrupted || atomic_load(&fatal)) continue;
        int rc = backend_full_config_source(request[i].source->numeric_source_id, 1);
        results[i] = rc; atomic_store(&request[i].active, rc == DCI_OK);
    }
    emit_capability(&w, results);
    if (!why && interrupted) why = SIGNALLED;
    unsigned subscribed = 0; for (unsigned i = 0; i < request_count; ++i) subscribed += atomic_load(&request[i].active) != 0;
    if (!why && !subscribed) why = BACKEND_ERROR;
    if (why || w.broken || interrupted || atomic_load(&fatal)) goto finish;
#if CELLULAR_SHORT_FULL_WINDOW
    const unsigned window_seconds = 90;
#else
    const unsigned window_seconds = CAPTURE_SECONDS;
#endif
    alarm(window_seconds + 1); deadline = now_ns() + (uint64_t)window_seconds * 1000000000ULL;
    while (!w.broken && !interrupted && !atomic_load(&fatal)) {
        int cmd = command(&c, 0, backend); if (cmd) { why = cmd == START_COMMAND ? BAD_CONTROL : cmd; break; }
        if (now_ns() >= deadline) { why = TIME_LIMIT; break; }
        if (!drain_one(&w)) { cmd = command(&c, 25, backend); if (cmd) { why = cmd == START_COMMAND ? BAD_CONTROL : cmd; break; } }
    }
finish:
    alarm(8); w.cleanup_deadline = now_ns() + 8000000000ULL;
    if (!why) why = interrupted ? SIGNALLED : TIME_LIMIT;
    uint8_t unsubscribe = FULL_NOT_NEEDED; int attempted = 0;
    for (unsigned i = 0; i < request_count; ++i) if (atomic_load(&request[i].active)) {
        int rc = backend_full_config_source(request[i].source->numeric_source_id, 0); attempted = 1;
        atomic_store(&request[i].active, 0);
        if (unsubscribe != FULL_FAILED) unsubscribe = rc == DCI_OK ? FULL_OK : FULL_FAILED;
    }
    if (!attempted) unsubscribe = FULL_NOT_NEEDED;
    struct full_cleanup cleanup = {FULL_NOT_NEEDED, FULL_NOT_NEEDED, 1};
    if (opened) cleanup = backend_full_close();
    if (cleanup.quiescent) while (!w.broken && !atomic_load(&fatal) && now_ns() < w.cleanup_deadline && drain_one(&w)) {}
    cancel_queue(); int fatal_reason = atomic_load(&fatal);
    if (fatal_reason) why = fatal_reason;
    if (w.broken) why = OUTPUT_ERROR;
    if (why == BACKEND_ERROR) error_frame(&w, open_failed ? 1 : 2, 2, 0);
    if (why == BAD_CONTROL) error_frame(&w, 3, 1, 0);
    if (why == OUTPUT_ERROR) error_frame(&w, 4, 4, 0);
    if (why == CLOCK_ERROR) error_frame(&w, 6, 3, 0);
    if (why == COUNTER_OVERFLOW) error_frame(&w, 7, 3, 0);
    if (unsubscribe >= FULL_FAILED || cleanup.release >= FULL_FAILED || cleanup.deinit >= FULL_FAILED || !cleanup.quiescent)
        error_frame(&w, 5, 5, 0);
    emit_counters(&w, c.started, 1);
    uint8_t end[24] = {0}; put(end, why, 2); end[2] = unsubscribe; end[3] = cleanup.release; end[4] = cleanup.deinit;
    pthread_mutex_lock(&queue_lock);
    uint64_t final_assigned = assigned, final_emitted = emitted_id;
    pthread_mutex_unlock(&queue_lock);
    end[5] = cleanup.quiescent && !atomic_load(&fatal) && !w.broken;
    put(end + 8, final_assigned, 8); put(end + 16, final_emitted, 8); frame(&w, END, end, sizeof(end));
    return w.broken ? 23 : 0;
}
