#include "full_session.h"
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

const struct full_code full_codes[FULL_CODE_COUNT] = {
    {1, 0xb0c0}, {2, 0xb0e2}, {2, 0xb0e3}, {2, 0xb0ec}, {2, 0xb0ed},
    {4, 0x156e}, {8, 0xb821}, {16, 0xb800}, {16, 0xb801}, {16, 0xb80a}, {16, 0xb80b}
};
enum { READY = 0x10, CAPABILITY, LOG_RECORD, COUNTERS, ERROR_FRAME, END, START = 0x80, STOP };
enum { USER_STOP = 1, PARENT_EOF, SIGNALLED, BACKEND_ERROR, BAD_CONTROL, OUTPUT_ERROR,
       TIME_LIMIT, STORAGE_ERROR, QUOTA, APP_SHUTDOWN, INVALID_IPC, CLOCK_ERROR, COUNTER_OVERFLOW };
enum { TARGET, OVERSIZE, CONTENTION, RECORD_LIMIT, BYTE_LIMIT, ENQUEUED, EMITTED, WRITE_FAILED, CANCELLED, NUM_COUNTS };
static atomic_uint_fast64_t callbacks, unassignable, excluded, counts[FULL_CODE_COUNT][NUM_COUNTS];
static atomic_uint active;
static atomic_int fatal;
static volatile sig_atomic_t interrupted;
static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t pool[FULL_QUEUE_BYTES];
struct slot { uint32_t offset, size; unsigned code; uint64_t id; };
static struct slot slots[FULL_QUEUE_RECORDS];
static unsigned head, queued, used_bytes, tail;
static uint64_t assigned, emitted_id, peak_records, peak_bytes;
static uint16_t backend_id;

static void put(uint8_t *p, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n; ++i, v >>= 8) p[i] = (uint8_t)v;
}
static uint64_t get(const uint8_t *p, unsigned n) {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}
static void fail(int reason) {
    int expected = 0;
    atomic_compare_exchange_strong(&fatal, &expected, reason);
}
static int increment(atomic_uint_fast64_t *counter) {
    uint_fast64_t value = atomic_load(counter);
    do {
        if (value >= INT64_MAX) { fail(COUNTER_OVERFLOW); return 0; }
    } while (!atomic_compare_exchange_weak(counter, &value, value + 1));
    return 1;
}
static uint64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_BOOTTIME, &t) || t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1000000000 ||
        (uint64_t)t.tv_sec > (INT64_MAX - 1000000000ULL) / 1000000000ULL) {
        fail(CLOCK_ERROR); return 0;
    }
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}
static void interrupt(int sig) { (void)sig; interrupted = 1; }
static void pool_write(const uint8_t *p, unsigned n) {
    unsigned first = n < FULL_QUEUE_BYTES - tail ? n : FULL_QUEUE_BYTES - tail;
    memcpy(pool + tail, p, first);
    memcpy(pool, p + first, n - first);
    tail = (tail + n) % FULL_QUEUE_BYTES;
}
static void log_record(uint8_t *p, int length) {
    increment(&callbacks);
    if (!p || length < 4) { increment(&unassignable); return; }
    unsigned index;
    for (index = 0; index < FULL_CODE_COUNT; ++index) if (full_codes[index].code == get(p + 2, 2)) break;
    if (index == FULL_CODE_COUNT || !(atomic_load(&active) & (1u << index))) { increment(&excluded); return; }
    increment(&counts[index][TARGET]);
    if (length > (int)FULL_MAX_RECORD) { increment(&counts[index][OVERSIZE]); return; }
    if (pthread_mutex_trylock(&queue_lock)) { increment(&counts[index][CONTENTION]); return; }
    if (assigned == INT64_MAX) { fail(COUNTER_OVERFLOW); pthread_mutex_unlock(&queue_lock); return; }
    uint64_t id = ++assigned;
    uint64_t timestamp = now_ns();
    unsigned size = 32 + (unsigned)length;
    if (queued == FULL_QUEUE_RECORDS) increment(&counts[index][RECORD_LIMIT]);
    else if (size > FULL_QUEUE_BYTES - used_bytes) increment(&counts[index][BYTE_LIMIT]);
    else {
        uint8_t meta[32] = {0};
        put(meta, id, 8); put(meta + 8, timestamp, 8); put(meta + 16, full_codes[index].code, 2);
        put(meta + 18, length < 12 || get(p, 2) != (unsigned)length, 2);
        put(meta + 20, backend_id, 2); put(meta + 24, (unsigned)length, 4);
        slots[(head + queued) % FULL_QUEUE_RECORDS] = (struct slot){tail, size, index, id};
        pool_write(meta, sizeof(meta)); pool_write(p, (unsigned)length);
        ++queued; used_bytes += size;
        if (queued > peak_records) peak_records = queued;
        if (used_bytes > peak_bytes) peak_bytes = used_bytes;
        increment(&counts[index][ENQUEUED]);
    }
    pthread_mutex_unlock(&queue_lock);
}

struct writer { int fd, broken; uint32_t session; uint64_t sequence, cleanup_deadline; };
static void write_part(struct writer *w, const uint8_t *p, size_t size, uint64_t deadline) {
    while (!w->broken && size) {
        uint64_t time = now_ns();
        if (atomic_load(&fatal) == CLOCK_ERROR || time >= deadline) break;
        ssize_t n = write(w->fd, p, size);
        if (n > 0) { p += n; size -= (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd fd = { .fd = w->fd, .events = POLLOUT };
            int ms = (int)((deadline - time) / 1000000ULL);
            poll(&fd, 1, ms < 25 ? ms : 25);
            continue;
        }
        break;
    }
    if (size) w->broken = 1;
}
static void frame(struct writer *w, int type, const uint8_t *p, unsigned size) {
    if (w->broken) return;
    if (w->sequence >= INT64_MAX) { fail(COUNTER_OVERFLOW); w->broken = 1; return; }
    uint8_t h[24] = {'L','C','I','P',4,(uint8_t)type};
    put(h + 8, w->session, 4); put(h + 12, w->sequence++, 8); put(h + 20, size, 4);
    uint64_t deadline = now_ns() + 1000000000ULL;
    if (w->cleanup_deadline && deadline > w->cleanup_deadline) deadline = w->cleanup_deadline;
    write_part(w, h, sizeof(h), deadline);
    write_part(w, p, size, deadline);
}
static int drain_one(struct writer *w) {
    uint8_t bytes[32 + FULL_MAX_RECORD];
    pthread_mutex_lock(&queue_lock);
    if (!queued) { pthread_mutex_unlock(&queue_lock); return 0; }
    struct slot s = slots[head];
    unsigned first = s.size < FULL_QUEUE_BYTES - s.offset ? s.size : FULL_QUEUE_BYTES - s.offset;
    memcpy(bytes, pool + s.offset, first); memcpy(bytes + first, pool, s.size - first);
    head = (head + 1) % FULL_QUEUE_RECORDS; --queued; used_bytes -= s.size;
    pthread_mutex_unlock(&queue_lock);
    frame(w, LOG_RECORD, bytes, s.size);
    increment(&counts[s.code][w->broken ? WRITE_FAILED : EMITTED]);
    if (!w->broken) emitted_id = s.id;
    return 1;
}
static void cancel_queue(void) {
    pthread_mutex_lock(&queue_lock);
    while (queued) {
        increment(&counts[slots[head].code][CANCELLED]);
        head = (head + 1) % FULL_QUEUE_RECORDS; --queued;
    }
    used_bytes = 0;
    pthread_mutex_unlock(&queue_lock);
}

enum { NO_COMMAND = 0, START_COMMAND = -1 };
struct control { int fd, started; uint32_t session, requested; uint64_t sequence; unsigned used, size; uint8_t bytes[32]; };
static int command(struct control *c, int timeout) {
    struct pollfd fd = { .fd = c->fd, .events = POLLIN };
    int rc = poll(&fd, 1, timeout);
    if (!rc || (rc < 0 && errno == EINTR)) return NO_COMMAND;
    if (rc < 0) return BAD_CONTROL;
    unsigned need = c->used < 24 ? 24 : c->size;
    ssize_t n = read(c->fd, c->bytes + c->used, need - c->used);
    if (!n) return c->used ? BAD_CONTROL : PARENT_EOF;
    if (n < 0) return errno == EINTR ? NO_COMMAND : BAD_CONTROL;
    c->used += (unsigned)n;
    if (c->used < need) return NO_COMMAND;
    uint8_t *b = c->bytes;
    if (need == 24) {
        unsigned size = (unsigned)get(b + 20, 4);
        if (memcmp(b, "LCIP", 4) || b[4] != 4 || get(b + 6, 2) || get(b + 8, 4) != c->session ||
            get(b + 12, 8) != c->sequence || c->sequence >= INT64_MAX ||
            !((b[5] == START && size == 8 && !c->started) || (b[5] == STOP && size == 4))) return BAD_CONTROL;
        c->size = 24 + size;
        return NO_COMMAND;
    }
    c->used = 0; ++c->sequence;
    if (b[5] == STOP) {
        unsigned stop = (unsigned)get(b + 24, 2);
        static const int reasons[] = {0, USER_STOP, STORAGE_ERROR, QUOTA, APP_SHUTDOWN, INVALID_IPC};
        return get(b + 26, 2) || stop < 1 || stop > 5 ? BAD_CONTROL : reasons[stop];
    }
    uint32_t mask = (uint32_t)get(b + 24, 4);
    if (!mask || (mask & ~FULL_AVAILABLE_MASK) || get(b + 28, 2) != 1 || get(b + 30, 2)) return BAD_CONTROL;
    c->requested = mask; c->started = 1;
    return START_COMMAND;
}
static void error_frame(struct writer *w, unsigned code, unsigned phase) {
    uint8_t bytes[8] = {0}; put(bytes, code, 2); put(bytes + 2, phase, 2);
    frame(w, ERROR_FRAME, bytes, sizeof(bytes));
}

int cellular_full_session(int control_fd, int output, uint32_t session_id, uint16_t backend) {
    if (!session_id || (backend != 1 && backend != 2)) return 23;
    backend_id = backend;
    signal(SIGPIPE, SIG_IGN); signal(SIGTERM, interrupt); signal(SIGHUP, interrupt);
    signal(SIGALRM, SIG_DFL);
    alarm(15);
    int flags = fcntl(output, F_GETFL);
    if (flags < 0 || fcntl(output, F_SETFL, flags | O_NONBLOCK) < 0) return 23;
    struct writer w = { .fd = output, .session = session_id };
    struct control c = { .fd = control_fd, .session = session_id };
    uint8_t ready[32] = {0};
    put(ready, backend, 2); put(ready + 2, 1, 2); put(ready + 4, FULL_AVAILABLE_MASK, 4);
    put(ready + 8, FULL_MAX_RECORD, 4); put(ready + 12, FULL_MAX_FRAME, 4);
    put(ready + 16, FULL_QUEUE_RECORDS, 4); put(ready + 20, FULL_QUEUE_BYTES, 4);
    put(ready + 24, FULL_CAPTURE_SECONDS, 4); put(ready + 28, 1, 2);
    frame(&w, READY, ready, sizeof(ready));
    int why = 0, opened = 0, open_failed = 0;
    uint8_t capability[8 + 8 * FULL_CODE_COUNT] = {0};
    unsigned entries = 0;
    uint64_t deadline = now_ns() + 14000000000ULL;
    while (!w.broken && !interrupted && !atomic_load(&fatal) && now_ns() < deadline) {
        int cmd = command(&c, 25);
        if (cmd == START_COMMAND) break;
        if (cmd) { why = cmd; break; }
    }
    if (!c.started) goto finish;
    alarm(15);
    put(capability, c.requested, 4);
    for (unsigned i = 0; i < FULL_CODE_COUNT; ++i) if (c.requested & full_codes[i].bit) {
        put(capability + 8 + 8 * entries++, full_codes[i].code, 2);
    }
    put(capability + 4, entries, 2);
    if (!why && !w.broken && !interrupted && !atomic_load(&fatal)) {
        opened = 1;
        if (backend_open(log_record)) { why = BACKEND_ERROR; open_failed = 1; }
    }
    unsigned entry = 0;
    for (unsigned i = 0; i < FULL_CODE_COUNT; ++i) {
        if (!(c.requested & full_codes[i].bit)) continue;
        uint8_t *result = capability + 8 + 8 * entry++;
        if (!opened || why || interrupted || atomic_load(&fatal)) continue;
        int cmd = command(&c, 0);
        if (cmd) { why = cmd == START_COMMAND ? BAD_CONTROL : cmd; continue; }
        // Finish a pending control frame before issuing a new subscription.
        while (c.used && !why && !interrupted && !atomic_load(&fatal)) {
            cmd = command(&c, 25);
            if (cmd) why = cmd == START_COMMAND ? BAD_CONTROL : cmd;
        }
        if (why || interrupted || atomic_load(&fatal)) continue;
        int rc = backend_full_config(i, 1);
        result[2] = rc == DCI_OK ? 1 : 2;
        put(result + 4, (uint32_t)rc, 4);
        if (rc == DCI_OK) atomic_fetch_or(&active, 1u << i);
    }
    frame(&w, CAPABILITY, capability, 8 + 8 * entries);
    if (!why && interrupted) why = SIGNALLED;
    if (!why && !atomic_load(&active)) why = BACKEND_ERROR;
    if (why || w.broken || interrupted || atomic_load(&fatal)) goto finish;
    // A lab build may stop early without changing the protocol's advertised ceiling.
#if CELLULAR_SHORT_FULL_WINDOW
    const unsigned window_seconds = 90;
#else
    const unsigned window_seconds = FULL_CAPTURE_SECONDS;
#endif
    alarm(window_seconds + 1);
    deadline = now_ns() + window_seconds * 1000000000ULL;
    while (!w.broken && !interrupted && !atomic_load(&fatal)) {
        int cmd = command(&c, 0);
        if (cmd) { why = cmd == START_COMMAND ? BAD_CONTROL : cmd; break; }
        if (now_ns() >= deadline) { why = TIME_LIMIT; break; }
        if (!drain_one(&w)) {
            cmd = command(&c, 25);
            if (cmd) { why = cmd == START_COMMAND ? BAD_CONTROL : cmd; break; }
        }
    }
finish:
    alarm(8);
    w.cleanup_deadline = now_ns() + 8000000000ULL;
    if (!why) why = interrupted ? SIGNALLED : TIME_LIMIT;
    uint8_t unsubscribe = FULL_NOT_NEEDED;
    unsigned subscribed = atomic_load(&active);
    for (unsigned i = 0; i < FULL_CODE_COUNT; ++i) if (subscribed & (1u << i)) {
        int rc = backend_full_config(i, 0);
        if (unsubscribe != FULL_FAILED) unsubscribe = rc == DCI_OK ? FULL_OK : FULL_FAILED;
    }
    struct full_cleanup cleanup = {FULL_NOT_NEEDED, FULL_NOT_NEEDED, 1};
    if (opened) cleanup = backend_full_close();
    if (cleanup.quiescent) atomic_store(&active, 0);
    if (cleanup.quiescent) while (!w.broken && !atomic_load(&fatal) && now_ns() < w.cleanup_deadline && drain_one(&w)) {}
    cancel_queue();
    int fatal_reason = atomic_load(&fatal);
    if (fatal_reason) why = fatal_reason;
    if (w.broken) why = OUTPUT_ERROR;
    if (why == BACKEND_ERROR) error_frame(&w, open_failed ? 1 : 2, 2);
    if (why == BAD_CONTROL) error_frame(&w, 3, 1);
    if (why == OUTPUT_ERROR) error_frame(&w, 4, 4);
    if (why == CLOCK_ERROR) error_frame(&w, 6, 3);
    if (why == COUNTER_OVERFLOW) error_frame(&w, 7, 3);
    if (unsubscribe >= FULL_FAILED || cleanup.release >= FULL_FAILED || cleanup.deinit >= FULL_FAILED || !cleanup.quiescent)
        error_frame(&w, 5, 5);
    uint8_t counters[64 + 80 * FULL_CODE_COUNT] = {0};
    put(counters, entries, 2);
    put(counters + 8, atomic_load(&callbacks), 8); put(counters + 16, atomic_load(&unassignable), 8);
    put(counters + 24, atomic_load(&excluded), 8);
    pthread_mutex_lock(&queue_lock);
    put(counters + 32, assigned, 8); put(counters + 40, emitted_id, 8);
    put(counters + 48, peak_records, 8); put(counters + 56, peak_bytes, 8);
    pthread_mutex_unlock(&queue_lock);
    entry = 0;
    for (unsigned i = 0; i < FULL_CODE_COUNT; ++i) if (c.requested & full_codes[i].bit) {
        uint8_t *row = counters + 64 + 80 * entry++;
        put(row, full_codes[i].code, 2);
        for (unsigned j = 0; j < NUM_COUNTS; ++j) put(row + 8 + 8 * j, atomic_load(&counts[i][j]), 8);
    }
    frame(&w, COUNTERS, counters, 64 + 80 * entries);
    uint8_t end[24] = {0}; put(end, why, 2);
    end[2] = unsubscribe; end[3] = cleanup.release; end[4] = cleanup.deinit;
    end[5] = cleanup.quiescent && !atomic_load(&fatal);
    memcpy(end + 8, counters + 32, 16);
    frame(&w, END, end, sizeof(end));
    return w.broken ? 23 : 0;
}
