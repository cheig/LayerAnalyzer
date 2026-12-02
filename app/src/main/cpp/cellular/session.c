#include "session.h"
#include "sip.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { READY = 1, CAPABILITY, RRC_PDU, SIP_SUMMARY, COUNTERS, ERROR_FRAME, END };
enum { STOP, PARENT_EOF, SIGNALLED, BACKEND_ERROR, BAD_CONTROL, OUTPUT_ERROR, TIME_LIMIT, CLEANUP_ERROR };
enum { RECEIVED, REJECTED, EXCLUDED, IMS_UNCLASSIFIED, DROPPED, WRITE_FAILED, CANCELLED, EMITTED, IMS_RECEIVED,
       BAD_ENVELOPE, // followed by RRC_LENGTH..RRC_SEGMENT in rrc_result order
       FIRST_SIP = BAD_ENVELOPE + RRC_SEGMENT + 1, NUM_COUNTS = FIRST_SIP + SIP_HEADERS_BODY + 1 };
enum { SLOTS = 16 };
typedef struct { uint8_t type; uint32_t size; uint8_t bytes[8 + RRC_MAX_PDU]; } Record;
static Record ring[SLOTS];
static unsigned head, count;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int enabled;
static atomic_uint_fast64_t counts[NUM_COUNTS];
static volatile sig_atomic_t interrupted;
static void interrupt(int sig) { (void)sig; interrupted = 1; }

static void put(uint8_t *p, uint64_t value, int n) {
    for (int i = 0; i < n; ++i, value >>= 8) p[i] = (uint8_t)value;
}
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void log_record(uint8_t *p, int size) {
    atomic_fetch_add(&counts[RECEIVED], 1);
    int reject_reason = BAD_ENVELOPE;
    if (!p || size < 12 || size > 65535 || cellular_le16(p) != size) goto reject;
    int code = cellular_le16(p + 2);
    int bit = code == 0xb0c0 ? LTE : code == 0x156e ? IMS : 0;
    if (!(atomic_load(&enabled) & bit)) { atomic_fetch_add(&counts[EXCLUDED], 1); return; }
    unsigned summary = 0;
    if (bit == IMS) {
        atomic_fetch_add(&counts[IMS_RECEIVED], 1);
        enum sip_check reason;
        summary = sip_summary(p, size, &reason);
        if (!summary) {
            atomic_fetch_add(&counts[FIRST_SIP + reason], 1);
            atomic_fetch_add(&counts[IMS_UNCLASSIFIED], 1);
            return;
        }
    } else {
        enum rrc_result result = cellular_check_rrc(p, size);
        if (result != RRC_OK) { reject_reason = BAD_ENVELOPE + result; goto reject; }
    }
    if (pthread_mutex_trylock(&lock) == 0) {
        if (count < SLOTS) {
            Record *r = &ring[(head + count++) % SLOTS];
            put(r->bytes, now_ns(), 8);
            if (bit == IMS) {
                r->type = SIP_SUMMARY;
                r->size = 10;
                put(r->bytes + 8, summary, 2);
            } else {
                r->type = RRC_PDU;
                r->size = 8 + size - RRC_V30_HEADER;
                memcpy(r->bytes + 8, p + RRC_V30_HEADER, size - RRC_V30_HEADER);
            }
            pthread_mutex_unlock(&lock);
            return;
        }
        pthread_mutex_unlock(&lock);
    }
    atomic_fetch_add(&counts[DROPPED], 1);
    return;
reject:
    atomic_fetch_add(&counts[reject_reason], 1);
    atomic_fetch_add(&counts[REJECTED], 1);
}

// Writer is single-threaded. Once a write fails, never append to a partial frame.
struct writer { int fd; uint32_t session, seq; int broken; };
static void write_part(struct writer *w, const uint8_t *p, size_t n) {
    uint64_t deadline = now_ns() + 1000000000;
    while (!w->broken && n && now_ns() < deadline) {
        ssize_t sent = write(w->fd, p, n);
        if (sent > 0) { p += sent; n -= (size_t)sent; continue; }
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd fd = { .fd = w->fd, .events = POLLOUT };
            poll(&fd, 1, 50);
            continue;
        }
        break;
    }
    if (n) w->broken = 1;
}
static void frame(struct writer *w, int type, const uint8_t *p, uint32_t n) {
    uint8_t h[18] = {'L','C','I','P',3,(uint8_t)type};
    put(h + 6, w->session, 4); put(h + 10, w->seq++, 4); put(h + 14, n, 4);
    write_part(w, h, sizeof(h));
    write_part(w, p, n);
}
static int drain_one(struct writer *w) {
    Record record;
    pthread_mutex_lock(&lock);
    if (!count) { pthread_mutex_unlock(&lock); return 0; }
    record.type = ring[head].type;
    record.size = ring[head].size;
    memcpy(record.bytes, ring[head].bytes, record.size);
    head = (head + 1) % SLOTS; --count;
    pthread_mutex_unlock(&lock);
    frame(w, record.type, record.bytes, record.size);
    atomic_fetch_add(&counts[w->broken ? WRITE_FAILED : EMITTED], 1);
    return 1;
}

enum { NO_COMMAND = -1, EOF_COMMAND = -2, IO_ERROR = -3 };
static int command(int fd, int timeout) {
    struct pollfd f = { .fd = fd, .events = POLLIN };
    int r = poll(&f, 1, timeout);
    if (r == 0 || (r < 0 && errno == EINTR)) return NO_COMMAND;
    if (r < 0) return IO_ERROR;
    uint8_t byte;
    ssize_t n = read(fd, &byte, 1);
    return n == 1 ? byte : n == 0 ? EOF_COMMAND : errno == EINTR ? NO_COMMAND : IO_ERROR;
}
static int reason(int cmd) {
    return interrupted ? SIGNALLED : cmd == EOF_COMMAND ? PARENT_EOF : cmd == 0 ? STOP :
        cmd == NO_COMMAND ? TIME_LIMIT : BAD_CONTROL;
}

int cellular_session(int control, int output, uint32_t session_id) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, interrupt); signal(SIGHUP, interrupt);
    signal(SIGALRM, SIG_DFL);
    alarm(15); // Also bounds stalled vendor registration.
    int flags = fcntl(output, F_GETFL);
    if (flags < 0 || fcntl(output, F_SETFL, flags | O_NONBLOCK) < 0) return 23;
    struct writer w = { .fd = output, .session = session_id };
    frame(&w, READY, NULL, 0);
    int profile = w.broken ? IO_ERROR : command(control, 14000);
    int why = reason(profile), active = 0, opened = 0, advertised = 0, clean = 1;
    if (profile < LTE || profile > (LTE | IMS) || interrupted) goto finish;
#if CELLULAR_DISABLE_IMS
    if (profile & IMS) { why = BAD_CONTROL; goto finish; }
#endif
    opened = 1;
    if (backend_open(log_record)) { why = BACKEND_ERROR; goto finish; }
    uint8_t cap[9] = { (uint8_t)profile };
    for (int bit = LTE; bit <= IMS; bit <<= 1) {
        if (!(profile & bit)) continue;
        int cmd = command(control, 0);
        if ((cmd != NO_COMMAND && cmd != profile) || interrupted) { why = reason(cmd); goto finish; }
        int rc = backend_config(bit, 1);
        put(cap + (bit == LTE ? 1 : 5), (uint32_t)rc, 4);
        if (rc == DCI_OK) { active |= bit; atomic_store(&enabled, active); }
    }
    frame(&w, CAPABILITY, cap, sizeof(cap));
    advertised = !w.broken;
    if (!active) { why = BACKEND_ERROR; goto finish; }
    const unsigned capture_seconds = 30 * 60;
    alarm(capture_seconds + 15);
    uint64_t deadline = now_ns() + capture_seconds * 1000000000ULL;
    while (!w.broken) {
        int cmd = command(control, 0);
        if ((cmd != NO_COMMAND && cmd != profile) || interrupted) { why = reason(cmd); break; }
        if (now_ns() >= deadline) { why = TIME_LIMIT; break; }
        if (!drain_one(&w)) {
            cmd = command(control, 25);
            if ((cmd != NO_COMMAND && cmd != profile) || interrupted) { why = reason(cmd); break; }
        }
    }
finish:
    alarm(8);
    if (w.broken) why = OUTPUT_ERROR;
    for (int bit = LTE; bit <= IMS; bit <<= 1) {
        if ((active & bit) && backend_config(bit, 0) != DCI_OK) clean = 0;
    }
    if (opened && backend_close()) clean = 0;
    atomic_store(&enabled, 0);
    // Successful release/deinit quiesces callbacks; storage lives until process exit.
    // A failed cleanup is never reported as a clean session, even if IPC is intact.
    if (advertised && clean) while (!w.broken && drain_one(&w)) {}
    pthread_mutex_lock(&lock);
    atomic_fetch_add(&counts[CANCELLED], count);
    count = 0;
    pthread_mutex_unlock(&lock);
    if (w.broken) why = OUTPUT_ERROR;
    if (why >= BACKEND_ERROR) {
        uint8_t error = (uint8_t)why;
        frame(&w, ERROR_FRAME, &error, 1);
    }
    if (!clean) {
        uint8_t error = CLEANUP_ERROR;
        frame(&w, ERROR_FRAME, &error, 1);
    }
    uint8_t counters[NUM_COUNTS * 8];
    for (int i = 0; i < NUM_COUNTS; ++i) put(counters + 8 * i, atomic_load(&counts[i]), 8);
    frame(&w, COUNTERS, counters, sizeof(counters));
    uint8_t end[2] = { (uint8_t)why, (uint8_t)clean };
    frame(&w, END, end, sizeof(end));
    return !clean ? 24 : w.broken ? 23 : why;
}
