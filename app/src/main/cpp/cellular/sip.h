#ifndef CELLULAR_SIP_H
#define CELLULAR_SIP_H

#include <stdint.h>
#include <string.h>
#include "rrc.h"

// Deliberately narrow admission, not a general SIP parser. No substring search in
// headers, Call-ID, or body for something that looks like a request/status line.
// The only result that may leave this callback is one of the numeric wire values.
enum sip_check { SIP_LENGTH, SIP_VERSION, SIP_TERMINATORS, SIP_START_LINE, SIP_HEADERS_BODY };
// On failure, report only the first failed validation stage (never field values).
static inline unsigned sip_summary(const uint8_t *p, int size, enum sip_check *reason) {
    *reason = SIP_LENGTH;
    if (size < 28) return 0;
    if (p[12] != 1) { *reason = SIP_VERSION; return 0; }
    int id = p[15], declared = cellular_le16(p + 16), logged = cellular_le16(p + 18);
    if (!id || logged < 5 || declared != logged || 28 + id + logged != size) return 0;
    *reason = SIP_TERMINATORS;
    if (p[28 + id - 1] != 0 || p[size - 1] != 0) return 0;
    *reason = SIP_START_LINE;
    const uint8_t *s = p + 28 + id, *end = p + size - 1;
    const uint8_t *cr = memchr(s, '\r', (size_t)(end - s));
    if (!cr || cr + 1 >= end || cr[1] != '\n') return 0;
    for (const uint8_t *c = s; c < cr; ++c) if (*c < ' ' || *c > '~') return 0;
    unsigned value = 0;
    if (cr - s >= 12 && !memcmp(s, "SIP/2.0 ", 8)) {
        if (s[8] < '1' || s[8] > '6' || s[9] < '0' || s[9] > '9' ||
            s[10] < '0' || s[10] > '9' || s[11] != ' ') return 0;
        value = (s[8] - '0') * 100 + (s[9] - '0') * 10 + s[10] - '0';
    } else {
        static const char *const methods[] = {"INVITE", "ACK", "BYE", "CANCEL", "REGISTER",
            "OPTIONS", "PRACK", "UPDATE", "SUBSCRIBE", "NOTIFY", "INFO", "MESSAGE", "REFER", "PUBLISH"};
        if (cr - s < 10 || memcmp(cr - 8, " SIP/2.0", 8)) return 0;
        const uint8_t *sp = memchr(s, ' ', (size_t)(cr - 8 - s));
        if (!sp || sp + 1 == cr - 8 || memchr(sp + 1, ' ', (size_t)(cr - 8 - sp - 1))) return 0;
        // IMS request-target schemes only. Never copy the target.
        const uint8_t *uri = sp + 1;
        size_t len = (size_t)(cr - 8 - uri);
        if (!((len > 4 && (!memcmp(uri, "sip:", 4) || !memcmp(uri, "tel:", 4))) ||
              (len > 5 && !memcmp(uri, "sips:", 5)))) return 0;
        for (unsigned i = 0; i < sizeof(methods) / sizeof(*methods); ++i)
            if (strlen(methods[i]) == (size_t)(sp - s) && !memcmp(s, methods[i], sp - s)) { value = i + 1; break; }
        if (!value) return 0;
    }
    // Require a complete header block. If the body has a length (including compact
    // l:), require an exact match; a classified start line alone is not enough.
    *reason = SIP_HEADERS_BODY;
    int body = -1;
    for (s = cr + 2; s < end; s = cr + 2) {
        cr = memchr(s, '\r', (size_t)(end - s));
        if (!cr || cr + 1 >= end || cr[1] != '\n') return 0;
        if (cr == s) return end - (cr + 2) == (body < 0 ? 0 : body) ? value : 0;
        const uint8_t *colon = memchr(s, ':', (size_t)(cr - s));
        if (!colon || colon == s) return 0;
        const uint8_t *name_end = colon;
        while (name_end > s && (name_end[-1] == ' ' || name_end[-1] == '\t')) --name_end;
        if (name_end == s) return 0;
        for (const uint8_t *c = s; c < name_end; ++c) {
            if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') ||
                  (*c && strchr("-.!%*_+`'~", *c)))) return 0;
        }
        for (const uint8_t *c = colon + 1; c < cr; ++c) if (*c < ' ' && *c != '\t') return 0;
        const char *key = "content-length";
        size_t n = (size_t)(name_end - s), i = 0;
        if (n == 1 && (s[0] | 32) == 'l') key = "l";
        if (n != strlen(key)) continue;
        while (i < n && (s[i] | 32) == key[i]) ++i;
        if (i != n) continue;
        if (body >= 0) return 0;
        const uint8_t *c = colon + 1;
        while (c < cr && (*c == ' ' || *c == '\t')) ++c;
        if (c == cr || *c < '0' || *c > '9') return 0;
        body = 0;
        while (c < cr && *c >= '0' && *c <= '9') {
            body = body * 10 + *c++ - '0';
            if (body > logged) return 0;
        }
        while (c < cr && (*c == ' ' || *c == '\t')) ++c;
        if (c != cr) return 0;
    }
    return 0;
}
#endif
