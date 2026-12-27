#include "cnet/cnet_cbor.h"

#include <limits.h>
#include <string.h>

#define CNET_CBOR_MAX_SKIP_DEPTH 8

/* ---------------- writer helpers ---------------- */

static void w_fail(cbor_w *w)
{
    if (w) {
        w->ok = false;
    }
}

static bool w_reserve(cbor_w *w, size_t need)
{
    if (!w || !w->ok) {
        return false;
    }
    if (!w->buf && need > 0) {
        w->ok = false;
        return false;
    }
    if (need > w->cap - w->len) {
        w->ok = false;
        return false;
    }
    return true;
}

static void w_head(cbor_w *w, uint8_t major, uint64_t val)
{
    uint8_t tmp[9];
    size_t n = 0;
    uint8_t maj = (uint8_t)((major & 0x07u) << 5);

    if (val < 24u) {
        tmp[0] = (uint8_t)(maj | (uint8_t)val);
        n = 1;
    } else if (val <= 0xFFu) {
        tmp[0] = (uint8_t)(maj | 24u);
        tmp[1] = (uint8_t)val;
        n = 2;
    } else if (val <= 0xFFFFu) {
        tmp[0] = (uint8_t)(maj | 25u);
        tmp[1] = (uint8_t)(val >> 8);
        tmp[2] = (uint8_t)val;
        n = 3;
    } else if (val <= 0xFFFFFFFFull) {
        tmp[0] = (uint8_t)(maj | 26u);
        tmp[1] = (uint8_t)(val >> 24);
        tmp[2] = (uint8_t)(val >> 16);
        tmp[3] = (uint8_t)(val >> 8);
        tmp[4] = (uint8_t)val;
        n = 5;
    } else {
        tmp[0] = (uint8_t)(maj | 27u);
        tmp[1] = (uint8_t)(val >> 56);
        tmp[2] = (uint8_t)(val >> 48);
        tmp[3] = (uint8_t)(val >> 40);
        tmp[4] = (uint8_t)(val >> 32);
        tmp[5] = (uint8_t)(val >> 24);
        tmp[6] = (uint8_t)(val >> 16);
        tmp[7] = (uint8_t)(val >> 8);
        tmp[8] = (uint8_t)val;
        n = 9;
    }

    if (!w_reserve(w, n)) {
        return;
    }
    memcpy(w->buf + w->len, tmp, n);
    w->len += n;
}

void cbor_w_init(cbor_w *w, uint8_t *buf, size_t cap)
{
    if (!w) {
        return;
    }
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != NULL || cap == 0);
}

bool cbor_w_ok(const cbor_w *w)
{
    return w != NULL && w->ok;
}

size_t cbor_w_len(const cbor_w *w)
{
    return w ? w->len : 0u;
}

void cbor_w_uint(cbor_w *w, uint64_t v)
{
    w_head(w, 0u, v);
}

void cbor_w_int(cbor_w *w, int64_t v)
{
    if (v >= 0) {
        w_head(w, 0u, (uint64_t)v);
    } else {
        /* Compute (-1 - v) safely without signed overflow at INT64_MIN. */
        uint64_t mag = (uint64_t)(-(v + 1));
        w_head(w, 1u, mag);
    }
}

void cbor_w_bool(cbor_w *w, bool v)
{
    if (!w_reserve(w, 1u)) {
        return;
    }
    w->buf[w->len++] = v ? 0xF5u : 0xF4u;
}

void cbor_w_null(cbor_w *w)
{
    if (!w_reserve(w, 1u)) {
        return;
    }
    w->buf[w->len++] = 0xF6u;
}

void cbor_w_f32(cbor_w *w, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    if (!w_reserve(w, 5u)) {
        return;
    }
    w->buf[w->len++] = 0xFAu;
    w->buf[w->len++] = (uint8_t)(bits >> 24);
    w->buf[w->len++] = (uint8_t)(bits >> 16);
    w->buf[w->len++] = (uint8_t)(bits >> 8);
    w->buf[w->len++] = (uint8_t)bits;
}

void cbor_w_f64(cbor_w *w, double v)
{
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    if (!w_reserve(w, 9u)) {
        return;
    }
    w->buf[w->len++] = 0xFBu;
    w->buf[w->len++] = (uint8_t)(bits >> 56);
    w->buf[w->len++] = (uint8_t)(bits >> 48);
    w->buf[w->len++] = (uint8_t)(bits >> 40);
    w->buf[w->len++] = (uint8_t)(bits >> 32);
    w->buf[w->len++] = (uint8_t)(bits >> 24);
    w->buf[w->len++] = (uint8_t)(bits >> 16);
    w->buf[w->len++] = (uint8_t)(bits >> 8);
    w->buf[w->len++] = (uint8_t)bits;
}

void cbor_w_bstr(cbor_w *w, const void *p, size_t n)
{
    if (n > 0 && !p) {
        w_fail(w);
        return;
    }
    w_head(w, 2u, (uint64_t)n);
    if (!w_reserve(w, n)) {
        return;
    }
    if (n > 0) {
        memcpy(w->buf + w->len, p, n);
        w->len += n;
    }
}

void cbor_w_tstr(cbor_w *w, const char *s, size_t n)
{
    if (n > 0 && !s) {
        w_fail(w);
        return;
    }
    w_head(w, 3u, (uint64_t)n);
    if (!w_reserve(w, n)) {
        return;
    }
    if (n > 0) {
        memcpy(w->buf + w->len, s, n);
        w->len += n;
    }
}

void cbor_w_cstr(cbor_w *w, const char *s)
{
    if (!s) {
        w_fail(w);
        return;
    }
    cbor_w_tstr(w, s, strlen(s));
}

void cbor_w_array(cbor_w *w, size_t n)
{
    w_head(w, 4u, (uint64_t)n);
}

void cbor_w_map(cbor_w *w, size_t n)
{
    w_head(w, 5u, (uint64_t)n);
}

void cbor_w_raw(cbor_w *w, const void *p, size_t n)
{
    if (n > 0 && !p) {
        w_fail(w);
        return;
    }
    if (!w_reserve(w, n)) {
        return;
    }
    if (n > 0) {
        memcpy(w->buf + w->len, p, n);
        w->len += n;
    }
}

/* ---------------- reader helpers ---------------- */

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t read_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static bool read_head(const uint8_t *p, const uint8_t *end,
                      uint8_t *major_out, uint8_t *ai_out, uint64_t *val_out,
                      const uint8_t **next_out)
{
    if (!p || !end || p >= end) {
        return false;
    }
    size_t rem = (size_t)(end - p);
    uint8_t ib = p[0];
    uint8_t major = (uint8_t)(ib >> 5);
    uint8_t ai = (uint8_t)(ib & 0x1Fu);
    uint64_t val = 0;
    size_t need = 1u;

    if (ai < 24u) {
        val = ai;
    } else if (ai == 24u) {
        need = 2u;
        if (rem < need) {
            return false;
        }
        val = p[1];
    } else if (ai == 25u) {
        need = 3u;
        if (rem < need) {
            return false;
        }
        val = read_be16(p + 1);
    } else if (ai == 26u) {
        need = 5u;
        if (rem < need) {
            return false;
        }
        val = read_be32(p + 1);
    } else if (ai == 27u) {
        need = 9u;
        if (rem < need) {
            return false;
        }
        val = read_be64(p + 1);
    } else {
        /* Reject ai 28..30 (reserved) and 31 (indefinite / break). */
        return false;
    }

    *major_out = major;
    *ai_out = ai;
    *val_out = val;
    *next_out = p + need;
    return true;
}

static double decode_f16(uint16_t half)
{
    uint64_t sign = (uint64_t)((half >> 15) & 1u);
    uint32_t exp = (uint32_t)((half >> 10) & 0x1Fu);
    uint32_t mant = (uint32_t)(half & 0x3FFu);
    uint64_t bits = 0;

    if (exp == 0u) {
        if (mant == 0u) {
            bits = sign << 63;
            double d = 0.0;
            memcpy(&d, &bits, sizeof(d));
            return d;
        }
        double sub = (double)mant * (1.0 / 16777216.0);
        return sign ? -sub : sub;
    }
    if (exp == 31u) {
        bits = (sign << 63) | (0x7FFull << 52) | ((uint64_t)mant << 42);
    } else {
        bits = (sign << 63) | ((uint64_t)(exp - 15u + 1023u) << 52) | ((uint64_t)mant << 42);
    }
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    return d;
}

static bool r_fail(cbor_r *r)
{
    if (r) {
        r->err = true;
    }
    return false;
}

void cbor_r_init(cbor_r *r, const void *p, size_t n)
{
    if (!r) {
        return;
    }
    if (!p && n > 0) {
        r->p = NULL;
        r->end = NULL;
        r->err = true;
        return;
    }
    r->p = (const uint8_t *)p;
    r->end = r->p ? (r->p + n) : NULL;
    r->err = false;
}

size_t cbor_r_remaining(const cbor_r *r)
{
    if (!r || r->err || !r->p || !r->end || r->p > r->end) {
        return 0u;
    }
    return (size_t)(r->end - r->p);
}

bool cbor_r_at_end(const cbor_r *r)
{
    return r != NULL && !r->err && r->p == r->end;
}

cbor_type cbor_r_peek(const cbor_r *r)
{
    if (!r || r->err) {
        return CBOR_T_ERR;
    }
    if (r->p == r->end) {
        return CBOR_T_END;
    }
    if (!r->p || !r->end || r->p > r->end) {
        return CBOR_T_ERR;
    }
    uint8_t ib = *r->p;
    uint8_t major = (uint8_t)(ib >> 5);
    uint8_t ai = (uint8_t)(ib & 0x1Fu);

    switch (major) {
    case 0:
        return (ai <= 27u) ? CBOR_T_UINT : CBOR_T_ERR;
    case 1:
        return (ai <= 27u) ? CBOR_T_NINT : CBOR_T_ERR;
    case 2:
        return (ai <= 27u) ? CBOR_T_BSTR : CBOR_T_ERR;
    case 3:
        return (ai <= 27u) ? CBOR_T_TSTR : CBOR_T_ERR;
    case 4:
        return (ai <= 27u) ? CBOR_T_ARRAY : CBOR_T_ERR;
    case 5:
        return (ai <= 27u) ? CBOR_T_MAP : CBOR_T_ERR;
    case 6:
        return CBOR_T_ERR;
    case 7:
        if (ai == 20u || ai == 21u) {
            return CBOR_T_BOOL;
        }
        if (ai == 22u) {
            return CBOR_T_NULL;
        }
        if (ai == 25u || ai == 26u || ai == 27u) {
            return CBOR_T_FLOAT;
        }
        return CBOR_T_ERR;
    default:
        return CBOR_T_ERR;
    }
}

bool cbor_r_uint(cbor_r *r, uint64_t *v)
{
    if (!r || r->err || !v) {
        return r_fail(r);
    }
    uint8_t major = 0, ai = 0;
    uint64_t val = 0;
    const uint8_t *next = NULL;
    if (!read_head(r->p, r->end, &major, &ai, &val, &next) || major != 0u) {
        return r_fail(r);
    }
    *v = val;
    r->p = next;
    return true;
}

bool cbor_r_int(cbor_r *r, int64_t *v)
{
    if (!r || r->err || !v) {
        return r_fail(r);
    }
    uint8_t major = 0, ai = 0;
    uint64_t val = 0;
    const uint8_t *next = NULL;
    if (!read_head(r->p, r->end, &major, &ai, &val, &next)) {
        return r_fail(r);
    }
    if (major == 0u) {
        if (val > (uint64_t)INT64_MAX) {
            return r_fail(r);
        }
        *v = (int64_t)val;
        r->p = next;
        return true;
    }
    if (major == 1u) {
        if (val > (uint64_t)INT64_MAX) {
            return r_fail(r);
        }
        *v = -1 - (int64_t)val;
        r->p = next;
        return true;
    }
    return r_fail(r);
}

bool cbor_r_bool(cbor_r *r, bool *v)
{
    if (!r || r->err || !v || r->p >= r->end) {
        return r_fail(r);
    }
    uint8_t ib = *r->p;
    if (ib == 0xF4u) {
        *v = false;
        r->p++;
        return true;
    }
    if (ib == 0xF5u) {
        *v = true;
        r->p++;
        return true;
    }
    return r_fail(r);
}

bool cbor_r_f64(cbor_r *r, double *v)
{
    if (!r || r->err || !v) {
        return r_fail(r);
    }
    uint8_t major = 0, ai = 0;
    uint64_t val = 0;
    const uint8_t *next = NULL;
    if (!read_head(r->p, r->end, &major, &ai, &val, &next) || major != 7u) {
        return r_fail(r);
    }
    if (ai == 25u) {
        *v = decode_f16((uint16_t)val);
    } else if (ai == 26u) {
        uint32_t u = (uint32_t)val;
        float f = 0.0f;
        memcpy(&f, &u, sizeof(f));
        *v = (double)f;
    } else if (ai == 27u) {
        double d = 0.0;
        memcpy(&d, &val, sizeof(d));
        *v = d;
    } else {
        return r_fail(r);
    }
    r->p = next;
    return true;
}

static bool r_str_common(cbor_r *r, uint8_t want_major, const uint8_t **p, size_t *n)
{
    if (!r || r->err || !p || !n) {
        return r_fail(r);
    }
    uint8_t major = 0, ai = 0;
    uint64_t val = 0;
    const uint8_t *next = NULL;
    if (!read_head(r->p, r->end, &major, &ai, &val, &next) || major != want_major) {
        return r_fail(r);
    }
    size_t rem = (size_t)(r->end - next);
    if (val > rem) {
        return r_fail(r);
    }
    *p = next;
    *n = (size_t)val;
    r->p = next + (size_t)val;
    return true;
}

bool cbor_r_bstr(cbor_r *r, const uint8_t **p, size_t *n)
{
    return r_str_common(r, 2u, p, n);
}

bool cbor_r_tstr(cbor_r *r, const char **p, size_t *n)
{
    const uint8_t *bp = NULL;
    if (!r_str_common(r, 3u, &bp, n)) {
        return false;
    }
    *p = (const char *)bp;
    return true;
}

bool cbor_r_array(cbor_r *r, size_t *n)
{
    if (!r || r->err || !n) {
        return r_fail(r);
    }
    uint8_t major = 0, ai = 0;
    uint64_t val = 0;
    const uint8_t *next = NULL;
    if (!read_head(r->p, r->end, &major, &ai, &val, &next) || major != 4u) {
        return r_fail(r);
    }
    size_t rem = (size_t)(r->end - next);
    if (val > rem) {
        return r_fail(r);
    }
    *n = (size_t)val;
    r->p = next;
    return true;
}

bool cbor_r_map(cbor_r *r, size_t *n)
{
    if (!r || r->err || !n) {
        return r_fail(r);
    }
    uint8_t major = 0, ai = 0;
    uint64_t val = 0;
    const uint8_t *next = NULL;
    if (!read_head(r->p, r->end, &major, &ai, &val, &next) || major != 5u) {
        return r_fail(r);
    }
    size_t rem = (size_t)(r->end - next);
    if (val > rem / 2u) {
        return r_fail(r);
    }
    *n = (size_t)val;
    r->p = next;
    return true;
}

bool cbor_r_skip(cbor_r *r)
{
    if (!r || r->err) {
        return r_fail(r);
    }
    const uint8_t *cur = r->p;
    size_t rem_stack[CNET_CBOR_MAX_SKIP_DEPTH + 1];
    int depth = 0;
    rem_stack[0] = 1u;

    while (depth >= 0) {
        if (rem_stack[depth] == 0u) {
            depth--;
            continue;
        }
        rem_stack[depth]--;

        uint8_t major = 0, ai = 0;
        uint64_t val = 0;
        const uint8_t *next = NULL;
        if (!read_head(cur, r->end, &major, &ai, &val, &next)) {
            return r_fail(r);
        }
        cur = next;

        switch (major) {
        case 0:
        case 1:
            break;
        case 2:
        case 3: {
            size_t avail = (size_t)(r->end - cur);
            if (val > avail) {
                return r_fail(r);
            }
            cur += (size_t)val;
            break;
        }
        case 4:
        case 5: {
            size_t avail = (size_t)(r->end - cur);
            size_t items = 0;
            if (major == 4u) {
                if (val > avail) {
                    return r_fail(r);
                }
                items = (size_t)val;
            } else {
                if (val > avail / 2u) {
                    return r_fail(r);
                }
                items = (size_t)(val * 2u);
            }
            if (depth >= CNET_CBOR_MAX_SKIP_DEPTH) {
                return r_fail(r);
            }
            if (items > 0u) {
                depth++;
                rem_stack[depth] = items;
            }
            break;
        }
        case 6:
            return r_fail(r);
        case 7:
            if (!(ai == 20u || ai == 21u || ai == 22u || ai == 25u || ai == 26u || ai == 27u)) {
                return r_fail(r);
            }
            break;
        default:
            return r_fail(r);
        }
    }

    r->p = cur;
    return true;
}

bool cbor_r_item_raw(cbor_r *r, const uint8_t **p, size_t *n)
{
    if (!r || r->err || !p || !n) {
        return r_fail(r);
    }
    const uint8_t *start = r->p;
    if (!cbor_r_skip(r)) {
        return false;
    }
    *p = start;
    *n = (size_t)(r->p - start);
    return true;
}
