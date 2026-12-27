#include "cnet/cnet_sig.h"
#include "cnet/cnet_cbor.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CNET_SIG_MAX_ITEMS 32u

/* ---------------- instance sets ---------------- */

static bool parse_u16_decimal(const char *p, const char *end, uint16_t *out)
{
    if (!p || p >= end) {
        return false;
    }
    uint32_t acc = 0u;
    for (const char *c = p; c < end; c++) {
        if (*c < '0' || *c > '9') {
            return false;
        }
        acc = acc * 10u + (uint32_t)(*c - '0');
        if (acc > 0xFFFFu) {
            return false;
        }
    }
    *out = (uint16_t)acc;
    return true;
}

cnet_status cnet_inst_parse(const char *spec, cnet_inst_set *out)
{
    if (!spec || !out) {
        return CNET_E_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (spec[0] == '\0') {
        out->singleton = true;
        return CNET_OK;
    }

    const char *p = spec;
    while (*p != '\0') {
        if (out->n >= CNET_MAX_INST_RANGES) {
            return CNET_E_INVAL;
        }
        const char *comma = strchr(p, ',');
        const char *tok_end = comma ? comma : (p + strlen(p));
        if (tok_end == p) {
            return CNET_E_INVAL;
        }

        const char *dash = NULL;
        for (const char *q = p; q < tok_end; q++) {
            if (*q == '-') {
                if (dash) {
                    return CNET_E_INVAL;
                }
                dash = q;
            }
        }

        uint16_t lo = 0u, hi = 0u;
        if (dash) {
            if (!parse_u16_decimal(p, dash, &lo) ||
                !parse_u16_decimal(dash + 1, tok_end, &hi) ||
                lo > hi) {
                return CNET_E_INVAL;
            }
        } else {
            if (!parse_u16_decimal(p, tok_end, &lo)) {
                return CNET_E_INVAL;
            }
            hi = lo;
        }

        out->r[out->n].lo = lo;
        out->r[out->n].hi = hi;
        out->n++;

        if (!comma) {
            break;
        }
        p = comma + 1;
        if (*p == '\0') {
            return CNET_E_INVAL;
        }
    }
    return CNET_OK;
}

bool cnet_inst_contains(const cnet_inst_set *s, uint16_t inst)
{
    if (!s) {
        return false;
    }
    if (s->singleton) {
        return inst == 0u;
    }
    for (uint8_t i = 0; i < s->n; i++) {
        if (inst >= s->r[i].lo && inst <= s->r[i].hi) {
            return true;
        }
    }
    return false;
}

/* ---------------- signature parser ---------------- */

typedef enum {
    SIG_U8 = 0,
    SIG_U16,
    SIG_U32,
    SIG_U64,
    SIG_I8,
    SIG_I16,
    SIG_I32,
    SIG_I64,
    SIG_F32,
    SIG_F64,
    SIG_BOOL,
    SIG_STR,
    SIG_BYTES,
    SIG_ENUM
} sig_kind;

typedef struct sig_item {
    const char *name;
    size_t      name_len;
    sig_kind    kind;
    const char *enum_list;
    size_t      enum_list_len;
    size_t      n_enums;
    bool        optional;
} sig_item;

static bool is_ident_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static bool valid_ident(const char *p, size_t len)
{
    if (len == 0u) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (!is_ident_char(p[i])) {
            return false;
        }
    }
    return true;
}

static bool match_tok(const char *p, size_t len, const char *lit)
{
    size_t lit_len = strlen(lit);
    return len == lit_len && memcmp(p, lit, lit_len) == 0;
}

static bool parse_one_item(const char **cursor, sig_item *it)
{
    const char *p = *cursor;
    memset(it, 0, sizeof(*it));

    /* Scan for optional "name:" before type/delimiter. */
    const char *scan = p;
    while (*scan != '\0' && *scan != ',' && *scan != '?' && *scan != '(' && *scan != ':') {
        scan++;
    }
    if (*scan == ':') {
        size_t nlen = (size_t)(scan - p);
        if (!valid_ident(p, nlen)) {
            return false;
        }
        it->name = p;
        it->name_len = nlen;
        p = scan + 1;
    }

    if (strncmp(p, "enum(", 5) == 0) {
        p += 5;
        const char *list_start = p;
        size_t n_enums = 0u;
        for (;;) {
            const char *id_start = p;
            while (is_ident_char(*p)) {
                p++;
            }
            if (p == id_start) {
                return false;
            }
            n_enums++;
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == ')') {
                break;
            }
            return false;
        }
        it->kind = SIG_ENUM;
        it->enum_list = list_start;
        it->enum_list_len = (size_t)(p - list_start);
        it->n_enums = n_enums;
        p++; /* skip ')' */
    } else {
        const char *t_start = p;
        while (*p != '\0' && *p != ',' && *p != '?') {
            p++;
        }
        size_t tlen = (size_t)(p - t_start);
        if (match_tok(t_start, tlen, "u8")) {
            it->kind = SIG_U8;
        } else if (match_tok(t_start, tlen, "u16")) {
            it->kind = SIG_U16;
        } else if (match_tok(t_start, tlen, "u32")) {
            it->kind = SIG_U32;
        } else if (match_tok(t_start, tlen, "u64")) {
            it->kind = SIG_U64;
        } else if (match_tok(t_start, tlen, "i8")) {
            it->kind = SIG_I8;
        } else if (match_tok(t_start, tlen, "i16")) {
            it->kind = SIG_I16;
        } else if (match_tok(t_start, tlen, "i32")) {
            it->kind = SIG_I32;
        } else if (match_tok(t_start, tlen, "i64")) {
            it->kind = SIG_I64;
        } else if (match_tok(t_start, tlen, "f32")) {
            it->kind = SIG_F32;
        } else if (match_tok(t_start, tlen, "f64")) {
            it->kind = SIG_F64;
        } else if (match_tok(t_start, tlen, "bool")) {
            it->kind = SIG_BOOL;
        } else if (match_tok(t_start, tlen, "str")) {
            it->kind = SIG_STR;
        } else if (match_tok(t_start, tlen, "bytes")) {
            it->kind = SIG_BYTES;
        } else {
            return false;
        }
    }

    if (*p == '?') {
        it->optional = true;
        p++;
    }
    if (*p != ',' && *p != '\0') {
        return false;
    }
    *cursor = p;
    return true;
}

static bool parse_sig_all(const char *sig, sig_item *items, size_t max_items,
                          size_t *n_total_out, size_t *n_req_out)
{
    if (!sig) {
        return false;
    }
    size_t total = 0u, req = 0u;
    if (sig[0] == '\0') {
        if (n_total_out) {
            *n_total_out = 0u;
        }
        if (n_req_out) {
            *n_req_out = 0u;
        }
        return true;
    }

    const char *p = sig;
    bool seen_opt = false;
    for (;;) {
        sig_item it;
        if (!parse_one_item(&p, &it)) {
            return false;
        }
        if (it.optional) {
            seen_opt = true;
        } else {
            if (seen_opt) {
                return false;
            }
            req++;
        }
        if (items) {
            if (total >= max_items) {
                return false;
            }
            items[total] = it;
        }
        total++;
        if (*p == '\0') {
            break;
        }
        p++; /* skip ',' */
        if (*p == '\0') {
            return false; /* trailing comma */
        }
    }

    if (n_total_out) {
        *n_total_out = total;
    }
    if (n_req_out) {
        *n_req_out = req;
    }
    return true;
}

cnet_status cnet_sig_syntax_check(const char *sig)
{
    return parse_sig_all(sig, NULL, 0u, NULL, NULL) ? CNET_OK : CNET_E_INVAL;
}

size_t cnet_sig_count(const char *sig, size_t *n_required)
{
    size_t total = 0u, req = 0u;
    if (!parse_sig_all(sig, NULL, 0u, &total, &req)) {
        if (n_required) {
            *n_required = 0u;
        }
        return 0u;
    }
    if (n_required) {
        *n_required = req;
    }
    return total;
}

/* ---------------- argument validator ---------------- */

static bool check_one_arg(cbor_r *r, const sig_item *it)
{
    switch (it->kind) {
    case SIG_U8:
    case SIG_U16:
    case SIG_U32:
    case SIG_U64: {
        uint64_t v = 0u;
        if (!cbor_r_uint(r, &v)) {
            return false;
        }
        if (it->kind == SIG_U8) {
            return v <= 0xFFu;
        }
        if (it->kind == SIG_U16) {
            return v <= 0xFFFFu;
        }
        if (it->kind == SIG_U32) {
            return v <= 0xFFFFFFFFull;
        }
        return true;
    }
    case SIG_I8:
    case SIG_I16:
    case SIG_I32:
    case SIG_I64: {
        int64_t v = 0;
        if (!cbor_r_int(r, &v)) {
            return false;
        }
        if (it->kind == SIG_I8) {
            return v >= INT8_MIN && v <= INT8_MAX;
        }
        if (it->kind == SIG_I16) {
            return v >= INT16_MIN && v <= INT16_MAX;
        }
        if (it->kind == SIG_I32) {
            return v >= INT32_MIN && v <= INT32_MAX;
        }
        return true;
    }
    case SIG_F32:
    case SIG_F64: {
        cbor_type t = cbor_r_peek(r);
        if (t == CBOR_T_FLOAT) {
            double d = 0.0;
            return cbor_r_f64(r, &d);
        }
        if (t == CBOR_T_UINT || t == CBOR_T_NINT) {
            return cbor_r_skip(r);
        }
        return false;
    }
    case SIG_BOOL: {
        bool b = false;
        return cbor_r_bool(r, &b);
    }
    case SIG_STR: {
        const char *s = NULL;
        size_t slen = 0u;
        return cbor_r_tstr(r, &s, &slen);
    }
    case SIG_BYTES: {
        const uint8_t *bp = NULL;
        size_t blen = 0u;
        return cbor_r_bstr(r, &bp, &blen);
    }
    case SIG_ENUM: {
        uint64_t idx = 0u;
        return cbor_r_uint(r, &idx) && idx < it->n_enums;
    }
    default:
        return false;
    }
}

cnet_status cnet_sig_check_args(const char *sig, const uint8_t *cbor_map, size_t n)
{
    if (!sig || (!cbor_map && n > 0u)) {
        return CNET_E_ARGS;
    }
    sig_item items[CNET_SIG_MAX_ITEMS];
    size_t total = 0u, req = 0u;
    if (!parse_sig_all(sig, items, CNET_SIG_MAX_ITEMS, &total, &req)) {
        return CNET_E_ARGS;
    }

    cbor_r r;
    cbor_r_init(&r, cbor_map, n);
    size_t np = 0u;
    if (!cbor_r_map(&r, &np) || np > total) {
        return CNET_E_ARGS;
    }

    uint32_t seen = 0u;
    for (size_t i = 0u; i < np; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(&r, &key) || key == 0u || key > total) {
            return CNET_E_ARGS;
        }
        uint32_t bit = 1u << (uint32_t)(key - 1u);
        if ((seen & bit) != 0u) {
            return CNET_E_ARGS;
        }
        seen |= bit;
        if (!check_one_arg(&r, &items[key - 1u])) {
            return CNET_E_ARGS;
        }
    }

    for (size_t i = 0u; i < total; i++) {
        if (!items[i].optional && (seen & (1u << (uint32_t)i)) == 0u) {
            return CNET_E_ARGS;
        }
    }

    return cbor_r_at_end(&r) ? CNET_OK : CNET_E_ARGS;
}

/* ---------------- kv encoder ---------------- */

static bool parse_u64_lit(const char *val, uint64_t *out)
{
    if (!val || val[0] == '\0') {
        return false;
    }
    int base = 10;
    const char *digits = val;
    if (val[0] == '0' && (val[1] == 'x' || val[1] == 'X')) {
        base = 16;
        digits = val + 2;
        if (*digits == '\0') {
            return false;
        }
    }
    for (const char *c = digits; *c != '\0'; c++) {
        if (base == 10) {
            if (*c < '0' || *c > '9') {
                return false;
            }
        } else {
            if (!isxdigit((unsigned char)*c)) {
                return false;
            }
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(digits, &end, base);
    if (errno == ERANGE || end == digits || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool parse_i64_lit(const char *val, int64_t *out)
{
    if (!val || val[0] == '\0') {
        return false;
    }
    bool neg = false;
    const char *p = val;
    if (*p == '-') {
        neg = true;
        p++;
    } else if (*p == '+') {
        p++;
    }
    uint64_t mag = 0u;
    if (!parse_u64_lit(p, &mag)) {
        return false;
    }
    if (neg) {
        if (mag > (uint64_t)INT64_MAX + 1ull) {
            return false;
        }
        if (mag == (uint64_t)INT64_MAX + 1ull) {
            *out = INT64_MIN;
        } else {
            *out = -(int64_t)mag;
        }
    } else {
        if (mag > (uint64_t)INT64_MAX) {
            return false;
        }
        *out = (int64_t)mag;
    }
    return true;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static cnet_status encode_kv_value(cbor_w *w, const sig_item *it, const char *val)
{
    switch (it->kind) {
    case SIG_U8:
    case SIG_U16:
    case SIG_U32:
    case SIG_U64: {
        uint64_t v = 0u;
        if (!parse_u64_lit(val, &v)) {
            return CNET_E_ARGS;
        }
        if ((it->kind == SIG_U8 && v > 0xFFu) ||
            (it->kind == SIG_U16 && v > 0xFFFFu) ||
            (it->kind == SIG_U32 && v > 0xFFFFFFFFull)) {
            return CNET_E_ARGS;
        }
        cbor_w_uint(w, v);
        break;
    }
    case SIG_I8:
    case SIG_I16:
    case SIG_I32:
    case SIG_I64: {
        int64_t v = 0;
        if (!parse_i64_lit(val, &v)) {
            return CNET_E_ARGS;
        }
        if ((it->kind == SIG_I8 && (v < INT8_MIN || v > INT8_MAX)) ||
            (it->kind == SIG_I16 && (v < INT16_MIN || v > INT16_MAX)) ||
            (it->kind == SIG_I32 && (v < INT32_MIN || v > INT32_MAX))) {
            return CNET_E_ARGS;
        }
        cbor_w_int(w, v);
        break;
    }
    case SIG_F32:
    case SIG_F64: {
        if (val[0] == '\0' || isspace((unsigned char)val[0])) {
            return CNET_E_ARGS;
        }
        errno = 0;
        char *end = NULL;
        double d = strtod(val, &end);
        if (errno == ERANGE || end == val || *end != '\0') {
            return CNET_E_ARGS;
        }
        if (it->kind == SIG_F32) {
            cbor_w_f32(w, (float)d);
        } else {
            cbor_w_f64(w, d);
        }
        break;
    }
    case SIG_BOOL: {
        if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0) {
            cbor_w_bool(w, true);
        } else if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0) {
            cbor_w_bool(w, false);
        } else {
            return CNET_E_ARGS;
        }
        break;
    }
    case SIG_STR:
        cbor_w_cstr(w, val);
        break;
    case SIG_BYTES: {
        size_t slen = strlen(val);
        if ((slen & 1u) != 0u) {
            return CNET_E_ARGS;
        }
        size_t blen = slen / 2u;
        uint8_t stack_buf[256];
        for (size_t i = 0u; i < slen; i++) {
            if (hex_val(val[i]) < 0) {
                return CNET_E_ARGS;
            }
        }
        /* Write major-2 header by encoding empty or writing in chunks? Use cbor_w_bstr via small chunks
         * or encode directly when blen <= sizeof(stack_buf), else write header + raw bytes! */
        if (blen <= sizeof(stack_buf)) {
            for (size_t i = 0u; i < blen; i++) {
                stack_buf[i] = (uint8_t)((hex_val(val[2u * i]) << 4) | hex_val(val[2u * i + 1u]));
            }
            cbor_w_bstr(w, stack_buf, blen);
        } else {
            /* Encode CBOR bstr header directly using cbor_w_tstr trick? No, compute header in tmp. */
            uint8_t hdr[9];
            size_t hlen = 0u;
            if (blen <= 0xFFu) {
                hdr[0] = (uint8_t)((2u << 5) | 24u);
                hdr[1] = (uint8_t)blen;
                hlen = 2u;
            } else if (blen <= 0xFFFFu) {
                hdr[0] = (uint8_t)((2u << 5) | 25u);
                hdr[1] = (uint8_t)(blen >> 8);
                hdr[2] = (uint8_t)blen;
                hlen = 3u;
            } else {
                hdr[0] = (uint8_t)((2u << 5) | 26u);
                hdr[1] = (uint8_t)(blen >> 24);
                hdr[2] = (uint8_t)(blen >> 16);
                hdr[3] = (uint8_t)(blen >> 8);
                hdr[4] = (uint8_t)blen;
                hlen = 5u;
            }
            cbor_w_raw(w, hdr, hlen);
            for (size_t i = 0u; i < blen && cbor_w_ok(w); i++) {
                uint8_t b = (uint8_t)((hex_val(val[2u * i]) << 4) | hex_val(val[2u * i + 1u]));
                cbor_w_raw(w, &b, 1u);
            }
        }
        break;
    }
    case SIG_ENUM: {
        size_t vlen = strlen(val);
        const char *ep = it->enum_list;
        const char *eend = ep + it->enum_list_len;
        size_t idx = 0u;
        bool matched = false;
        while (ep < eend) {
            const char *c = ep;
            while (c < eend && *c != ',') {
                c++;
            }
            size_t elen = (size_t)(c - ep);
            if (elen == vlen && memcmp(ep, val, vlen) == 0) {
                matched = true;
                break;
            }
            idx++;
            ep = (c < eend) ? (c + 1) : eend;
        }
        if (!matched) {
            uint64_t num = 0u;
            if (!parse_u64_lit(val, &num) || num >= it->n_enums) {
                return CNET_E_ARGS;
            }
            idx = (size_t)num;
        }
        cbor_w_uint(w, (uint64_t)idx);
        break;
    }
    default:
        return CNET_E_ARGS;
    }
    return cbor_w_ok(w) ? CNET_OK : CNET_E_OVERFLOW;
}

cnet_status cnet_sig_encode_kv(const char *sig, const char *const *kv, size_t n_kv,
                               uint8_t *out, size_t cap, size_t *out_len)
{
    if (!sig || !out_len || (!out && cap > 0u) || (n_kv > 0u && !kv)) {
        return CNET_E_ARGS;
    }

    sig_item items[CNET_SIG_MAX_ITEMS];
    size_t total = 0u, req = 0u;
    if (!parse_sig_all(sig, items, CNET_SIG_MAX_ITEMS, &total, &req)) {
        return CNET_E_ARGS;
    }

    const char *vals[CNET_SIG_MAX_ITEMS];
    memset(vals, 0, sizeof(vals));

    for (size_t j = 0u; j < n_kv; j++) {
        if (!kv[j]) {
            return CNET_E_ARGS;
        }
        const char *eq = strchr(kv[j], '=');
        if (!eq || eq == kv[j]) {
            return CNET_E_ARGS;
        }
        size_t klen = (size_t)(eq - kv[j]);
        const char *val = eq + 1;

        size_t match_idx = total;
        for (size_t i = 0u; i < total; i++) {
            if (items[i].name_len > 0u) {
                if (items[i].name_len == klen && memcmp(items[i].name, kv[j], klen) == 0) {
                    match_idx = i;
                    break;
                }
            } else {
                char pos_buf[16];
                int pn = snprintf(pos_buf, sizeof(pos_buf), "%zu", i + 1u);
                if (pn > 0 && (size_t)pn == klen && memcmp(pos_buf, kv[j], klen) == 0) {
                    match_idx = i;
                    break;
                }
            }
        }
        if (match_idx >= total || vals[match_idx] != NULL) {
            return CNET_E_ARGS;
        }
        vals[match_idx] = val;
    }

    size_t present_count = 0u;
    for (size_t i = 0u; i < total; i++) {
        if (vals[i] != NULL) {
            present_count++;
        } else if (!items[i].optional) {
            return CNET_E_ARGS;
        }
    }

    cbor_w w;
    cbor_w_init(&w, out, cap);
    cbor_w_map(&w, present_count);
    if (!cbor_w_ok(&w)) {
        return CNET_E_OVERFLOW;
    }
    for (size_t i = 0u; i < total; i++) {
        if (vals[i] == NULL) {
            continue;
        }
        cbor_w_uint(&w, (uint64_t)(i + 1u));
        cnet_status st = encode_kv_value(&w, &items[i], vals[i]);
        if (st != CNET_OK) {
            return st;
        }
    }
    if (!cbor_w_ok(&w)) {
        return CNET_E_OVERFLOW;
    }
    *out_len = cbor_w_len(&w);
    return CNET_OK;
}
