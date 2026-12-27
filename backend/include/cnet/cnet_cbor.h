/* cnet_cbor.h - minimal deterministic CBOR (RFC 8949 subset). Own implementation, no dependencies.
 * Encoder: definite lengths only, shortest-form integers, floats always as f64 unless cbor_w_f32 is used.
 * Decoder: definite lengths only; rejects indefinite lengths, tags, and reserved simple values;
 *          accepts non-shortest integer forms; every read is bounds-checked; max nesting depth 8 for skip. */
#ifndef CNET_CBOR_H
#define CNET_CBOR_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* ---------------- writer ---------------- */
typedef struct cbor_w {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     ok;       /* becomes false on the first overflow; later writes are no-ops */
} cbor_w;

void   cbor_w_init(cbor_w *w, uint8_t *buf, size_t cap);
bool   cbor_w_ok(const cbor_w *w);
size_t cbor_w_len(const cbor_w *w);

void cbor_w_uint(cbor_w *w, uint64_t v);
void cbor_w_int(cbor_w *w, int64_t v);
void cbor_w_bool(cbor_w *w, bool v);
void cbor_w_null(cbor_w *w);
void cbor_w_f32(cbor_w *w, float v);
void cbor_w_f64(cbor_w *w, double v);
void cbor_w_bstr(cbor_w *w, const void *p, size_t n);
void cbor_w_tstr(cbor_w *w, const char *s, size_t n);
void cbor_w_cstr(cbor_w *w, const char *s);           /* tstr of strlen(s) */
void cbor_w_array(cbor_w *w, size_t n);               /* header only; caller writes n items */
void cbor_w_map(cbor_w *w, size_t n);                 /* header only; caller writes n key/value pairs */
void cbor_w_raw(cbor_w *w, const void *p, size_t n);  /* append already-encoded CBOR */

/* ---------------- reader ---------------- */
typedef struct cbor_r {
    const uint8_t *p;
    const uint8_t *end;
    bool           err;   /* sticky; set by any failed read; on failure p is NOT advanced */
} cbor_r;

typedef enum {
    CBOR_T_UINT, CBOR_T_NINT, CBOR_T_BSTR, CBOR_T_TSTR, CBOR_T_ARRAY, CBOR_T_MAP,
    CBOR_T_BOOL, CBOR_T_NULL, CBOR_T_FLOAT,
    CBOR_T_END,   /* no more bytes */
    CBOR_T_ERR    /* unsupported or malformed item at p */
} cbor_type;

void      cbor_r_init(cbor_r *r, const void *p, size_t n);
cbor_type cbor_r_peek(const cbor_r *r);
size_t    cbor_r_remaining(const cbor_r *r);
bool      cbor_r_at_end(const cbor_r *r);

bool cbor_r_uint(cbor_r *r, uint64_t *v);
bool cbor_r_int(cbor_r *r, int64_t *v);                       /* accepts UINT <= INT64_MAX and NINT */
bool cbor_r_bool(cbor_r *r, bool *v);
bool cbor_r_f64(cbor_r *r, double *v);                        /* accepts f16/f32/f64 */
bool cbor_r_bstr(cbor_r *r, const uint8_t **p, size_t *n);    /* points into the input buffer */
bool cbor_r_tstr(cbor_r *r, const char **p, size_t *n);       /* NOT NUL-terminated; UTF-8 not validated */
bool cbor_r_array(cbor_r *r, size_t *n);                      /* consumes header only */
bool cbor_r_map(cbor_r *r, size_t *n);                        /* consumes header only (n = pairs) */
bool cbor_r_skip(cbor_r *r);                                  /* skips one complete item incl. nested */
bool cbor_r_item_raw(cbor_r *r, const uint8_t **p, size_t *n);/* returns the bytes of the next item and skips it */

#endif /* CNET_CBOR_H */
