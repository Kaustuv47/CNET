/* cnet_sig.h - instance sets and the argument-signature mini-language.
 *
 * Signature grammar:   sig  := "" | item ("," item)*
 *                      item := [ name ":" ] type [ "?" ]            ("?" only on trailing items)
 *                      type := "u8"|"u16"|"u32"|"u64"|"i8"|"i16"|"i32"|"i64"|"f32"|"f64"|"bool"|"str"|"bytes"
 *                            | "enum(" ident ("," ident)* ")"
 *                      name, ident := [a-z0-9_]+
 * The check functions walk the signature string and the CBOR array in lockstep; they allocate nothing.
 */
#ifndef CNET_SIG_H
#define CNET_SIG_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"

/* ---- instance sets: "1-2,4-5,18-19" ; "" means singleton (only instance 0 is valid) ---- */
typedef struct cnet_range { uint16_t lo, hi; } cnet_range;
typedef struct cnet_inst_set {
    cnet_range r[CNET_MAX_INST_RANGES];
    uint8_t    n;
    bool       singleton;
} cnet_inst_set;

cnet_status cnet_inst_parse(const char *spec, cnet_inst_set *out);   /* CNET_E_INVAL on bad syntax or too many ranges */
bool        cnet_inst_contains(const cnet_inst_set *s, uint16_t inst);

/* ---- signatures ---- */
cnet_status cnet_sig_syntax_check(const char *sig);                  /* registration-time validation */
size_t      cnet_sig_count(const char *sig, size_t *n_required);     /* number of items; required = items without "?" */
/* cbor_map is one complete CBOR map item {arg_id: value, ...} (1-based parameter IDs).
 * CNET_E_ARGS on unknown/duplicate key, missing required parameter, or type/range mismatch.
 * Ranges: u8..u64 / i8..i64 are range-checked; f32/f64 accept any CBOR float or integer;
 * enum accepts an unsigned index < number of identifiers; bool accepts only true/false. */
cnet_status cnet_sig_check_args(const char *sig, const uint8_t *cbor_map, size_t n);
/* Builds a CBOR map {arg_id: value, ...} from "name=value" strings (CLI form). Items are matched by name
 * (or 1-based position); enum values may be given by identifier or index. Omitted optional args are absent. */
cnet_status cnet_sig_encode_kv(const char *sig, const char *const *kv, size_t n_kv,
                               uint8_t *out, size_t cap, size_t *out_len);

#endif /* CNET_SIG_H */
