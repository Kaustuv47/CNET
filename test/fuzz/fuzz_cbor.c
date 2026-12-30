#include "cnet/cnet_cbor.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Walk with every typed reader as well as generic skip/raw. */
    cbor_r r;
    cbor_r_init(&r, data, size);
    while (!cbor_r_at_end(&r) && !r.err) {
        cbor_type t = cbor_r_peek(&r);
        switch (t) {
        case CBOR_T_UINT: {
            uint64_t v = 0;
            if (!cbor_r_uint(&r, &v)) {
                return 0;
            }
            break;
        }
        case CBOR_T_NINT: {
            int64_t v = 0;
            if (!cbor_r_int(&r, &v)) {
                return 0;
            }
            break;
        }
        case CBOR_T_BOOL: {
            bool b = false;
            if (!cbor_r_bool(&r, &b)) {
                return 0;
            }
            break;
        }
        case CBOR_T_FLOAT: {
            double d = 0.0;
            if (!cbor_r_f64(&r, &d)) {
                return 0;
            }
            break;
        }
        case CBOR_T_BSTR: {
            const uint8_t *p = NULL;
            size_t n = 0;
            if (!cbor_r_bstr(&r, &p, &n)) {
                return 0;
            }
            break;
        }
        case CBOR_T_TSTR: {
            const char *s = NULL;
            size_t n = 0;
            if (!cbor_r_tstr(&r, &s, &n)) {
                return 0;
            }
            break;
        }
        case CBOR_T_ARRAY: {
            size_t n = 0;
            if (!cbor_r_array(&r, &n)) {
                return 0;
            }
            break;
        }
        case CBOR_T_MAP: {
            size_t n = 0;
            if (!cbor_r_map(&r, &n)) {
                return 0;
            }
            break;
        }
        case CBOR_T_NULL:
            if (!cbor_r_skip(&r)) {
                return 0;
            }
            break;
        default:
            return 0;
        }
    }

    cbor_r r2;
    cbor_r_init(&r2, data, size);
    const uint8_t *raw_p = NULL;
    size_t raw_n = 0;
    while (!cbor_r_at_end(&r2) && !r2.err) {
        if (!cbor_r_item_raw(&r2, &raw_p, &raw_n)) {
            break;
        }
    }
    return 0;
}
