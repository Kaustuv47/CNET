#ifndef CNET_GOLDEN_H
#define CNET_GOLDEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Reads hex vector `name` from test/golden/vectors.txt into `out[0..cap)`. */
bool golden_get(const char *name, uint8_t *out, size_t cap, size_t *out_len);

#endif /* CNET_GOLDEN_H */
