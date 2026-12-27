/* libcnet.h - FULL profile: client library for apps and the `cnet` CLI. Talks to cnetd over a Unix socket.
 * Control protocol: each message = 4-byte little-endian length + one CBOR item.
 *   request  = { 1: req_id (uint), 2: command (tstr), 3: params (map) }
 *   response = { 1: req_id, 2: status (int), 3: result (any) }
 * Commands: see SDS section 9. */
#ifndef LIBCNET_H
#define LIBCNET_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_status.h"

typedef struct cnet_client cnet_client;

/* sock_path NULL => $CNET_SOCK, else "$HOME/.cnet/cnetd.sock" (path must be <= 100 bytes). */
cnet_status cnet_client_connect(cnet_client **out, const char *sock_path);
void        cnet_client_close(cnet_client *c);

/* Generic request: params_cbor is one encoded map (or NULL for {}); the result item is copied to resp. */
cnet_status cnet_client_request(cnet_client *c, const char *command,
                                const uint8_t *params_cbor, size_t params_len,
                                uint8_t *resp, size_t resp_cap, size_t *resp_len, uint32_t timeout_ms);

/* Convenience: call ability/op on a peer with "name=value" arguments; results = one encoded CBOR array. */
cnet_status cnet_client_call(cnet_client *c, const char *peer, const char *ability, uint16_t instance,
                             const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                             uint8_t *results, size_t results_cap, size_t *results_len);

/* Pretty-prints one CBOR item as diagnostic text (used by the CLI). Returns bytes written (excl. NUL). */
size_t cnet_cbor_diag(const uint8_t *cbor, size_t n, char *out, size_t cap);

#endif /* LIBCNET_H */
