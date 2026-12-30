#include "../../devices/macos/backend/cnetd/cnetd_internal.h"
#include "cnet/libcnet.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static cnet_core g_fuzz_core;
static bool      g_fuzz_inited = false;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_fuzz_inited) {
        cnet_config cfg = {0};
        strcpy(cfg.name, "fuzz-ctrl");
        cfg.node_id[7] = 1u;
        cfg.auth_mode = CNET_AUTH_NONE;
        if (cnet_core_init(&g_fuzz_core, &cfg) != CNET_OK) {
            return 0;
        }
        g_fuzz_inited = true;
    }

    static uint8_t resp[65536];
    size_t resp_len = 0u;
    (void)cnetd_ctrl_handle_packet(&g_fuzz_core, data, size, resp, sizeof(resp), &resp_len);

    static char diag[4096];
    (void)cnet_cbor_diag(data, size, diag, sizeof(diag));
    return 0;
}
