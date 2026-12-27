#include "cnet/cnet_frame.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t buf[512];
    cnet_rx rx;
    cnet_rx_init(&rx, buf, sizeof(buf));

    const uint8_t *p = data;
    size_t n = size;
    while (n > 0u) {
        cnet_rx_result res = cnet_rx_feed(&rx, &p, &n);
        if (res == CNET_RX_FRAME) {
            uint8_t enc[CNET_HDR_SIZE];
            (void)cnet_hdr_encode(&rx.hdr, enc);
            cnet_rx_reset(&rx);
        } else if (res == CNET_RX_ERROR) {
            break;
        }
    }
    return 0;
}
