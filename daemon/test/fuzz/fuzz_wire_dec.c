#include "cnet/cnet_wire.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cbor_r r;
    cnet_msg_hello h;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_hello(&r, &h, false);
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_hello(&r, &h, true);

    cnet_msg_auth a;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_auth(&r, &a, false);
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_auth(&r, &a, true);

    cnet_msg_offer o;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_offer(&r, &o);

    uint8_t hash[CNET_HASH_LEN];
    cnet_status st = 0;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_offer_ack(&r, hash, &st);

    cnet_msg_update u;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_update(&r, &u);

    cnet_msg_call mc;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_call(&r, &mc);

    cnet_msg_reply mr;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_reply(&r, &mr);

    cnet_msg_event me;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_event(&r, &me);

    uint32_t u32 = 0;
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_u32(&r, &u32);

    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_close(&r, &st);

    char etext[33];
    cbor_r_init(&r, data, size);
    (void)cnet_wire_dec_error(&r, &st, etext);
    return 0;
}
