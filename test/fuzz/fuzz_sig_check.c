#include "cnet/cnet_sig.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *const sigs[] = {
        "",
        "level:u8,hold_ms:u32?",
        "mode:enum(in,out,in_pu,in_pd),x:i8,y:f64,ok:bool,s:str,b:bytes?",
    };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        (void)cnet_sig_check_args(sigs[i], data, size);
    }

    if (size > 0u && size < 256u) {
        char buf[256];
        memcpy(buf, data, size);
        buf[size] = '\0';
        (void)cnet_sig_syntax_check(buf);
        cnet_inst_set iset;
        (void)cnet_inst_parse(buf, &iset);
    }
    return 0;
}
