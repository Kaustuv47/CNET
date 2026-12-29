#ifndef CNET_TESTFIX_H
#define CNET_TESTFIX_H

#include <stdint.h>
#include "cnet/cnet_plugin.h"

typedef struct testfix_stats_t {
    uint32_t peer_lost_count;
    uint32_t write_count;
    uint32_t read_count;
    uint32_t fs_read_count;
    uint8_t  gpio_levels[64];
} testfix_stats_t;

#ifdef CNET_BUILD_STATIC
const cnet_plugin *cnet_app_plugin_entry_testfix(void);
testfix_stats_t    testfix_stats(void);
void               testfix_reset_stats(void);
#endif

#endif /* CNET_TESTFIX_H */
