#include "cnet/cnet_core.h"
#include "cnet_pal_sim.h"
#include "sim_link.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cnet_pal_sim_reset();
    sim_link_pair pair;
    sim_link_pair_init(&pair);

    const cnet_plugin *tbl_a[] = {sim_link_plugin_a(&pair), NULL};
    const cnet_plugin *tbl_b[] = {sim_link_plugin_b(&pair), NULL};

    cnet_core a, b;
    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "fuzz-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_NONE;
    ca.dev_export_all = true;
    ca.static_com_plugins = tbl_a;

    strcpy(cb.name, "fuzz-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_NONE;
    cb.dev_export_all = true;
    cb.static_com_plugins = tbl_b;

    if (cnet_core_init(&a, &ca) != CNET_OK || cnet_core_init(&b, &cb) != CNET_OK) {
        return 0;
    }
    if (cnet_core_start(&a) != CNET_OK || cnet_core_start(&b) != CNET_OK) {
        cnet_core_deinit(&a);
        cnet_core_deinit(&b);
        return 0;
    }
    (void)pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL);
    for (int i = 0; i < 32; i++) {
        (void)sim_link_pump(&pair);
        (void)cnet_core_step(&a, 0u);
        (void)sim_link_pump(&pair);
        (void)cnet_core_step(&b, 0u);
    }

    cnet_session *sb = cnet_core_find_session(&b, "fuzz-a");
    if (sb) {
        cnet_path *pb = cnet_sess_active_path(&b, sb);
        if (pb) {
            cnet_path_on_bytes(&b, pb, data, size);
        }
    }

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
    return 0;
}
