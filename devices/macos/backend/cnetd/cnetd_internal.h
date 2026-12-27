#ifndef CNETD_INTERNAL_H
#define CNETD_INTERNAL_H

#include "cnet/cnet_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CNETD_MAX_KVS       128u
#define CNETD_MAX_RULES     32u
#define CNETD_MAX_RULE_ENTS 32u

typedef struct cnetd_kv {
    char *key;
    char *val;
} cnetd_kv;

typedef struct cnetd_parsed_cfg {
    cnet_config       core_cfg;
    char             *plugin_dir;
    char             *sock_path;
    char             *data_dir;
    cnet_export_rule  rules[CNETD_MAX_RULES];
    char             *rule_peers[CNETD_MAX_RULES];
    char             *rule_strs[CNETD_MAX_RULES][CNETD_MAX_RULE_ENTS];
    const char       *rule_ptrs[CNETD_MAX_RULES][CNETD_MAX_RULE_ENTS];
    cnetd_kv          kvs[CNETD_MAX_KVS];
    size_t            n_kvs;
    char              node_name_cache[CNET_NAME_MAX + 1];
    char              node_id_hex[17];
    char              profile_str[4];
} cnetd_parsed_cfg;

cnet_status cnetd_cfg_load(cnetd_parsed_cfg *out, const char *path, char *err, size_t err_cap);
void        cnetd_cfg_set_kv(cnetd_parsed_cfg *cfg, const char *key, const char *val);
void        cnetd_cfg_free(cnetd_parsed_cfg *cfg);
const char *cnetd_cfg_get(void *user, const char *key);

typedef struct cnetd_ctrl cnetd_ctrl;

/* Start Unix-domain socket control server (mode 0600). sock_path NULL => $CNET_SOCK or ~/.cnet/cnetd.sock. */
cnet_status cnetd_ctrl_start(cnet_core *core, const char *sock_path, cnetd_ctrl **out);
void        cnetd_ctrl_stop(cnetd_ctrl *srv);

/* Synchronous single-request packet handler (called on core thread; also used directly by fuzz_control). */
cnet_status cnetd_ctrl_handle_packet(cnet_core *core, const uint8_t *req_cbor, size_t req_len,
                                     uint8_t *resp_cbor, size_t resp_cap, size_t *resp_len);

#endif /* CNETD_INTERNAL_H */
