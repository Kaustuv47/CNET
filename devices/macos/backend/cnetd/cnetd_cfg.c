#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnetd_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *xstrdup(const char *s)
{
    if (!s) {
        return NULL;
    }
    size_t len = strlen(s);
    char *p = (char *)malloc(len + 1u);
    if (p) {
        memcpy(p, s, len + 1u);
    }
    return p;
}

static char *trim_in_place(char *s)
{
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0u && isspace((unsigned char)s[len - 1u])) {
        s[--len] = '\0';
    }
    return s;
}

static void strip_comment(char *line)
{
    bool in_str = false;
    bool esc = false;
    for (char *p = line; *p != '\0'; p++) {
        if (esc) {
            esc = false;
            continue;
        }
        if (*p == '\\' && in_str) {
            esc = true;
            continue;
        }
        if (*p == '"') {
            in_str = !in_str;
        } else if (*p == '#' && !in_str) {
            *p = '\0';
            break;
        }
    }
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static bool parse_hex_bytes(const char *hex, uint8_t *out, size_t nbytes)
{
    if (!hex || strlen(hex) != nbytes * 2u) {
        return false;
    }
    for (size_t i = 0u; i < nbytes; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool parse_string_lit(const char *val, char *out, size_t cap)
{
    size_t vlen = strlen(val);
    if (vlen >= 2u && val[0] == '"' && val[vlen - 1u] == '"') {
        size_t o = 0u;
        for (size_t i = 1u; i + 1u < vlen; i++) {
            char ch = val[i];
            if (ch == '\\' && i + 2u < vlen) {
                i++;
                ch = val[i];
            }
            if (o + 1u >= cap) {
                return false;
            }
            out[o++] = ch;
        }
        out[o] = '\0';
        return true;
    }
    if (vlen < cap) {
        memcpy(out, val, vlen + 1u);
        return true;
    }
    return false;
}

static bool parse_bool_lit(const char *val, bool *out)
{
    if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0) {
        *out = false;
        return true;
    }
    return false;
}

void cnetd_cfg_set_kv(cnetd_parsed_cfg *cfg, const char *key, const char *val)
{
    if (!cfg || !key || !val) {
        return;
    }
    for (size_t i = 0u; i < cfg->n_kvs; i++) {
        if (strcmp(cfg->kvs[i].key, key) == 0) {
            free(cfg->kvs[i].val);
            cfg->kvs[i].val = xstrdup(val);
            return;
        }
    }
    if (cfg->n_kvs < CNETD_MAX_KVS) {
        cfg->kvs[cfg->n_kvs].key = xstrdup(key);
        cfg->kvs[cfg->n_kvs].val = xstrdup(val);
        cfg->n_kvs++;
    }
}

const char *cnetd_cfg_get(void *user, const char *key)
{
    const cnetd_parsed_cfg *cfg = (const cnetd_parsed_cfg *)user;
    if (!cfg || !key) {
        return NULL;
    }
    for (size_t i = 0u; i < cfg->n_kvs; i++) {
        if (cfg->kvs[i].key && strcmp(cfg->kvs[i].key, key) == 0) {
            return cfg->kvs[i].val;
        }
    }
    if (strcmp(key, "node.name") == 0 && cfg->node_name_cache[0] != '\0') {
        return cfg->node_name_cache;
    }
    if (strcmp(key, "node.id") == 0 && cfg->node_id_hex[0] != '\0') {
        return cfg->node_id_hex;
    }
    if (strcmp(key, "node.profile") == 0 && cfg->profile_str[0] != '\0') {
        return cfg->profile_str;
    }
    return NULL;
}

static cnet_export_rule *find_or_add_rule(cnetd_parsed_cfg *cfg, const char *peer)
{
    /* Insert peer-specific rules before any peer==NULL default rule per cnet_export_compute_mask */
    for (size_t i = 0u; i < cfg->core_cfg.n_export_rules; i++) {
        const char *rp = cfg->rules[i].peer;
        if ((!rp && !peer) || (rp && peer && strcmp(rp, peer) == 0)) {
            return &cfg->rules[i];
        }
    }
    if (cfg->core_cfg.n_export_rules >= CNETD_MAX_RULES) {
        return NULL;
    }
    size_t idx = cfg->core_cfg.n_export_rules++;
    cfg->rules[idx].peer = peer ? (cfg->rule_peers[idx] = xstrdup(peer)) : NULL;
    cfg->rules[idx].abilities = cfg->rule_ptrs[idx];
    cfg->rules[idx].n = 0u;
    return &cfg->rules[idx];
}

static bool parse_str_array(const char *val, cnetd_parsed_cfg *cfg, size_t rule_idx)
{
    size_t len = strlen(val);
    if (len < 2u || val[0] != '[' || val[len - 1u] != ']') {
        return false;
    }
    const char *p = val + 1;
    const char *end = val + len - 1u;
    cnet_export_rule *r = &cfg->rules[rule_idx];

    while (p < end) {
        while (p < end && (isspace((unsigned char)*p) || *p == ',')) {
            p++;
        }
        if (p >= end) {
            break;
        }
        if (*p != '"') {
            return false;
        }
        p++;
        const char *start = p;
        while (p < end && *p != '"') {
            p++;
        }
        if (p >= end) {
            return false;
        }
        size_t sl = (size_t)(p - start);
        if (r->n >= CNETD_MAX_RULE_ENTS) {
            return false;
        }
        char *copy = (char *)malloc(sl + 1u);
        if (!copy) {
            return false;
        }
        memcpy(copy, start, sl);
        copy[sl] = '\0';
        cfg->rule_strs[rule_idx][r->n] = copy;
        cfg->rule_ptrs[rule_idx][r->n] = copy;
        r->n++;
        p++;
    }
    return true;
}

static void order_export_rules(cnetd_parsed_cfg *cfg)
{
    /* Ensure default rule (peer == NULL) is last so peer-specific rules match first */
    size_t n = cfg->core_cfg.n_export_rules;
    for (size_t i = 0u; i + 1u < n; i++) {
        if (cfg->rules[i].peer == NULL) {
            cnet_export_rule tmp_r = cfg->rules[i];
            char *tmp_peer = cfg->rule_peers[i];
            for (size_t j = i; j + 1u < n; j++) {
                cfg->rules[j] = cfg->rules[j + 1u];
                cfg->rule_peers[j] = cfg->rule_peers[j + 1u];
                for (size_t k = 0u; k < CNETD_MAX_RULE_ENTS; k++) {
                    char *sp = cfg->rule_strs[j][k];
                    cfg->rule_strs[j][k] = cfg->rule_strs[j + 1u][k];
                    cfg->rule_strs[j + 1u][k] = sp;
                }
            }
            cfg->rules[n - 1u] = tmp_r;
            cfg->rule_peers[n - 1u] = tmp_peer;
            break;
        }
    }
    for (size_t i = 0u; i < n; i++) {
        for (size_t k = 0u; k < cfg->rules[i].n; k++) {
            cfg->rule_ptrs[i][k] = cfg->rule_strs[i][k];
        }
        cfg->rules[i].abilities = cfg->rule_ptrs[i];
        cfg->rules[i].peer = cfg->rule_peers[i];
    }
}

cnet_status cnetd_cfg_load(cnetd_parsed_cfg *out, const char *path, char *err, size_t err_cap)
{
    if (!out) {
        return CNET_E_INVAL;
    }
    memset(out, 0, sizeof(*out));
    out->core_cfg.auth_mode = CNET_AUTH_NONE;
    out->core_cfg.export_rules = out->rules;
    out->core_cfg.cfg_get = cnetd_cfg_get;
    out->core_cfg.cfg_user = out;
    snprintf(out->profile_str, sizeof(out->profile_str), "%u", (unsigned)CNET_PROFILE_ID);

    if (!path || path[0] == '\0') {
        return CNET_OK;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        if (err && err_cap > 0u) {
            snprintf(err, err_cap, "cannot open config file: %s", path);
        }
        return CNET_E_NOENT;
    }

    char section[128] = "";
    char line[1024];
    int lineno = 0;

    while (fgets(line, (int)sizeof(line), f) != NULL) {
        lineno++;
        strip_comment(line);
        char *p = trim_in_place(line);
        if (p[0] == '\0') {
            continue;
        }

        size_t plen = strlen(p);
        if (p[0] == '[' && p[plen - 1u] == ']') {
            size_t sl = plen - 2u;
            if (sl >= sizeof(section)) {
                sl = sizeof(section) - 1u;
            }
            memcpy(section, p + 1, sl);
            section[sl] = '\0';
            (void)trim_in_place(section);
            continue;
        }

        char *eq = strchr(p, '=');
        if (!eq) {
            fclose(f);
            if (err && err_cap > 0u) {
                snprintf(err, err_cap, "line %d: expected key = value", lineno);
            }
            cnetd_cfg_free(out);
            return CNET_E_INVAL;
        }
        *eq = '\0';
        char *key = trim_in_place(p);
        char *val = trim_in_place(eq + 1);
        char sbuf[512];

        if (strcmp(section, "node") == 0) {
            if (strcmp(key, "name") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf)) || strlen(sbuf) > CNET_NAME_MAX) {
                    goto bad;
                }
                snprintf(out->core_cfg.name, sizeof(out->core_cfg.name), "%s", sbuf);
                snprintf(out->node_name_cache, sizeof(out->node_name_cache), "%s", sbuf);
            } else if (strcmp(key, "node_id") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf)) ||
                    !parse_hex_bytes(sbuf, out->core_cfg.node_id, CNET_NODE_ID_LEN)) {
                    goto bad;
                }
                snprintf(out->node_id_hex, sizeof(out->node_id_hex), "%s", sbuf);
            } else if (strcmp(key, "max_frame") == 0) {
                out->core_cfg.max_frame = (uint16_t)strtoul(val, NULL, 10);
            } else if (strcmp(key, "plugin_dir") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf))) {
                    goto bad;
                }
                free(out->plugin_dir);
                out->plugin_dir = xstrdup(sbuf);
                out->core_cfg.plugin_dir = out->plugin_dir;
            } else if (strcmp(key, "socket") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf))) {
                    goto bad;
                }
                free(out->sock_path);
                out->sock_path = xstrdup(sbuf);
            } else if (strcmp(key, "data_dir") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf))) {
                    goto bad;
                }
                free(out->data_dir);
                out->data_dir = xstrdup(sbuf);
            } else if (strcmp(key, "dev_export_all") == 0) {
                if (!parse_bool_lit(val, &out->core_cfg.dev_export_all)) {
                    goto bad;
                }
            }
        } else if (strcmp(section, "security") == 0) {
            if (strcmp(key, "auth_mode") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf))) {
                    goto bad;
                }
                if (strcmp(sbuf, "none") == 0) {
                    out->core_cfg.auth_mode = CNET_AUTH_NONE;
                } else if (strcmp(sbuf, "psk") == 0) {
                    out->core_cfg.auth_mode = CNET_AUTH_PSK;
                } else if (strcmp(sbuf, "none+psk") == 0 || strcmp(sbuf, "psk+none") == 0) {
                    out->core_cfg.auth_mode = CNET_AUTH_NONE | CNET_AUTH_PSK;
                } else {
                    goto bad;
                }
            } else if (strcmp(key, "psk") == 0) {
                if (!parse_string_lit(val, sbuf, sizeof(sbuf))) {
                    goto bad;
                }
                size_t hl = strlen(sbuf);
                if (hl < 32u || hl > CNET_PSK_MAX * 2u || (hl % 2u) != 0u ||
                    !parse_hex_bytes(sbuf, out->core_cfg.psk, hl / 2u)) {
                    goto bad;
                }
                out->core_cfg.psk_len = (uint8_t)(hl / 2u);
            } else if (strcmp(key, "handshake_timeout_ms") == 0) {
                out->core_cfg.handshake_timeout_ms = (uint32_t)strtoul(val, NULL, 10);
            } else if (strcmp(key, "keepalive_ms") == 0) {
                out->core_cfg.keepalive_ms = (uint32_t)strtoul(val, NULL, 10);
            }
        } else if (strcmp(section, "export.default") == 0) {
            if (strcmp(key, "abilities") == 0) {
                cnet_export_rule *r = find_or_add_rule(out, NULL);
                if (!r) {
                    goto bad;
                }
                size_t ridx = (size_t)(r - out->rules);
                if (!parse_str_array(val, out, ridx)) {
                    goto bad;
                }
            }
        } else if (strncmp(section, "export.peer.", 12u) == 0) {
            char peer_name[CNET_NAME_MAX + 1];
            if (!parse_string_lit(section + 12, peer_name, sizeof(peer_name)) || peer_name[0] == '\0') {
                goto bad;
            }
            if (strcmp(key, "abilities") == 0) {
                cnet_export_rule *r = find_or_add_rule(out, peer_name);
                if (!r) {
                    goto bad;
                }
                size_t ridx = (size_t)(r - out->rules);
                if (!parse_str_array(val, out, ridx)) {
                    goto bad;
                }
            }
        } else if (strncmp(section, "plugins.", 8u) == 0) {
            const char *pname = section + 8;
            if (pname[0] == '\0' || !parse_string_lit(val, sbuf, sizeof(sbuf))) {
                goto bad;
            }
            char full_key[128];
            snprintf(full_key, sizeof(full_key), "%s.%s", pname, key);
            cnetd_cfg_set_kv(out, full_key, sbuf);
        }
    }

    fclose(f);
    order_export_rules(out);
    return CNET_OK;

bad:
    fclose(f);
    if (err && err_cap > 0u) {
        snprintf(err, err_cap, "line %d: invalid config value", lineno);
    }
    cnetd_cfg_free(out);
    return CNET_E_INVAL;
}

void cnetd_cfg_free(cnetd_parsed_cfg *cfg)
{
    if (!cfg) {
        return;
    }
    free(cfg->plugin_dir);
    free(cfg->sock_path);
    free(cfg->data_dir);
    for (size_t i = 0u; i < CNETD_MAX_RULES; i++) {
        free(cfg->rule_peers[i]);
        for (size_t j = 0u; j < CNETD_MAX_RULE_ENTS; j++) {
            free(cfg->rule_strs[i][j]);
        }
    }
    for (size_t i = 0u; i < cfg->n_kvs; i++) {
        free(cfg->kvs[i].key);
        free(cfg->kvs[i].val);
    }
    memset(cfg, 0, sizeof(*cfg));
}
