#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "term_backend.h"
#include "cnet/cnet_cbor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TERM_RPC_BUF 65536u

static void copy_tstr(const char *src, size_t len, char *dst, size_t cap)
{
    if (!dst || cap == 0u) {
        return;
    }
    if (!src || len == 0u) {
        dst[0] = '\0';
        return;
    }
    size_t n = (len < cap - 1u) ? len : (cap - 1u);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool tstr_eq(const char *s, size_t n, const char *lit)
{
    size_t ln = strlen(lit);
    return (n == ln) && (memcmp(s, lit, ln) == 0);
}

const char *term_resolve_socket(const char *cli_sock, char *buf, size_t cap)
{
    if (!buf || cap == 0u) {
        return NULL;
    }
    if (cli_sock && cli_sock[0] != '\0') {
        snprintf(buf, cap, "%s", cli_sock);
        return buf;
    }
    const char *env = getenv("CNET_SOCK");
    if (env && env[0] != '\0') {
        snprintf(buf, cap, "%s", env);
        return buf;
    }
    const char *home = getenv("HOME");
    const char *xdg = getenv("XDG_RUNTIME_DIR");

    static const char *const workspace_candidates[] = {
        "build/macos/run/cnetd.sock",
        "build/wp04_full/run/cnetd.sock",
        "../build/macos/run/cnetd.sock",
        "../build/wp04_full/run/cnetd.sock",
    };
    for (size_t i = 0u; i < sizeof(workspace_candidates) / sizeof(workspace_candidates[0]); i++) {
        if (access(workspace_candidates[i], F_OK) == 0) {
            snprintf(buf, cap, "%s", workspace_candidates[i]);
            return buf;
        }
    }
    if (xdg && xdg[0] != '\0') {
        snprintf(buf, cap, "%s/cnetd.sock", xdg);
        if (access(buf, F_OK) == 0) {
            return buf;
        }
    }
    if (home && home[0] != '\0') {
        snprintf(buf, cap, "%s/.cnet/cnetd.sock", home);
        if (access(buf, F_OK) == 0) {
            return buf;
        }
    }
    if (access("/tmp/cnetd.sock", F_OK) == 0) {
        snprintf(buf, cap, "/tmp/cnetd.sock");
        return buf;
    }
    if (home && home[0] != '\0') {
        snprintf(buf, cap, "%s/.cnet/cnetd.sock", home);
        return buf;
    }
    snprintf(buf, cap, "/tmp/cnetd.sock");
    return buf;
}

cnet_status term_connect(cnet_client **cli, const char *sock_path)
{
    if (!cli) {
        return CNET_E_INVAL;
    }
    if (*cli) {
        cnet_client_close(*cli);
        *cli = NULL;
    }
    return cnet_client_connect(cli, sock_path);
}

static void append_csv(char *dst, size_t cap, const char *item)
{
    if (!dst || cap == 0u || !item || item[0] == '\0') {
        return;
    }
    size_t cur = strlen(dst);
    size_t add = strlen(item);
    if (cur == 0u) {
        snprintf(dst, cap, "%s", item);
    } else if (cur + 2u + add < cap) {
        snprintf(dst + cur, cap - cur, ", %s", item);
    }
}

static cnet_status decode_host_status(const uint8_t *cbor, size_t len, term_host_status *out)
{
    memset(out, 0, sizeof(*out));
    cbor_r r;
    cbor_r_init(&r, cbor, len);
    size_t np = 0u;
    if (!cbor_r_map(&r, &np)) {
        return CNET_E_PROTO;
    }
    for (size_t i = 0u; i < np; i++) {
        const char *kp = NULL;
        size_t kn = 0u;
        if (!cbor_r_tstr(&r, &kp, &kn)) {
            return CNET_E_PROTO;
        }
        if (tstr_eq(kp, kn, "name")) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn)) {
                return CNET_E_PROTO;
            }
            copy_tstr(vp, vn, out->name, sizeof(out->name));
        } else if (tstr_eq(kp, kn, "node_id")) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn)) {
                return CNET_E_PROTO;
            }
            copy_tstr(vp, vn, out->node_id, sizeof(out->node_id));
        } else if (tstr_eq(kp, kn, "version")) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn)) {
                return CNET_E_PROTO;
            }
            copy_tstr(vp, vn, out->version, sizeof(out->version));
        } else if (tstr_eq(kp, kn, "profile")) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v)) {
                return CNET_E_PROTO;
            }
            out->profile = (uint8_t)v;
        } else if (tstr_eq(kp, kn, "uptime_s")) {
            if (!cbor_r_uint(&r, &out->uptime_s)) {
                return CNET_E_PROTO;
            }
        } else if (tstr_eq(kp, kn, "sessions")) {
            if (!cbor_r_uint(&r, &out->sessions)) {
                return CNET_E_PROTO;
            }
        } else if (tstr_eq(kp, kn, "links")) {
            size_t nl = 0u;
            if (!cbor_r_array(&r, &nl)) {
                return CNET_E_PROTO;
            }
            for (size_t j = 0u; j < nl; j++) {
                const char *lp = NULL;
                size_t ln = 0u;
                char tmp[48];
                if (!cbor_r_tstr(&r, &lp, &ln)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(lp, ln, tmp, sizeof(tmp));
                append_csv(out->links, sizeof(out->links), tmp);
            }
        } else if (tstr_eq(kp, kn, "plugins")) {
            size_t npl = 0u;
            if (!cbor_r_array(&r, &npl)) {
                return CNET_E_PROTO;
            }
            for (size_t j = 0u; j < npl; j++) {
                size_t nmp = 0u;
                char pname[40] = "";
                char pstate[24] = "";
                if (!cbor_r_map(&r, &nmp)) {
                    return CNET_E_PROTO;
                }
                for (size_t k = 0u; k < nmp; k++) {
                    const char *mk = NULL;
                    size_t mkn = 0u;
                    if (!cbor_r_tstr(&r, &mk, &mkn)) {
                        return CNET_E_PROTO;
                    }
                    if (tstr_eq(mk, mkn, "name")) {
                        const char *vp = NULL;
                        size_t vn = 0u;
                        if (!cbor_r_tstr(&r, &vp, &vn)) {
                            return CNET_E_PROTO;
                        }
                        copy_tstr(vp, vn, pname, sizeof(pname));
                    } else if (tstr_eq(mk, mkn, "state")) {
                        const char *vp = NULL;
                        size_t vn = 0u;
                        if (!cbor_r_tstr(&r, &vp, &vn)) {
                            return CNET_E_PROTO;
                        }
                        copy_tstr(vp, vn, pstate, sizeof(pstate));
                    } else if (!cbor_r_skip(&r)) {
                        return CNET_E_PROTO;
                    }
                }
                if (pname[0] != '\0') {
                    char entry[72];
                    if (pstate[0] != '\0') {
                        snprintf(entry, sizeof(entry), "%s(%s)", pname, pstate);
                    } else {
                        snprintf(entry, sizeof(entry), "%s", pname);
                    }
                    append_csv(out->plugins, sizeof(out->plugins), entry);
                }
            }
        } else if (!cbor_r_skip(&r)) {
            return CNET_E_PROTO;
        }
    }
    return cbor_r_at_end(&r) ? CNET_OK : CNET_E_PROTO;
}

cnet_status term_fetch_status(cnet_client *cli, term_host_status *out)
{
    if (!cli || !out) {
        return CNET_E_INVAL;
    }
    uint8_t *rbuf = (uint8_t *)malloc(TERM_RPC_BUF);
    if (!rbuf) {
        return CNET_E_NOMEM;
    }
    size_t rlen = 0u;
    cnet_status st = cnet_client_request(cli, "status", NULL, 0u, rbuf, TERM_RPC_BUF, &rlen, 3000u);
    if (st == CNET_OK) {
        st = decode_host_status(rbuf, rlen, out);
    }
    free(rbuf);
    return st;
}

cnet_status term_decode_peers(const uint8_t *cbor, size_t len,
                              term_peer *out, size_t max_out, size_t *count_out)
{
    if (!cbor || !out || !count_out) {
        return CNET_E_INVAL;
    }
    *count_out = 0u;

    cbor_r r;
    cbor_r_init(&r, cbor, len);
    size_t arr_n = 0u;
    if (!cbor_r_array(&r, &arr_n)) {
        return CNET_E_PROTO;
    }

    size_t stored = 0u;
    for (size_t i = 0u; i < arr_n; i++) {
        size_t mp_n = 0u;
        if (!cbor_r_map(&r, &mp_n)) {
            return CNET_E_PROTO;
        }
        term_peer p;
        memset(&p, 0, sizeof(p));
        for (size_t j = 0u; j < mp_n; j++) {
            const char *kp = NULL;
            size_t kn = 0u;
            if (!cbor_r_tstr(&r, &kp, &kn)) {
                return CNET_E_PROTO;
            }
            if (tstr_eq(kp, kn, "name")) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(vp, vn, p.name, sizeof(p.name));
            } else if (tstr_eq(kp, kn, "node_id")) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(vp, vn, p.node_id, sizeof(p.node_id));
            } else if (tstr_eq(kp, kn, "state")) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(vp, vn, p.state, sizeof(p.state));
            } else if (tstr_eq(kp, kn, "link")) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(vp, vn, p.link, sizeof(p.link));
            } else if (tstr_eq(kp, kn, "profile")) {
                uint64_t v = 0u;
                if (!cbor_r_uint(&r, &v)) {
                    return CNET_E_PROTO;
                }
                p.profile = (uint8_t)v;
            } else if (tstr_eq(kp, kn, "trust")) {
                if (!cbor_r_uint(&r, &p.trust)) {
                    return CNET_E_PROTO;
                }
            } else if (tstr_eq(kp, kn, "rtt_ms")) {
                if (!cbor_r_uint(&r, &p.rtt_ms)) {
                    return CNET_E_PROTO;
                }
            } else if (!cbor_r_skip(&r)) {
                return CNET_E_PROTO;
            }
        }
        if (stored < max_out) {
            out[stored++] = p;
        }
    }

    *count_out = stored;
    return cbor_r_at_end(&r) ? CNET_OK : CNET_E_PROTO;
}

cnet_status term_fetch_peers(cnet_client *cli, term_peer *out, size_t max_out, size_t *count_out)
{
    if (!cli || !out || !count_out) {
        return CNET_E_INVAL;
    }
    uint8_t *rbuf = (uint8_t *)malloc(TERM_RPC_BUF);
    if (!rbuf) {
        return CNET_E_NOMEM;
    }
    size_t rlen = 0u;
    cnet_status st = cnet_client_request(cli, "peers", NULL, 0u, rbuf, TERM_RPC_BUF, &rlen, 3000u);
    if (st == CNET_OK) {
        st = term_decode_peers(rbuf, rlen, out, max_out, count_out);
    }
    free(rbuf);
    return st;
}

static cnet_status decode_ops_array(cbor_r *r, term_abil *ab)
{
    size_t n = 0u;
    if (!cbor_r_array(r, &n)) {
        return CNET_E_PROTO;
    }
    for (size_t i = 0u; i < n; i++) {
        size_t mp = 0u;
        if (!cbor_r_map(r, &mp)) {
            return CNET_E_PROTO;
        }
        term_op op;
        memset(&op, 0, sizeof(op));
        for (size_t j = 0u; j < mp; j++) {
            uint64_t k = 0u;
            if (!cbor_r_uint(r, &k)) {
                return CNET_E_PROTO;
            }
            if (k == 1u) {
                uint64_t v = 0u;
                if (!cbor_r_uint(r, &v) || v > 255u) {
                    return CNET_E_PROTO;
                }
                op.id = (uint8_t)v;
            } else if (k == 2u || k == 3u || k == 4u) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                if (k == 2u) {
                    copy_tstr(vp, vn, op.name, sizeof(op.name));
                } else if (k == 3u) {
                    copy_tstr(vp, vn, op.args_sig, sizeof(op.args_sig));
                } else {
                    copy_tstr(vp, vn, op.ret_sig, sizeof(op.ret_sig));
                }
            } else if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
        }
        if (ab->n_ops < TERM_MAX_OPS) {
            ab->ops[ab->n_ops++] = op;
        }
    }
    return CNET_OK;
}

static cnet_status decode_evs_array(cbor_r *r, term_abil *ab)
{
    size_t n = 0u;
    if (!cbor_r_array(r, &n)) {
        return CNET_E_PROTO;
    }
    for (size_t i = 0u; i < n; i++) {
        size_t mp = 0u;
        if (!cbor_r_map(r, &mp)) {
            return CNET_E_PROTO;
        }
        term_ev ev;
        memset(&ev, 0, sizeof(ev));
        for (size_t j = 0u; j < mp; j++) {
            uint64_t k = 0u;
            if (!cbor_r_uint(r, &k)) {
                return CNET_E_PROTO;
            }
            if (k == 1u) {
                uint64_t v = 0u;
                if (!cbor_r_uint(r, &v) || v > 255u) {
                    return CNET_E_PROTO;
                }
                ev.id = (uint8_t)v;
            } else if (k == 2u || k == 3u) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                if (k == 2u) {
                    copy_tstr(vp, vn, ev.name, sizeof(ev.name));
                } else {
                    copy_tstr(vp, vn, ev.fields_sig, sizeof(ev.fields_sig));
                }
            } else if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
        }
        if (ab->n_evs < TERM_MAX_EVS) {
            ab->evs[ab->n_evs++] = ev;
        }
    }
    return CNET_OK;
}

static cnet_status decode_attrs_map_into(cbor_r *r, term_attr *attrs, size_t *n_attrs)
{
    size_t n = 0u;
    if (!cbor_r_map(r, &n)) {
        return CNET_E_PROTO;
    }
    for (size_t i = 0u; i < n; i++) {
        const char *kp = NULL;
        size_t kn = 0u;
        if (!cbor_r_tstr(r, &kp, &kn)) {
            return CNET_E_PROTO;
        }
        const uint8_t *raw_p = NULL;
        size_t raw_n = 0u;
        if (!cbor_r_item_raw(r, &raw_p, &raw_n)) {
            return CNET_E_PROTO;
        }
        if (*n_attrs < TERM_MAX_ATTRS) {
            term_attr *at = &attrs[(*n_attrs)++];
            copy_tstr(kp, kn, at->key, sizeof(at->key));
            (void)cnet_cbor_diag(raw_p, raw_n, at->val, sizeof(at->val));
        }
    }
    return CNET_OK;
}

static void fill_core_ability(term_abil *core)
{
    memset(core, 0, sizeof(*core));
    core->aid = 0u;
    snprintf(core->name, sizeof(core->name), "cnet.core");
    core->version[0] = 1u;
    core->version[1] = 0u;
    core->version[2] = 0u;
    core->version[3] = 0u;
    snprintf(core->description, sizeof(core->description),
             "Core node info, ping, capability list, and clock");

    core->ops[0].id = 1u;
    snprintf(core->ops[0].name, sizeof(core->ops[0].name), "info");
    core->ops[0].args_sig[0] = '\0';
    snprintf(core->ops[0].ret_sig, sizeof(core->ops[0].ret_sig),
             "name:str,profile:u8,ver:str,uptime_s:u32,free_heap:u32");

    core->ops[1].id = 2u;
    snprintf(core->ops[1].name, sizeof(core->ops[1].name), "ping");
    core->ops[1].args_sig[0] = '\0';
    core->ops[1].ret_sig[0] = '\0';

    core->ops[2].id = 3u;
    snprintf(core->ops[2].name, sizeof(core->ops[2].name), "list_abilities");
    snprintf(core->ops[2].args_sig, sizeof(core->ops[2].args_sig), "index:u8");
    snprintf(core->ops[2].ret_sig, sizeof(core->ops[2].ret_sig), "total:u32,desc:map");

    core->ops[3].id = 4u;
    snprintf(core->ops[3].name, sizeof(core->ops[3].name), "time");
    core->ops[3].args_sig[0] = '\0';
    snprintf(core->ops[3].ret_sig, sizeof(core->ops[3].ret_sig), "now_us:u64");

    core->n_ops = 4u;
}

static cnet_status fetch_peer_list(cnet_client *cli, const char *cmd, const char *peer,
                                   uint8_t *rbuf, size_t rcap, size_t *rlen_out)
{
    uint8_t pbuf[256];
    cbor_w pw;
    cbor_w_init(&pw, pbuf, sizeof(pbuf));
    cbor_w_map(&pw, 1u);
    cbor_w_cstr(&pw, "peer");
    cbor_w_cstr(&pw, peer);
    if (!cbor_w_ok(&pw)) {
        return CNET_E_OVERFLOW;
    }
    return cnet_client_request(cli, cmd, pbuf, cbor_w_len(&pw), rbuf, rcap, rlen_out, 3000u);
}

cnet_status term_decode_abilities(const uint8_t *cbor, size_t len,
                                  term_abil *out, size_t max_out, size_t *count_out,
                                  bool include_core)
{
    if (!cbor || !out || !count_out) {
        return CNET_E_INVAL;
    }
    *count_out = 0u;

    cbor_r r;
    cbor_r_init(&r, cbor, len);
    size_t arr_n = 0u;
    if (!cbor_r_array(&r, &arr_n)) {
        return CNET_E_PROTO;
    }

    size_t stored = 0u;
    if (include_core && stored < max_out) {
        fill_core_ability(&out[stored++]);
    }

    for (size_t i = 0u; i < arr_n; i++) {
        size_t mp_n = 0u;
        if (!cbor_r_map(&r, &mp_n)) {
            return CNET_E_PROTO;
        }
        term_abil ab;
        memset(&ab, 0, sizeof(ab));

        for (size_t j = 0u; j < mp_n; j++) {
            uint64_t k = 0u;
            if (!cbor_r_uint(&r, &k)) {
                return CNET_E_PROTO;
            }
            if (k == 0u) {
                uint64_t kv = 0u;
                if (!cbor_r_uint(&r, &kv) || kv != 1u) {
                    return CNET_E_PROTO;
                }
            } else if (k == 1u) {
                uint64_t v = 0u;
                if (!cbor_r_uint(&r, &v) || v > 0xFFFFu) {
                    return CNET_E_PROTO;
                }
                ab.aid = (uint16_t)v;
            } else if (k == 2u) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(vp, vn, ab.name, sizeof(ab.name));
            } else if (k == 3u) {
                const uint8_t *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_bstr(&r, &vp, &vn) || vn != CNET_ABIL_VER_LEN) {
                    return CNET_E_PROTO;
                }
                memcpy(ab.version, vp, CNET_ABIL_VER_LEN);
            } else if (k == 4u) {
                const char *dp = NULL;
                size_t dn = 0u;
                if (!cbor_r_tstr(&r, &dp, &dn) || dn == 0u || dn > CNET_ABIL_DESC_MAX) {
                    return CNET_E_PROTO;
                }
                copy_tstr(dp, dn, ab.description, sizeof(ab.description));
            } else if (k == 5u) {
                cnet_status st = decode_ops_array(&r, &ab);
                if (st != CNET_OK) {
                    return st;
                }
            } else if (k == 6u) {
                cnet_status st = decode_evs_array(&r, &ab);
                if (st != CNET_OK) {
                    return st;
                }
            } else if (k == 7u) {
                cnet_status st = decode_attrs_map_into(&r, ab.attrs, &ab.n_attrs);
                if (st != CNET_OK) {
                    return st;
                }
            } else if (!cbor_r_skip(&r)) {
                return CNET_E_PROTO;
            }
        }

        if (stored < max_out) {
            out[stored++] = ab;
        }
    }

    *count_out = stored;
    return cbor_r_at_end(&r) ? CNET_OK : CNET_E_PROTO;
}

cnet_status term_fetch_abilities(cnet_client *cli, const char *peer,
                                 term_abil *out, size_t max_out, size_t *count_out,
                                 bool include_core)
{
    if (!cli || !peer || !out || !count_out) {
        return CNET_E_INVAL;
    }
    uint8_t *rbuf = (uint8_t *)malloc(TERM_RPC_BUF);
    if (!rbuf) {
        return CNET_E_NOMEM;
    }
    size_t rlen = 0u;
    cnet_status st = fetch_peer_list(cli, "abilities", peer, rbuf, TERM_RPC_BUF, &rlen);
    if (st == CNET_OK) {
        st = term_decode_abilities(rbuf, rlen, out, max_out, count_out, include_core);
    }
    free(rbuf);
    return st;
}

static void insert_inst_sorted(term_inst *arr, size_t *n, size_t max_out, const term_inst *item)
{
    for (size_t i = 0u; i < *n; i++) {
        if (arr[i].id == item->id) {
            arr[i] = *item;
            return;
        }
    }
    if (*n >= max_out) {
        return;
    }
    size_t pos = *n;
    while (pos > 0u && arr[pos - 1u].id > item->id) {
        arr[pos] = arr[pos - 1u];
        pos--;
    }
    arr[pos] = *item;
    (*n)++;
}

cnet_status term_decode_instances(const uint8_t *cbor, size_t len,
                                  term_inst *out, size_t max_out, size_t *count_out,
                                  bool ensure_core_inst0)
{
    if (!cbor || !out || !count_out) {
        return CNET_E_INVAL;
    }
    *count_out = 0u;

    cbor_r r;
    cbor_r_init(&r, cbor, len);
    size_t arr_n = 0u;
    if (!cbor_r_array(&r, &arr_n)) {
        return CNET_E_PROTO;
    }

    size_t stored = 0u;
    for (size_t i = 0u; i < arr_n; i++) {
        size_t mp_n = 0u;
        if (!cbor_r_map(&r, &mp_n)) {
            return CNET_E_PROTO;
        }
        term_inst inst;
        memset(&inst, 0, sizeof(inst));
        bool got_id = false;

        for (size_t j = 0u; j < mp_n; j++) {
            uint64_t k = 0u;
            if (!cbor_r_uint(&r, &k)) {
                return CNET_E_PROTO;
            }
            if (k == 0u) {
                uint64_t kv = 0u;
                if (!cbor_r_uint(&r, &kv) || kv != 2u) {
                    return CNET_E_PROTO;
                }
            } else if (k == 1u) {
                uint64_t v = 0u;
                if (!cbor_r_uint(&r, &v) || v > 0xFFFFu) {
                    return CNET_E_PROTO;
                }
                inst.id = (uint16_t)v;
                got_id = true;
            } else if (k == 2u) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn)) {
                    return CNET_E_PROTO;
                }
                copy_tstr(vp, vn, inst.name, sizeof(inst.name));
            } else if (k == 3u) {
                size_t na = 0u;
                if (!cbor_r_array(&r, &na)) {
                    return CNET_E_PROTO;
                }
                for (size_t ai = 0u; ai < na; ai++) {
                    uint64_t aid = 0u;
                    if (!cbor_r_uint(&r, &aid) || aid > 0xFFFFu) {
                        return CNET_E_PROTO;
                    }
                    if (inst.n_aids < TERM_MAX_ABILS) {
                        inst.aids[inst.n_aids++] = (uint16_t)aid;
                    }
                }
            } else if (k == 4u) {
                cnet_status st = decode_attrs_map_into(&r, inst.attrs, &inst.n_attrs);
                if (st != CNET_OK) {
                    return st;
                }
            } else if (!cbor_r_skip(&r)) {
                return CNET_E_PROTO;
            }
        }

        if (!got_id) {
            return CNET_E_PROTO;
        }
        insert_inst_sorted(out, &stored, max_out, &inst);
    }

    if (!cbor_r_at_end(&r)) {
        return CNET_E_PROTO;
    }

    if (ensure_core_inst0 && max_out > 0u) {
        if (stored == 0u || out[0].id != 0u) {
            term_inst inst0;
            memset(&inst0, 0, sizeof(inst0));
            inst0.id = 0u;
            snprintf(inst0.name, sizeof(inst0.name), "node");
            inst0.aids[0] = 0u;
            inst0.n_aids = 1u;
            if (stored == max_out) {
                stored--;
            }
            insert_inst_sorted(out, &stored, max_out, &inst0);
        } else if (!term_inst_has_aid(&out[0], 0u)) {
            if (out[0].n_aids < TERM_MAX_ABILS) {
                for (size_t k = out[0].n_aids; k > 0u; k--) {
                    out[0].aids[k] = out[0].aids[k - 1u];
                }
                out[0].aids[0] = 0u;
                out[0].n_aids++;
            }
        }
    }

    *count_out = stored;
    return CNET_OK;
}

cnet_status term_fetch_instances(cnet_client *cli, const char *peer,
                                 term_inst *out, size_t max_out, size_t *count_out,
                                 bool ensure_core_inst0)
{
    if (!cli || !peer || !out || !count_out) {
        return CNET_E_INVAL;
    }
    uint8_t *rbuf = (uint8_t *)malloc(TERM_RPC_BUF);
    if (!rbuf) {
        return CNET_E_NOMEM;
    }
    size_t rlen = 0u;
    cnet_status st = fetch_peer_list(cli, "instances", peer, rbuf, TERM_RPC_BUF, &rlen);
    if (st == CNET_OK) {
        st = term_decode_instances(rbuf, rlen, out, max_out, count_out, ensure_core_inst0);
    }
    free(rbuf);
    return st;
}

const term_abil *term_find_abil_by_aid(const term_abil *abils, size_t n_abils, uint16_t aid)
{
    if (!abils) {
        return NULL;
    }
    for (size_t i = 0u; i < n_abils; i++) {
        if (abils[i].aid == aid) {
            return &abils[i];
        }
    }
    return NULL;
}

const term_inst *term_find_inst_by_id(const term_inst *insts, size_t n_insts, uint16_t id)
{
    if (!insts) {
        return NULL;
    }
    for (size_t i = 0u; i < n_insts; i++) {
        if (insts[i].id == id) {
            return &insts[i];
        }
    }
    return NULL;
}

bool term_inst_has_aid(const term_inst *inst, uint16_t aid)
{
    if (!inst) {
        return false;
    }
    for (size_t i = 0u; i < inst->n_aids; i++) {
        if (inst->aids[i] == aid) {
            return true;
        }
    }
    return false;
}

size_t term_instances_for_ability(const term_inst *insts, size_t n_insts, uint16_t aid,
                                    uint16_t *out, size_t max_out)
{
    if (!insts || !out || max_out == 0u) {
        return 0u;
    }
    size_t cnt = 0u;
    for (size_t i = 0u; i < n_insts && cnt < max_out; i++) {
        if (term_inst_has_aid(&insts[i], aid)) {
            out[cnt++] = insts[i].id;
        }
    }
    return cnt;
}

static void parse_enum_list(const char *type_str, term_sig_param *param)
{
    param->is_enum = false;
    param->n_enums = 0u;
    if (strncmp(type_str, "enum(", 5u) != 0) {
        return;
    }
    size_t len = strlen(type_str);
    if (len < 7u || type_str[len - 1u] != ')') {
        return;
    }
    param->is_enum = true;
    const char *p = type_str + 5u;
    const char *end = type_str + len - 1u;
    while (p < end && param->n_enums < TERM_MAX_ENUMS) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        const char *tok_end = comma ? comma : end;
        if (tok_end > p) {
            copy_tstr(p, (size_t)(tok_end - p),
                      param->enums[param->n_enums], sizeof(param->enums[0]));
            param->n_enums++;
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }
}

cnet_status term_parse_sig_params(const char *sig, term_sig_param *out, size_t max_out, size_t *count_out)
{
    if (!sig || !out || !count_out) {
        return CNET_E_INVAL;
    }
    *count_out = 0u;
    if (sig[0] == '\0') {
        return CNET_OK;
    }

    const char *p = sig;
    size_t idx = 0u;
    while (*p != '\0') {
        const char *q = p;
        int depth = 0;
        while (*q != '\0' && !(*q == ',' && depth == 0)) {
            if (*q == '(') {
                depth++;
            } else if (*q == ')' && depth > 0) {
                depth--;
            }
            q++;
        }
        if (q == p || depth != 0) {
            return CNET_E_INVAL;
        }

        size_t item_len = (size_t)(q - p);
        bool opt = false;
        if (item_len > 0u && p[item_len - 1u] == '?') {
            opt = true;
            item_len--;
        }
        if (item_len == 0u) {
            return CNET_E_INVAL;
        }

        if (*count_out < max_out) {
            term_sig_param *pr = &out[*count_out];
            memset(pr, 0, sizeof(*pr));
            pr->optional = opt;

            const char *colon = memchr(p, ':', item_len);
            if (colon) {
                size_t nlen = (size_t)(colon - p);
                size_t tlen = item_len - nlen - 1u;
                copy_tstr(p, nlen, pr->name, sizeof(pr->name));
                copy_tstr(colon + 1, tlen, pr->type_desc, sizeof(pr->type_desc));
            } else {
                snprintf(pr->name, sizeof(pr->name), "arg%zu", idx);
                copy_tstr(p, item_len, pr->type_desc, sizeof(pr->type_desc));
            }
            parse_enum_list(pr->type_desc, pr);
            (*count_out)++;
        }
        idx++;
        if (*q == '\0') {
            break;
        }
        p = q + 1;
        if (*p == '\0') {
            return CNET_E_INVAL;
        }
    }
    return CNET_OK;
}

cnet_status term_call_op(cnet_client *cli, const char *peer, const char *ability, uint16_t inst,
                         const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                         cnet_status *op_status_out, char *diag_out, size_t diag_cap)
{
    if (!cli || !peer || !ability || !op) {
        return CNET_E_INVAL;
    }
    if (diag_out && diag_cap > 0u) {
        snprintf(diag_out, diag_cap, "[]");
    }

    uint8_t *rbuf = (uint8_t *)malloc(TERM_RPC_BUF);
    if (!rbuf) {
        return CNET_E_NOMEM;
    }
    size_t rlen = 0u;
    cnet_status st = cnet_client_call(cli, peer, ability, inst, op, kv, n_kv,
                                      op_timeout_ms, rbuf, TERM_RPC_BUF, &rlen);
    if (op_status_out) {
        *op_status_out = st;
    }
    if (diag_out && diag_cap > 0u && rlen > 0u) {
        (void)cnet_cbor_diag(rbuf, rlen, diag_out, diag_cap);
    }
    free(rbuf);
    return CNET_OK;
}

static bool is_safe_probe_op(const term_op *op)
{
    if (!op || op->args_sig[0] != '\0' || op->ret_sig[0] == '\0') {
        return false;
    }
    static const char *const k_safe_ops[] = {
        "read", "get", "status", "info", "state", "value", "measure"
    };
    for (size_t i = 0u; i < sizeof(k_safe_ops) / sizeof(k_safe_ops[0]); i++) {
        if (strcmp(op->name, k_safe_ops[i]) == 0) {
            return true;
        }
    }
    return false;
}

void term_probe_live_values(cnet_client *cli, const char *peer,
                            const term_abil *abils, size_t n_abils,
                            const term_inst *insts, size_t n_insts,
                            term_live_val *vals, size_t max_vals, size_t *n_vals)
{
    if (!vals || !n_vals) {
        return;
    }
    *n_vals = 0u;
    if (!cli || !peer || !abils || !insts) {
        return;
    }

    for (size_t ii = 0u; ii < n_insts && *n_vals < max_vals; ii++) {
        const term_inst *inst = &insts[ii];
        for (size_t ai = 0u; ai < inst->n_aids && *n_vals < max_vals; ai++) {
            const term_abil *ab = term_find_abil_by_aid(abils, n_abils, inst->aids[ai]);
            if (!ab) {
                continue;
            }
            for (size_t j = 0u; j < ab->n_ops && *n_vals < max_vals; j++) {
                const term_op *op = &ab->ops[j];
                if (!is_safe_probe_op(op)) {
                    continue;
                }
                term_live_val lv;
                memset(&lv, 0, sizeof(lv));
                snprintf(lv.ability, sizeof(lv.ability), "%s", ab->name);
                lv.inst = inst->id;
                snprintf(lv.op, sizeof(lv.op), "%s", op->name);
                cnet_status trans = term_call_op(cli, peer, ab->name, inst->id, op->name,
                                                 NULL, 0u, 1500u, &lv.status,
                                                 lv.value, sizeof(lv.value));
                lv.valid = (trans == CNET_OK && lv.status == CNET_OK);
                if (!lv.valid && trans != CNET_OK) {
                    lv.status = trans;
                }
                vals[(*n_vals)++] = lv;
            }
        }
    }
}

const char *term_normalize_ability(const char *s, char *buf, size_t cap)
{
    if (!s || s[0] == '\0' || strchr(s, '.') != NULL) {
        return s;
    }
    snprintf(buf, cap, "cnet.%s", s);
    return buf;
}

bool term_resolve_ability_name(const term_abil *abils, size_t n_abils,
                               const char *tok, char *out, size_t cap)
{
    if (!tok || tok[0] == '\0' || !out || cap == 0u) {
        return false;
    }
    if (abils && n_abils > 0u) {
        for (size_t i = 0u; i < n_abils; i++) {
            if (strcmp(abils[i].name, tok) == 0) {
                snprintf(out, cap, "%s", abils[i].name);
                return true;
            }
        }
        if (strchr(tok, '.') == NULL) {
            char def_name[CNET_ABIL_NAME_MAX + 1];
            snprintf(def_name, sizeof(def_name), "cnet.%s", tok);
            for (size_t i = 0u; i < n_abils; i++) {
                if (strcmp(abils[i].name, def_name) == 0) {
                    snprintf(out, cap, "%s", abils[i].name);
                    return true;
                }
            }
            size_t tlen = strlen(tok);
            size_t matches = 0u;
            const char *matched = NULL;
            for (size_t i = 0u; i < n_abils; i++) {
                const char *dot = strrchr(abils[i].name, '.');
                if (dot && strlen(dot + 1) == tlen && strcmp(dot + 1, tok) == 0) {
                    matched = abils[i].name;
                    matches++;
                }
            }
            if (matches == 1u && matched) {
                snprintf(out, cap, "%s", matched);
                return true;
            }
        }
    }
    char norm[64];
    const char *n = term_normalize_ability(tok, norm, sizeof(norm));
    snprintf(out, cap, "%s", n);
    return false;
}

static bool split_abil_inst_raw(const char *arg, char *raw_abil, size_t raw_cap,
                                uint16_t *inst_out, bool *has_inst_out)
{
    if (!arg || !raw_abil || raw_cap == 0u || !inst_out) {
        return false;
    }
    const char *slash = strchr(arg, '/');
    if (slash) {
        size_t al = (size_t)(slash - arg);
        if (al == 0u || al >= raw_cap) {
            return false;
        }
        memcpy(raw_abil, arg, al);
        raw_abil[al] = '\0';
        char *ep = NULL;
        unsigned long iv = strtoul(slash + 1, &ep, 10);
        if (slash[1] == '\0' || (ep && *ep != '\0') || iv > 0xFFFFul) {
            return false;
        }
        *inst_out = (uint16_t)iv;
        if (has_inst_out) {
            *has_inst_out = true;
        }
    } else {
        if (strlen(arg) >= raw_cap) {
            return false;
        }
        snprintf(raw_abil, raw_cap, "%s", arg);
        *inst_out = 0u;
        if (has_inst_out) {
            *has_inst_out = false;
        }
    }
    return true;
}

bool term_parse_abil_inst(const char *arg, char *abil_out, size_t abil_cap,
                          uint16_t *inst_out, bool *has_inst_out)
{
    char tmp[64];
    if (!abil_out || abil_cap == 0u || !split_abil_inst_raw(arg, tmp, sizeof(tmp), inst_out, has_inst_out)) {
        return false;
    }
    char norm[64];
    const char *n = term_normalize_ability(tmp, norm, sizeof(norm));
    snprintf(abil_out, abil_cap, "%s", n);
    return true;
}

bool term_parse_abil_inst_for(const term_abil *abils, size_t n_abils, const char *arg,
                              char *abil_out, size_t abil_cap,
                              uint16_t *inst_out, bool *has_inst_out)
{
    char tmp[64];
    if (!abil_out || abil_cap == 0u || !split_abil_inst_raw(arg, tmp, sizeof(tmp), inst_out, has_inst_out)) {
        return false;
    }
    (void)term_resolve_ability_name(abils, n_abils, tmp, abil_out, abil_cap);
    return true;
}
