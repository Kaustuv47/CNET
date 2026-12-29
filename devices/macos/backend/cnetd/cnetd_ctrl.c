#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnetd_internal.h"
#include "../../../../backend/src/cnet_internal.h"
#include "cnet/cnet_cbor.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define CTRL_MAX_MSG     65536u
#define CTRL_MAX_CLIENTS 16u
#define CTRL_MAX_WATCH   16u
#define WATCH_Q_CAP      64u

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void format_hex(const uint8_t *in, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0u; i < n; i++) {
        out[i * 2u] = hx[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = hx[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

static const char *plug_state_str(uint8_t lc)
{
    switch (lc) {
    case 0u: return "free";
    case 1u: return "loaded";
    case 2u: return "init";
    case 3u: return "running";
    case 4u: return "failed";
    case 5u: return "stopped";
    case 6u: return "pending";
    default: return "unknown";
    }
}

static const char *sess_state_str(cnet_sstate st)
{
    switch (st) {
    case CNET_SS_FREE: return "free";
    case CNET_SS_I_WAIT_HELLO_R:
    case CNET_SS_R_WAIT_HELLO:
    case CNET_SS_R_WAIT_AUTH:
    case CNET_SS_I_WAIT_AUTH_OK:
    case CNET_SS_OFFERING: return "handshake";
    case CNET_SS_READY: return "ready";
    case CNET_SS_GRACE: return "grace";
    case CNET_SS_CLOSING: return "closing";
    default: return "unknown";
    }
}

static cnet_status encode_envelope_err(uint32_t req_id, cnet_status st,
                                       uint8_t *out, size_t cap, size_t *out_len)
{
    cbor_w w;
    cbor_w_init(&w, out, cap);
    cbor_w_map(&w, 3u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, req_id);
    cbor_w_uint(&w, 2u);
    cbor_w_int(&w, st);
    cbor_w_uint(&w, 3u);
    cbor_w_null(&w);
    if (!cbor_w_ok(&w)) {
        return CNET_E_OVERFLOW;
    }
    *out_len = cbor_w_len(&w);
    return CNET_OK;
}

static cnet_status encode_envelope_raw(uint32_t req_id, cnet_status st,
                                       const uint8_t *res, size_t res_len,
                                       uint8_t *out, size_t cap, size_t *out_len)
{
    cbor_w w;
    cbor_w_init(&w, out, cap);
    cbor_w_map(&w, 3u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, req_id);
    cbor_w_uint(&w, 2u);
    cbor_w_int(&w, st);
    cbor_w_uint(&w, 3u);
    cbor_w_raw(&w, res, res_len);
    if (!cbor_w_ok(&w)) {
        return CNET_E_OVERFLOW;
    }
    *out_len = cbor_w_len(&w);
    return CNET_OK;
}

static cnet_status cmd_status(const cnet_core *c, cbor_w *res)
{
    char nid_hex[CNET_NODE_ID_LEN * 2u + 1u];
    format_hex(c->node_id, CNET_NODE_ID_LEN, nid_hex);

    size_t n_plugs = 0u;
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        if (c->plugins[i].def && c->plugins[i].lifecycle != 0u && c->plugins[i].lifecycle != 6u) {
            n_plugs++;
        }
    }
    size_t n_links = 0u;
    for (size_t i = 0u; i < CNET_MAX_LINKS; i++) {
        if (c->links[i].ops) {
            n_links++;
        }
    }
    size_t n_sess = 0u;
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        if (c->sessions[i].state != CNET_SS_FREE) {
            n_sess++;
        }
    }

    cbor_w_map(res, 8u);
    cbor_w_cstr(res, "name");
    cbor_w_cstr(res, c->name);
    cbor_w_cstr(res, "node_id");
    cbor_w_cstr(res, nid_hex);
    cbor_w_cstr(res, "profile");
    cbor_w_uint(res, c->profile);
    cbor_w_cstr(res, "version");
    cbor_w_cstr(res, "0.1.0");
    cbor_w_cstr(res, "uptime_s");
    cbor_w_uint(res, cnet_pal_now_ms() / 1000u);

    cbor_w_cstr(res, "plugins");
    cbor_w_array(res, n_plugs);
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        const cnet_plugin_slot *sl = &c->plugins[i];
        if (sl->def && sl->lifecycle != 0u && sl->lifecycle != 6u) {
            cbor_w_map(res, 2u);
            cbor_w_cstr(res, "name");
            cbor_w_cstr(res, sl->def->name);
            cbor_w_cstr(res, "state");
            cbor_w_cstr(res, plug_state_str(sl->lifecycle));
        }
    }

    cbor_w_cstr(res, "links");
    cbor_w_array(res, n_links);
    for (size_t i = 0u; i < CNET_MAX_LINKS; i++) {
        if (c->links[i].ops) {
            cbor_w_cstr(res, c->links[i].ops->name ? c->links[i].ops->name : "?");
        }
    }

    cbor_w_cstr(res, "sessions");
    cbor_w_uint(res, n_sess);
    return cbor_w_ok(res) ? CNET_OK : CNET_E_OVERFLOW;
}

static cnet_status cmd_peers(const cnet_core *c, cbor_w *res)
{
    size_t cnt = 0u;
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        if (c->sessions[i].state != CNET_SS_FREE) {
            cnt++;
        }
    }
    cbor_w_array(res, cnt);
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        const cnet_session *s = &c->sessions[i];
        if (s->state == CNET_SS_FREE) {
            continue;
        }
        char pid_hex[CNET_NODE_ID_LEN * 2u + 1u];
        format_hex(s->peer_id, CNET_NODE_ID_LEN, pid_hex);
        const cnet_path *ap = cnet_sess_active_path((cnet_core *)c, s);
        const char *lname = (ap && ap->link && ap->link->ops && ap->link->ops->name) ? ap->link->ops->name : "";
        uint32_t rtt_ms = (ap && ap->rtt_inited) ? (uint32_t)(ap->srtt8 / 8) : 0u;

        cbor_w_map(res, 7u);
        cbor_w_cstr(res, "name");
        cbor_w_cstr(res, s->peer_name);
        cbor_w_cstr(res, "node_id");
        cbor_w_cstr(res, pid_hex);
        cbor_w_cstr(res, "profile");
        cbor_w_uint(res, s->peer_profile);
        cbor_w_cstr(res, "state");
        cbor_w_cstr(res, sess_state_str(s->state));
        cbor_w_cstr(res, "trust");
        cbor_w_uint(res, s->trust);
        cbor_w_cstr(res, "link");
        cbor_w_cstr(res, lname);
        cbor_w_cstr(res, "rtt_ms");
        cbor_w_uint(res, rtt_ms);
    }
    return cbor_w_ok(res) ? CNET_OK : CNET_E_OVERFLOW;
}

static cnet_status cmd_plugins(const cnet_core *c, cbor_w *res)
{
    size_t cnt = 0u;
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        if (c->plugins[i].def && c->plugins[i].lifecycle != 0u && c->plugins[i].lifecycle != 6u) {
            cnt++;
        }
    }
    cbor_w_array(res, cnt);
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        const cnet_plugin_slot *sl = &c->plugins[i];
        if (!sl->def || sl->lifecycle == 0u || sl->lifecycle == 6u) {
            continue;
        }
        size_t n_ab = 0u;
        for (size_t a = 0u; a < CNET_MAX_LOCAL_ABILITIES; a++) {
            const cnet_local_abil *la = &c->abil.items[a];
            if (la->in_use && la->alive && la->plugin_idx == i) {
                n_ab++;
            }
        }

        cbor_w_map(res, 5u);
        cbor_w_cstr(res, "name");
        cbor_w_cstr(res, sl->def->name);
        cbor_w_cstr(res, "version");
        cbor_w_cstr(res, sl->def->version ? sl->def->version : "0.0.0");
        cbor_w_cstr(res, "state");
        cbor_w_cstr(res, plug_state_str(sl->lifecycle));
        cbor_w_cstr(res, "reason");
        cbor_w_cstr(res, "");
        cbor_w_cstr(res, "abilities");
        cbor_w_array(res, n_ab);
        for (size_t a = 0u; a < CNET_MAX_LOCAL_ABILITIES; a++) {
            const cnet_local_abil *la = &c->abil.items[a];
            if (la->in_use && la->alive && la->plugin_idx == i && la->def) {
                cbor_w_cstr(res, la->def->name);
            }
        }
    }
    return cbor_w_ok(res) ? CNET_OK : CNET_E_OVERFLOW;
}

static bool extract_tstr_field(const uint8_t *map_cbor, size_t map_len, const char *key,
                               char *out, size_t cap)
{
    cbor_r r;
    cbor_r_init(&r, map_cbor, map_len);
    size_t n = 0u;
    if (!cbor_r_map(&r, &n)) {
        return false;
    }
    size_t klen = strlen(key);
    for (size_t i = 0u; i < n; i++) {
        const char *kp = NULL;
        size_t kn = 0u;
        if (!cbor_r_tstr(&r, &kp, &kn)) {
            return false;
        }
        if (kn == klen && memcmp(kp, key, klen) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn >= cap) {
                return false;
            }
            memcpy(out, vp, vn);
            out[vn] = '\0';
            return true;
        }
        if (!cbor_r_skip(&r)) {
            return false;
        }
    }
    return false;
}

static bool desc_read_kind(const uint8_t *mp, size_t mn, uint8_t *kind_out)
{
    cbor_r r;
    cbor_r_init(&r, mp, mn);
    size_t n = 0u;
    if (!cbor_r_map(&r, &n)) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(&r, &k)) {
            return false;
        }
        if (k == 0u) {
            uint64_t kv = 0u;
            if (!cbor_r_uint(&r, &kv) || kv > 0xFFu) {
                return false;
            }
            *kind_out = (uint8_t)kv;
            return true;
        }
        if (!cbor_r_skip(&r)) {
            return false;
        }
    }
    return false;
}

static cnet_status collect_desc_by_kind(const cnet_session *s, uint8_t target_kind, cbor_w *res)
{
    size_t count = 0u;
    if (s->peer_desc && s->peer_desc_len > 0u) {
        cbor_r r;
        cbor_r_init(&r, s->peer_desc, s->peer_desc_len);
        while (!cbor_r_at_end(&r)) {
            const uint8_t *mp = NULL;
            size_t mn = 0u;
            if (!cbor_r_item_raw(&r, &mp, &mn)) {
                return CNET_E_PROTO;
            }
            uint8_t k = 0u;
            if (desc_read_kind(mp, mn, &k) && k == target_kind) {
                count++;
            }
        }
    }
    cbor_w_array(res, count);
    if (count > 0u && s->peer_desc && s->peer_desc_len > 0u) {
        cbor_r r;
        cbor_r_init(&r, s->peer_desc, s->peer_desc_len);
        while (!cbor_r_at_end(&r)) {
            const uint8_t *mp = NULL;
            size_t mn = 0u;
            if (!cbor_r_item_raw(&r, &mp, &mn)) {
                return CNET_E_PROTO;
            }
            uint8_t k = 0u;
            if (desc_read_kind(mp, mn, &k) && k == target_kind) {
                cbor_w_raw(res, mp, mn);
            }
        }
    }
    return cbor_w_ok(res) ? CNET_OK : CNET_E_OVERFLOW;
}

static cnet_status cmd_abilities(cnet_core *c, const uint8_t *params, size_t plen, cbor_w *res)
{
    char peer[CNET_NAME_MAX + 1];
    if (!extract_tstr_field(params, plen, "peer", peer, sizeof(peer))) {
        return CNET_E_ARGS;
    }
    cnet_session *s = cnet_core_find_session(c, peer);
    if (!s) {
        return CNET_E_NOENT;
    }
    return collect_desc_by_kind(s, CNET_DESC_ABILITY, res);
}

static cnet_status cmd_instances(cnet_core *c, const uint8_t *params, size_t plen, cbor_w *res)
{
    char peer[CNET_NAME_MAX + 1];
    if (!extract_tstr_field(params, plen, "peer", peer, sizeof(peer))) {
        return CNET_E_ARGS;
    }
    cnet_session *s = cnet_core_find_session(c, peer);
    if (!s) {
        return CNET_E_NOENT;
    }
    return collect_desc_by_kind(s, CNET_DESC_INSTANCE, res);
}

static bool desc_read_abil_name(const uint8_t *mp, size_t mn, const char **name_p, size_t *name_n)
{
    cbor_r r;
    cbor_r_init(&r, mp, mn);
    size_t n = 0u;
    if (!cbor_r_map(&r, &n)) {
        return false;
    }
    uint8_t kind = 0u;
    const char *np = NULL;
    size_t nn = 0u;
    for (size_t i = 0u; i < n; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(&r, &k)) {
            return false;
        }
        if (k == 0u) {
            uint64_t kv = 0u;
            if (!cbor_r_uint(&r, &kv) || kv > 0xFFu) {
                return false;
            }
            kind = (uint8_t)kv;
        } else if (k == 2u) {
            if (!cbor_r_tstr(&r, &np, &nn)) {
                return false;
            }
        } else if (!cbor_r_skip(&r)) {
            return false;
        }
    }
    if (kind == CNET_DESC_ABILITY && np && nn > 0u) {
        *name_p = np;
        *name_n = nn;
        return true;
    }
    return false;
}

static cnet_status cmd_describe(cnet_core *c, const uint8_t *params, size_t plen, cbor_w *res)
{
    char peer[CNET_NAME_MAX + 1];
    char abil[CNET_ABIL_NAME_MAX + 1];
    if (!extract_tstr_field(params, plen, "peer", peer, sizeof(peer)) ||
        !extract_tstr_field(params, plen, "ability", abil, sizeof(abil))) {
        return CNET_E_ARGS;
    }
    cnet_session *s = cnet_core_find_session(c, peer);
    if (!s || !s->peer_desc || s->peer_desc_len == 0u) {
        return CNET_E_NOENT;
    }

    size_t alen = strlen(abil);
    cbor_r r;
    cbor_r_init(&r, s->peer_desc, s->peer_desc_len);
    while (!cbor_r_at_end(&r)) {
        const uint8_t *mp = NULL;
        size_t mn = 0u;
        if (!cbor_r_item_raw(&r, &mp, &mn)) {
            return CNET_E_PROTO;
        }
        const char *np = NULL;
        size_t nn = 0u;
        if (desc_read_abil_name(mp, mn, &np, &nn) && nn == alen && memcmp(np, abil, alen) == 0) {
            cbor_w_raw(res, mp, mn);
            return cbor_w_ok(res) ? CNET_OK : CNET_E_OVERFLOW;
        }
    }
    return CNET_E_NOENT;
}

static cnet_status cmd_plugin_reload(cnet_core *c, const uint8_t *params, size_t plen, cbor_w *res)
{
    char name[64] = "";
    bool has_name = extract_tstr_field(params, plen, "name", name, sizeof(name));
    if (!has_name || name[0] == '\0') {
        return CNET_E_ARGS;
    }

    bool found = false;
    bool is_dynamic = false;
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        const cnet_plugin_slot *sl = &c->plugins[i];
        if (sl->def && sl->def->name && strcmp(sl->def->name, name) == 0 &&
            sl->lifecycle != 0u && sl->lifecycle != 6u) {
            found = true;
            is_dynamic = (sl->path[0] != '\0');
            break;
        }
    }
    if (!found) {
        return CNET_E_NOENT;
    }
    if (!is_dynamic) {
        return CNET_E_UNSUPPORTED;
    }

    cnet_status st = cnet_plugins_scan_dir(c);
    if (st == CNET_OK) {
        (void)cnet_hs_send_update_all(c);
    }
    cbor_w_map(res, 0u);
    return cbor_w_ok(res) ? st : CNET_E_OVERFLOW;
}

static cnet_status decode_request_envelope(const uint8_t *in, size_t len,
                                           uint32_t *req_id_out, char *cmd_out, size_t cmd_cap,
                                           const uint8_t **params_out, size_t *params_len_out)
{
    *req_id_out = 0u;
    cmd_out[0] = '\0';
    *params_out = NULL;
    *params_len_out = 0u;

    cbor_r r;
    cbor_r_init(&r, in, len);
    size_t npairs = 0u;
    if (!cbor_r_map(&r, &npairs)) {
        return CNET_E_PROTO;
    }

    uint8_t seen = 0u;
    for (size_t i = 0u; i < npairs; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(&r, &k)) {
            return CNET_E_PROTO;
        }
        if (k == 1u) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFFFFFFFull) {
                return CNET_E_PROTO;
            }
            *req_id_out = (uint32_t)v;
            seen |= 0x01u;
        } else if (k == 2u) {
            const char *cp = NULL;
            size_t cn = 0u;
            if (!cbor_r_tstr(&r, &cp, &cn) || cn == 0u || cn >= cmd_cap) {
                return CNET_E_PROTO;
            }
            memcpy(cmd_out, cp, cn);
            cmd_out[cn] = '\0';
            seen |= 0x02u;
        } else if (k == 3u) {
            if (cbor_r_peek(&r) != CBOR_T_MAP) {
                return CNET_E_PROTO;
            }
            if (!cbor_r_item_raw(&r, params_out, params_len_out)) {
                return CNET_E_PROTO;
            }
            seen |= 0x04u;
        } else if (!cbor_r_skip(&r)) {
            return CNET_E_PROTO;
        }
    }

    if ((seen & 0x07u) != 0x07u || !cbor_r_at_end(&r)) {
        return CNET_E_PROTO;
    }
    return CNET_OK;
}

cnet_status cnetd_ctrl_handle_packet(cnet_core *core, const uint8_t *req_cbor, size_t req_len,
                                     uint8_t *resp_cbor, size_t resp_cap, size_t *resp_len)
{
    if (!core || !resp_cbor || !resp_len) {
        return CNET_E_INVAL;
    }
    *resp_len = 0u;

    uint32_t req_id = 0u;
    char cmd[32];
    const uint8_t *params = NULL;
    size_t plen = 0u;
    if (!req_cbor || req_len == 0u ||
        decode_request_envelope(req_cbor, req_len, &req_id, cmd, sizeof(cmd), &params, &plen) != CNET_OK) {
        return encode_envelope_err(req_id, CNET_E_PROTO, resp_cbor, resp_cap, resp_len);
    }

    uint8_t *rbuf = (uint8_t *)malloc(CTRL_MAX_MSG);
    if (!rbuf) {
        return encode_envelope_err(req_id, CNET_E_NOMEM, resp_cbor, resp_cap, resp_len);
    }
    cbor_w res;
    cbor_w_init(&res, rbuf, CTRL_MAX_MSG);

    cnet_status st = CNET_E_UNSUPPORTED;
    if (strcmp(cmd, "status") == 0) {
        st = cmd_status(core, &res);
    } else if (strcmp(cmd, "peers") == 0) {
        st = cmd_peers(core, &res);
    } else if (strcmp(cmd, "abilities") == 0) {
        st = cmd_abilities(core, params, plen, &res);
    } else if (strcmp(cmd, "instances") == 0) {
        st = cmd_instances(core, params, plen, &res);
    } else if (strcmp(cmd, "describe") == 0) {
        st = cmd_describe(core, params, plen, &res);
    } else if (strcmp(cmd, "plugins") == 0) {
        st = cmd_plugins(core, &res);
    } else if (strcmp(cmd, "plugin_reload") == 0) {
        st = cmd_plugin_reload(core, params, plen, &res);
    } else if (strcmp(cmd, "shutdown") == 0) {
        cbor_w_map(&res, 0u);
        st = cbor_w_ok(&res) ? CNET_OK : CNET_E_OVERFLOW;
        cnet_core_stop(core);
    } else {
        st = CNET_E_UNSUPPORTED;
    }

    cnet_status enc_st;
    if (st == CNET_OK) {
        enc_st = encode_envelope_raw(req_id, CNET_OK, rbuf, cbor_w_len(&res), resp_cbor, resp_cap, resp_len);
    } else {
        enc_st = encode_envelope_err(req_id, st, resp_cbor, resp_cap, resp_len);
    }
    free(rbuf);
    return enc_st;
}

/* ---------------- threaded Unix socket server (call + watch + queries) ---------------- */

typedef struct watch_sub {
    bool     used;
    int      client_idx;
    uint32_t req_id;
    char     peer[CNET_NAME_MAX + 1];
    char     ability[CNET_ABIL_NAME_MAX + 1];
    uint16_t inst;
    char     event[CNET_OP_NAME_MAX + 1];
} watch_sub;

typedef struct ctrl_msg_node {
    uint8_t *data; /* 4B LE + CBOR */
    size_t   len;
} ctrl_msg_node;

typedef struct ctrl_client {
    int           fd;
    uint8_t       hdr[4];
    size_t        hdr_have;
    uint8_t      *body;
    size_t        body_len;
    size_t        body_have;
    bool          reading_body;

    ctrl_msg_node tx_q[WATCH_Q_CAP];
    size_t        tx_head;
    size_t        tx_tail;
    size_t        tx_cnt;
    size_t        tx_sent; /* offset within tx_q[tx_head] */
} ctrl_client;

struct cnetd_ctrl {
    cnet_core      *core;
    char            sock_path[128];
    int             listen_fd;
    int             wake_pipe[2];
    bool            stopping;
    bool            running;
    pthread_t       thread;
    pthread_mutex_t mtx;
    ctrl_client     clients[CTRL_MAX_CLIENTS];
    watch_sub       watchers[CTRL_MAX_WATCH];
};

static void wake_srv(cnetd_ctrl *srv)
{
    if (srv->wake_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t r = write(srv->wake_pipe[1], &b, 1u);
        (void)r;
    }
}

static bool enqueue_client_pkt_locked(cnetd_ctrl *srv, size_t cidx, const uint8_t *cbor, size_t len)
{
    ctrl_client *cl = &srv->clients[cidx];
    if (cl->fd < 0 || cl->tx_cnt >= WATCH_Q_CAP || len == 0u || len > CTRL_MAX_MSG) {
        return false;
    }
    uint8_t *pkt = (uint8_t *)malloc(4u + len);
    if (!pkt) {
        return false;
    }
    put_le32(pkt, (uint32_t)len);
    memcpy(pkt + 4u, cbor, len);
    cl->tx_q[cl->tx_tail].data = pkt;
    cl->tx_q[cl->tx_tail].len = 4u + len;
    cl->tx_tail = (cl->tx_tail + 1u) % WATCH_Q_CAP;
    cl->tx_cnt++;
    return true;
}

static bool desc_lookup_event_name(const cnet_session *s, uint16_t aid, uint8_t ev_id,
                                   char *ev_name_out, size_t ev_cap)
{
    snprintf(ev_name_out, ev_cap, "ev#%u", (unsigned)ev_id);
#if CNET_KEEP_PEER_DESC
    if (!s->peer_desc || s->peer_desc_len == 0u) {
        return false;
    }
    cbor_r r;
    cbor_r_init(&r, s->peer_desc, s->peer_desc_len);
    while (!cbor_r_at_end(&r)) {
        size_t np = 0u;
        if (!cbor_r_map(&r, &np)) {
            break;
        }
        uint8_t kind = 0u;
        uint16_t m_aid = 0u;
        bool has_aid = false;
        const uint8_t *evs_raw = NULL;
        size_t evs_len = 0u;
        for (size_t i = 0u; i < np; i++) {
            uint64_t k = 0u;
            if (!cbor_r_uint(&r, &k)) {
                return false;
            }
            if (k == 0u) {
                uint64_t kv = 0u;
                if (!cbor_r_uint(&r, &kv) || kv > 0xFFu) {
                    return false;
                }
                kind = (uint8_t)kv;
            } else if (k == 1u) {
                uint64_t v = 0u;
                if (!cbor_r_uint(&r, &v)) {
                    return false;
                }
                m_aid = (uint16_t)v;
                has_aid = true;
            } else if (k == 6u) {
                if (!cbor_r_item_raw(&r, &evs_raw, &evs_len)) {
                    return false;
                }
            } else if (!cbor_r_skip(&r)) {
                return false;
            }
        }
        if (kind == CNET_DESC_ABILITY && has_aid && m_aid == aid) {
            if (!evs_raw) {
                return false;
            }
            cbor_r er;
            cbor_r_init(&er, evs_raw, evs_len);
            size_t nev = 0u;
            if (!cbor_r_array(&er, &nev)) {
                return false;
            }
            for (size_t k = 0u; k < nev; k++) {
                size_t ep = 0u;
                if (!cbor_r_map(&er, &ep)) {
                    return false;
                }
                uint8_t eid = 0u;
                const char *nm = NULL;
                size_t nml = 0u;
                for (size_t p = 0u; p < ep; p++) {
                    uint64_t ek = 0u;
                    if (!cbor_r_uint(&er, &ek)) {
                        return false;
                    }
                    if (ek == 1u) {
                        uint64_t v = 0u;
                        if (!cbor_r_uint(&er, &v)) {
                            return false;
                        }
                        eid = (uint8_t)v;
                    } else if (ek == 2u) {
                        if (!cbor_r_tstr(&er, &nm, &nml)) {
                            return false;
                        }
                    } else if (!cbor_r_skip(&er)) {
                        return false;
                    }
                }
                if (eid == ev_id && nm && nml > 0u) {
                    size_t cl = (nml < ev_cap) ? nml : (ev_cap - 1u);
                    memcpy(ev_name_out, nm, cl);
                    ev_name_out[cl] = '\0';
                    return true;
                }
            }
            return false;
        }
    }
#else
    (void)s;
    (void)aid;
#endif
    return false;
}

static void on_core_event_sink(void *user, const cnet_session *s, uint16_t aid, uint16_t inst,
                               uint8_t ev_id, const uint8_t *fields_cbor, size_t n, uint64_t ts_us)
{
    cnetd_ctrl *srv = (cnetd_ctrl *)user;
    if (!srv || !s) {
        return;
    }
    const char *abil_name = (aid == 0u) ? "cnet.core" : "";
    for (uint8_t i = 0u; aid != 0u && i < s->n_peer_abil; i++) {
        if (s->peer_abil[i].aid == aid) {
            abil_name = s->peer_abil[i].name;
            break;
        }
    }
    char ev_name[CNET_OP_NAME_MAX + 1];
    (void)desc_lookup_event_name(s, aid, ev_id, ev_name, sizeof(ev_name));

    uint8_t msg[4096];
    uint8_t env[4096];
    cbor_w w;
    cbor_w_init(&w, msg, sizeof(msg));
    cbor_w_map(&w, 5u);
    cbor_w_cstr(&w, "ability");
    cbor_w_cstr(&w, abil_name);
    cbor_w_cstr(&w, "inst");
    cbor_w_uint(&w, inst);
    cbor_w_cstr(&w, "event");
    cbor_w_cstr(&w, ev_name);
    cbor_w_cstr(&w, "fields");
    if (fields_cbor && n > 0u) {
        cbor_w_raw(&w, fields_cbor, n);
    } else {
        cbor_w_array(&w, 0u);
    }
    cbor_w_cstr(&w, "ts_us");
    cbor_w_uint(&w, ts_us);
    if (!cbor_w_ok(&w)) {
        return;
    }
    size_t mlen = cbor_w_len(&w);

    bool queued_any = false;
    pthread_mutex_lock(&srv->mtx);
    for (size_t i = 0u; i < CTRL_MAX_WATCH; i++) {
        const watch_sub *ws = &srv->watchers[i];
        if (!ws->used) {
            continue;
        }
        if (strcmp(ws->peer, s->peer_name) != 0) {
            continue;
        }
        if (strcmp(ws->ability, abil_name) != 0) {
            continue;
        }
        if (ws->inst != inst) {
            continue;
        }
        if (ws->event[0] != '\0' && strcmp(ws->event, ev_name) != 0) {
            continue;
        }
        size_t env_len = 0u;
        if (encode_envelope_raw(ws->req_id, 1 /* streaming */, msg, mlen,
                                env, sizeof(env), &env_len) == CNET_OK) {
            if (enqueue_client_pkt_locked(srv, (size_t)ws->client_idx, env, env_len)) {
                queued_any = true;
            }
        }
    }
    pthread_mutex_unlock(&srv->mtx);
    if (queued_any) {
        wake_srv(srv);
    }
}

/* Async bridge from control thread -> core thread via cnet_core_run_on_core */

typedef struct async_call_job {
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    int             refs; /* 2 initially: control waiter + core callback */
    bool            done;

    cnet_core      *core;
    uint32_t        req_id;
    char            cmd[32];
    uint8_t        *req_cbor;
    size_t          req_len;

    uint8_t        *resp;
    size_t          resp_len;
} async_call_job;

static void job_release(async_call_job *j)
{
    bool do_free = false;
    pthread_mutex_lock(&j->mtx);
    j->refs--;
    if (j->refs == 0) {
        do_free = true;
    }
    pthread_mutex_unlock(&j->mtx);
    if (do_free) {
        pthread_mutex_destroy(&j->mtx);
        pthread_cond_destroy(&j->cv);
        free(j->req_cbor);
        free(j->resp);
        free(j);
    }
}

static void on_call_complete(void *user, cnet_status st, const uint8_t *results_cbor, size_t n)
{
    async_call_job *j = (async_call_job *)user;
    uint8_t *rbuf = (uint8_t *)malloc(CTRL_MAX_MSG);
    if (rbuf) {
        cbor_w rw;
        cbor_w_init(&rw, rbuf, CTRL_MAX_MSG);
        cbor_w_map(&rw, 2u);
        cbor_w_cstr(&rw, "status");
        cbor_w_int(&rw, st);
        cbor_w_cstr(&rw, "results");
        if (st == CNET_OK && results_cbor && n > 0u) {
            cbor_w_raw(&rw, results_cbor, n);
        } else {
            cbor_w_array(&rw, 0u);
        }
        size_t elen = 0u;
        if (cbor_w_ok(&rw) &&
            encode_envelope_raw(j->req_id, CNET_OK, rbuf, cbor_w_len(&rw),
                                j->resp, CTRL_MAX_MSG, &elen) == CNET_OK) {
            j->resp_len = elen;
        } else {
            (void)encode_envelope_err(j->req_id, CNET_E_OVERFLOW, j->resp, CTRL_MAX_MSG, &j->resp_len);
        }
        free(rbuf);
    } else {
        (void)encode_envelope_err(j->req_id, CNET_E_NOMEM, j->resp, CTRL_MAX_MSG, &j->resp_len);
    }

    pthread_mutex_lock(&j->mtx);
    j->done = true;
    pthread_cond_signal(&j->cv);
    pthread_mutex_unlock(&j->mtx);
    job_release(j);
}

static cnet_status parse_call_params(const uint8_t *params, size_t plen,
                                     char *peer, size_t peer_cap,
                                     char *abil, size_t abil_cap,
                                     uint16_t *inst_out,
                                     char *op, size_t op_cap,
                                     char kv_storage[][256], const char *kv_ptrs[], size_t max_kv,
                                     size_t *n_kv_out, uint32_t *deadline_out)
{
    peer[0] = '\0';
    abil[0] = '\0';
    op[0] = '\0';
    *inst_out = 0u;
    *n_kv_out = 0u;
    *deadline_out = 0u;

    cbor_r r;
    cbor_r_init(&r, params, plen);
    size_t np = 0u;
    if (!cbor_r_map(&r, &np)) {
        return CNET_E_ARGS;
    }

    bool has_peer = false, has_abil = false, has_op = false;
    for (size_t i = 0u; i < np; i++) {
        const char *kp = NULL;
        size_t kn = 0u;
        if (!cbor_r_tstr(&r, &kp, &kn)) {
            return CNET_E_ARGS;
        }
        if (kn == 4u && memcmp(kp, "peer", 4u) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn == 0u || vn >= peer_cap) {
                return CNET_E_ARGS;
            }
            memcpy(peer, vp, vn);
            peer[vn] = '\0';
            has_peer = true;
        } else if (kn == 7u && memcmp(kp, "ability", 7u) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn == 0u || vn >= abil_cap) {
                return CNET_E_ARGS;
            }
            memcpy(abil, vp, vn);
            abil[vn] = '\0';
            has_abil = true;
        } else if (kn == 4u && memcmp(kp, "inst", 4u) == 0) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFFFu) {
                return CNET_E_ARGS;
            }
            *inst_out = (uint16_t)v;
        } else if (kn == 2u && memcmp(kp, "op", 2u) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn == 0u || vn >= op_cap) {
                return CNET_E_ARGS;
            }
            memcpy(op, vp, vn);
            op[vn] = '\0';
            has_op = true;
        } else if (kn == 2u && memcmp(kp, "kv", 2u) == 0) {
            size_t na = 0u;
            if (!cbor_r_array(&r, &na) || na > max_kv) {
                return CNET_E_ARGS;
            }
            for (size_t k = 0u; k < na; k++) {
                const char *vp = NULL;
                size_t vn = 0u;
                if (!cbor_r_tstr(&r, &vp, &vn) || vn >= 256u) {
                    return CNET_E_ARGS;
                }
                memcpy(kv_storage[k], vp, vn);
                kv_storage[k][vn] = '\0';
                kv_ptrs[k] = kv_storage[k];
            }
            *n_kv_out = na;
        } else if (kn == 13u && memcmp(kp, "op_timeout_ms", 13u) == 0) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFFFFFFFull) {
                return CNET_E_ARGS;
            }
            *deadline_out = (uint32_t)v;
        } else if (!cbor_r_skip(&r)) {
            return CNET_E_ARGS;
        }
    }

    return (has_peer && has_abil && has_op) ? CNET_OK : CNET_E_ARGS;
}

static void core_exec_job_cb(void *u)
{
    async_call_job *j = (async_call_job *)u;
    uint32_t req_id = 0u;
    char cmd[32];
    const uint8_t *params = NULL;
    size_t plen = 0u;

    if (decode_request_envelope(j->req_cbor, j->req_len, &req_id, cmd, sizeof(cmd), &params, &plen) != CNET_OK) {
        (void)encode_envelope_err(req_id, CNET_E_PROTO, j->resp, CTRL_MAX_MSG, &j->resp_len);
        pthread_mutex_lock(&j->mtx);
        j->done = true;
        pthread_cond_signal(&j->cv);
        pthread_mutex_unlock(&j->mtx);
        job_release(j);
        return;
    }

    if (strcmp(cmd, "call") == 0) {
        char peer[CNET_NAME_MAX + 1], abil[CNET_ABIL_NAME_MAX + 1], op[CNET_OP_NAME_MAX + 1];
        uint16_t inst = 0u;
        char kv_store[16][256];
        const char *kv_ptrs[16];
        size_t n_kv = 0u;
        uint32_t dms = 0u;
        cnet_status pst = parse_call_params(params, plen, peer, sizeof(peer), abil, sizeof(abil),
                                            &inst, op, sizeof(op), kv_store, kv_ptrs, 16u, &n_kv, &dms);
        if (pst != CNET_OK) {
            (void)encode_envelope_err(req_id, pst, j->resp, CTRL_MAX_MSG, &j->resp_len);
            pthread_mutex_lock(&j->mtx);
            j->done = true;
            pthread_cond_signal(&j->cv);
            pthread_mutex_unlock(&j->mtx);
            job_release(j);
            return;
        }

        j->req_id = req_id;
        cnet_status cst = cnet_core_call_by_name(j->core, peer, abil, inst, op,
                                                 n_kv ? kv_ptrs : NULL, n_kv, dms,
                                                 on_call_complete, j);
        if (cst != CNET_OK) {
            (void)encode_envelope_err(req_id, cst, j->resp, CTRL_MAX_MSG, &j->resp_len);
            pthread_mutex_lock(&j->mtx);
            j->done = true;
            pthread_cond_signal(&j->cv);
            pthread_mutex_unlock(&j->mtx);
            job_release(j);
        }
        /* When cst == CNET_OK, on_call_complete owns releasing j */
        return;
    }

    (void)cnetd_ctrl_handle_packet(j->core, j->req_cbor, j->req_len, j->resp, CTRL_MAX_MSG, &j->resp_len);
    pthread_mutex_lock(&j->mtx);
    j->done = true;
    pthread_cond_signal(&j->cv);
    pthread_mutex_unlock(&j->mtx);
    job_release(j);
}

static bool handle_watch_request(cnetd_ctrl *srv, size_t cidx, uint32_t req_id,
                                 const uint8_t *params, size_t plen)
{
    char peer[CNET_NAME_MAX + 1] = "";
    char abil[CNET_ABIL_NAME_MAX + 1] = "";
    char ev[CNET_OP_NAME_MAX + 1] = "";
    uint16_t inst = 0u;

    cbor_r r;
    cbor_r_init(&r, params, plen);
    size_t np = 0u;
    if (!cbor_r_map(&r, &np)) {
        return false;
    }
    bool has_peer = false, has_abil = false;
    for (size_t i = 0u; i < np; i++) {
        const char *kp = NULL;
        size_t kn = 0u;
        if (!cbor_r_tstr(&r, &kp, &kn)) {
            return false;
        }
        if (kn == 4u && memcmp(kp, "peer", 4u) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn == 0u || vn >= sizeof(peer)) {
                return false;
            }
            memcpy(peer, vp, vn);
            peer[vn] = '\0';
            has_peer = true;
        } else if (kn == 7u && memcmp(kp, "ability", 7u) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn == 0u || vn >= sizeof(abil)) {
                return false;
            }
            memcpy(abil, vp, vn);
            abil[vn] = '\0';
            has_abil = true;
        } else if (kn == 4u && memcmp(kp, "inst", 4u) == 0) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFFFu) {
                return false;
            }
            inst = (uint16_t)v;
        } else if (kn == 5u && memcmp(kp, "event", 5u) == 0) {
            const char *vp = NULL;
            size_t vn = 0u;
            if (!cbor_r_tstr(&r, &vp, &vn) || vn >= sizeof(ev)) {
                return false;
            }
            memcpy(ev, vp, vn);
            ev[vn] = '\0';
        } else if (!cbor_r_skip(&r)) {
            return false;
        }
    }
    if (!has_peer || !has_abil) {
        return false;
    }

    pthread_mutex_lock(&srv->mtx);
    bool added = false;
    for (size_t i = 0u; i < CTRL_MAX_WATCH; i++) {
        if (!srv->watchers[i].used) {
            watch_sub *ws = &srv->watchers[i];
            ws->used = true;
            ws->client_idx = (int)cidx;
            ws->req_id = req_id;
            snprintf(ws->peer, sizeof(ws->peer), "%s", peer);
            snprintf(ws->ability, sizeof(ws->ability), "%s", abil);
            ws->inst = inst;
            snprintf(ws->event, sizeof(ws->event), "%s", ev);
            added = true;
            break;
        }
    }
    pthread_mutex_unlock(&srv->mtx);
    return added;
}

static void close_ctrl_client(cnetd_ctrl *srv, size_t cidx)
{
    ctrl_client *cl = &srv->clients[cidx];
    if (cl->fd >= 0) {
        close(cl->fd);
        cl->fd = -1;
    }
    free(cl->body);
    cl->body = NULL;
    cl->body_len = 0u;
    cl->body_have = 0u;
    cl->hdr_have = 0u;
    cl->reading_body = false;

    pthread_mutex_lock(&srv->mtx);
    for (size_t i = 0u; i < CTRL_MAX_WATCH; i++) {
        if (srv->watchers[i].used && srv->watchers[i].client_idx == (int)cidx) {
            srv->watchers[i].used = false;
        }
    }
    while (cl->tx_cnt > 0u) {
        free(cl->tx_q[cl->tx_head].data);
        cl->tx_q[cl->tx_head].data = NULL;
        cl->tx_head = (cl->tx_head + 1u) % WATCH_Q_CAP;
        cl->tx_cnt--;
    }
    cl->tx_sent = 0u;
    pthread_mutex_unlock(&srv->mtx);
}

static void process_client_message(cnetd_ctrl *srv, size_t cidx)
{
    ctrl_client *cl = &srv->clients[cidx];
    uint32_t req_id = 0u;
    char cmd[32];
    const uint8_t *params = NULL;
    size_t plen = 0u;

    cnet_status dst = decode_request_envelope(cl->body, cl->body_len, &req_id, cmd, sizeof(cmd), &params, &plen);
    if (dst != CNET_OK) {
        uint8_t err_buf[64];
        size_t elen = 0u;
        if (encode_envelope_err(req_id, CNET_E_PROTO, err_buf, sizeof(err_buf), &elen) == CNET_OK) {
            pthread_mutex_lock(&srv->mtx);
            (void)enqueue_client_pkt_locked(srv, cidx, err_buf, elen);
            pthread_mutex_unlock(&srv->mtx);
        }
        return;
    }

    if (strcmp(cmd, "watch") == 0) {
        if (!handle_watch_request(srv, cidx, req_id, params, plen)) {
            uint8_t err_buf[64];
            size_t elen = 0u;
            if (encode_envelope_err(req_id, CNET_E_ARGS, err_buf, sizeof(err_buf), &elen) == CNET_OK) {
                pthread_mutex_lock(&srv->mtx);
                (void)enqueue_client_pkt_locked(srv, cidx, err_buf, elen);
                pthread_mutex_unlock(&srv->mtx);
            }
        }
        return;
    }

    async_call_job *job = (async_call_job *)calloc(1u, sizeof(*job));
    uint8_t *req_copy = (uint8_t *)malloc(cl->body_len);
    uint8_t *resp = (uint8_t *)malloc(CTRL_MAX_MSG);
    if (!job || !req_copy || !resp) {
        free(job);
        free(req_copy);
        free(resp);
        return;
    }
    memcpy(req_copy, cl->body, cl->body_len);
    pthread_mutex_init(&job->mtx, NULL);
    pthread_cond_init(&job->cv, NULL);
    job->refs = 2;
    job->core = srv->core;
    job->req_cbor = req_copy;
    job->req_len = cl->body_len;
    job->resp = resp;

    if (cnet_core_run_on_core(srv->core, core_exec_job_cb, job) != CNET_OK) {
        uint8_t err_buf[64];
        size_t elen = 0u;
        if (encode_envelope_err(req_id, CNET_E_BUSY, err_buf, sizeof(err_buf), &elen) == CNET_OK) {
            pthread_mutex_lock(&srv->mtx);
            (void)enqueue_client_pkt_locked(srv, cidx, err_buf, elen);
            pthread_mutex_unlock(&srv->mtx);
        }
        job->refs = 1;
        job_release(job);
        return;
    }

    pthread_mutex_lock(&job->mtx);
    while (!job->done) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 10;
        if (pthread_cond_timedwait(&job->cv, &job->mtx, &ts) == ETIMEDOUT && !job->done) {
            break;
        }
    }
    bool ok = job->done;
    pthread_mutex_unlock(&job->mtx);

    if (ok && job->resp_len > 0u) {
        pthread_mutex_lock(&srv->mtx);
        (void)enqueue_client_pkt_locked(srv, cidx, job->resp, job->resp_len);
        pthread_mutex_unlock(&srv->mtx);
    } else if (!ok) {
        uint8_t err_buf[64];
        size_t elen = 0u;
        if (encode_envelope_err(req_id, CNET_E_TIMEOUT, err_buf, sizeof(err_buf), &elen) == CNET_OK) {
            pthread_mutex_lock(&srv->mtx);
            (void)enqueue_client_pkt_locked(srv, cidx, err_buf, elen);
            pthread_mutex_unlock(&srv->mtx);
        }
    }

    job_release(job);
}

static void *ctrl_thread_fn(void *arg)
{
    cnetd_ctrl *srv = (cnetd_ctrl *)arg;

    for (;;) {
        pthread_mutex_lock(&srv->mtx);
        bool stop = srv->stopping;
        pthread_mutex_unlock(&srv->mtx);
        if (stop) {
            break;
        }

        struct pollfd pfds[2u + CTRL_MAX_CLIENTS];
        size_t cidxs[CTRL_MAX_CLIENTS];
        size_t nfds = 0u;

        pfds[nfds].fd = srv->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        pfds[nfds].fd = srv->listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        size_t n_cli = 0u;
        for (size_t i = 0u; i < CTRL_MAX_CLIENTS; i++) {
            if (srv->clients[i].fd >= 0) {
                short ev = POLLIN;
                pthread_mutex_lock(&srv->mtx);
                if (srv->clients[i].tx_cnt > 0u) {
                    ev |= POLLOUT;
                }
                pthread_mutex_unlock(&srv->mtx);
                cidxs[n_cli++] = i;
                pfds[nfds].fd = srv->clients[i].fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int rc = poll(pfds, (nfds_t)nfds, 250);
        if (rc < 0 && errno != EINTR) {
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t tmp[64];
            while (read(srv->wake_pipe[0], tmp, sizeof(tmp)) > 0) {
            }
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            for (;;) {
                int cfd = accept(srv->listen_fd, NULL, NULL);
                if (cfd < 0) {
                    break;
                }
                int fl = fcntl(cfd, F_GETFL, 0);
                if (fl >= 0) {
                    (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                }
                bool placed = false;
                for (size_t i = 0u; i < CTRL_MAX_CLIENTS; i++) {
                    if (srv->clients[i].fd < 0) {
                        srv->clients[i].fd = cfd;
                        placed = true;
                        break;
                    }
                }
                if (!placed) {
                    close(cfd);
                }
            }
        }

        for (size_t k = 0u; k < n_cli; k++) {
            size_t ci = cidxs[k];
            ctrl_client *cl = &srv->clients[ci];
            short rev = pfds[2u + k].revents;

            if ((rev & (POLLERR | POLLNVAL)) != 0) {
                close_ctrl_client(srv, ci);
                continue;
            }

            if ((rev & POLLIN) != 0) {
                bool drop = false;
                for (;;) {
                    if (!cl->reading_body) {
                        ssize_t n = recv(cl->fd, cl->hdr + cl->hdr_have, 4u - cl->hdr_have, 0);
                        if (n > 0) {
                            cl->hdr_have += (size_t)n;
                            if (cl->hdr_have == 4u) {
                                uint32_t blen = get_le32(cl->hdr);
                                if (blen == 0u || blen > CTRL_MAX_MSG) {
                                    drop = true;
                                    break;
                                }
                                cl->body = (uint8_t *)malloc(blen);
                                if (!cl->body) {
                                    drop = true;
                                    break;
                                }
                                cl->body_len = blen;
                                cl->body_have = 0u;
                                cl->reading_body = true;
                            }
                        } else if (n == 0) {
                            drop = true;
                            break;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                            break;
                        } else {
                            drop = true;
                            break;
                        }
                    } else {
                        ssize_t n = recv(cl->fd, cl->body + cl->body_have, cl->body_len - cl->body_have, 0);
                        if (n > 0) {
                            cl->body_have += (size_t)n;
                            if (cl->body_have == cl->body_len) {
                                process_client_message(srv, ci);
                                free(cl->body);
                                cl->body = NULL;
                                cl->body_len = 0u;
                                cl->body_have = 0u;
                                cl->hdr_have = 0u;
                                cl->reading_body = false;
                            }
                        } else if (n == 0) {
                            drop = true;
                            break;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                            break;
                        } else {
                            drop = true;
                            break;
                        }
                    }
                }
                if (drop) {
                    close_ctrl_client(srv, ci);
                    continue;
                }
            }

            /* Flush any outgoing response / watch events */
            for (;;) {
                uint8_t chunk[4096];
                size_t to_send = 0u;

                pthread_mutex_lock(&srv->mtx);
                if (cl->tx_cnt == 0u) {
                    pthread_mutex_unlock(&srv->mtx);
                    break;
                }
                ctrl_msg_node *hd = &cl->tx_q[cl->tx_head];
                to_send = hd->len - cl->tx_sent;
                if (to_send > sizeof(chunk)) {
                    to_send = sizeof(chunk);
                }
                memcpy(chunk, hd->data + cl->tx_sent, to_send);
                pthread_mutex_unlock(&srv->mtx);

                int sfl = 0;
#ifdef MSG_NOSIGNAL
                sfl = MSG_NOSIGNAL;
#endif
                ssize_t w = send(cl->fd, chunk, to_send, sfl);
                if (w > 0) {
                    pthread_mutex_lock(&srv->mtx);
                    cl->tx_sent += (size_t)w;
                    if (cl->tx_sent >= cl->tx_q[cl->tx_head].len) {
                        free(cl->tx_q[cl->tx_head].data);
                        cl->tx_q[cl->tx_head].data = NULL;
                        cl->tx_head = (cl->tx_head + 1u) % WATCH_Q_CAP;
                        cl->tx_cnt--;
                        cl->tx_sent = 0u;
                    }
                    pthread_mutex_unlock(&srv->mtx);
                } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    break;
                } else {
                    close_ctrl_client(srv, ci);
                    break;
                }
            }
        }
    }

    return NULL;
}

static void ensure_parent_dir(const char *path)
{
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (slash && slash != tmp) {
        *slash = '\0';
        char acc[128] = "";
        for (char *p = tmp; *p != '\0'; p++) {
            size_t cur = strlen(acc);
            if (cur + 1u < sizeof(acc)) {
                acc[cur] = *p;
                acc[cur + 1u] = '\0';
            }
            if (*p == '/' && cur > 0u) {
                (void)mkdir(acc, 0700);
            }
        }
        (void)mkdir(tmp, 0700);
    }
}

cnet_status cnetd_ctrl_start(cnet_core *core, const char *sock_path, cnetd_ctrl **out)
{
    if (!core || !out) {
        return CNET_E_INVAL;
    }
    *out = NULL;

    char path_buf[128];
    const char *p = sock_path;
    if (!p || p[0] == '\0') {
        const char *env = getenv("CNET_SOCK");
        if (env && env[0] != '\0') {
            p = env;
        } else {
            const char *home = getenv("HOME");
            if (!home || home[0] == '\0') {
                return CNET_E_INVAL;
            }
            int pn = snprintf(path_buf, sizeof(path_buf), "%s/.cnet/cnetd.sock", home);
            if (pn <= 0 || (size_t)pn >= sizeof(path_buf)) {
                return CNET_E_INVAL;
            }
            p = path_buf;
        }
    }
    size_t plen = strlen(p);
    if (plen == 0u || plen > 100u) {
        return CNET_E_INVAL;
    }

    cnetd_ctrl *srv = (cnetd_ctrl *)calloc(1u, sizeof(*srv));
    if (!srv) {
        return CNET_E_NOMEM;
    }
    srv->core = core;
    srv->listen_fd = -1;
    srv->wake_pipe[0] = -1;
    srv->wake_pipe[1] = -1;
    snprintf(srv->sock_path, sizeof(srv->sock_path), "%s", p);
    for (size_t i = 0u; i < CTRL_MAX_CLIENTS; i++) {
        srv->clients[i].fd = -1;
    }
    pthread_mutex_init(&srv->mtx, NULL);

    if (pipe(srv->wake_pipe) != 0) {
        pthread_mutex_destroy(&srv->mtx);
        free(srv);
        return CNET_E_IO;
    }
    (void)fcntl(srv->wake_pipe[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(srv->wake_pipe[1], F_SETFL, O_NONBLOCK);

    ensure_parent_dir(srv->sock_path);
    (void)unlink(srv->sock_path);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) {
        close(srv->wake_pipe[0]);
        close(srv->wake_pipe[1]);
        pthread_mutex_destroy(&srv->mtx);
        free(srv);
        return CNET_E_IO;
    }
    (void)fcntl(lfd, F_SETFL, O_NONBLOCK);

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, srv->sock_path, plen + 1u);

    if (bind(lfd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0 ||
        chmod(srv->sock_path, 0600) != 0 ||
        listen(lfd, 16) != 0) {
        close(lfd);
        (void)unlink(srv->sock_path);
        close(srv->wake_pipe[0]);
        close(srv->wake_pipe[1]);
        pthread_mutex_destroy(&srv->mtx);
        free(srv);
        return CNET_E_IO;
    }
    srv->listen_fd = lfd;

    cnet_core_set_event_sink(core, on_core_event_sink, srv);

    if (pthread_create(&srv->thread, NULL, ctrl_thread_fn, srv) != 0) {
        cnet_core_set_event_sink(core, NULL, NULL);
        close(srv->listen_fd);
        (void)unlink(srv->sock_path);
        close(srv->wake_pipe[0]);
        close(srv->wake_pipe[1]);
        pthread_mutex_destroy(&srv->mtx);
        free(srv);
        return CNET_E_IO;
    }
    srv->running = true;
    *out = srv;
    return CNET_OK;
}

void cnetd_ctrl_stop(cnetd_ctrl *srv)
{
    if (!srv) {
        return;
    }
    cnet_core_set_event_sink(srv->core, NULL, NULL);
    if (srv->running) {
        pthread_mutex_lock(&srv->mtx);
        srv->stopping = true;
        pthread_mutex_unlock(&srv->mtx);
        wake_srv(srv);
        pthread_join(srv->thread, NULL);
        srv->running = false;
    }
    for (size_t i = 0u; i < CTRL_MAX_CLIENTS; i++) {
        close_ctrl_client(srv, i);
    }
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    if (srv->sock_path[0] != '\0') {
        (void)unlink(srv->sock_path);
    }
    if (srv->wake_pipe[0] >= 0) {
        close(srv->wake_pipe[0]);
    }
    if (srv->wake_pipe[1] >= 0) {
        close(srv->wake_pipe[1]);
    }
    pthread_mutex_destroy(&srv->mtx);
    free(srv);
}
