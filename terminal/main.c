#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "term_backend.h"
#include "cnet/cnet_cbor.h"

#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define TERM_MAX_TOKENS 32u

typedef struct term_app {
    cnet_client     *cli;
    char             sock_path[128];
    bool             use_color;
    bool             connected;

    term_host_status host;
    term_peer        peers[TERM_MAX_PEERS];
    size_t           n_peers;

    int              sel_peer_idx;
    char             sel_peer_name[CNET_NAME_MAX + 1];
    term_abil        abils[TERM_MAX_ABILS];
    size_t           n_abils;
    term_live_val    live[TERM_MAX_LIVE_VALS];
    size_t           n_live;

    int              sel_abil_idx;
} term_app;

static volatile sig_atomic_t g_stop_watch = 0;

static void on_watch_sigint(int sig)
{
    (void)sig;
    g_stop_watch = 1;
}

static const char *c_bold(const term_app *a)  { return a->use_color ? "\033[1m"  : ""; }
static const char *c_dim(const term_app *a)   { return a->use_color ? "\033[2m"  : ""; }
static const char *c_cyan(const term_app *a)  { return a->use_color ? "\033[36m" : ""; }
static const char *c_green(const term_app *a) { return a->use_color ? "\033[32m" : ""; }
static const char *c_yel(const term_app *a)   { return a->use_color ? "\033[33m" : ""; }
static const char *c_red(const term_app *a)   { return a->use_color ? "\033[31m" : ""; }
static const char *c_rst(const term_app *a)   { return a->use_color ? "\033[0m"  : ""; }

static const char *profile_str(uint8_t prof)
{
    return (prof == 0u) ? "LITE" : "FULL";
}

static void trim_ws(char *s)
{
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0u && isspace((unsigned char)s[len - 1u])) {
        s[--len] = '\0';
    }
    size_t start = 0u;
    while (s[start] != '\0' && isspace((unsigned char)s[start])) {
        start++;
    }
    if (start > 0u) {
        memmove(s, s + start, len - start + 1u);
    }
}

static size_t split_tokens(char *line, char *argv[], size_t max_toks)
{
    size_t cnt = 0u;
    char *p = line;
    while (*p != '\0' && cnt < max_toks) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            argv[cnt++] = p;
            while (*p != '\0' && *p != q) {
                p++;
            }
            if (*p == q) {
                *p++ = '\0';
            }
        } else {
            argv[cnt++] = p;
            while (*p != '\0' && !isspace((unsigned char)*p)) {
                p++;
            }
            if (*p != '\0') {
                *p++ = '\0';
            }
        }
    }
    return cnt;
}

static bool parse_index_1based(const char *s, size_t max_n, size_t *out_idx)
{
    if (!s || s[0] == '\0' || max_n == 0u) {
        return false;
    }
    for (size_t i = 0u; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return false;
        }
    }
    char *ep = NULL;
    unsigned long v = strtoul(s, &ep, 10);
    if ((ep && *ep != '\0') || v == 0ul || v > (unsigned long)max_n) {
        return false;
    }
    *out_idx = (size_t)(v - 1ul);
    return true;
}

static cnet_status ensure_connected(term_app *app)
{
    if (app->cli && app->connected) {
        return CNET_OK;
    }
    cnet_status st = term_connect(&app->cli, app->sock_path);
    app->connected = (st == CNET_OK);
    return st;
}

static cnet_status refresh_host_and_peers(term_app *app)
{
    cnet_status st = ensure_connected(app);
    if (st != CNET_OK) {
        return st;
    }
    st = term_fetch_status(app->cli, &app->host);
    if (st == CNET_E_PEERLOST || st == CNET_E_IO) {
        app->connected = false;
        if (ensure_connected(app) == CNET_OK) {
            st = term_fetch_status(app->cli, &app->host);
        }
    }
    if (st != CNET_OK) {
        return st;
    }
    st = term_fetch_peers(app->cli, app->peers, TERM_MAX_PEERS, &app->n_peers);
    if (st != CNET_OK) {
        return st;
    }

    if (app->sel_peer_name[0] != '\0') {
        int found = -1;
        for (size_t i = 0u; i < app->n_peers; i++) {
            if (strcmp(app->peers[i].name, app->sel_peer_name) == 0) {
                found = (int)i;
                break;
            }
        }
        app->sel_peer_idx = found;
        if (found < 0) {
            app->sel_abil_idx = -1;
            app->n_abils = 0u;
            app->n_live = 0u;
        }
    }
    return CNET_OK;
}

static cnet_status refresh_selected_device(term_app *app)
{
    if (app->sel_peer_idx < 0 || (size_t)app->sel_peer_idx >= app->n_peers) {
        return CNET_E_STATE;
    }
    cnet_status st = term_fetch_abilities(app->cli, app->sel_peer_name,
                                          app->abils, TERM_MAX_ABILS, &app->n_abils, true);
    if (st == CNET_E_PEERLOST || st == CNET_E_IO) {
        app->connected = false;
        if (ensure_connected(app) == CNET_OK) {
            st = term_fetch_abilities(app->cli, app->sel_peer_name,
                                      app->abils, TERM_MAX_ABILS, &app->n_abils, true);
        }
    }
    if (st != CNET_OK) {
        return st;
    }

    term_probe_live_values(app->cli, app->sel_peer_name,
                           app->abils, app->n_abils,
                           app->live, TERM_MAX_LIVE_VALS, &app->n_live);

    if (app->sel_abil_idx >= 0 && (size_t)app->sel_abil_idx >= app->n_abils) {
        app->sel_abil_idx = -1;
    }
    return CNET_OK;
}

static void print_host_panel(const term_app *app)
{
    printf("\n%s=== Local Host Daemon ===%s\n", c_bold(app), c_rst(app));
    printf("  Name     : %s\n", app->host.name[0] ? app->host.name : "(unknown)");
    printf("  Node ID  : %s\n", app->host.node_id[0] ? app->host.node_id : "-");
    printf("  Profile  : %s\n", profile_str(app->host.profile));
    printf("  Version  : %s\n", app->host.version[0] ? app->host.version : "-");
    printf("  Uptime   : %llu s\n", (unsigned long long)app->host.uptime_s);
    printf("  Sessions : %llu\n", (unsigned long long)app->host.sessions);
    printf("  Links    : %s\n", app->host.links[0] ? app->host.links : "-");
    printf("  Plugins  : %s\n", app->host.plugins[0] ? app->host.plugins : "-");
    printf("  Socket   : %s\n", app->sock_path);
}

static void render_devices(const term_app *app)
{
    printf("\n%s=== CNET Terminal :: Connected Devices ===%s\n", c_bold(app), c_rst(app));
    printf("%sHost: %s (%s) | Socket: %s | Peers: %zu%s\n",
           c_dim(app),
           app->host.name[0] ? app->host.name : "cnetd",
           profile_str(app->host.profile),
           app->sock_path,
           app->n_peers,
           c_rst(app));

    if (app->n_peers == 0u) {
        printf("\n  %s(no connected devices found yet — ensure peer is powered/connected and press 'r')%s\n",
               c_yel(app), c_rst(app));
    } else {
        printf("\n  %s%-4s %-18s %-18s %-10s %-6s %-10s %-7s%s\n",
               c_bold(app), "#", "Device Name", "Node ID", "State", "Trust", "Link", "Profile", c_rst(app));
        printf("  %-4s %-18s %-18s %-10s %-6s %-10s %-7s\n",
               "---", "------------------", "------------------", "----------", "------", "----------", "-------");
        for (size_t i = 0u; i < app->n_peers; i++) {
            const term_peer *p = &app->peers[i];
            const char *sc = (strcmp(p->state, "ready") == 0) ? c_green(app) : c_yel(app);
            printf("  %s[%zu]%s  %-18s %-18s %s%-10s%s %-6llu %-10s %-7s\n",
                   c_cyan(app), i + 1u, c_rst(app),
                   p->name,
                   p->node_id,
                   sc, p->state, c_rst(app),
                   (unsigned long long)p->trust,
                   p->link[0] ? p->link : "-",
                   profile_str(p->profile));
        }
    }

    printf("\n  %sCommands:%s <# or name> select device | r refresh | h host info | ? help | q quit\n",
           c_dim(app), c_rst(app));
}

static void format_ops_summary(const term_abil *ab, char *out, size_t cap)
{
    out[0] = '\0';
    for (size_t i = 0u; i < ab->n_ops; i++) {
        size_t cur = strlen(out);
        const char *sep = (i > 0u) ? ", " : "";
        if (cur + strlen(sep) + strlen(ab->ops[i].name) + 1u < cap) {
            snprintf(out + cur, cap - cur, "%s%s", sep, ab->ops[i].name);
        }
    }
}

static void print_live_values_for_abil(const term_app *app, const char *abil_name, bool multi_inst)
{
    bool any = false;
    for (size_t i = 0u; i < app->n_live; i++) {
        const term_live_val *lv = &app->live[i];
        if (strcmp(lv->ability, abil_name) != 0) {
            continue;
        }
        if (!any) {
            printf("       %svalues:%s ", c_dim(app), c_rst(app));
            any = true;
        } else {
            printf(" | ");
        }
        if (lv->valid) {
            if (multi_inst) {
                printf("%s#%u.%s=%s%s", c_green(app), (unsigned)lv->inst, lv->op, lv->value, c_rst(app));
            } else {
                printf("%s%s=%s%s", c_green(app), lv->op, lv->value, c_rst(app));
            }
        } else {
            if (multi_inst) {
                printf("%s#%u.%s=(%s)%s", c_yel(app), (unsigned)lv->inst, lv->op,
                       cnet_status_str(lv->status), c_rst(app));
            } else {
                printf("%s%s=(%s)%s", c_yel(app), lv->op, cnet_status_str(lv->status), c_rst(app));
            }
        }
    }
    if (any) {
        printf("\n");
    }
}

static void render_device_caps(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    printf("\n%s=== Device :: %s (%s) ===%s\n", c_bold(app), p->name, p->node_id, c_rst(app));
    printf("%sState: %s | Trust: %llu | Link: %s | Profile: %s%s\n",
           c_dim(app), p->state, (unsigned long long)p->trust,
           p->link[0] ? p->link : "-", profile_str(p->profile), c_rst(app));

    printf("\n  %s%-4s %-18s %-7s %-14s %s%s\n",
           c_bold(app), "#", "Capability", "Ver", "Instances", "Operations", c_rst(app));
    printf("  %-4s %-18s %-7s %-14s %s\n",
           "---", "------------------", "-------", "--------------", "------------------------------");

    for (size_t i = 0u; i < app->n_abils; i++) {
        const term_abil *ab = &app->abils[i];
        char ver[16];
        snprintf(ver, sizeof(ver), "v%u.%u", (unsigned)ab->ver_major, (unsigned)ab->ver_minor);
        const char *insts = ab->instances_spec[0] ? ab->instances_spec : "singleton (0)";
        char ops_sum[160];
        format_ops_summary(ab, ops_sum, sizeof(ops_sum));

        printf("  %s[%zu]%s  %-18s %-7s %-14s %s\n",
               c_cyan(app), i + 1u, c_rst(app),
               ab->name, ver, insts, ops_sum[0] ? ops_sum : "(none)");
        print_live_values_for_abil(app, ab->name, !ab->insts.singleton);
    }

    printf("\n  %sCommands:%s <# or ability> inspect & edit | set <abil>[/<inst>] <op> [k=v ...] | get <abil>[/<inst>] <op> | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app));
}

static void render_ability_detail(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    const term_abil *ab = &app->abils[app->sel_abil_idx];

    printf("\n%s=== %s :: %s (v%u.%u, aid=%u) ===%s\n",
           c_bold(app), p->name, ab->name,
           (unsigned)ab->ver_major, (unsigned)ab->ver_minor, (unsigned)ab->aid, c_rst(app));
    printf("%sInstances: %s%s\n", c_dim(app),
           ab->instances_spec[0] ? ab->instances_spec : "singleton (0)", c_rst(app));

    if (ab->n_attrs > 0u) {
        printf("  Attributes: ");
        for (size_t i = 0u; i < ab->n_attrs; i++) {
            printf("%s%s=%s", (i > 0u) ? ", " : "", ab->attrs[i].key, ab->attrs[i].val);
        }
        printf("\n");
    }

    print_live_values_for_abil(app, ab->name, !ab->insts.singleton);

    printf("\n  %sOperations:%s\n", c_bold(app), c_rst(app));
    if (ab->n_ops == 0u) {
        printf("    (no operations)\n");
    } else {
        for (size_t i = 0u; i < ab->n_ops; i++) {
            const term_op *op = &ab->ops[i];
            printf("    %s[%zu]%s %-12s (%s)",
                   c_cyan(app), i + 1u, c_rst(app),
                   op->name, op->args_sig);
            if (op->ret_sig[0] != '\0') {
                printf(" -> %s", op->ret_sig);
            }
            printf("\n");
        }
    }

    if (ab->n_evs > 0u) {
        printf("\n  %sEvents:%s\n", c_bold(app), c_rst(app));
        for (size_t i = 0u; i < ab->n_evs; i++) {
            printf("    - %s (%s)\n", ab->evs[i].name, ab->evs[i].fields_sig);
        }
    }

    printf("\n  %sCommands:%s <# or op> run/change value | set ... | watch [/<inst>] [event=<name>] | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app));
}

static int find_peer_index(const term_app *app, const char *tok)
{
    size_t idx = 0u;
    if (parse_index_1based(tok, app->n_peers, &idx)) {
        return (int)idx;
    }
    for (size_t i = 0u; i < app->n_peers; i++) {
        if (strcmp(app->peers[i].name, tok) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int find_abil_index(const term_app *app, const char *tok)
{
    size_t idx = 0u;
    if (parse_index_1based(tok, app->n_abils, &idx)) {
        return (int)idx;
    }
    char norm[64];
    const char *want = term_normalize_ability(tok, norm, sizeof(norm));
    for (size_t i = 0u; i < app->n_abils; i++) {
        if (strcmp(app->abils[i].name, want) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int find_op_index(const term_abil *ab, const char *tok)
{
    size_t idx = 0u;
    if (parse_index_1based(tok, ab->n_ops, &idx)) {
        return (int)idx;
    }
    for (size_t i = 0u; i < ab->n_ops; i++) {
        if (strcmp(ab->ops[i].name, tok) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static bool prompt_line(const char *label, char *buf, size_t cap)
{
    printf("%s", label);
    fflush(stdout);
    if (!fgets(buf, (int)cap, stdin)) {
        return false;
    }
    trim_ws(buf);
    return true;
}

static void execute_and_report(term_app *app, const char *ability, uint16_t inst,
                               const char *op_name, const char *const *kv, size_t n_kv)
{
    if (ensure_connected(app) != CNET_OK) {
        printf("  %sError: not connected to cnetd (%s)%s\n", c_red(app), app->sock_path, c_rst(app));
        return;
    }

    cnet_status op_st = CNET_OK;
    char diag[4096] = "[]";
    cnet_status trans = term_call_op(app->cli, app->sel_peer_name, ability, inst,
                                     op_name, kv, n_kv, 0u, &op_st, diag, sizeof(diag));
    if (trans != CNET_OK) {
        printf("  %sCall transport error: %s%s\n", c_red(app), cnet_status_str(trans), c_rst(app));
        return;
    }
    if (op_st == CNET_OK) {
        printf("  %sOK%s %s/%u.%s -> status=0 results=%s\n",
               c_green(app), c_rst(app), ability, (unsigned)inst, op_name, diag);
    } else {
        printf("  %sERR%s %s/%u.%s -> status=%d (%s) results=%s\n",
               c_red(app), c_rst(app), ability, (unsigned)inst, op_name,
               (int)op_st, cnet_status_str(op_st), diag);
    }

    /* Refresh live values so changes are immediately visible */
    if (refresh_selected_device(app) == CNET_OK && app->sel_abil_idx >= 0) {
        print_live_values_for_abil(app, app->abils[app->sel_abil_idx].name,
                                   !app->abils[app->sel_abil_idx].insts.singleton);
    }
}

static bool guided_invoke_op(term_app *app, const term_abil *ab, const term_op *op,
                             bool has_inst, uint16_t inst_in)
{
    uint16_t inst = inst_in;
    if (!has_inst) {
        if (ab->insts.singleton) {
            inst = 0u;
        } else {
            uint16_t sample[16];
            size_t n_samp = term_enumerate_instances(&ab->insts, sample, 16u);
            uint16_t def_inst = (n_samp > 0u) ? sample[0] : 0u;
            char pbuf[256];
            char ibuf[64];
            snprintf(pbuf, sizeof(pbuf), "  Instance [%s] (default %u): ",
                     ab->instances_spec[0] ? ab->instances_spec : "0", (unsigned)def_inst);
            if (!prompt_line(pbuf, ibuf, sizeof(ibuf))) {
                return false;
            }
            if (ibuf[0] == '\0') {
                inst = def_inst;
            } else {
                char *ep = NULL;
                unsigned long iv = strtoul(ibuf, &ep, 10);
                if ((ep && *ep != '\0') || iv > 0xFFFFul || !cnet_inst_contains(&ab->insts, (uint16_t)iv)) {
                    printf("  %sInvalid instance '%s' for %s (%s)%s\n",
                           c_red(app), ibuf, ab->name,
                           ab->instances_spec[0] ? ab->instances_spec : "0", c_rst(app));
                    return true;
                }
                inst = (uint16_t)iv;
            }
        }
    }

    term_sig_param params[TERM_MAX_PARAMS];
    size_t n_params = 0u;
    if (term_parse_sig_params(op->args_sig, params, TERM_MAX_PARAMS, &n_params) != CNET_OK) {
        printf("  %sUnsupported signature format: %s%s\n", c_red(app), op->args_sig, c_rst(app));
        return true;
    }

    char kv_buf[TERM_MAX_PARAMS][160];
    const char *kv_ptrs[TERM_MAX_PARAMS];
    size_t n_kv = 0u;

    for (size_t i = 0u; i < n_params; i++) {
        const term_sig_param *pr = &params[i];
        char pbuf[256];
        char vbuf[128];
        if (pr->is_enum && pr->n_enums > 0u) {
            char opts[192] = "";
            for (size_t e = 0u; e < pr->n_enums; e++) {
                size_t cur = strlen(opts);
                snprintf(opts + cur, sizeof(opts) - cur, "%s%s", (e > 0u) ? ", " : "", pr->enums[e]);
            }
            snprintf(pbuf, sizeof(pbuf), "  %s (enum: %s, %s): ",
                     pr->name, opts, pr->optional ? "optional, Enter to skip" : "required");
        } else {
            snprintf(pbuf, sizeof(pbuf), "  %s (%s, %s): ",
                     pr->name, pr->type_desc, pr->optional ? "optional, Enter to skip" : "required");
        }

        if (!prompt_line(pbuf, vbuf, sizeof(vbuf))) {
            return false;
        }
        if (vbuf[0] == '\0') {
            if (!pr->optional) {
                printf("  %sCancelled: '%s' is required.%s\n", c_yel(app), pr->name, c_rst(app));
                return true;
            }
            continue;
        }
        snprintf(kv_buf[n_kv], sizeof(kv_buf[n_kv]), "%s=%s", pr->name, vbuf);
        kv_ptrs[n_kv] = kv_buf[n_kv];
        n_kv++;
    }

    execute_and_report(app, ab->name, inst, op->name, n_kv ? kv_ptrs : NULL, n_kv);
    return true;
}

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

static void run_watch_stream(const term_app *app, const char *abil, uint16_t inst, const char *ev_name)
{
    if (strlen(app->sock_path) > 100u) {
        printf("  %sInvalid socket path%s\n", c_red(app), c_rst(app));
        return;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("  %sSocket failed: %s%s\n", c_red(app), strerror(errno), c_rst(app));
        return;
    }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, app->sock_path, strlen(app->sock_path) + 1u);
    if (connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
        close(fd);
        printf("  %sConnect failed%s\n", c_red(app), c_rst(app));
        return;
    }

    uint8_t msg[1024];
    uint8_t params[512];
    cbor_w pw;
    cbor_w_init(&pw, params, sizeof(params));
    cbor_w_map(&pw, (ev_name && ev_name[0] != '\0') ? 4u : 3u);
    cbor_w_cstr(&pw, "peer");
    cbor_w_cstr(&pw, app->sel_peer_name);
    cbor_w_cstr(&pw, "ability");
    cbor_w_cstr(&pw, abil);
    cbor_w_cstr(&pw, "inst");
    cbor_w_uint(&pw, inst);
    if (ev_name && ev_name[0] != '\0') {
        cbor_w_cstr(&pw, "event");
        cbor_w_cstr(&pw, ev_name);
    }

    cbor_w mw;
    cbor_w_init(&mw, msg + 4u, sizeof(msg) - 4u);
    cbor_w_map(&mw, 3u);
    cbor_w_uint(&mw, 1u);
    cbor_w_uint(&mw, 1u);
    cbor_w_uint(&mw, 2u);
    cbor_w_cstr(&mw, "watch");
    cbor_w_uint(&mw, 3u);
    cbor_w_raw(&mw, params, cbor_w_len(&pw));
    if (!cbor_w_ok(&mw)) {
        close(fd);
        return;
    }
    size_t ml = cbor_w_len(&mw);
    put_le32(msg, (uint32_t)ml);
    if (send(fd, msg, 4u + ml, 0) != (ssize_t)(4u + ml)) {
        close(fd);
        printf("  %sSend failed%s\n", c_red(app), c_rst(app));
        return;
    }

    struct sigaction siga, old_sa;
    memset(&siga, 0, sizeof(siga));
    siga.sa_handler = on_watch_sigint;
    sigemptyset(&siga.sa_mask);
    g_stop_watch = 0;
    (void)sigaction(SIGINT, &siga, &old_sa);

    uint8_t *rbuf = (uint8_t *)malloc(65536u);
    if (!rbuf) {
        (void)sigaction(SIGINT, &old_sa, NULL);
        close(fd);
        return;
    }

    printf("  %sWatching %s/%u on %s (press Ctrl-C to stop)...%s\n",
           c_cyan(app), abil, (unsigned)inst, app->sel_peer_name, c_rst(app));

    while (!g_stop_watch) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }
        uint8_t lhdr[4];
        if (recv(fd, lhdr, 4u, MSG_WAITALL) != 4) {
            break;
        }
        uint32_t blen = get_le32(lhdr);
        if (blen == 0u || blen > 65536u) {
            break;
        }
        size_t got = 0u;
        while (got < blen) {
            ssize_t n = recv(fd, rbuf + got, blen - got, 0);
            if (n <= 0) {
                break;
            }
            got += (size_t)n;
        }
        if (got < blen) {
            break;
        }

        cbor_r cr;
        cbor_r_init(&cr, rbuf, blen);
        size_t np = 0u;
        if (!cbor_r_map(&cr, &np)) {
            break;
        }
        int64_t ev_st = 0;
        const uint8_t *ev_res = NULL;
        size_t ev_res_len = 0u;
        for (size_t i = 0u; i < np; i++) {
            uint64_t k = 0u;
            if (!cbor_r_uint(&cr, &k)) {
                break;
            }
            if (k == 2u) {
                (void)cbor_r_int(&cr, &ev_st);
            } else if (k == 3u) {
                (void)cbor_r_item_raw(&cr, &ev_res, &ev_res_len);
            } else {
                (void)cbor_r_skip(&cr);
            }
        }
        if (ev_st < 0) {
            printf("  %swatch ended: %s%s\n", c_red(app), cnet_status_str((cnet_status)ev_st), c_rst(app));
            break;
        }
        if (ev_res && ev_res_len > 0u) {
            char diag[4096];
            (void)cnet_cbor_diag(ev_res, ev_res_len, diag, sizeof(diag));
            printf("  event: %s\n", diag);
            fflush(stdout);
        }
    }

    (void)sigaction(SIGINT, &old_sa, NULL);
    free(rbuf);
    close(fd);
    printf("\n");
}

static void print_help(const term_app *app)
{
    printf("\n%s=== CNET Terminal Help ===%s\n"
           "  peers | ls                       Discover & list connected devices\n"
           "  use <peer|#>                     Select a device and show capabilities + live values\n"
           "  caps                             Show selected device capabilities & live values\n"
           "  cap <ability|#>                  Open capability details & operations\n"
           "  set <abil>[/<inst>] <op> [k=v..] Invoke operation / change value (prompts if args omitted)\n"
           "  get <abil>[/<inst>] <op> [k=v..] Alias for set/call\n"
           "  watch <abil>[/<inst>] [event=x]  Stream live events until Ctrl-C\n"
           "  host | h                         Show local cnetd host info & loaded plugins\n"
           "  r | refresh                      Refresh current view\n"
           "  b | back                         Return to previous view\n"
           "  q | quit                         Exit terminal\n\n"
           "  Shortcuts on current screen:\n"
           "    - Devices view: enter #<idx> or device name to inspect it\n"
           "    - Capabilities view: enter #<idx> or ability name (e.g. gpio) to change values\n"
           "    - Capability detail view: enter #<idx> or op name (e.g. write) for guided prompts\n\n",
           c_bold(app), c_rst(app));
}

static void render_current(const term_app *app)
{
    if (app->sel_peer_idx < 0) {
        render_devices(app);
    } else if (app->sel_abil_idx < 0) {
        render_device_caps(app);
    } else {
        render_ability_detail(app);
    }
}

static void print_usage(void)
{
    fprintf(stderr,
            "Usage: cnet_terminal [--sock <path>] [--peer <name>] [--no-color] [--help]\n");
}

static bool handle_call_cmd(term_app *app, char *toks[], size_t n_toks)
{
    if (app->sel_peer_idx < 0) {
        printf("  %sSelect a device first (e.g. 'use <peer>').%s\n", c_yel(app), c_rst(app));
        return true;
    }
    if (n_toks < 3u) {
        printf("  Usage: %s <ability>[/<inst>] <op> [k=v ...]\n", toks[0]);
        return true;
    }
    char abil[64];
    uint16_t inst = 0u;
    bool has_inst = false;
    if (!term_parse_abil_inst(toks[1], abil, sizeof(abil), &inst, &has_inst)) {
        printf("  %sInvalid ability/instance: %s%s\n", c_red(app), toks[1], c_rst(app));
        return true;
    }

    int aidx = find_abil_index(app, abil);
    if (n_toks == 3u && aidx >= 0) {
        const term_abil *ab = &app->abils[aidx];
        int oidx = find_op_index(ab, toks[2]);
        if (oidx >= 0 && ab->ops[oidx].args_sig[0] != '\0') {
            return guided_invoke_op(app, ab, &ab->ops[oidx], has_inst, inst);
        }
    }

    const char *const *kv = (n_toks > 3u) ? (const char *const *)&toks[3] : NULL;
    size_t n_kv = (n_toks > 3u) ? (n_toks - 3u) : 0u;
    execute_and_report(app, abil, inst, toks[2], kv, n_kv);
    return true;
}

static bool handle_command(term_app *app, char *line, bool *should_redraw)
{
    *should_redraw = false;
    trim_ws(line);
    if (line[0] == '\0') {
        return true;
    }

    char *toks[TERM_MAX_TOKENS];
    size_t n_toks = split_tokens(line, toks, TERM_MAX_TOKENS);
    if (n_toks == 0u) {
        return true;
    }

    const char *cmd = toks[0];
    if (strcmp(cmd, "q") == 0 || strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0) {
        return false;
    }
    if (strcmp(cmd, "?") == 0 || strcmp(cmd, "help") == 0) {
        print_help(app);
        return true;
    }
    if (strcmp(cmd, "h") == 0 || strcmp(cmd, "host") == 0) {
        if (refresh_host_and_peers(app) == CNET_OK) {
            print_host_panel(app);
        } else {
            printf("  %sFailed to query daemon status%s\n", c_red(app), c_rst(app));
        }
        return true;
    }
    if (strcmp(cmd, "r") == 0 || strcmp(cmd, "refresh") == 0) {
        cnet_status st = refresh_host_and_peers(app);
        if (st == CNET_OK && app->sel_peer_idx >= 0) {
            st = refresh_selected_device(app);
        }
        if (st != CNET_OK) {
            printf("  %sRefresh failed: %s%s\n", c_red(app), cnet_status_str(st), c_rst(app));
        }
        *should_redraw = true;
        return true;
    }
    if (strcmp(cmd, "b") == 0 || strcmp(cmd, "back") == 0 || strcmp(cmd, "..") == 0) {
        if (app->sel_abil_idx >= 0) {
            app->sel_abil_idx = -1;
        } else if (app->sel_peer_idx >= 0) {
            app->sel_peer_idx = -1;
            app->sel_peer_name[0] = '\0';
        }
        *should_redraw = true;
        return true;
    }
    if (strcmp(cmd, "peers") == 0 || strcmp(cmd, "ls") == 0 || strcmp(cmd, "devices") == 0) {
        app->sel_peer_idx = -1;
        app->sel_peer_name[0] = '\0';
        app->sel_abil_idx = -1;
        cnet_status st = refresh_host_and_peers(app);
        if (st != CNET_OK) {
            printf("  %sError discovering peers: %s%s\n", c_red(app), cnet_status_str(st), c_rst(app));
        }
        *should_redraw = true;
        return true;
    }
    if ((strcmp(cmd, "use") == 0 || strcmp(cmd, "select") == 0) && n_toks >= 2u) {
        if (refresh_host_and_peers(app) == CNET_OK) {
            int pidx = find_peer_index(app, toks[1]);
            if (pidx < 0) {
                printf("  %sDevice '%s' not found%s\n", c_red(app), toks[1], c_rst(app));
                return true;
            }
            app->sel_peer_idx = pidx;
            snprintf(app->sel_peer_name, sizeof(app->sel_peer_name), "%s", app->peers[pidx].name);
            app->sel_abil_idx = -1;
            cnet_status st = refresh_selected_device(app);
            if (st != CNET_OK) {
                printf("  %sFailed to fetch capabilities: %s%s\n", c_red(app), cnet_status_str(st), c_rst(app));
            }
            *should_redraw = true;
        }
        return true;
    }
    if (strcmp(cmd, "caps") == 0 || strcmp(cmd, "abilities") == 0) {
        if (app->sel_peer_idx < 0) {
            printf("  %sSelect a device first.%s\n", c_yel(app), c_rst(app));
            return true;
        }
        app->sel_abil_idx = -1;
        (void)refresh_selected_device(app);
        *should_redraw = true;
        return true;
    }
    if ((strcmp(cmd, "cap") == 0 || strcmp(cmd, "describe") == 0) && n_toks >= 2u) {
        if (app->sel_peer_idx < 0) {
            printf("  %sSelect a device first.%s\n", c_yel(app), c_rst(app));
            return true;
        }
        int aidx = find_abil_index(app, toks[1]);
        if (aidx < 0) {
            printf("  %sCapability '%s' not found on %s%s\n", c_red(app), toks[1], app->sel_peer_name, c_rst(app));
            return true;
        }
        app->sel_abil_idx = aidx;
        *should_redraw = true;
        return true;
    }
    if (strcmp(cmd, "set") == 0 || strcmp(cmd, "get") == 0 || strcmp(cmd, "call") == 0) {
        return handle_call_cmd(app, toks, n_toks);
    }
    if (strcmp(cmd, "watch") == 0) {
        if (app->sel_peer_idx < 0) {
            printf("  %sSelect a device first.%s\n", c_yel(app), c_rst(app));
            return true;
        }
        char abil[64] = "";
        uint16_t inst = 0u;
        bool has_inst = false;
        const char *ev_name = NULL;
        size_t arg_idx = 1u;

        if (app->sel_abil_idx >= 0 && (n_toks == 1u || toks[1][0] == '/' || strncmp(toks[1], "event=", 6u) == 0)) {
            snprintf(abil, sizeof(abil), "%s", app->abils[app->sel_abil_idx].name);
            if (n_toks >= 2u && toks[1][0] == '/') {
                char tmp[80];
                snprintf(tmp, sizeof(tmp), "%s%s", abil, toks[1]);
                (void)term_parse_abil_inst(tmp, abil, sizeof(abil), &inst, &has_inst);
                arg_idx = 2u;
            }
        } else if (n_toks >= 2u) {
            if (!term_parse_abil_inst(toks[1], abil, sizeof(abil), &inst, &has_inst)) {
                printf("  %sInvalid ability/instance: %s%s\n", c_red(app), toks[1], c_rst(app));
                return true;
            }
            arg_idx = 2u;
        } else {
            printf("  Usage: watch <ability>[/<inst>] [event=<name>]\n");
            return true;
        }
        for (size_t i = arg_idx; i < n_toks; i++) {
            if (strncmp(toks[i], "event=", 6u) == 0) {
                ev_name = toks[i] + 6;
            }
        }
        run_watch_stream(app, abil, inst, ev_name);
        return true;
    }

    /* Contextual selection / invocation shortcuts */
    if (app->sel_peer_idx < 0) {
        int pidx = find_peer_index(app, cmd);
        if (pidx >= 0) {
            app->sel_peer_idx = pidx;
            snprintf(app->sel_peer_name, sizeof(app->sel_peer_name), "%s", app->peers[pidx].name);
            app->sel_abil_idx = -1;
            cnet_status st = refresh_selected_device(app);
            if (st != CNET_OK) {
                printf("  %sFailed to fetch capabilities: %s%s\n", c_red(app), cnet_status_str(st), c_rst(app));
            }
            *should_redraw = true;
            return true;
        }
    } else if (app->sel_abil_idx < 0) {
        int aidx = find_abil_index(app, cmd);
        if (aidx >= 0) {
            app->sel_abil_idx = aidx;
            *should_redraw = true;
            return true;
        }
    } else {
        const term_abil *ab = &app->abils[app->sel_abil_idx];
        char op_tok[64];
        uint16_t inst = 0u;
        bool has_inst = false;
        const char *slash = strchr(cmd, '/');
        if (slash) {
            size_t ol = (size_t)(slash - cmd);
            if (ol > 0u && ol < sizeof(op_tok)) {
                memcpy(op_tok, cmd, ol);
                op_tok[ol] = '\0';
                char *ep = NULL;
                unsigned long iv = strtoul(slash + 1, &ep, 10);
                if (slash[1] != '\0' && (!ep || *ep == '\0') && iv <= 0xFFFFul) {
                    inst = (uint16_t)iv;
                    has_inst = true;
                }
            } else {
                op_tok[0] = '\0';
            }
        } else {
            snprintf(op_tok, sizeof(op_tok), "%s", cmd);
        }

        int oidx = (op_tok[0] != '\0') ? find_op_index(ab, op_tok) : -1;
        if (oidx >= 0) {
            if (n_toks > 1u) {
                if (!has_inst && !ab->insts.singleton) {
                    uint16_t sample[4];
                    if (term_enumerate_instances(&ab->insts, sample, 4u) > 0u) {
                        inst = sample[0];
                    }
                }
                execute_and_report(app, ab->name, inst, ab->ops[oidx].name,
                                   (const char *const *)&toks[1], n_toks - 1u);
                return true;
            }
            return guided_invoke_op(app, ab, &ab->ops[oidx], has_inst, inst);
        }
    }

    printf("  %sUnknown command '%s'. Type 'help' for commands.%s\n", c_yel(app), cmd, c_rst(app));
    return true;
}

int main(int argc, char **argv)
{
    const char *cli_sock = NULL;
    const char *init_peer = NULL;
    bool no_color = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            cli_sock = argv[++i];
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            init_peer = argv[++i];
        } else if (strcmp(argv[i], "--no-color") == 0) {
            no_color = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            print_usage();
            return 1;
        }
    }

    term_app app;
    memset(&app, 0, sizeof(app));
    app.sel_peer_idx = -1;
    app.sel_abil_idx = -1;
    app.use_color = (!no_color && isatty(STDOUT_FILENO));

    if (!term_resolve_socket(cli_sock, app.sock_path, sizeof(app.sock_path))) {
        fprintf(stderr, "Failed to resolve cnetd control socket path.\n");
        return 24;
    }

    cnet_status st = refresh_host_and_peers(&app);
    if (st != CNET_OK) {
        fprintf(stderr, "Could not connect to CNET backend daemon at '%s': %s\n",
                app.sock_path, cnet_status_str(st));
        fprintf(stderr, "Start cnetd first (e.g. ./build/macos/cnetd --config build/macos/run/cnetd.ini --foreground)\n"
                        "or pass --sock <path-to-cnetd.sock>.\n");
        if (app.cli) {
            cnet_client_close(app.cli);
        }
        return (st < 0) ? (int)(-st) : (int)st;
    }

    if (init_peer && init_peer[0] != '\0') {
        int pidx = find_peer_index(&app, init_peer);
        if (pidx < 0) {
            fprintf(stderr, "Peer '%s' is not currently connected.\n", init_peer);
            cnet_client_close(app.cli);
            return 2;
        }
        app.sel_peer_idx = pidx;
        snprintf(app.sel_peer_name, sizeof(app.sel_peer_name), "%s", app.peers[pidx].name);
        (void)refresh_selected_device(&app);
    }

    render_current(&app);

    char line[1024];
    for (;;) {
        if (app.sel_peer_idx < 0) {
            printf("\n%scnet>%s ", c_cyan(&app), c_rst(&app));
        } else if (app.sel_abil_idx < 0) {
            printf("\n%scnet(%s)>%s ", c_cyan(&app), app.sel_peer_name, c_rst(&app));
        } else {
            printf("\n%scnet(%s:%s)>%s ", c_cyan(&app), app.sel_peer_name,
                   app.abils[app.sel_abil_idx].name, c_rst(&app));
        }
        fflush(stdout);

        if (!fgets(line, (int)sizeof(line), stdin)) {
            printf("\n");
            break;
        }
        bool redraw = false;
        if (!handle_command(&app, line, &redraw)) {
            break;
        }
        if (redraw) {
            render_current(&app);
        }
    }

    if (app.cli) {
        cnet_client_close(app.cli);
    }
    return 0;
}
