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
    term_inst        insts[TERM_MAX_INSTS];
    size_t           n_insts;
    term_live_val    live[TERM_MAX_LIVE_VALS];
    size_t           n_live;

    bool             inst_view;
    bool             auto_entered_inst;
    int              sel_inst_idx;
    uint16_t         sel_inst_id;
    bool             has_sel_inst;
    int              sel_abil_idx;
    char             sel_abil_name[CNET_ABIL_NAME_MAX + 1];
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
    if (prof == 0u) {
        return "LITE";
    }
    if (prof == 1u) {
        return "FULL";
    }
    return "CUSTOM";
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
            app->sel_inst_idx = -1;
            app->has_sel_inst = false;
            app->auto_entered_inst = false;
            app->sel_abil_idx = -1;
            app->sel_abil_name[0] = '\0';
            app->n_abils = 0u;
            app->n_insts = 0u;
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
    uint16_t want_inst_id = app->sel_inst_id;
    bool had_inst = app->has_sel_inst;
    if (!had_inst && app->sel_inst_idx >= 0 && (size_t)app->sel_inst_idx < app->n_insts) {
        want_inst_id = app->insts[app->sel_inst_idx].id;
        had_inst = true;
    }

    char want_abil[CNET_ABIL_NAME_MAX + 1] = "";
    if (app->sel_abil_name[0] != '\0') {
        snprintf(want_abil, sizeof(want_abil), "%s", app->sel_abil_name);
    } else if (app->sel_abil_idx >= 0 && (size_t)app->sel_abil_idx < app->n_abils) {
        snprintf(want_abil, sizeof(want_abil), "%s", app->abils[app->sel_abil_idx].name);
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

    st = term_fetch_instances(app->cli, app->sel_peer_name,
                              app->insts, TERM_MAX_INSTS, &app->n_insts, true);
    if (st != CNET_OK) {
        return st;
    }

    term_probe_live_values(app->cli, app->sel_peer_name,
                           app->abils, app->n_abils,
                           app->insts, app->n_insts,
                           app->live, TERM_MAX_LIVE_VALS, &app->n_live);

    if (want_abil[0] != '\0') {
        int found = -1;
        for (size_t i = 0u; i < app->n_abils; i++) {
            if (strcmp(app->abils[i].name, want_abil) == 0) {
                found = (int)i;
                break;
            }
        }
        app->sel_abil_idx = found;
        if (found < 0) {
            app->sel_abil_name[0] = '\0';
            app->sel_inst_idx = -1;
            app->has_sel_inst = false;
            app->auto_entered_inst = false;
            had_inst = false;
        }
    } else if (app->sel_abil_idx >= 0 && (size_t)app->sel_abil_idx >= app->n_abils) {
        app->sel_abil_idx = -1;
    }

    if (had_inst) {
        int found = -1;
        for (size_t i = 0u; i < app->n_insts; i++) {
            if (app->insts[i].id == want_inst_id) {
                if (app->sel_abil_idx >= 0 &&
                    !term_inst_has_aid(&app->insts[i], app->abils[app->sel_abil_idx].aid)) {
                    break;
                }
                found = (int)i;
                break;
            }
        }
        app->sel_inst_idx = found;
        app->has_sel_inst = (found >= 0);
        if (found < 0) {
            app->auto_entered_inst = false;
        }
    } else if (app->sel_inst_idx >= 0 && (size_t)app->sel_inst_idx >= app->n_insts) {
        app->sel_inst_idx = -1;
        app->has_sel_inst = false;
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

static size_t format_live_inline(const term_app *app, const char *abil_filter,
                                 uint16_t inst_id, bool include_abil,
                                 char *out, size_t cap, bool *any_err_out)
{
    out[0] = '\0';
    size_t cnt = 0u;
    bool any_err = false;
    for (size_t i = 0u; i < app->n_live; i++) {
        const term_live_val *lv = &app->live[i];
        if (lv->inst != inst_id) {
            continue;
        }
        if (abil_filter && strcmp(lv->ability, abil_filter) != 0) {
            continue;
        }
        char seg[160];
        if (lv->valid) {
            if (include_abil) {
                snprintf(seg, sizeof(seg), "%s.%s=%s", lv->ability, lv->op, lv->value);
            } else {
                snprintf(seg, sizeof(seg), "%s=%s", lv->op, lv->value);
            }
        } else {
            any_err = true;
            if (include_abil) {
                snprintf(seg, sizeof(seg), "%s.%s=(%s)", lv->ability, lv->op, cnet_status_str(lv->status));
            } else {
                snprintf(seg, sizeof(seg), "%s=(%s)", lv->op, cnet_status_str(lv->status));
            }
        }
        size_t cur = strlen(out);
        const char *sep = (cnt > 0u) ? " | " : "";
        if (cur + strlen(sep) + strlen(seg) + 1u < cap) {
            strcat(out, sep);
            strcat(out, seg);
        } else if (cur + 5u < cap) {
            strcat(out, " ...");
            break;
        }
        cnt++;
    }
    if (any_err_out) {
        *any_err_out = any_err;
    }
    return cnt;
}

static void format_attrs_inline(const term_attr *attrs, size_t n_attrs, char *out, size_t cap)
{
    out[0] = '\0';
    for (size_t i = 0u; i < n_attrs; i++) {
        char seg[96];
        snprintf(seg, sizeof(seg), "%s%s=%s", (i > 0u) ? ", " : "", attrs[i].key, attrs[i].val);
        if (strlen(out) + strlen(seg) + 1u < cap) {
            strcat(out, seg);
        } else {
            break;
        }
    }
}

static void format_inst_caps_summary(const term_app *app, const term_inst *inst, char *out, size_t cap)
{
    if (!inst || inst->n_aids == 0u) {
        snprintf(out, cap, "(none)");
        return;
    }
    out[0] = '\0';
    for (size_t i = 0u; i < inst->n_aids; i++) {
        const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, inst->aids[i]);
        char seg[80];
        if (ab) {
            snprintf(seg, sizeof(seg), "%s%s(%zu ops)",
                     (i > 0u) ? ", " : "", ab->name, ab->n_ops);
        } else {
            snprintf(seg, sizeof(seg), "%said#%u", (i > 0u) ? ", " : "", (unsigned)inst->aids[i]);
        }
        size_t cur = strlen(out);
        if (cur + strlen(seg) + 1u < cap) {
            snprintf(out + cur, cap - cur, "%s", seg);
        } else if (cur + 5u < cap) {
            snprintf(out + cur, cap - cur, ",...");
            break;
        }
    }
}

static void print_live_values_for_abil(const term_app *app, const char *abil_name)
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
            printf("%s#%u.%s=%s%s", c_green(app), (unsigned)lv->inst, lv->op, lv->value, c_rst(app));
        } else {
            printf("%s#%u.%s=(%s)%s", c_yel(app), (unsigned)lv->inst, lv->op,
                   cnet_status_str(lv->status), c_rst(app));
        }
    }
    if (any) {
        printf("\n");
    }
}

static void print_live_values_for_inst(const term_app *app, uint16_t inst_id, const char *prefix)
{
    bool any = false;
    for (size_t i = 0u; i < app->n_live; i++) {
        const term_live_val *lv = &app->live[i];
        if (lv->inst != inst_id) {
            continue;
        }
        if (!any) {
            printf("%s%svalues:%s ", prefix, c_dim(app), c_rst(app));
            any = true;
        } else {
            printf(" | ");
        }
        if (lv->valid) {
            printf("%s%s.%s=%s%s", c_green(app), lv->ability, lv->op, lv->value, c_rst(app));
        } else {
            printf("%s%s.%s=(%s)%s", c_yel(app), lv->ability, lv->op,
                   cnet_status_str(lv->status), c_rst(app));
        }
    }
    if (any) {
        printf("\n");
    }
}

static void print_live_values_for_abil_inst(const term_app *app, const char *abil_name,
                                            uint16_t inst_id, const char *prefix)
{
    bool any = false;
    for (size_t i = 0u; i < app->n_live; i++) {
        const term_live_val *lv = &app->live[i];
        if (lv->inst != inst_id || strcmp(lv->ability, abil_name) != 0) {
            continue;
        }
        if (!any) {
            printf("%s%sLive value:%s ", prefix, c_dim(app), c_rst(app));
            any = true;
        } else {
            printf(" | ");
        }
        if (lv->valid) {
            printf("%s%s=%s%s", c_green(app), lv->op, lv->value, c_rst(app));
        } else {
            printf("%s%s=(%s)%s", c_yel(app), lv->op, cnet_status_str(lv->status), c_rst(app));
        }
    }
    if (any) {
        printf("\n");
    }
}

static void render_device_instances(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    printf("\n%s=== Device :: %s (%s) :: Instances ===%s\n", c_bold(app), p->name, p->node_id, c_rst(app));
    printf("%sState: %s | Trust: %llu | Link: %s | Profile: %s | Instances: %zu | Capabilities: %zu%s\n",
           c_dim(app), p->state, (unsigned long long)p->trust,
           p->link[0] ? p->link : "-", profile_str(p->profile),
           app->n_insts, app->n_abils, c_rst(app));

    printf("\n  %s%-5s %-7s %-14s %-38s %s%s\n",
           c_bold(app), "#", "Inst", "Name", "Bound Capabilities", "Live Values", c_rst(app));
    printf("  %-5s %-7s %-14s %-38s %s\n",
           "----", "-------", "--------------", "--------------------------------------", "--------------------");

    for (size_t i = 0u; i < app->n_insts; i++) {
        const term_inst *inst = &app->insts[i];
        char idx_s[12], id_s[12], caps_sum[48], live_s[96];
        bool any_err = false;
        snprintf(idx_s, sizeof(idx_s), "[%zu]", i + 1u);
        snprintf(id_s, sizeof(id_s), "#%u", (unsigned)inst->id);
        format_inst_caps_summary(app, inst, caps_sum, sizeof(caps_sum));
        size_t n_lv = format_live_inline(app, NULL, inst->id, true, live_s, sizeof(live_s), &any_err);
        const char *lc = (n_lv == 0u) ? c_dim(app) : (any_err ? c_yel(app) : c_green(app));
        printf("  %s%-5s%s %-7s %-14s %-38s %s%s%s\n",
               c_cyan(app), idx_s, c_rst(app),
               id_s,
               inst->name[0] ? inst->name : "-",
               caps_sum,
               lc, n_lv ? live_s : "-", c_rst(app));
    }

    printf("\n  %sCommands:%s <# or name or #id> open instance | caps view capabilities | cap <abil> open capability | set <abil>[/<inst>] <op> [k=v ...] | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app));
}

static void format_abil_ver(const term_abil *ab, char *out, size_t cap)
{
    snprintf(out, cap, "v%u.%u.%u.%u",
             (unsigned)ab->version[0], (unsigned)ab->version[1],
             (unsigned)ab->version[2], (unsigned)ab->version[3]);
}

static void render_device_caps(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    printf("\n%s=== Device :: %s (%s) :: Capabilities ===%s\n", c_bold(app), p->name, p->node_id, c_rst(app));
    printf("%sState: %s | Trust: %llu | Link: %s | Profile: %s | Capabilities: %zu | Instances: %zu%s\n",
           c_dim(app), p->state, (unsigned long long)p->trust,
           p->link[0] ? p->link : "-", profile_str(p->profile),
           app->n_abils, app->n_insts, c_rst(app));

    size_t cap_w = 18u;
    size_t ver_w = 9u;
    for (size_t i = 0u; i < app->n_abils; i++) {
        char ver[24];
        format_abil_ver(&app->abils[i], ver, sizeof(ver));
        size_t nl = strlen(app->abils[i].name);
        size_t vl = strlen(ver);
        if (nl > cap_w) {
            cap_w = nl;
        }
        if (vl > ver_w) {
            ver_w = vl;
        }
    }

    printf("\n  %s%-5s %-*s %-*s %s%s\n",
           c_bold(app), "#", (int)cap_w, "Capability", (int)ver_w, "Ver", "Description", c_rst(app));
    printf("  %-5s ", "----");
    for (size_t k = 0u; k < cap_w; k++) {
        putchar('-');
    }
    putchar(' ');
    for (size_t k = 0u; k < ver_w; k++) {
        putchar('-');
    }
    printf(" ------------------------------------------------\n");

    for (size_t i = 0u; i < app->n_abils; i++) {
        const term_abil *ab = &app->abils[i];
        char idx_s[12], ver[24];
        snprintf(idx_s, sizeof(idx_s), "[%zu]", i + 1u);
        format_abil_ver(ab, ver, sizeof(ver));

        printf("  %s%-5s%s %-*s %-*s %s\n",
               c_cyan(app), idx_s, c_rst(app),
               (int)cap_w, ab->name, (int)ver_w, ver,
               ab->description[0] ? ab->description : "-");
    }

    printf("\n  %sCommands:%s <# or capability> select capability | insts view instances | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app));
}

static void render_ability_instances(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    const term_abil *ab = &app->abils[app->sel_abil_idx];
    char ver[24];
    format_abil_ver(ab, ver, sizeof(ver));

    printf("\n%s=== %s :: %s (%s, aid=%u) :: Choose Instance ===%s\n",
           c_bold(app), p->name, ab->name, ver, (unsigned)ab->aid, c_rst(app));
    if (ab->description[0] != '\0') {
        printf("  Description: %s\n", ab->description);
    }

    if (ab->n_attrs > 0u) {
        char ab_attrs[160];
        format_attrs_inline(ab->attrs, ab->n_attrs, ab_attrs, sizeof(ab_attrs));
        printf("  Attributes: %s\n", ab_attrs);
    }

    uint16_t bound[TERM_MAX_INSTS];
    size_t n_bound = term_instances_for_ability(app->insts, app->n_insts, ab->aid, bound, TERM_MAX_INSTS);
    if (n_bound == 0u) {
        printf("\n  %s(no instances bound to %s on %s)%s\n",
               c_yel(app), ab->name, p->name, c_rst(app));
    } else {
        bool any_attrs = false;
        for (size_t i = 0u; i < n_bound; i++) {
            const term_inst *inst = term_find_inst_by_id(app->insts, app->n_insts, bound[i]);
            if (inst && inst->n_attrs > 0u) {
                any_attrs = true;
                break;
            }
        }

        if (any_attrs) {
            printf("\n  %s%-5s %-7s %-14s %-22s %s%s\n",
                   c_bold(app), "#", "Inst", "Name", "Live Value", "Attributes", c_rst(app));
            printf("  %-5s %-7s %-14s %-22s %s\n",
                   "----", "-------", "--------------", "----------------------", "----------------------");
        } else {
            printf("\n  %s%-5s %-7s %-14s %s%s\n",
                   c_bold(app), "#", "Inst", "Name", "Live Value", c_rst(app));
            printf("  %-5s %-7s %-14s %s\n",
                   "----", "-------", "--------------", "----------------------");
        }

        for (size_t i = 0u; i < n_bound; i++) {
            const term_inst *inst = term_find_inst_by_id(app->insts, app->n_insts, bound[i]);
            char idx_s[12], id_s[12], live_s[96], attrs_s[128];
            bool any_err = false;
            snprintf(idx_s, sizeof(idx_s), "[%zu]", i + 1u);
            snprintf(id_s, sizeof(id_s), "#%u", (unsigned)bound[i]);
            size_t n_lv = format_live_inline(app, ab->name, bound[i], false, live_s, sizeof(live_s), &any_err);
            const char *lc = (n_lv == 0u) ? c_dim(app) : (any_err ? c_yel(app) : c_green(app));
            if (any_attrs) {
                format_attrs_inline(inst ? inst->attrs : NULL, inst ? inst->n_attrs : 0u, attrs_s, sizeof(attrs_s));
                printf("  %s%-5s%s %-7s %-14s %s%-22s%s %s\n",
                       c_cyan(app), idx_s, c_rst(app),
                       id_s,
                       (inst && inst->name[0] != '\0') ? inst->name : "-",
                       lc, n_lv ? live_s : "-", c_rst(app),
                       attrs_s[0] ? attrs_s : "-");
            } else {
                printf("  %s%-5s%s %-7s %-14s %s%s%s\n",
                       c_cyan(app), idx_s, c_rst(app),
                       id_s,
                       (inst && inst->name[0] != '\0') ? inst->name : "-",
                       lc, n_lv ? live_s : "-", c_rst(app));
            }
        }
    }

    printf("\n  %sCommands:%s <# or #id or name> open operations loop | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app));
}

static void render_ability_instance_ops(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    const term_abil *ab = &app->abils[app->sel_abil_idx];
    const term_inst *inst = &app->insts[app->sel_inst_idx];

    printf("\n%s=== %s :: %s :: Instance #%u",
           c_bold(app), p->name, ab->name, (unsigned)inst->id);
    if (inst->name[0] != '\0') {
        printf(" (%s)", inst->name);
    }
    char ver[24];
    format_abil_ver(ab, ver, sizeof(ver));
    printf(" (%s, aid=%u) ===%s\n", ver, (unsigned)ab->aid, c_rst(app));
    if (ab->description[0] != '\0') {
        printf("  Description: %s\n", ab->description);
    }

    if (inst->n_attrs > 0u) {
        printf("  Instance attributes: ");
        for (size_t i = 0u; i < inst->n_attrs; i++) {
            printf("%s%s=%s", (i > 0u) ? ", " : "", inst->attrs[i].key, inst->attrs[i].val);
        }
        printf("\n");
    }
    if (ab->n_attrs > 0u) {
        printf("  Capability attributes: ");
        for (size_t i = 0u; i < ab->n_attrs; i++) {
            printf("%s%s=%s", (i > 0u) ? ", " : "", ab->attrs[i].key, ab->attrs[i].val);
        }
        printf("\n");
    }

    print_live_values_for_abil_inst(app, ab->name, inst->id, "  ");

    printf("\n  %sOperations (looping on #%u):%s\n", c_bold(app), (unsigned)inst->id, c_rst(app));
    if (ab->n_ops == 0u) {
        printf("    (no operations)\n");
    } else {
        for (size_t i = 0u; i < ab->n_ops; i++) {
            const term_op *op = &ab->ops[i];
            char idx_s[12];
            snprintf(idx_s, sizeof(idx_s), "[%zu]", i + 1u);
            printf("    %s%-5s%s %-15s (%s)",
                   c_cyan(app), idx_s, c_rst(app),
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

    printf("\n  %sCommands:%s <# or op> run op on #%u | inst <#id|name> switch instance | watch [event=<name>] | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app), (unsigned)inst->id);
}

static void render_instance_detail(const term_app *app)
{
    const term_peer *p = &app->peers[app->sel_peer_idx];
    const term_inst *inst = &app->insts[app->sel_inst_idx];

    printf("\n%s=== %s :: Instance #%u", c_bold(app), p->name, (unsigned)inst->id);
    if (inst->name[0] != '\0') {
        printf(" (%s)", inst->name);
    }
    printf(" ===%s\n", c_rst(app));

    if (inst->n_attrs > 0u) {
        printf("  Instance attributes: ");
        for (size_t i = 0u; i < inst->n_attrs; i++) {
            printf("%s%s=%s", (i > 0u) ? ", " : "", inst->attrs[i].key, inst->attrs[i].val);
        }
        printf("\n");
    }

    print_live_values_for_inst(app, inst->id, "  ");

    size_t op_num = 0u;
    if (inst->n_aids == 0u) {
        printf("\n  (no bound capabilities on this instance)\n");
    } else {
        for (size_t ai = 0u; ai < inst->n_aids; ai++) {
            const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, inst->aids[ai]);
            if (!ab) {
                printf("\n  %s[Capability aid=%u]%s (descriptor unavailable)\n",
                       c_dim(app), (unsigned)inst->aids[ai], c_rst(app));
                continue;
            }
            char ver[24];
            format_abil_ver(ab, ver, sizeof(ver));
            printf("\n  %s[%s %s, aid=%u]%s\n",
                   c_bold(app), ab->name, ver, (unsigned)ab->aid, c_rst(app));
            if (ab->description[0] != '\0') {
                printf("    Description: %s\n", ab->description);
            }
            if (ab->n_attrs > 0u) {
                printf("    Attributes: ");
                for (size_t k = 0u; k < ab->n_attrs; k++) {
                    printf("%s%s=%s", (k > 0u) ? ", " : "", ab->attrs[k].key, ab->attrs[k].val);
                }
                printf("\n");
            }
            if (ab->n_ops == 0u) {
                printf("    (no operations)\n");
            } else {
                for (size_t oi = 0u; oi < ab->n_ops; oi++) {
                    const term_op *op = &ab->ops[oi];
                    op_num++;
                    printf("    %s[%zu]%s %-12s (%s)",
                           c_cyan(app), op_num, c_rst(app), op->name, op->args_sig);
                    if (op->ret_sig[0] != '\0') {
                        printf(" -> %s", op->ret_sig);
                    }
                    printf("\n");
                }
            }
            if (ab->n_evs > 0u) {
                printf("    Events: ");
                for (size_t ei = 0u; ei < ab->n_evs; ei++) {
                    printf("%s%s(%s)", (ei > 0u) ? ", " : "",
                           ab->evs[ei].name, ab->evs[ei].fields_sig);
                }
                printf("\n");
            }
        }
    }

    printf("\n  %sCommands:%s <# or op or abil.op> invoke on #%u | watch [<abil>] [event=<name>] | r refresh | b back | q quit\n",
           c_dim(app), c_rst(app), (unsigned)inst->id);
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

static int find_bound_inst_index(const term_app *app, const term_abil *ab, const char *tok)
{
    uint16_t bound[TERM_MAX_INSTS];
    size_t n_bound = term_instances_for_ability(app->insts, app->n_insts, ab->aid, bound, TERM_MAX_INSTS);
    if (n_bound == 0u) {
        return -1;
    }

    size_t row = 0u;
    if (parse_index_1based(tok, n_bound, &row)) {
        for (size_t i = 0u; i < app->n_insts; i++) {
            if (app->insts[i].id == bound[row]) {
                return (int)i;
            }
        }
        return -1;
    }

    if (tok[0] == '#' || tok[0] == '@') {
        char *ep = NULL;
        unsigned long id = strtoul(tok + 1, &ep, 10);
        if (tok[1] != '\0' && (!ep || *ep == '\0') && id <= 0xFFFFul) {
            for (size_t i = 0u; i < app->n_insts; i++) {
                if (app->insts[i].id == (uint16_t)id && term_inst_has_aid(&app->insts[i], ab->aid)) {
                    return (int)i;
                }
            }
        }
        return -1;
    }

    for (size_t i = 0u; i < app->n_insts; i++) {
        if (term_inst_has_aid(&app->insts[i], ab->aid) &&
            app->insts[i].name[0] != '\0' &&
            strcmp(app->insts[i].name, tok) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void select_capability_idx(term_app *app, int aidx)
{
    const term_abil *ab = &app->abils[aidx];
    app->sel_abil_idx = aidx;
    snprintf(app->sel_abil_name, sizeof(app->sel_abil_name), "%s", ab->name);
    app->sel_inst_idx = -1;
    app->has_sel_inst = false;
    app->auto_entered_inst = false;

    uint16_t bound[TERM_MAX_INSTS];
    size_t n_bound = term_instances_for_ability(app->insts, app->n_insts, ab->aid, bound, TERM_MAX_INSTS);
    if (n_bound == 1u) {
        for (size_t i = 0u; i < app->n_insts; i++) {
            if (app->insts[i].id == bound[0]) {
                app->sel_inst_idx = (int)i;
                app->sel_inst_id = bound[0];
                app->has_sel_inst = true;
                app->auto_entered_inst = true;
                break;
            }
        }
    }
}

static int find_inst_index(const term_app *app, const char *tok)
{
    size_t idx = 0u;
    if (parse_index_1based(tok, app->n_insts, &idx)) {
        return (int)idx;
    }
    if (tok[0] == '#' || tok[0] == '@') {
        char *ep = NULL;
        unsigned long id = strtoul(tok + 1, &ep, 10);
        if (tok[1] != '\0' && (!ep || *ep == '\0') && id <= 0xFFFFul) {
            for (size_t i = 0u; i < app->n_insts; i++) {
                if (app->insts[i].id == (uint16_t)id) {
                    return (int)i;
                }
            }
        }
        return -1;
    }
    for (size_t i = 0u; i < app->n_insts; i++) {
        if (app->insts[i].name[0] != '\0' && strcmp(app->insts[i].name, tok) == 0) {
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
    char want[CNET_ABIL_NAME_MAX + 1];
    if (!term_resolve_ability_name(app->abils, app->n_abils, tok, want, sizeof(want))) {
        return -1;
    }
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
                                     op_name, kv, n_kv, 5000u, &op_st, diag, sizeof(diag));
    if (trans == CNET_E_PEERLOST || trans == CNET_E_IO) {
        app->connected = false;
        if (ensure_connected(app) == CNET_OK) {
            trans = term_call_op(app->cli, app->sel_peer_name, ability, inst,
                                 op_name, kv, n_kv, 5000u, &op_st, diag, sizeof(diag));
        }
    }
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

    /* Refresh live values so changes or peer disconnects are immediately visible */
    if (op_st == CNET_E_PEERLOST) {
        if (refresh_host_and_peers(app) == CNET_OK && app->sel_peer_idx < 0) {
            printf("  %sPeer is currently offline/reconnecting — press 'b' and 'r' to check.%s\n",
                   c_yel(app), c_rst(app));
        }
        return;
    }
    if (refresh_selected_device(app) == CNET_OK) {
        if (app->sel_abil_idx >= 0 && app->sel_inst_idx >= 0) {
            print_live_values_for_abil_inst(app, app->abils[app->sel_abil_idx].name,
                                            app->insts[app->sel_inst_idx].id, "  ");
        } else if (app->sel_inst_idx >= 0) {
            print_live_values_for_inst(app, app->insts[app->sel_inst_idx].id, "  ");
        } else if (app->sel_abil_idx >= 0) {
            print_live_values_for_abil(app, app->abils[app->sel_abil_idx].name);
        }
    }
}

static bool valid_inst_in_list(uint16_t id, const uint16_t *list, size_t n)
{
    for (size_t i = 0u; i < n; i++) {
        if (list[i] == id) {
            return true;
        }
    }
    return false;
}

static bool guided_invoke_op(term_app *app, const term_abil *ab, const term_op *op,
                             bool has_inst, uint16_t inst_in)
{
    uint16_t inst = inst_in;
    if (!has_inst) {
        uint16_t valid[TERM_MAX_INSTS];
        size_t n_valid = term_instances_for_ability(app->insts, app->n_insts, ab->aid, valid, TERM_MAX_INSTS);
        if (n_valid == 0u) {
            printf("  %sNo instances expose capability %s on %s%s\n",
                   c_red(app), ab->name, app->sel_peer_name, c_rst(app));
            return true;
        }
        if (n_valid == 1u) {
            inst = valid[0];
        } else {
            char avail[128] = "";
            for (size_t i = 0u; i < n_valid && i < 12u; i++) {
                char seg[16];
                snprintf(seg, sizeof(seg), "%s%u", (i > 0u) ? "," : "", (unsigned)valid[i]);
                if (strlen(avail) + strlen(seg) + 1u < sizeof(avail)) {
                    strcat(avail, seg);
                }
            }
            if (n_valid > 12u && strlen(avail) + 4u < sizeof(avail)) {
                strcat(avail, ",...");
            }
            char pbuf[256];
            char ibuf[64];
            snprintf(pbuf, sizeof(pbuf), "  Instance [%s] (default %u): ", avail, (unsigned)valid[0]);
            if (!prompt_line(pbuf, ibuf, sizeof(ibuf))) {
                return false;
            }
            if (ibuf[0] == '\0') {
                inst = valid[0];
            } else {
                const char *num = (ibuf[0] == '#') ? (ibuf + 1) : ibuf;
                char *ep = NULL;
                unsigned long iv = strtoul(num, &ep, 10);
                if (num[0] == '\0' || (ep && *ep != '\0') || iv > 0xFFFFul ||
                    !valid_inst_in_list((uint16_t)iv, valid, n_valid)) {
                    printf("  %sInvalid instance '%s' for %s (%s)%s\n",
                           c_red(app), ibuf, ab->name, avail, c_rst(app));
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
        } else if (strcmp(pr->type_desc, "bool") == 0) {
            snprintf(pbuf, sizeof(pbuf), "  %s (bool: true/false, %s): ",
                     pr->name, pr->optional ? "optional, Enter to skip" : "required");
        } else if (strcmp(pr->type_desc, "bytes") == 0) {
            snprintf(pbuf, sizeof(pbuf), "  %s (bytes: hex, %s): ",
                     pr->name, pr->optional ? "optional, Enter to skip" : "required");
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
           "  use <peer|#>                     Select device -> show shared Capabilities\n"
           "  caps | abilities                 Show device Capabilities list (default view)\n"
           "  cap <ability|#>                  Select a capability & choose an instance\n"
           "  insts | instances                Switch device view to Instances-first\n"
           "  inst <#idx|#id|name>             Switch to / inspect a specific instance\n"
           "  set <abil>[/<inst>] <op> [k=v..] Invoke operation / change value (prompts if args omitted)\n"
           "  get <abil>[/<inst>] <op> [k=v..] Alias for set/call\n"
           "  watch <abil>[/<inst>] [event=x]  Stream live events until Ctrl-C\n"
           "  host | h                         Show local cnetd host info & loaded plugins\n"
           "  r | refresh                      Refresh current view\n"
           "  b | back                         Return to previous screen\n"
           "  q | quit                         Exit terminal\n\n"
           "  Interactive Flow:\n"
           "    1. Devices view      : enter # or device name -> shows shared Capabilities\n"
           "    2. Capabilities view : enter # or capability  -> shows bound Instances (auto-enters singletons)\n"
           "    3. Choose Instance   : enter #, #id, or name -> opens pinned Operations loop\n"
           "    4. Operations Loop   : enter # or op name cleanly on that instance; keeps looping until 'b'\n\n",
           c_bold(app), c_rst(app));
}

static void render_current(const term_app *app)
{
    if (app->sel_peer_idx < 0) {
        render_devices(app);
    } else if (app->sel_abil_idx >= 0 && app->sel_inst_idx >= 0) {
        render_ability_instance_ops(app);
    } else if (app->sel_abil_idx >= 0) {
        render_ability_instances(app);
    } else if (app->sel_inst_idx >= 0) {
        render_instance_detail(app);
    } else if (app->inst_view) {
        render_device_instances(app);
    } else {
        render_device_caps(app);
    }
}

static bool resolve_op_on_inst(const term_app *app, const term_inst *inst, const char *tok,
                               const term_abil **ab_out, const term_op **op_out, bool *ambiguous_out)
{
    *ab_out = NULL;
    *op_out = NULL;
    if (ambiguous_out) {
        *ambiguous_out = false;
    }

    size_t total_ops = 0u;
    for (size_t ai = 0u; ai < inst->n_aids; ai++) {
        const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, inst->aids[ai]);
        if (ab) {
            total_ops += ab->n_ops;
        }
    }
    size_t pick = 0u;
    if (parse_index_1based(tok, total_ops, &pick)) {
        size_t cur = 0u;
        for (size_t ai = 0u; ai < inst->n_aids; ai++) {
            const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, inst->aids[ai]);
            if (!ab) {
                continue;
            }
            if (pick < cur + ab->n_ops) {
                *ab_out = ab;
                *op_out = &ab->ops[pick - cur];
                return true;
            }
            cur += ab->n_ops;
        }
        return false;
    }

    /* Try "<abil>.<op>" when user qualifies by ability */
    const char *last_dot = strrchr(tok, '.');
    if (last_dot && last_dot > tok && last_dot[1] != '\0') {
        char ab_tok[64];
        size_t al = (size_t)(last_dot - tok);
        if (al < sizeof(ab_tok)) {
            memcpy(ab_tok, tok, al);
            ab_tok[al] = '\0';
            char ab_norm[CNET_ABIL_NAME_MAX + 1];
            if (term_resolve_ability_name(app->abils, app->n_abils, ab_tok, ab_norm, sizeof(ab_norm))) {
                for (size_t ai = 0u; ai < inst->n_aids; ai++) {
                    const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, inst->aids[ai]);
                    if (ab && strcmp(ab->name, ab_norm) == 0) {
                        for (size_t oi = 0u; oi < ab->n_ops; oi++) {
                            if (strcmp(ab->ops[oi].name, last_dot + 1) == 0) {
                                *ab_out = ab;
                                *op_out = &ab->ops[oi];
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    size_t matches = 0u;
    const term_abil *matched_ab = NULL;
    const term_op *matched_op = NULL;
    for (size_t ai = 0u; ai < inst->n_aids; ai++) {
        const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, inst->aids[ai]);
        if (!ab) {
            continue;
        }
        for (size_t oi = 0u; oi < ab->n_ops; oi++) {
            if (strcmp(ab->ops[oi].name, tok) == 0) {
                matched_ab = ab;
                matched_op = &ab->ops[oi];
                matches++;
            }
        }
    }
    if (matches == 1u) {
        *ab_out = matched_ab;
        *op_out = matched_op;
        return true;
    }
    if (matches > 1u && ambiguous_out) {
        *ambiguous_out = true;
    }
    return false;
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
    if (!term_parse_abil_inst_for(app->abils, app->n_abils, toks[1],
                                  abil, sizeof(abil), &inst, &has_inst)) {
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
        if (app->sel_abil_idx >= 0 && app->sel_inst_idx >= 0) {
            app->sel_inst_idx = -1;
            app->has_sel_inst = false;
            if (app->auto_entered_inst) {
                app->sel_abil_idx = -1;
                app->sel_abil_name[0] = '\0';
                app->auto_entered_inst = false;
            }
        } else if (app->sel_abil_idx >= 0) {
            app->sel_abil_idx = -1;
            app->sel_abil_name[0] = '\0';
            app->auto_entered_inst = false;
        } else if (app->sel_inst_idx >= 0) {
            app->sel_inst_idx = -1;
            app->has_sel_inst = false;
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
        app->sel_inst_idx = -1;
        app->has_sel_inst = false;
        app->auto_entered_inst = false;
        app->sel_abil_idx = -1;
        app->sel_abil_name[0] = '\0';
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
            app->sel_inst_idx = -1;
            app->has_sel_inst = false;
            app->auto_entered_inst = false;
            app->sel_abil_idx = -1;
            app->sel_abil_name[0] = '\0';
            cnet_status st = refresh_selected_device(app);
            if (st != CNET_OK) {
                printf("  %sFailed to fetch capabilities: %s%s\n", c_red(app), cnet_status_str(st), c_rst(app));
            }
            *should_redraw = true;
        }
        return true;
    }
    if (strcmp(cmd, "insts") == 0 || strcmp(cmd, "instances") == 0) {
        if (app->sel_peer_idx < 0) {
            printf("  %sSelect a device first.%s\n", c_yel(app), c_rst(app));
            return true;
        }
        app->inst_view = true;
        app->sel_inst_idx = -1;
        app->has_sel_inst = false;
        app->auto_entered_inst = false;
        app->sel_abil_idx = -1;
        app->sel_abil_name[0] = '\0';
        (void)refresh_selected_device(app);
        *should_redraw = true;
        return true;
    }
    if (strcmp(cmd, "inst") == 0 && n_toks >= 2u) {
        if (app->sel_peer_idx < 0) {
            printf("  %sSelect a device first.%s\n", c_yel(app), c_rst(app));
            return true;
        }
        int iidx = (app->sel_abil_idx >= 0)
                       ? find_bound_inst_index(app, &app->abils[app->sel_abil_idx], toks[1])
                       : find_inst_index(app, toks[1]);
        if (iidx < 0) {
            printf("  %sInstance '%s' not found%s\n", c_red(app), toks[1], c_rst(app));
            return true;
        }
        app->sel_inst_idx = iidx;
        app->sel_inst_id = app->insts[iidx].id;
        app->has_sel_inst = true;
        app->auto_entered_inst = false;
        *should_redraw = true;
        return true;
    }
    if (strcmp(cmd, "caps") == 0 || strcmp(cmd, "abilities") == 0) {
        if (app->sel_peer_idx < 0) {
            printf("  %sSelect a device first.%s\n", c_yel(app), c_rst(app));
            return true;
        }
        app->inst_view = false;
        app->sel_inst_idx = -1;
        app->has_sel_inst = false;
        app->auto_entered_inst = false;
        app->sel_abil_idx = -1;
        app->sel_abil_name[0] = '\0';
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
        select_capability_idx(app, aidx);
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

        if (app->sel_abil_idx >= 0 && app->sel_inst_idx >= 0) {
            snprintf(abil, sizeof(abil), "%s", app->abils[app->sel_abil_idx].name);
            inst = app->insts[app->sel_inst_idx].id;
            arg_idx = 1u;
        } else if (app->sel_inst_idx >= 0) {
            const term_inst *ci = &app->insts[app->sel_inst_idx];
            inst = ci->id;
            has_inst = true;
            if (n_toks >= 2u && strncmp(toks[1], "event=", 6u) != 0) {
                (void)term_resolve_ability_name(app->abils, app->n_abils, toks[1], abil, sizeof(abil));
                arg_idx = 2u;
            } else {
                const term_abil *ev_ab = NULL;
                for (size_t ai = 0u; ai < ci->n_aids; ai++) {
                    const term_abil *ab = term_find_abil_by_aid(app->abils, app->n_abils, ci->aids[ai]);
                    if (ab && ab->n_evs > 0u) {
                        ev_ab = ab;
                        break;
                    }
                }
                if (!ev_ab && ci->n_aids > 0u) {
                    ev_ab = term_find_abil_by_aid(app->abils, app->n_abils, ci->aids[0]);
                }
                if (!ev_ab) {
                    printf("  Usage: watch <ability> [event=<name>]\n");
                    return true;
                }
                snprintf(abil, sizeof(abil), "%s", ev_ab->name);
            }
        } else if (app->sel_abil_idx >= 0 && (n_toks == 1u || toks[1][0] == '/' || strncmp(toks[1], "event=", 6u) == 0)) {
            snprintf(abil, sizeof(abil), "%s", app->abils[app->sel_abil_idx].name);
            if (n_toks >= 2u && toks[1][0] == '/') {
                char tmp[80];
                snprintf(tmp, sizeof(tmp), "%s%s", abil, toks[1]);
                (void)term_parse_abil_inst_for(app->abils, app->n_abils, tmp,
                                               abil, sizeof(abil), &inst, &has_inst);
                arg_idx = 2u;
            }
        } else if (n_toks >= 2u) {
            if (!term_parse_abil_inst_for(app->abils, app->n_abils, toks[1],
                                          abil, sizeof(abil), &inst, &has_inst)) {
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
            app->sel_inst_idx = -1;
            app->has_sel_inst = false;
            app->auto_entered_inst = false;
            app->sel_abil_idx = -1;
            app->sel_abil_name[0] = '\0';
            cnet_status st = refresh_selected_device(app);
            if (st != CNET_OK) {
                printf("  %sFailed to fetch capabilities: %s%s\n", c_red(app), cnet_status_str(st), c_rst(app));
            }
            *should_redraw = true;
            return true;
        }
    } else if (app->sel_abil_idx >= 0 && app->sel_inst_idx >= 0) {
        /* State 4: Locked Operations Loop on (Capability, Instance) */
        const term_abil *ab = &app->abils[app->sel_abil_idx];
        uint16_t inst = app->insts[app->sel_inst_idx].id;
        int oidx = find_op_index(ab, cmd);
        if (oidx >= 0) {
            if (n_toks > 1u) {
                execute_and_report(app, ab->name, inst, ab->ops[oidx].name,
                                   (const char *const *)&toks[1], n_toks - 1u);
                return true;
            }
            return guided_invoke_op(app, ab, &ab->ops[oidx], true, inst);
        }
    } else if (app->sel_abil_idx >= 0) {
        /* State 3: Choose Instance bound to selected capability */
        int iidx = find_bound_inst_index(app, &app->abils[app->sel_abil_idx], cmd);
        if (iidx >= 0) {
            app->sel_inst_idx = iidx;
            app->sel_inst_id = app->insts[iidx].id;
            app->has_sel_inst = true;
            app->auto_entered_inst = false;
            *should_redraw = true;
            return true;
        }
    } else if (app->sel_inst_idx >= 0) {
        /* Instance-first mode detail screen */
        const term_inst *inst = &app->insts[app->sel_inst_idx];
        const term_abil *ab = NULL;
        const term_op *op = NULL;
        bool ambig = false;
        if (resolve_op_on_inst(app, inst, cmd, &ab, &op, &ambig)) {
            if (n_toks > 1u) {
                execute_and_report(app, ab->name, inst->id, op->name,
                                   (const char *const *)&toks[1], n_toks - 1u);
                return true;
            }
            return guided_invoke_op(app, ab, op, true, inst->id);
        }
        if (ambig) {
            printf("  %sAmbiguous op '%s' on #%u — enter #<idx> or <abil>.<op>.%s\n",
                   c_yel(app), cmd, (unsigned)inst->id, c_rst(app));
            return true;
        }
    } else if (!app->inst_view) {
        /* State 2: Capabilities View -> picking capability leads to instance picker / ops loop */
        int aidx = find_abil_index(app, cmd);
        if (aidx >= 0) {
            select_capability_idx(app, aidx);
            *should_redraw = true;
            return true;
        }
    } else {
        /* Alternate Instances View -> picking instance opens its bound ops */
        int iidx = find_inst_index(app, cmd);
        if (iidx >= 0) {
            app->sel_inst_idx = iidx;
            app->sel_inst_id = app->insts[iidx].id;
            app->has_sel_inst = true;
            *should_redraw = true;
            return true;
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

    term_app *app = (term_app *)calloc(1u, sizeof(*app));
    if (!app) {
        fprintf(stderr, "Out of memory.\n");
        return 1;
    }
    app->sel_peer_idx = -1;
    app->sel_inst_idx = -1;
    app->sel_abil_idx = -1;
    app->use_color = (!no_color && isatty(STDOUT_FILENO));

    if (!term_resolve_socket(cli_sock, app->sock_path, sizeof(app->sock_path))) {
        fprintf(stderr, "Failed to resolve cnetd control socket path.\n");
        free(app);
        return 24;
    }

    cnet_status st = refresh_host_and_peers(app);
    if (st != CNET_OK) {
        fprintf(stderr, "Could not connect to CNET backend daemon at '%s': %s\n",
                app->sock_path, cnet_status_str(st));
        fprintf(stderr, "Start cnetd first or pass --sock <path-to-cnetd.sock> (or set CNET_SOCK).\n");
        if (app->cli) {
            cnet_client_close(app->cli);
        }
        free(app);
        return (st < 0) ? (int)(-st) : (int)st;
    }

    if (init_peer && init_peer[0] != '\0') {
        int pidx = find_peer_index(app, init_peer);
        if (pidx < 0) {
            fprintf(stderr, "Peer '%s' is not currently connected.\n", init_peer);
            cnet_client_close(app->cli);
            free(app);
            return 2;
        }
        app->sel_peer_idx = pidx;
        snprintf(app->sel_peer_name, sizeof(app->sel_peer_name), "%s", app->peers[pidx].name);
        (void)refresh_selected_device(app);
    }

    render_current(app);

    char line[1024];
    for (;;) {
        if (app->sel_peer_idx < 0) {
            printf("\n%scnet>%s ", c_cyan(app), c_rst(app));
        } else if (app->sel_abil_idx >= 0 && app->sel_inst_idx >= 0) {
            const term_inst *ti = &app->insts[app->sel_inst_idx];
            if (ti->name[0] != '\0') {
                printf("\n%scnet(%s:%s/#%u %s)>%s ", c_cyan(app), app->sel_peer_name,
                       app->abils[app->sel_abil_idx].name, (unsigned)ti->id, ti->name, c_rst(app));
            } else {
                printf("\n%scnet(%s:%s/#%u)>%s ", c_cyan(app), app->sel_peer_name,
                       app->abils[app->sel_abil_idx].name, (unsigned)ti->id, c_rst(app));
            }
        } else if (app->sel_abil_idx >= 0) {
            printf("\n%scnet(%s:%s)>%s ", c_cyan(app), app->sel_peer_name,
                   app->abils[app->sel_abil_idx].name, c_rst(app));
        } else if (app->sel_inst_idx >= 0) {
            const term_inst *ti = &app->insts[app->sel_inst_idx];
            if (ti->name[0] != '\0') {
                printf("\n%scnet(%s:#%u %s)>%s ", c_cyan(app), app->sel_peer_name,
                       (unsigned)ti->id, ti->name, c_rst(app));
            } else {
                printf("\n%scnet(%s:#%u)>%s ", c_cyan(app), app->sel_peer_name,
                       (unsigned)ti->id, c_rst(app));
            }
        } else {
            printf("\n%scnet(%s)>%s ", c_cyan(app), app->sel_peer_name, c_rst(app));
        }
        fflush(stdout);

        if (!fgets(line, (int)sizeof(line), stdin)) {
            printf("\n");
            break;
        }
        bool redraw = false;
        if (!handle_command(app, line, &redraw)) {
            break;
        }
        if (redraw) {
            render_current(app);
        }
    }

    if (app->cli) {
        cnet_client_close(app->cli);
    }
    free(app);
    return 0;
}
