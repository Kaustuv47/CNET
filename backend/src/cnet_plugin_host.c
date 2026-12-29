#include "cnet/cnet_core.h"
#include "cnet_internal.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    PLUG_FREE = 0,
    PLUG_LOADED = 1,
    PLUG_INIT = 2,
    PLUG_RUNNING = 3,
    PLUG_FAILED = 4,
    PLUG_STOPPED = 5,
    PLUG_PENDING = 6
};

static void slot_range_for_kind(uint8_t kind, size_t *start_out, size_t *end_out)
{
    if (kind == CNET_PLUGIN_KIND_COM) {
        *start_out = 0u;
        *end_out = CNET_MAX_COM_PLUGINS;
    } else {
        *start_out = CNET_MAX_COM_PLUGINS;
        *end_out = CNET_MAX_PLUGINS;
    }
}

static size_t find_free_slot_for_kind(const cnet_core *c, uint8_t kind)
{
    size_t start = 0u, end = 0u;
    slot_range_for_kind(kind, &start, &end);
    for (size_t i = start; i < end; i++) {
        if (c->plugins[i].lifecycle == PLUG_FREE) {
            return i;
        }
    }
    return CNET_MAX_PLUGINS;
}

static const cnet_host *host_for_kind(const cnet_core *c, uint8_t kind)
{
    return (kind == CNET_PLUGIN_KIND_COM) ? &c->host_com : &c->host_app;
}

static const char *kind_label(uint8_t kind)
{
    return (kind == CNET_PLUGIN_KIND_COM) ? "com" : "app";
}

static bool plugin_has_link(const cnet_core *c, uint8_t plugin_idx)
{
    for (size_t i = 0u; i < CNET_MAX_LINKS; i++) {
        const struct cnet_link *l = &c->links[i];
        if (l->ops && l->plugin_idx == plugin_idx) {
            return true;
        }
    }
    return false;
}

static void unregister_plugin_abilities(cnet_core *c, uint8_t plugin_idx)
{
    cnet_abil_unregister_plugin(&c->abil, plugin_idx);
}

static void close_plugin_links(cnet_core *c, uint8_t plugin_idx)
{
    for (size_t i = 0u; i < CNET_MAX_LINKS; i++) {
        struct cnet_link *l = &c->links[i];
        if (l->ops && l->plugin_idx == plugin_idx) {
            if (l->opened && l->ops->close) {
                l->ops->close(l, l->user);
            }
            l->opened = false;
            l->ops = NULL;
            l->user = NULL;
        }
    }
}

static bool has_blocking_calls(const cnet_core *c)
{
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        const cnet_session *s = &c->sessions[i];
        if (s->state == CNET_SS_FREE) {
            continue;
        }
        for (size_t j = 0u; j < CNET_MAX_CALLS; j++) {
            if (s->in_calls[j].used && s->in_calls[j].blocking) {
                return true;
            }
        }
    }
    return false;
}

static void wait_for_blocking_calls(cnet_core *c)
{
    uint32_t start = cnet_pal_now_ms();
    while (has_blocking_calls(c) && (uint32_t)(cnet_pal_now_ms() - start) < 2000u) {
        cnet_core_drain_one_event(c, 10u);
    }
}

#ifdef CNET_PROFILE_FULL
static void unload_slot(cnet_core *c, size_t slot_idx)
{
    cnet_plugin_slot *slot = &c->plugins[slot_idx];
    unregister_plugin_abilities(c, (uint8_t)slot_idx);
    if (slot->lifecycle == PLUG_RUNNING || slot->lifecycle == PLUG_INIT) {
        wait_for_blocking_calls(c);
        close_plugin_links(c, (uint8_t)slot_idx);
        if (slot->def && slot->def->stop) {
            slot->def->stop(slot->state);
        }
    } else {
        close_plugin_links(c, (uint8_t)slot_idx);
    }
    if (slot->dl_handle) {
        cnet_pal_dl_close(slot->dl_handle);
    }
    free(slot->ctx);
    memset(slot, 0, sizeof(*slot));
}
#endif

static bool plugin_name_exists(const cnet_core *c, const char *name)
{
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        const cnet_plugin_slot *s = &c->plugins[i];
        if ((s->lifecycle == PLUG_LOADED || s->lifecycle == PLUG_INIT || s->lifecycle == PLUG_RUNNING) &&
            s->def && s->def->name && strcmp(s->def->name, name) == 0) {
            return true;
        }
    }
    return false;
}

static bool validate_plugin_desc(const cnet_plugin *p, uint8_t expected_kind)
{
    if (!p) {
        return false;
    }
    if (p->abi != CNET_ABI_VERSION) {
        return false;
    }
    if (p->struct_size < offsetof(cnet_plugin, on_peer_lost)) {
        return false;
    }
    if (p->kind != expected_kind) {
        return false;
    }
    if (!p->name || p->name[0] == '\0' || !p->init) {
        return false;
    }
    return true;
}

static void load_static_group(cnet_core *c, const cnet_plugin *const *table, uint8_t expected_kind)
{
    if (!table) {
        return;
    }

    uint8_t new_slots[CNET_MAX_PLUGINS];
    size_t n_new = 0u;
    const cnet_host *host = host_for_kind(c, expected_kind);

    for (size_t k = 0u; table[k] != NULL; k++) {
        const cnet_plugin *p = table[k];
        if (!validate_plugin_desc(p, expected_kind)) {
            CNET_LOGE("plug", "static %s plugin #%zu rejected: invalid ABI/kind/descriptor",
                      kind_label(expected_kind), k);
            continue;
        }
        if (plugin_name_exists(c, p->name)) {
            CNET_LOGW("plug", "static %s plugin %s rejected: duplicate name",
                      kind_label(expected_kind), p->name);
            continue;
        }

        size_t slot_idx = find_free_slot_for_kind(c, expected_kind);
        if (slot_idx == CNET_MAX_PLUGINS) {
            CNET_LOGE("plug", "static %s plugin %s skipped: %s plugin slots full",
                      kind_label(expected_kind), p->name, kind_label(expected_kind));
            break;
        }

        cnet_plugin_slot *slot = &c->plugins[slot_idx];
        memset(slot, 0, sizeof(*slot));
        slot->def = p;
        slot->kind = expected_kind;
        slot->lifecycle = PLUG_LOADED;

        cnet_ctx *ctx = (cnet_ctx *)calloc(1u, sizeof(*ctx));
        if (!ctx) {
            slot->lifecycle = PLUG_FAILED;
            CNET_LOGE("plug", "plugin %s init failed: out of memory", p->name);
            continue;
        }
        ctx->core = c;
        ctx->plugin_idx = (uint8_t)slot_idx;
        slot->ctx = ctx;
        if (slot_idx >= c->n_plugins) {
            c->n_plugins = (uint8_t)(slot_idx + 1u);
        }

        cnet_status st = p->init(ctx, host, &slot->state);
        if (st != CNET_OK) {
            CNET_LOGE("plug", "%s plugin %s init failed: %s",
                      kind_label(expected_kind), p->name, cnet_status_str(st));
            unregister_plugin_abilities(c, (uint8_t)slot_idx);
            close_plugin_links(c, (uint8_t)slot_idx);
            slot->lifecycle = PLUG_FAILED;
            free(slot->ctx);
            slot->ctx = NULL;
            continue;
        }
        if (expected_kind == CNET_PLUGIN_KIND_COM && !plugin_has_link(c, (uint8_t)slot_idx)) {
            CNET_LOGE("plug", "com plugin %s rejected: did not register any link", p->name);
            unregister_plugin_abilities(c, (uint8_t)slot_idx);
            close_plugin_links(c, (uint8_t)slot_idx);
            if (p->stop) {
                p->stop(slot->state);
            }
            slot->state = NULL;
            slot->lifecycle = PLUG_FAILED;
            free(slot->ctx);
            slot->ctx = NULL;
            continue;
        }

        slot->lifecycle = PLUG_INIT;
        new_slots[n_new++] = (uint8_t)slot_idx;
    }

    for (size_t i = 0u; i < n_new; i++) {
        uint8_t idx = new_slots[i];
        cnet_plugin_slot *slot = &c->plugins[idx];
        if (slot->lifecycle != PLUG_INIT) {
            continue;
        }
        if (slot->def->start) {
            cnet_status st = slot->def->start(slot->state);
            if (st != CNET_OK) {
                CNET_LOGE("plug", "%s plugin %s start failed: %s",
                          kind_label(expected_kind), slot->def->name, cnet_status_str(st));
                unregister_plugin_abilities(c, idx);
                close_plugin_links(c, idx);
                if (slot->def->stop) {
                    slot->def->stop(slot->state);
                }
                slot->state = NULL;
                slot->lifecycle = PLUG_FAILED;
                free(slot->ctx);
                slot->ctx = NULL;
                continue;
            }
        }
        slot->lifecycle = PLUG_RUNNING;
    }
}

cnet_status cnet_plugins_load_static(cnet_core *c)
{
    if (!c) {
        return CNET_OK;
    }
    /* Always load com plugins before app plugins into reserved slots. */
    load_static_group(c, c->cfg.static_com_plugins, CNET_PLUGIN_KIND_COM);
    load_static_group(c, c->cfg.static_app_plugins, CNET_PLUGIN_KIND_APP);
    return CNET_OK;
}

#ifdef CNET_PROFILE_FULL
typedef struct scanned_file {
    char     path[160];
    uint64_t mtime_s;
    bool     handled;
    bool     load_now;
} scanned_file;

typedef struct scan_list {
    scanned_file items[CNET_MAX_PLUGINS * 2u];
    size_t       count;
} scan_list;

static bool ends_with(const char *s, size_t len, const char *suf)
{
    size_t sl = strlen(suf);
    return len >= sl && strcmp(s + len - sl, suf) == 0;
}

static bool is_plugin_filename(const char *path)
{
    if (!path) {
        return false;
    }
    const char *slash = strrchr(path, '/');
    const char *base = slash ? (slash + 1) : path;
    if (strncmp(base, "cnet_", 5u) != 0) {
        return false;
    }
    size_t len = strlen(base);
    return ends_with(base, len, ".dylib") || ends_with(base, len, ".so") || ends_with(base, len, ".dll");
}

static void scan_dir_cb(const char *path, uint64_t mtime_s, void *user)
{
    scan_list *list = (scan_list *)user;
    if (!list || !is_plugin_filename(path)) {
        return;
    }
    if (strlen(path) >= sizeof(list->items[0].path)) {
        CNET_LOGW("plug", "plugin path too long: %s", path);
        return;
    }
    if (list->count >= sizeof(list->items) / sizeof(list->items[0])) {
        return;
    }
    scanned_file *f = &list->items[list->count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->path, sizeof(f->path), "%s", path);
    f->mtime_s = mtime_s;
}

static void mark_failed_dynamic(cnet_core *c, uint8_t kind, const char *path, uint64_t mtime_s)
{
    size_t idx = find_free_slot_for_kind(c, kind);
    if (idx < CNET_MAX_PLUGINS) {
        cnet_plugin_slot *slot = &c->plugins[idx];
        memset(slot, 0, sizeof(*slot));
        slot->lifecycle = PLUG_FAILED;
        slot->kind = kind;
        slot->mtime_s = mtime_s;
        snprintf(slot->path, sizeof(slot->path), "%s", path);
    }
}

static void load_dynamic_plugin(cnet_core *c, uint8_t expected_kind, const char *path, uint64_t mtime_s)
{
    size_t slot_idx = find_free_slot_for_kind(c, expected_kind);
    if (slot_idx == CNET_MAX_PLUGINS) {
        CNET_LOGE("plug", "dynamic %s plugin %s skipped: %s plugin slots full",
                  kind_label(expected_kind), path, kind_label(expected_kind));
        return;
    }

    void *dl = cnet_pal_dl_open(path);
    if (!dl) {
        CNET_LOGE("plug", "dlopen failed for %s", path);
        mark_failed_dynamic(c, expected_kind, path, mtime_s);
        return;
    }

    /* Layer 1: resolve ONLY the directory-specific entry symbol before init() runs. */
    const char *entry_sym = (expected_kind == CNET_PLUGIN_KIND_COM)
        ? CNET_COM_PLUGIN_ENTRY_SYMBOL
        : CNET_APP_PLUGIN_ENTRY_SYMBOL;
    typedef const cnet_plugin *(*entry_fn_t)(void);
    entry_fn_t entry = NULL;
    void *sym = cnet_pal_dl_sym(dl, entry_sym);
    if (sym) {
        memcpy(&entry, &sym, sizeof(entry));
    }
    const cnet_plugin *p = entry ? entry() : NULL;
    if (!validate_plugin_desc(p, expected_kind)) {
        CNET_LOGE("plug", "dynamic %s plugin %s rejected: missing '%s' or invalid ABI/kind",
                  kind_label(expected_kind), path, entry_sym);
        cnet_pal_dl_close(dl);
        mark_failed_dynamic(c, expected_kind, path, mtime_s);
        return;
    }
    if (plugin_name_exists(c, p->name)) {
        CNET_LOGW("plug", "dynamic %s plugin %s (%s) rejected: duplicate name",
                  kind_label(expected_kind), path, p->name);
        cnet_pal_dl_close(dl);
        mark_failed_dynamic(c, expected_kind, path, mtime_s);
        return;
    }

    cnet_ctx *ctx = (cnet_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        cnet_pal_dl_close(dl);
        mark_failed_dynamic(c, expected_kind, path, mtime_s);
        return;
    }

    cnet_plugin_slot *slot = &c->plugins[slot_idx];
    memset(slot, 0, sizeof(*slot));
    slot->def = p;
    slot->dl_handle = dl;
    slot->ctx = ctx;
    slot->kind = expected_kind;
    slot->mtime_s = mtime_s;
    slot->lifecycle = PLUG_LOADED;
    snprintf(slot->path, sizeof(slot->path), "%s", path);

    ctx->core = c;
    ctx->plugin_idx = (uint8_t)slot_idx;
    if (slot_idx >= c->n_plugins) {
        c->n_plugins = (uint8_t)(slot_idx + 1u);
    }

    const cnet_host *host = host_for_kind(c, expected_kind);
    cnet_status st = p->init(ctx, host, &slot->state);
    if (st != CNET_OK) {
        CNET_LOGE("plug", "dynamic %s plugin %s init failed: %s",
                  kind_label(expected_kind), p->name, cnet_status_str(st));
        unregister_plugin_abilities(c, (uint8_t)slot_idx);
        close_plugin_links(c, (uint8_t)slot_idx);
        cnet_pal_dl_close(dl);
        free(ctx);
        memset(slot, 0, sizeof(*slot));
        mark_failed_dynamic(c, expected_kind, path, mtime_s);
        return;
    }
    /* Layer 3: every com plugin must register at least one transport link. */
    if (expected_kind == CNET_PLUGIN_KIND_COM && !plugin_has_link(c, (uint8_t)slot_idx)) {
        CNET_LOGE("plug", "dynamic com plugin %s rejected: did not register any link", p->name);
        unregister_plugin_abilities(c, (uint8_t)slot_idx);
        close_plugin_links(c, (uint8_t)slot_idx);
        if (p->stop) {
            p->stop(slot->state);
        }
        cnet_pal_dl_close(dl);
        free(ctx);
        memset(slot, 0, sizeof(*slot));
        mark_failed_dynamic(c, expected_kind, path, mtime_s);
        return;
    }

    slot->lifecycle = PLUG_INIT;
    if (p->start) {
        st = p->start(slot->state);
        if (st != CNET_OK) {
            CNET_LOGE("plug", "dynamic %s plugin %s start failed: %s",
                      kind_label(expected_kind), p->name, cnet_status_str(st));
            unregister_plugin_abilities(c, (uint8_t)slot_idx);
            close_plugin_links(c, (uint8_t)slot_idx);
            if (p->stop) {
                p->stop(slot->state);
            }
            cnet_pal_dl_close(dl);
            free(ctx);
            memset(slot, 0, sizeof(*slot));
            mark_failed_dynamic(c, expected_kind, path, mtime_s);
            return;
        }
    }

    slot->lifecycle = PLUG_RUNNING;
    /* Open any links registered dynamically after boot */
    for (size_t li = 0u; li < CNET_MAX_LINKS; li++) {
        struct cnet_link *l = &c->links[li];
        if (l->ops && l->plugin_idx == (uint8_t)slot_idx && !l->opened && l->ops->open) {
            if (l->ops->open(l, l->user) == CNET_OK) {
                l->opened = true;
            }
        }
    }
    CNET_LOGI("plug", "loaded dynamic %s plugin %s v%s from %s",
              kind_label(expected_kind), p->name, p->version ? p->version : "?", path);
}

static cnet_status scan_subdir(cnet_core *c, const char *dir_path, uint8_t kind)
{
    scan_list list;
    memset(&list, 0, sizeof(list));
    cnet_status sst = cnet_pal_dir_scan(dir_path, scan_dir_cb, &list);
    if (sst != CNET_OK && sst != CNET_E_NOENT) {
        return sst;
    }

    size_t start = 0u, end = 0u;
    slot_range_for_kind(kind, &start, &end);

    for (size_t i = start; i < end; i++) {
        cnet_plugin_slot *slot = &c->plugins[i];
        if (slot->path[0] == '\0' || slot->lifecycle == PLUG_FREE || slot->kind != kind) {
            continue;
        }
        size_t match = list.count;
        for (size_t j = 0u; j < list.count; j++) {
            if (strcmp(slot->path, list.items[j].path) == 0) {
                match = j;
                break;
            }
        }

        if (slot->lifecycle == PLUG_PENDING) {
            if (match == list.count) {
                memset(slot, 0, sizeof(*slot));
            } else if (list.items[match].mtime_s == slot->mtime_s) {
                list.items[match].load_now = true;
                memset(slot, 0, sizeof(*slot));
            } else {
                slot->mtime_s = list.items[match].mtime_s;
                list.items[match].handled = true;
            }
            continue;
        }

        if (slot->lifecycle == PLUG_RUNNING || slot->lifecycle == PLUG_INIT || slot->lifecycle == PLUG_FAILED) {
            if (match == list.count) {
                unload_slot(c, i);
            } else if (list.items[match].mtime_s != slot->mtime_s) {
                unload_slot(c, i);
                list.items[match].load_now = true;
            } else {
                list.items[match].handled = true;
            }
        }
    }

    bool boot_scan = !c->abil.frozen;
    for (size_t j = 0u; j < list.count; j++) {
        scanned_file *f = &list.items[j];
        if (f->handled) {
            continue;
        }
        if (boot_scan || f->load_now) {
            load_dynamic_plugin(c, kind, f->path, f->mtime_s);
        } else {
            size_t slot_idx = find_free_slot_for_kind(c, kind);
            if (slot_idx < CNET_MAX_PLUGINS) {
                cnet_plugin_slot *slot = &c->plugins[slot_idx];
                memset(slot, 0, sizeof(*slot));
                slot->lifecycle = PLUG_PENDING;
                slot->kind = kind;
                slot->mtime_s = f->mtime_s;
                snprintf(slot->path, sizeof(slot->path), "%s", f->path);
            }
        }
    }

    return CNET_OK;
}
#endif

cnet_status cnet_plugins_scan_dir(cnet_core *c)
{
#ifndef CNET_PROFILE_FULL
    (void)c;
    return CNET_OK;
#else
    if (!c || !c->cfg.plugin_dir || c->cfg.plugin_dir[0] == '\0') {
        return CNET_OK;
    }

    char sub[192];
    int n = snprintf(sub, sizeof(sub), "%s/com", c->cfg.plugin_dir);
    if (n <= 0 || (size_t)n >= sizeof(sub)) {
        return CNET_E_INVAL;
    }
    /* Scan com/ strictly before app/; never scan the root plugin_dir. */
    cnet_status st_com = scan_subdir(c, sub, CNET_PLUGIN_KIND_COM);

    n = snprintf(sub, sizeof(sub), "%s/app", c->cfg.plugin_dir);
    if (n <= 0 || (size_t)n >= sizeof(sub)) {
        return CNET_E_INVAL;
    }
    cnet_status st_app = scan_subdir(c, sub, CNET_PLUGIN_KIND_APP);

    return (st_com != CNET_OK) ? st_com : st_app;
#endif
}

void cnet_plugins_stop_all(cnet_core *c)
{
    if (!c) {
        return;
    }
    /* Reverse order stops app plugins [CNET_MAX_COM_PLUGINS..end) before com plugins [0..CNET_MAX_COM_PLUGINS). */
    for (int i = (int)CNET_MAX_PLUGINS - 1; i >= 0; i--) {
        cnet_plugin_slot *slot = &c->plugins[i];
        if (slot->lifecycle == PLUG_RUNNING || slot->lifecycle == PLUG_INIT) {
            unregister_plugin_abilities(c, (uint8_t)i);
            wait_for_blocking_calls(c);
            close_plugin_links(c, (uint8_t)i);
            if (slot->def && slot->def->stop) {
                slot->def->stop(slot->state);
            }
            slot->state = NULL;
            slot->lifecycle = PLUG_STOPPED;
        } else {
            close_plugin_links(c, (uint8_t)i);
        }
#ifdef CNET_PROFILE_FULL
        if (slot->dl_handle) {
            cnet_pal_dl_close(slot->dl_handle);
            slot->dl_handle = NULL;
        }
#endif
        free(slot->ctx);
        slot->ctx = NULL;
        if (slot->lifecycle == PLUG_PENDING || slot->lifecycle == PLUG_FAILED) {
            memset(slot, 0, sizeof(*slot));
        }
    }
}

void cnet_plugins_notify_peer_lost(cnet_core *c, uint16_t session, const char *peer_name)
{
    if (!c) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_PLUGINS; i++) {
        cnet_plugin_slot *slot = &c->plugins[i];
        if (slot->lifecycle == PLUG_RUNNING && slot->def &&
            slot->def->struct_size >= offsetof(cnet_plugin, on_peer_lost) + sizeof(slot->def->on_peer_lost) &&
            slot->def->on_peer_lost) {
            slot->def->on_peer_lost(slot->state, session, peer_name ? peer_name : "");
        }
    }
}
