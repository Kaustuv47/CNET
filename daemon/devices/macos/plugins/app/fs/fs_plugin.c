#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnet/cnet_plugin.h"

#ifdef CNET_PROFILE_FULL

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#  define PATH_MAX 4096
#endif

#define FS_MAX_ROOTS 32u

typedef struct fs_root {
    char name[64];
    char real_path[PATH_MAX];
} fs_root;

typedef struct fs_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    fs_root          roots[FS_MAX_ROOTS];
    size_t           n_roots;
    cnet_ability     abil_def;
    cnet_abil_h     *abil_h;
} fs_state;

static cnet_status errno_to_cnet(int err)
{
    switch (err) {
    case ENOENT:
    case ENOTDIR:
        return CNET_E_NOENT;
    case EACCES:
    case EPERM:
    case EROFS:
        return CNET_E_PERM;
    case EEXIST:
    case ENOTEMPTY:
    case EBUSY:
        return CNET_E_BUSY;
    default:
        return CNET_E_IO;
    }
}

static bool path_within_root(const char *root_real, const char *cand_real)
{
    size_t rlen = strlen(root_real);
    if (rlen == 0u) {
        return false;
    }
    if (strcmp(root_real, "/") == 0) {
        return cand_real[0] == '/';
    }
    if (strcmp(cand_real, root_real) == 0) {
        return true;
    }
    return strncmp(cand_real, root_real, rlen) == 0 && cand_real[rlen] == '/';
}

static cnet_status fs_resolve(const char *root_real, const char *rel, size_t rel_len,
                              bool must_exist, char *out, size_t out_cap)
{
    if (!root_real || !rel || rel_len == 0u || rel_len >= PATH_MAX || out_cap < PATH_MAX) {
        return CNET_E_PERM;
    }
    if (rel[0] == '/') {
        return CNET_E_PERM;
    }
    for (size_t i = 0u; i < rel_len; i++) {
        if (rel[i] == '\0' || rel[i] == '\\') {
            return CNET_E_PERM;
        }
    }

    /* Check every path component for ".." */
    size_t pos = 0u;
    while (pos < rel_len) {
        size_t comp_start = pos;
        while (pos < rel_len && rel[pos] != '/') {
            pos++;
        }
        size_t clen = pos - comp_start;
        if (clen == 2u && rel[comp_start] == '.' && rel[comp_start + 1u] == '.') {
            return CNET_E_PERM;
        }
        if (pos < rel_len && rel[pos] == '/') {
            pos++;
        }
    }

    char joined[PATH_MAX];
    int jn = snprintf(joined, sizeof(joined), "%s/%.*s", root_real, (int)rel_len, rel);
    if (jn <= 0 || (size_t)jn >= sizeof(joined)) {
        return CNET_E_PERM;
    }

    /* Trim trailing slashes on joined (except leading '/') before parent extraction */
    while (jn > 1 && joined[jn - 1] == '/') {
        joined[--jn] = '\0';
    }

    char resolved[PATH_MAX];
    if (must_exist) {
        if (realpath(joined, resolved) == NULL) {
            return errno_to_cnet(errno);
        }
        if (!path_within_root(root_real, resolved)) {
            return CNET_E_PERM;
        }
        snprintf(out, out_cap, "%s", resolved);
        return CNET_OK;
    }

    /* Target need not exist: check if it exists (including dangling symlink!), else validate parent */
    struct stat lst;
    if (lstat(joined, &lst) == 0) {
        if (realpath(joined, resolved) == NULL) {
            /* Dangling symlink or unreadable link target */
            return CNET_E_PERM;
        }
        if (!path_within_root(root_real, resolved)) {
            return CNET_E_PERM;
        }
        snprintf(out, out_cap, "%s", resolved);
        return CNET_OK;
    }
    if (errno != ENOENT) {
        return errno_to_cnet(errno);
    }

    const char *slash = strrchr(joined, '/');
    if (!slash) {
        return CNET_E_PERM;
    }
    size_t parent_len = (size_t)(slash - joined);
    const char *leaf = slash + 1;
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        return CNET_E_PERM;
    }

    char parent[PATH_MAX];
    if (parent_len == 0u) {
        strcpy(parent, "/");
    } else if (parent_len >= sizeof(parent)) {
        return CNET_E_PERM;
    } else {
        memcpy(parent, joined, parent_len);
        parent[parent_len] = '\0';
    }

    char parent_real[PATH_MAX];
    if (realpath(parent, parent_real) == NULL) {
        return errno_to_cnet(errno);
    }
    if (!path_within_root(root_real, parent_real)) {
        return CNET_E_PERM;
    }

    int fn = snprintf(out, out_cap, "%s/%s",
                      (strcmp(parent_real, "/") == 0) ? "" : parent_real, leaf);
    if (fn <= 0 || (size_t)fn >= out_cap) {
        return CNET_E_PERM;
    }
    return CNET_OK;
}

static const fs_root *get_root_for_call(const fs_state *st, const cnet_call *call)
{
    if (!st || !call || call->instance >= st->n_roots) {
        return NULL;
    }
    return &st->roots[call->instance];
}

/* ---------------- operations ---------------- */

typedef struct fs_dirent_info {
    char     name[256];
    uint64_t size;
    bool     is_dir;
} fs_dirent_info;

static int cmp_dirent_name(const void *a, const void *b)
{
    const fs_dirent_info *da = (const fs_dirent_info *)a;
    const fs_dirent_info *db = (const fs_dirent_info *)b;
    return strcmp(da->name, db->name);
}

static size_t cbor_uint_len(uint64_t v)
{
    if (v <= 23u) {
        return 1u;
    }
    if (v <= 0xFFu) {
        return 2u;
    }
    if (v <= 0xFFFFu) {
        return 3u;
    }
    if (v <= 0xFFFFFFFFull) {
        return 5u;
    }
    return 9u;
}

static size_t cbor_tstr_len(size_t slen)
{
    return cbor_uint_len(slen) + slen;
}

static cnet_status fs_op_list(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    uint32_t start = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_u32(args, &start) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, true, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }

    DIR *d = opendir(resolved);
    if (!d) {
        return errno_to_cnet(errno);
    }

    size_t cap = 64u, n_ents = 0u;
    fs_dirent_info *ents = (fs_dirent_info *)malloc(cap * sizeof(*ents));
    if (!ents) {
        closedir(d);
        return CNET_E_NOMEM;
    }

    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (n_ents == cap) {
            size_t ncap = cap * 2u;
            fs_dirent_info *nb = (fs_dirent_info *)realloc(ents, ncap * sizeof(*nb));
            if (!nb) {
                free(ents);
                closedir(d);
                return CNET_E_NOMEM;
            }
            ents = nb;
            cap = ncap;
        }
        fs_dirent_info *e = &ents[n_ents];
        memset(e, 0, sizeof(*e));
        snprintf(e->name, sizeof(e->name), "%s", de->d_name);

        char full[PATH_MAX];
        int fn = snprintf(full, sizeof(full), "%s/%s", resolved, de->d_name);
        if (fn > 0 && (size_t)fn < sizeof(full)) {
            struct stat sb;
            if (lstat(full, &sb) == 0) {
                e->is_dir = S_ISDIR(sb.st_mode);
                e->size = e->is_dir ? 0u : (uint64_t)sb.st_size;
            }
        }
        n_ents++;
    }
    closedir(d);

    if (n_ents > 1u) {
        qsort(ents, n_ents, sizeof(*ents), cmp_dirent_name);
    }

    size_t space = cnet_reply_space(reply);
    size_t budget = (space > 6u) ? (space - 6u) : 0u; /* reserve count u32 */
    size_t used = 0u;
    uint32_t fit_cnt = 0u;

    if (start < n_ents) {
        for (size_t i = start; i < n_ents; i++) {
            size_t need = cbor_tstr_len(strlen(ents[i].name)) +
                          cbor_uint_len(ents[i].size) + 1u;
            if (used + need > budget) {
                break;
            }
            used += need;
            fit_cnt++;
        }
    }

    cnet_status rst = cnet_reply_u32(reply, fit_cnt);
    for (uint32_t k = 0u; k < fit_cnt && rst == CNET_OK; k++) {
        const fs_dirent_info *e = &ents[(size_t)start + k];
        rst = cnet_reply_str(reply, e->name, strlen(e->name));
        if (rst == CNET_OK) {
            rst = cnet_reply_u64(reply, e->size);
        }
        if (rst == CNET_OK) {
            rst = cnet_reply_bool(reply, e->is_dir);
        }
    }

    free(ents);
    return rst;
}

static cnet_status fs_op_stat(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, true, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }

    struct stat sb;
    if (stat(resolved, &sb) != 0) {
        return errno_to_cnet(errno);
    }

    cnet_status rst = cnet_reply_u64(reply, S_ISDIR(sb.st_mode) ? 0u : (uint64_t)sb.st_size);
    if (rst == CNET_OK) {
        rst = cnet_reply_bool(reply, S_ISDIR(sb.st_mode));
    }
    if (rst == CNET_OK) {
        rst = cnet_reply_u64(reply, (sb.st_mtime >= 0) ? (uint64_t)sb.st_mtime : 0u);
    }
    return rst;
}

static cnet_status fs_op_read(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    uint64_t offset = 0u;
    uint32_t len = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_u64(args, &offset) != CNET_OK ||
        cnet_arg_u32(args, &len) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, true, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }

    int fd = open(resolved, O_RDONLY);
    if (fd < 0) {
        return errno_to_cnet(errno);
    }
    struct stat sb;
    if (fstat(fd, &sb) == 0 && S_ISDIR(sb.st_mode)) {
        close(fd);
        return CNET_E_ARGS;
    }

    size_t space = cnet_reply_space(reply);
    size_t want = len;
    if (want > 4096u) {
        want = 4096u;
    }
    if (want > space) {
        want = space;
    }

    uint8_t buf[4096];
    size_t got = 0u;
    while (got < want) {
        ssize_t r = pread(fd, buf + got, want - got, (off_t)(offset + got));
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            break;
        } else if (errno != EINTR) {
            int e = errno;
            close(fd);
            return errno_to_cnet(e);
        }
    }
    close(fd);
    return cnet_reply_bytes(reply, buf, got);
}

static cnet_status fs_op_write(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    uint64_t offset = 0u;
    const uint8_t *data = NULL;
    size_t dlen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_u64(args, &offset) != CNET_OK ||
        cnet_arg_bytes(args, &data, &dlen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, false, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }

    int fd = open(resolved, O_WRONLY | O_CREAT, 0644);
    if (fd < 0) {
        return errno_to_cnet(errno);
    }

    size_t written = 0u;
    while (written < dlen) {
        ssize_t w = pwrite(fd, data + written, dlen - written, (off_t)(offset + written));
        if (w > 0) {
            written += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            int e = errno;
            close(fd);
            return errno_to_cnet(e);
        }
    }
    close(fd);
    return cnet_reply_u32(reply, (uint32_t)written);
}

static cnet_status fs_op_append(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    const uint8_t *data = NULL;
    size_t dlen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_bytes(args, &data, &dlen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, false, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }

    int fd = open(resolved, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        return errno_to_cnet(errno);
    }

    size_t written = 0u;
    while (written < dlen) {
        ssize_t w = write(fd, data + written, dlen - written);
        if (w > 0) {
            written += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            int e = errno;
            close(fd);
            return errno_to_cnet(e);
        }
    }
    close(fd);
    return cnet_reply_u32(reply, (uint32_t)written);
}

static cnet_status fs_op_remove(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, true, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }
    if (strcmp(resolved, root->real_path) == 0) {
        return CNET_E_PERM;
    }

    struct stat sb;
    if (lstat(resolved, &sb) != 0) {
        return errno_to_cnet(errno);
    }
    int rc = S_ISDIR(sb.st_mode) ? rmdir(resolved) : unlink(resolved);
    return (rc == 0) ? CNET_OK : errno_to_cnet(errno);
}

static cnet_status fs_op_mkdir(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    const fs_state *st = (const fs_state *)user;
    const fs_root *root = get_root_for_call(st, call);
    if (!root) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[PATH_MAX];
    cnet_status fst = fs_resolve(root->real_path, path, plen, false, resolved, sizeof(resolved));
    if (fst != CNET_OK) {
        return fst;
    }
    if (mkdir(resolved, 0755) != 0) {
        return errno_to_cnet(errno);
    }
    return CNET_OK;
}

static const cnet_op s_fs_ops[] = {
    {1u, "list",   "path:str,start:u32",                 "count:u32",                   CNET_OPF_BLOCKING, fs_op_list},
    {2u, "stat",   "path:str",                           "size:u64,is_dir:bool,mtime_s:u64", 0u,          fs_op_stat},
    {3u, "read",   "path:str,offset:u64,len:u32",        "data:bytes",                  CNET_OPF_BLOCKING, fs_op_read},
    {4u, "write",  "path:str,offset:u64,data:bytes",     "written:u32",                 CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_write},
    {5u, "append", "path:str,data:bytes",                "written:u32",                 CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_append},
    {6u, "remove", "path:str",                           "",                            CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_remove},
    {7u, "mkdir",  "path:str",                           "",                            CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_mkdir},
};

static cnet_status fs_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    const char *roots_cfg = host->cfg_get(ctx, "fs.roots");
    if (!roots_cfg || roots_cfg[0] == '\0') {
        *state = NULL;
        return CNET_OK;
    }

    fs_state *st = (fs_state *)calloc(1u, sizeof(*st));
    if (!st) {
        return CNET_E_NOMEM;
    }
    st->ctx = ctx;
    st->host = host;

    const char *p = roots_cfg;
    while (*p != '\0') {
        while (*p == ';' || *p == ' ') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *semi = strchr(p, ';');
        size_t tlen = semi ? (size_t)(semi - p) : strlen(p);
        while (tlen > 0u && p[tlen - 1u] == ' ') {
            tlen--;
        }
        if (tlen > 0u && tlen < PATH_MAX + 64u) {
            char tok[PATH_MAX + 64u];
            memcpy(tok, p, tlen);
            tok[tlen] = '\0';
            char *eq = strchr(tok, '=');
            if (!eq || eq == tok || eq[1] != '/') {
                free(st);
                return CNET_E_INVAL;
            }
            *eq = '\0';
            if (st->n_roots >= FS_MAX_ROOTS) {
                free(st);
                return CNET_E_FULL;
            }
            fs_root *r = &st->roots[st->n_roots];
            snprintf(r->name, sizeof(r->name), "%s", tok);
            if (realpath(eq + 1, r->real_path) == NULL) {
                free(st);
                return CNET_E_NOENT;
            }
            st->n_roots++;
        }
        if (!semi) {
            break;
        }
        p = semi + 1;
    }

    if (st->n_roots == 0u) {
        free(st);
        *state = NULL;
        return CNET_OK;
    }

    st->abil_def.name = "cnet.fs";
    st->abil_def.version[0] = 1u;
    st->abil_def.version[1] = 0u;
    st->abil_def.version[2] = 0u;
    st->abil_def.version[3] = 0u;
    st->abil_def.description = "Scoped local filesystem directory listing and file I/O";
    st->abil_def.ops = s_fs_ops;
    st->abil_def.n_ops = (uint8_t)(sizeof(s_fs_ops) / sizeof(s_fs_ops[0]));
    st->abil_def.events = NULL;
    st->abil_def.n_events = 0u;
    st->abil_def.attrs = NULL;
    st->abil_def.n_attrs = 0u;

    cnet_status rst = host->ability_register(ctx, &st->abil_def, st, &st->abil_h);
    for (size_t i = 0u; i < st->n_roots && rst == CNET_OK; i++) {
        char iname[CNET_INST_NAME_MAX + 1];
        snprintf(iname, sizeof(iname), "%s", st->roots[i].name);
        cnet_instance_def idef = {(uint16_t)i, iname, NULL, 0u};
        cnet_inst_h *ih = NULL;
        rst = host->instance_register(ctx, &idef, &ih);
        if (rst == CNET_OK) {
            rst = host->instance_bind(ctx, ih, st->abil_h);
        }
    }
    if (rst != CNET_OK) {
        free(st);
        return rst;
    }

    *state = st;
    return CNET_OK;
}

static void fs_stop(void *state)
{
    free(state);
}

static const cnet_plugin s_fs_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_APP,
    "fs",
    "1.0.0",
    fs_init,
    NULL,
    fs_stop,
    NULL
};

CNET_APP_PLUGIN(fs, s_fs_plugin)

#endif /* CNET_PROFILE_FULL */
