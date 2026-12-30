#include "cnet/cnet_plugin.h"
#include "cnet/cnet_cbor.h"

#include "esp_log.h"
#include "esp_spiffs.h"
#include "sdkconfig.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FS_TAG           "cnet_fs"
#define FS_NAME_MAX      31u
#define FS_PATH_CAP      96u
#define FS_LIST_MAX      32u
#define FS_IO_CHUNK_MAX  512u

typedef struct fs_dirent_rec {
    char     name[FS_NAME_MAX + 1u];
    uint32_t size;
} fs_dirent_rec;

typedef struct esp_fs_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_abil_h     *abil_h;
    cnet_ability     abil_def;
    char             mount_path[32];
    char             part_label[24];
    char             root_name[CNET_INST_NAME_MAX + 1];
    bool             mounted;
    fs_dirent_rec    list_buf[FS_LIST_MAX];
    uint8_t          io_buf[FS_IO_CHUNK_MAX];
} esp_fs_state;

static esp_fs_state s_esp_fs;
static bool         s_esp_fs_used = false;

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
    case ENOSPC:
        return CNET_E_FULL;
    case EINVAL:
    case ENAMETOOLONG:
        return CNET_E_ARGS;
    default:
        return CNET_E_IO;
    }
}

static bool is_root_spec(const char *rel, size_t rel_len)
{
    return (rel_len == 0u) || (rel_len == 1u && rel[0] == '.');
}

/* Rejects traversal, absolute paths, slashes (SPIFFS is flat), and names over SPIFFS limits. */
static cnet_status fs_resolve(const esp_fs_state *st, const char *rel, size_t rel_len,
                              bool allow_root, char out[FS_PATH_CAP])
{
    if (!st || !rel) {
        return CNET_E_ARGS;
    }
    if (is_root_spec(rel, rel_len)) {
        if (!allow_root) {
            return CNET_E_PERM;
        }
        int n = snprintf(out, FS_PATH_CAP, "%s", st->mount_path);
        return (n > 0 && (size_t)n < FS_PATH_CAP) ? CNET_OK : CNET_E_ARGS;
    }
    if (rel[0] == '/') {
        return CNET_E_PERM;
    }
    if (rel_len == 2u && rel[0] == '.' && rel[1] == '.') {
        return CNET_E_PERM;
    }
    for (size_t i = 0u; i < rel_len; i++) {
        if (rel[i] == '\0' || rel[i] == '\\') {
            return CNET_E_PERM;
        }
    }
    if (rel_len >= 2u && memcmp(rel, "./", 2u) == 0) {
        rel += 2;
        rel_len -= 2u;
        if (rel_len == 0u) {
            return allow_root ? fs_resolve(st, ".", 1u, true, out) : CNET_E_PERM;
        }
    }
    /* Reject any ".." segment anywhere in the path. */
    size_t pos = 0u;
    while (pos < rel_len) {
        size_t start = pos;
        while (pos < rel_len && rel[pos] != '/') {
            pos++;
        }
        size_t clen = pos - start;
        if (clen == 2u && rel[start] == '.' && rel[start + 1u] == '.') {
            return CNET_E_PERM;
        }
        if (pos < rel_len) {
            /* Flat SPIFFS: subdirectories do not exist. */
            return CNET_E_NOENT;
        }
    }
#ifdef CONFIG_SPIFFS_OBJ_NAME_LEN
    size_t max_name = (CONFIG_SPIFFS_OBJ_NAME_LEN > 2) ? (size_t)(CONFIG_SPIFFS_OBJ_NAME_LEN - 2) : 16u;
#else
    size_t max_name = 30u;
#endif
    if (rel_len > max_name || rel_len > FS_NAME_MAX) {
        return CNET_E_ARGS;
    }

    char name_nul[FS_NAME_MAX + 1u];
    memcpy(name_nul, rel, rel_len);
    name_nul[rel_len] = '\0';
    int n = snprintf(out, FS_PATH_CAP, "%s/%s", st->mount_path, name_nul);
    return (n > 0 && (size_t)n < FS_PATH_CAP) ? CNET_OK : CNET_E_ARGS;
}

static size_t fs_cbor_uint_len(uint64_t v)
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
    if (v <= 0xFFFFFFFFu) {
        return 5u;
    }
    return 9u;
}

static size_t fs_cbor_tstr_len(size_t slen)
{
    return fs_cbor_uint_len((uint64_t)slen) + slen;
}

static int cmp_dirent(const void *a, const void *b)
{
    const fs_dirent_rec *ea = (const fs_dirent_rec *)a;
    const fs_dirent_rec *eb = (const fs_dirent_rec *)b;
    return strcmp(ea->name, eb->name);
}

static cnet_status fs_op_list(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    esp_fs_state *st = (esp_fs_state *)user;
    if (!st || !st->mounted || !call || call->instance != 0u) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    uint32_t start = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_u32(args, &start) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[FS_PATH_CAP];
    cnet_status fst = fs_resolve(st, path, plen, true, resolved);
    if (fst != CNET_OK) {
        return fst;
    }
    if (!is_root_spec(path, plen)) {
        return CNET_E_NOENT;
    }

    DIR *d = opendir(st->mount_path);
    if (!d) {
        return errno_to_cnet(errno);
    }

    size_t n_ents = 0u;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL && n_ents < FS_LIST_MAX) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        fs_dirent_rec *rec = &st->list_buf[n_ents];
        size_t dlen = strnlen(de->d_name, FS_NAME_MAX);
        memcpy(rec->name, de->d_name, dlen);
        rec->name[dlen] = '\0';
        rec->size = 0u;

        char full[FS_PATH_CAP];
        int fn = snprintf(full, sizeof(full), "%s/%s", st->mount_path, rec->name);
        if (fn > 0 && (size_t)fn < sizeof(full)) {
            struct stat sb;
            if (stat(full, &sb) == 0 && sb.st_size > 0) {
                rec->size = (uint32_t)sb.st_size;
            }
        }
        n_ents++;
    }
    closedir(d);

    if (n_ents > 1u) {
        qsort(st->list_buf, n_ents, sizeof(st->list_buf[0]), cmp_dirent);
    }

    size_t space = cnet_reply_space(reply);
    size_t budget = (space > 6u) ? (space - 6u) : 0u;
    size_t used = 0u;
    uint32_t fit_cnt = 0u;

    if (start < n_ents) {
        for (size_t i = start; i < n_ents; i++) {
            size_t need = fs_cbor_tstr_len(strlen(st->list_buf[i].name)) +
                          fs_cbor_uint_len((uint64_t)st->list_buf[i].size) + 1u;
            if (used + need > budget) {
                break;
            }
            used += need;
            fit_cnt++;
        }
    }

    cnet_status rst = cnet_reply_u32(reply, fit_cnt);
    for (uint32_t k = 0u; k < fit_cnt && rst == CNET_OK; k++) {
        const fs_dirent_rec *rec = &st->list_buf[(size_t)start + k];
        rst = cnet_reply_str(reply, rec->name, strlen(rec->name));
        if (rst == CNET_OK) {
            rst = cnet_reply_u64(reply, (uint64_t)rec->size);
        }
        if (rst == CNET_OK) {
            rst = cnet_reply_bool(reply, false);
        }
    }
    return rst;
}

static cnet_status fs_op_stat(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    esp_fs_state *st = (esp_fs_state *)user;
    if (!st || !st->mounted || !call || call->instance != 0u) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[FS_PATH_CAP];
    cnet_status fst = fs_resolve(st, path, plen, true, resolved);
    if (fst != CNET_OK) {
        return fst;
    }
    if (is_root_spec(path, plen)) {
        cnet_status rst = cnet_reply_u64(reply, 0u);
        if (rst == CNET_OK) {
            rst = cnet_reply_bool(reply, true);
        }
        if (rst == CNET_OK) {
            rst = cnet_reply_u64(reply, 0u);
        }
        return rst;
    }

    struct stat sb;
    if (stat(resolved, &sb) != 0) {
        return errno_to_cnet(errno);
    }

    cnet_status rst = cnet_reply_u64(reply, (sb.st_size >= 0) ? (uint64_t)sb.st_size : 0u);
    if (rst == CNET_OK) {
        rst = cnet_reply_bool(reply, false);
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
    esp_fs_state *st = (esp_fs_state *)user;
    if (!st || !st->mounted || !call || call->instance != 0u) {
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

    char resolved[FS_PATH_CAP];
    cnet_status fst = fs_resolve(st, path, plen, false, resolved);
    if (fst != CNET_OK) {
        return fst;
    }

    int fd = open(resolved, O_RDONLY);
    if (fd < 0) {
        return errno_to_cnet(errno);
    }
    if (offset > 0u && lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno;
        close(fd);
        return errno_to_cnet(e);
    }

    size_t space = cnet_reply_space(reply);
    size_t cap = (space > 4u) ? (space - 4u) : 0u;
    size_t want = (size_t)len;
    if (want > FS_IO_CHUNK_MAX) {
        want = FS_IO_CHUNK_MAX;
    }
    if (want > cap) {
        want = cap;
    }

    size_t got = 0u;
    while (got < want) {
        ssize_t r = read(fd, st->io_buf + got, want - got);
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
    return cnet_reply_bytes(reply, st->io_buf, got);
}

static cnet_status fs_op_write(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    esp_fs_state *st = (esp_fs_state *)user;
    if (!st || !st->mounted || !call || call->instance != 0u) {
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

    char resolved[FS_PATH_CAP];
    cnet_status fst = fs_resolve(st, path, plen, false, resolved);
    if (fst != CNET_OK) {
        return fst;
    }

    /* ESP-IDF spiffs_mode_conv() ignores bare O_CREAT; try opening existing file first,
     * then fall back to O_CREAT | O_EXCL so offset-writes never truncate existing files. */
    int fd = open(resolved, O_WRONLY, 0644);
    if (fd < 0 && errno == ENOENT) {
        fd = open(resolved, O_WRONLY | O_CREAT | O_EXCL, 0644);
    }
    if (fd < 0) {
        return errno_to_cnet(errno);
    }
    if (offset > 0u && lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno;
        close(fd);
        return errno_to_cnet(e);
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

static cnet_status fs_op_append(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    esp_fs_state *st = (esp_fs_state *)user;
    if (!st || !st->mounted || !call || call->instance != 0u) {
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

    char resolved[FS_PATH_CAP];
    cnet_status fst = fs_resolve(st, path, plen, false, resolved);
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
    esp_fs_state *st = (esp_fs_state *)user;
    if (!st || !st->mounted || !call || call->instance != 0u) {
        return CNET_E_NOENT;
    }

    const char *path = NULL;
    size_t plen = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK) {
        return CNET_E_ARGS;
    }

    char resolved[FS_PATH_CAP];
    cnet_status fst = fs_resolve(st, path, plen, false, resolved);
    if (fst != CNET_OK) {
        return fst;
    }
    return (unlink(resolved) == 0) ? CNET_OK : errno_to_cnet(errno);
}

static cnet_status fs_op_mkdir(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    /* SPIFFS is a flat flash filesystem without directories. */
    return CNET_E_UNSUPPORTED;
}

static const cnet_op s_fs_ops[] = {
    {1u, "list",   "path:str,start:u32",             "count:u32",                       CNET_OPF_BLOCKING,                     fs_op_list},
    {2u, "stat",   "path:str",                       "size:u64,is_dir:bool,mtime_s:u64", 0u,                                   fs_op_stat},
    {3u, "read",   "path:str,offset:u64,len:u32",    "data:bytes",                      CNET_OPF_BLOCKING,                     fs_op_read},
    {4u, "write",  "path:str,offset:u64,data:bytes", "written:u32",                     CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_write},
    {5u, "append", "path:str,data:bytes",            "written:u32",                     CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_append},
    {6u, "remove", "path:str",                       "",                                CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_remove},
    {7u, "mkdir",  "path:str",                       "",                                CNET_OPF_MUTATING | CNET_OPF_BLOCKING, fs_op_mkdir},
};

static cnet_status fs_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    if (s_esp_fs_used) {
        return CNET_E_BUSY;
    }
    esp_fs_state *st = &s_esp_fs;
    memset(st, 0, sizeof(*st));
    st->ctx = ctx;
    st->host = host;

    const char *mp = host->cfg_get(ctx, "fs.mount_path");
    const char *lbl = host->cfg_get(ctx, "fs.partition");
    const char *rname = host->cfg_get(ctx, "fs.root_name");
    snprintf(st->mount_path, sizeof(st->mount_path), "%s", (mp && mp[0]) ? mp : "/spiffs");
    snprintf(st->part_label, sizeof(st->part_label), "%s", (lbl && lbl[0]) ? lbl : "storage");
    snprintf(st->root_name, sizeof(st->root_name), "%s", (rname && rname[0]) ? rname : "flash");

    st->abil_def.name = "cnet.fs";
    st->abil_def.version[0] = 1u;
    st->abil_def.version[1] = 0u;
    st->abil_def.version[2] = 0u;
    st->abil_def.version[3] = 0u;
    st->abil_def.description = "ESP32 SPIFFS flash filesystem listing and file I/O";
    st->abil_def.ops = s_fs_ops;
    st->abil_def.n_ops = (uint8_t)(sizeof(s_fs_ops) / sizeof(s_fs_ops[0]));
    st->abil_def.events = NULL;
    st->abil_def.n_events = 0u;
    st->abil_def.attrs = NULL;
    st->abil_def.n_attrs = 0u;

    cnet_status rc = host->ability_register(ctx, &st->abil_def, st, &st->abil_h);
    if (rc == CNET_OK) {
        cnet_instance_def idef = {0u, st->root_name, NULL, 0u};
        cnet_inst_h *ih = NULL;
        rc = host->instance_register(ctx, &idef, &ih);
        if (rc == CNET_OK) {
            rc = host->instance_bind(ctx, ih, st->abil_h);
        }
    }
    if (rc != CNET_OK) {
        return rc;
    }

    s_esp_fs_used = true;
    *state = st;
    return CNET_OK;
}

static cnet_status fs_start(void *state)
{
    esp_fs_state *st = (esp_fs_state *)state;
    if (!st || st->mounted) {
        return CNET_OK;
    }

#ifdef CONFIG_CNET_FS_MAX_FILES
    size_t max_files = (size_t)CONFIG_CNET_FS_MAX_FILES;
#else
    size_t max_files = 3u;
#endif
    esp_vfs_spiffs_conf_t conf = {
        .base_path = st->mount_path,
        .partition_label = st->part_label,
        .max_files = max_files,
        .format_if_mount_failed = true,
    };
    esp_err_t err = esp_vfs_spiffs_register(&conf);
    if (err != ESP_OK) {
        ESP_LOGW(FS_TAG, "SPIFFS mount '%s' at %s failed: %s",
                 st->part_label, st->mount_path, esp_err_to_name(err));
        return CNET_OK;
    }
    st->mounted = true;

    size_t total = 0u, used = 0u;
    if (esp_spiffs_info(st->part_label, &total, &used) == ESP_OK) {
        ESP_LOGI(FS_TAG, "mounted '%s' at %s (used=%u total=%u)",
                 st->part_label, st->mount_path, (unsigned)used, (unsigned)total);
    }
    return CNET_OK;
}

static void fs_stop(void *state)
{
    esp_fs_state *st = (esp_fs_state *)state;
    if (!st) {
        return;
    }
    if (st->mounted) {
        (void)esp_vfs_spiffs_unregister(st->part_label);
        st->mounted = false;
    }
    s_esp_fs_used = false;
}

static const cnet_plugin s_esp_fs_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_APP,
    "fs",
    "1.0.0",
    fs_init,
    fs_start,
    fs_stop,
    NULL
};

CNET_APP_PLUGIN(fs, s_esp_fs_plugin)
