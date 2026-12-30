#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnet/cnet_pal.h"

#ifdef CNET_PROFILE_FULL

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

void *cnet_pal_dl_open(const char *path)
{
    if (!path || path[0] == '\0') {
        return NULL;
    }
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
}

void *cnet_pal_dl_sym(void *handle, const char *name)
{
    if (!handle || !name) {
        return NULL;
    }
    return dlsym(handle, name);
}

void cnet_pal_dl_close(void *handle)
{
    if (handle) {
        dlclose(handle);
    }
}

cnet_status cnet_pal_dir_scan(const char *dir, cnet_dir_cb cb, void *user)
{
    if (!dir || !cb) {
        return CNET_E_INVAL;
    }
    DIR *d = opendir(dir);
    if (!d) {
        return CNET_E_NOENT;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char full[512];
        int n = snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            continue;
        }
        struct stat st;
        if (stat(full, &st) != 0) {
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            cb(full, (uint64_t)st.st_mtime, user);
        }
    }
    closedir(d);
    return CNET_OK;
}

static void mkdir_p(const char *path)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0u || len >= sizeof(tmp)) {
        return;
    }
    memcpy(tmp, path, len + 1u);
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0700);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0700);
}

const char *cnet_pal_data_dir(void)
{
    static char dir[512];
    const char *env = getenv("CNET_DATA_DIR");
    if (env && env[0] != '\0') {
        snprintf(dir, sizeof(dir), "%s", env);
        mkdir_p(dir);
        return dir;
    }
    const char *home = getenv("HOME");
    if (home && home[0] != '\0') {
        snprintf(dir, sizeof(dir), "%s/.cnet/cache", home);
    } else {
        snprintf(dir, sizeof(dir), "/tmp/cnet_cache");
    }
    mkdir_p(dir);
    return dir;
}

#endif /* CNET_PROFILE_FULL */
