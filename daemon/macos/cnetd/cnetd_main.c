#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnetd_internal.h"
#include "cnet/cnet_core.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern const cnet_plugin *cnet_com_plugin_entry_wifi(void);
extern const cnet_plugin *cnet_com_plugin_entry_serial(void);

static int g_sig_pipe[2] = {-1, -1};

static void on_sig(int sig)
{
    (void)sig;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t r = write(g_sig_pipe[1], &b, 1u);
        (void)r;
    }
}

static void *sig_waiter_fn(void *arg)
{
    cnet_core *c = (cnet_core *)arg;
    uint8_t b = 0u;
    if (read(g_sig_pipe[0], &b, 1u) > 0 && b == 1u) {
        cnet_core_stop(c);
    }
    return NULL;
}

static void print_usage(void)
{
    fprintf(stderr, "Usage: cnetd [--config <file>] [--plugin-dir <dir>] [--foreground]\n");
}

int main(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *plug_dir_override = NULL;
    bool foreground = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--plugin-dir") == 0 && i + 1 < argc) {
            plug_dir_override = argv[++i];
        } else if (strcmp(argv[i], "--foreground") == 0) {
            foreground = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            print_usage();
            return 1;
        }
    }
    (void)foreground;

    cnetd_parsed_cfg pcfg;
    char err[256] = "";
    cnet_status st = cnetd_cfg_load(&pcfg, cfg_path, err, sizeof(err));
    if (st != CNET_OK) {
        fprintf(stderr, "cnetd config error: %s\n", err[0] ? err : cnet_status_str(st));
        return 1;
    }

    if (plug_dir_override && plug_dir_override[0] != '\0') {
        pcfg.core_cfg.plugin_dir = plug_dir_override;
    } else if (!pcfg.core_cfg.plugin_dir || pcfg.core_cfg.plugin_dir[0] == '\0') {
        const char *home = getenv("HOME");
        if (home && home[0] != '\0') {
            char def_pd[256];
            snprintf(def_pd, sizeof(def_pd), "%s/.cnet/plugins", home);
            free(pcfg.plugin_dir);
            pcfg.plugin_dir = (char *)malloc(strlen(def_pd) + 1u);
            if (pcfg.plugin_dir) {
                memcpy(pcfg.plugin_dir, def_pd, strlen(def_pd) + 1u);
                pcfg.core_cfg.plugin_dir = pcfg.plugin_dir;
            }
        }
    }
    if (pcfg.data_dir && pcfg.data_dir[0] != '\0') {
        setenv("CNET_DATA_DIR", pcfg.data_dir, 1);
    }

    static const cnet_plugin *static_com_tbl[3];
    static_com_tbl[0] = cnet_com_plugin_entry_wifi();
    static_com_tbl[1] = cnet_com_plugin_entry_serial();
    static_com_tbl[2] = NULL;
    pcfg.core_cfg.static_com_plugins = static_com_tbl;
    pcfg.core_cfg.static_app_plugins = NULL;

    cnet_core core;
    st = cnet_core_init(&core, &pcfg.core_cfg);
    if (st != CNET_OK) {
        fprintf(stderr, "cnet_core_init failed: %s\n", cnet_status_str(st));
        cnetd_cfg_free(&pcfg);
        return 1;
    }

    st = cnet_core_start(&core);
    if (st != CNET_OK) {
        fprintf(stderr, "cnet_core_start failed: %s\n", cnet_status_str(st));
        cnet_core_deinit(&core);
        cnetd_cfg_free(&pcfg);
        return 1;
    }

    cnetd_ctrl *ctrl = NULL;
    st = cnetd_ctrl_start(&core, pcfg.sock_path, &ctrl);
    if (st != CNET_OK) {
        fprintf(stderr, "cnetd_ctrl_start failed: %s\n", cnet_status_str(st));
        cnet_core_deinit(&core);
        cnetd_cfg_free(&pcfg);
        return 1;
    }

    pthread_t sig_thr;
    bool has_sig_thr = false;
    if (pipe(g_sig_pipe) == 0) {
        if (pthread_create(&sig_thr, NULL, sig_waiter_fn, &core) == 0) {
            has_sig_thr = true;
        }
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    (void)cnet_core_run(&core);

    if (has_sig_thr) {
        uint8_t done_b = 0u;
        ssize_t r = write(g_sig_pipe[1], &done_b, 1u);
        (void)r;
        pthread_join(sig_thr, NULL);
    }
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }

    cnetd_ctrl_stop(ctrl);
    cnet_core_deinit(&core);
    cnetd_cfg_free(&pcfg);
    return 0;
}
