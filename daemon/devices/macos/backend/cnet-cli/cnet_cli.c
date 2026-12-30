#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnet/libcnet.h"
#include "cnet/cnet_cbor.h"
#include "cnet/cnet_config.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_watch = 0;

static void on_sigint(int sig)
{
    (void)sig;
    g_stop_watch = 1;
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

static const char *normalize_ability(const char *s, char *buf, size_t cap)
{
    if (!s || strchr(s, '.') != NULL) {
        return s;
    }
    if (strcmp(s, "core") == 0 || strcmp(s, "gpio") == 0 ||
        strcmp(s, "wifi") == 0 || strcmp(s, "fs") == 0 ||
        strcmp(s, "bluetooth") == 0) {
        snprintf(buf, cap, "cnet.%s", s);
        return buf;
    }
    return s;
}

static bool parse_abil_inst(const char *arg, char *abil_out, size_t abil_cap, uint16_t *inst_out)
{
    const char *slash = strchr(arg, '/');
    char tmp[64];
    if (slash) {
        size_t al = (size_t)(slash - arg);
        if (al == 0u || al >= sizeof(tmp)) {
            return false;
        }
        memcpy(tmp, arg, al);
        tmp[al] = '\0';
        char *ep = NULL;
        unsigned long iv = strtoul(slash + 1, &ep, 10);
        if (slash[1] == '\0' || (ep && *ep != '\0') || iv > 0xFFFFul) {
            return false;
        }
        *inst_out = (uint16_t)iv;
    } else {
        if (strlen(arg) >= sizeof(tmp)) {
            return false;
        }
        snprintf(tmp, sizeof(tmp), "%s", arg);
        *inst_out = 0u;
    }
    char norm[64];
    const char *n = normalize_ability(tmp, norm, sizeof(norm));
    snprintf(abil_out, abil_cap, "%s", n);
    return true;
}

static int exit_code_for_status(cnet_status st)
{
    if (st == CNET_OK) {
        return 0;
    }
    return (st < 0) ? (int)(-st) : (int)st;
}

static void print_diag_item(const uint8_t *buf, size_t len)
{
    char *txt = (char *)malloc(65536u);
    if (!txt) {
        printf("<oom>\n");
        return;
    }
    (void)cnet_cbor_diag(buf, len, txt, 65536u);
    printf("%s\n", txt);
    free(txt);
}

static int run_watch(const char *sock_path, const char *peer, const char *abil,
                     uint16_t inst, const char *ev_name, bool raw)
{
    char path_buf[128];
    const char *p = sock_path;
    if (!p || p[0] == '\0') {
        const char *env = getenv("CNET_SOCK");
        if (env && env[0] != '\0') {
            p = env;
        } else {
            const char *home = getenv("HOME");
            if (!home || home[0] == '\0') {
                return 24;
            }
            snprintf(path_buf, sizeof(path_buf), "%s/.cnet/cnetd.sock", home);
            p = path_buf;
        }
    }
    if (strlen(p) > 100u) {
        return 24;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return 10;
    }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, p, strlen(p) + 1u);
    if (connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
        close(fd);
        return 6;
    }

    uint8_t msg[1024];
    uint8_t params[512];
    cbor_w pw;
    cbor_w_init(&pw, params, sizeof(params));
    cbor_w_map(&pw, (ev_name && ev_name[0] != '\0') ? 4u : 3u);
    cbor_w_cstr(&pw, "peer");
    cbor_w_cstr(&pw, peer);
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
        return 23;
    }
    size_t ml = cbor_w_len(&mw);
    put_le32(msg, (uint32_t)ml);
    if (send(fd, msg, 4u + ml, 0) != (ssize_t)(4u + ml)) {
        close(fd);
        return 10;
    }

    struct sigaction siga;
    memset(&siga, 0, sizeof(siga));
    siga.sa_handler = on_sigint;
    sigaction(SIGINT, &siga, NULL);
    sigaction(SIGTERM, &siga, NULL);

    uint8_t *rbuf = (uint8_t *)malloc(65536u);
    if (!rbuf) {
        close(fd);
        return 20;
    }

    int rc_out = 0;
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
        ssize_t r = recv(fd, lhdr, 4u, MSG_WAITALL);
        if (r == 0) {
            break;
        }
        if (r != 4) {
            rc_out = 10;
            break;
        }
        uint32_t blen = get_le32(lhdr);
        if (blen == 0u || blen > 65536u) {
            rc_out = 21;
            break;
        }
        size_t got = 0u;
        while (got < blen) {
            ssize_t n = recv(fd, rbuf + got, blen - got, 0);
            if (n <= 0) {
                rc_out = (n == 0) ? 0 : 10;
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
            rc_out = 21;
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
            rc_out = exit_code_for_status((cnet_status)ev_st);
            break;
        }
        if (ev_res && ev_res_len > 0u) {
            if (raw) {
                print_diag_item(ev_res, ev_res_len);
            } else {
                char diag[4096];
                (void)cnet_cbor_diag(ev_res, ev_res_len, diag, sizeof(diag));
                printf("event: %s\n", diag);
            }
            fflush(stdout);
        }
    }

    free(rbuf);
    close(fd);
    return rc_out;
}

static void print_usage(void)
{
    fprintf(stderr,
            "Usage: cnet [--raw] [--sock <path>] <subcommand>\n"
            "  status\n"
            "  peers\n"
            "  abilities <peer>\n"
            "  instances <peer>\n"
            "  describe <peer> <ability>\n"
            "  call <peer> <ability>[/<inst>] <op> [k=v ...] [--timeout ms]\n"
            "  watch <peer> <ability>[/<inst>] [event=<name>]\n"
            "  plugins [reload <name>]\n"
            "  shutdown\n");
}

static int run_peer_query(cnet_client *cli, const char *cmd, const char *peer,
                          uint8_t *rbuf, size_t rcap)
{
    uint8_t pbuf[256];
    cbor_w pw;
    cbor_w_init(&pw, pbuf, sizeof(pbuf));
    cbor_w_map(&pw, 1u);
    cbor_w_cstr(&pw, "peer");
    cbor_w_cstr(&pw, peer);
    size_t rlen = 0u;
    cnet_status st = cnet_client_request(cli, cmd, pbuf, cbor_w_len(&pw), rbuf, rcap, &rlen, 3000u);
    if (st == CNET_OK) {
        print_diag_item(rbuf, rlen);
        return 0;
    }
    fprintf(stderr, "%s error: %s\n", cmd, cnet_status_str(st));
    return exit_code_for_status(st);
}

int main(int argc, char **argv)
{
    bool raw = false;
    const char *sock_path = NULL;
    uint32_t op_timeout_ms = 0u;
    const char *pos[64];
    int n_pos = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--raw") == 0) {
            raw = true;
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if ((strcmp(argv[i], "--timeout") == 0 || strcmp(argv[i], "--deadline") == 0) && i + 1 < argc) {
            op_timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else if (n_pos < 64) {
            pos[n_pos++] = argv[i];
        }
    }

    if (n_pos == 0) {
        print_usage();
        return 1;
    }

    const char *sub = pos[0];
    if (strcmp(sub, "watch") == 0) {
        if (n_pos < 3) {
            print_usage();
            return 1;
        }
        char abil[64];
        uint16_t inst = 0u;
        if (!parse_abil_inst(pos[2], abil, sizeof(abil), &inst)) {
            fprintf(stderr, "Invalid ability/instance: %s\n", pos[2]);
            return 24;
        }
        const char *ev_name = NULL;
        for (int i = 3; i < n_pos; i++) {
            if (strncmp(pos[i], "event=", 6u) == 0) {
                ev_name = pos[i] + 6;
            }
        }
        return run_watch(sock_path, pos[1], abil, inst, ev_name, raw);
    }

    cnet_client *cli = NULL;
    cnet_status st = cnet_client_connect(&cli, sock_path);
    if (st != CNET_OK) {
        fprintf(stderr, "connect failed: %s\n", cnet_status_str(st));
        return exit_code_for_status(st);
    }

    uint8_t *rbuf = (uint8_t *)malloc(65536u);
    if (!rbuf) {
        cnet_client_close(cli);
        return 20;
    }
    size_t rlen = 0u;
    int exit_rc = 0;

    if (strcmp(sub, "status") == 0) {
        st = cnet_client_request(cli, "status", NULL, 0u, rbuf, 65536u, &rlen, 3000u);
        if (st == CNET_OK) {
            print_diag_item(rbuf, rlen);
        } else {
            fprintf(stderr, "status error: %s\n", cnet_status_str(st));
            exit_rc = exit_code_for_status(st);
        }
    } else if (strcmp(sub, "peers") == 0) {
        st = cnet_client_request(cli, "peers", NULL, 0u, rbuf, 65536u, &rlen, 3000u);
        if (st == CNET_OK) {
            print_diag_item(rbuf, rlen);
        } else {
            fprintf(stderr, "peers error: %s\n", cnet_status_str(st));
            exit_rc = exit_code_for_status(st);
        }
    } else if (strcmp(sub, "abilities") == 0 || strcmp(sub, "instances") == 0) {
        if (n_pos < 2) {
            print_usage();
            exit_rc = 1;
        } else {
            exit_rc = run_peer_query(cli, sub, pos[1], rbuf, 65536u);
        }
    } else if (strcmp(sub, "describe") == 0) {
        if (n_pos < 3) {
            print_usage();
            exit_rc = 1;
        } else {
            char abil_norm[64];
            const char *aname = normalize_ability(pos[2], abil_norm, sizeof(abil_norm));
            uint8_t pbuf[256];
            cbor_w pw;
            cbor_w_init(&pw, pbuf, sizeof(pbuf));
            cbor_w_map(&pw, 2u);
            cbor_w_cstr(&pw, "peer");
            cbor_w_cstr(&pw, pos[1]);
            cbor_w_cstr(&pw, "ability");
            cbor_w_cstr(&pw, aname);
            st = cnet_client_request(cli, "describe", pbuf, cbor_w_len(&pw), rbuf, 65536u, &rlen, 3000u);
            if (st == CNET_OK) {
                print_diag_item(rbuf, rlen);
            } else {
                fprintf(stderr, "describe error: %s\n", cnet_status_str(st));
                exit_rc = exit_code_for_status(st);
            }
        }
    } else if (strcmp(sub, "call") == 0) {
        if (n_pos < 4) {
            print_usage();
            exit_rc = 1;
        } else {
            char abil[64];
            uint16_t inst = 0u;
            if (!parse_abil_inst(pos[2], abil, sizeof(abil), &inst)) {
                fprintf(stderr, "Invalid ability/instance: %s\n", pos[2]);
                exit_rc = 24;
            } else {
                const char *const *kv = (n_pos > 4) ? &pos[4] : NULL;
                size_t n_kv = (n_pos > 4) ? (size_t)(n_pos - 4) : 0u;
                st = cnet_client_call(cli, pos[1], abil, inst, pos[3], kv, n_kv,
                                      op_timeout_ms, rbuf, 65536u, &rlen);
                if (raw) {
                    if (rlen > 0u) {
                        print_diag_item(rbuf, rlen);
                    } else {
                        printf("status=%d\n", (int)st);
                    }
                } else {
                    char diag[4096] = "[]";
                    if (rlen > 0u) {
                        (void)cnet_cbor_diag(rbuf, rlen, diag, sizeof(diag));
                    }
                    printf("status=%d results=%s\n", (int)st, diag);
                }
                exit_rc = exit_code_for_status(st);
            }
        }
    } else if (strcmp(sub, "plugins") == 0) {
        if (n_pos >= 3 && strcmp(pos[1], "reload") == 0) {
            uint8_t pbuf[256];
            cbor_w pw;
            cbor_w_init(&pw, pbuf, sizeof(pbuf));
            cbor_w_map(&pw, 1u);
            cbor_w_cstr(&pw, "name");
            cbor_w_cstr(&pw, pos[2]);
            st = cnet_client_request(cli, "plugin_reload", pbuf, cbor_w_len(&pw), rbuf, 65536u, &rlen, 3000u);
            if (st == CNET_OK) {
                print_diag_item(rbuf, rlen);
            } else {
                fprintf(stderr, "plugins reload error: %s\n", cnet_status_str(st));
                exit_rc = exit_code_for_status(st);
            }
        } else {
            st = cnet_client_request(cli, "plugins", NULL, 0u, rbuf, 65536u, &rlen, 3000u);
            if (st == CNET_OK) {
                print_diag_item(rbuf, rlen);
            } else {
                fprintf(stderr, "plugins error: %s\n", cnet_status_str(st));
                exit_rc = exit_code_for_status(st);
            }
        }
    } else if (strcmp(sub, "shutdown") == 0) {
        st = cnet_client_request(cli, "shutdown", NULL, 0u, rbuf, 65536u, &rlen, 3000u);
        if (st == CNET_OK) {
            printf("ok\n");
        } else {
            fprintf(stderr, "shutdown error: %s\n", cnet_status_str(st));
            exit_rc = exit_code_for_status(st);
        }
    } else {
        print_usage();
        exit_rc = 1;
    }

    free(rbuf);
    cnet_client_close(cli);
    return exit_rc;
}
