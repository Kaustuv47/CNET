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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define CTRL_MAX_MSG 65536u

struct cnet_client {
    int      fd;
    uint32_t next_req_id;
};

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

static cnet_status write_all(int fd, const uint8_t *buf, size_t n)
{
    size_t sent = 0u;
    while (sent < n) {
        ssize_t w = send(fd, buf + sent, n - sent, 0);
        if (w > 0) {
            sent += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = {fd, POLLOUT, 0};
            if (poll(&pfd, 1, 1000) <= 0) {
                return CNET_E_TIMEOUT;
            }
        } else {
            return CNET_E_IO;
        }
    }
    return CNET_OK;
}

static cnet_status read_exact(int fd, uint8_t *buf, size_t n, uint32_t timeout_ms)
{
    size_t got = 0u;
    int wait_ms = (timeout_ms == 0u) ? 5000 : (int)timeout_ms;
    while (got < n) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int rc = poll(&pfd, 1, wait_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return CNET_E_IO;
        }
        if (rc == 0) {
            return CNET_E_TIMEOUT;
        }
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            return CNET_E_PEERLOST;
        } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            return CNET_E_IO;
        }
    }
    return CNET_OK;
}

cnet_status cnet_client_connect(cnet_client **out, const char *sock_path)
{
    if (!out) {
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

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return CNET_E_IO;
    }

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (plen >= sizeof(sa.sun_path)) {
        close(fd);
        return CNET_E_INVAL;
    }
    memcpy(sa.sun_path, p, plen + 1u);

    if (connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
        close(fd);
        return CNET_E_PEERLOST;
    }

    cnet_client *c = (cnet_client *)calloc(1u, sizeof(*c));
    if (!c) {
        close(fd);
        return CNET_E_NOMEM;
    }
    c->fd = fd;
    c->next_req_id = 1u;
    *out = c;
    return CNET_OK;
}

void cnet_client_close(cnet_client *c)
{
    if (!c) {
        return;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    free(c);
}

cnet_status cnet_client_request(cnet_client *c, const char *command,
                                const uint8_t *params_cbor, size_t params_len,
                                uint8_t *resp, size_t resp_cap, size_t *resp_len, uint32_t timeout_ms)
{
    if (!c || c->fd < 0 || !command || (!params_cbor && params_len > 0u)) {
        return CNET_E_INVAL;
    }
    if (resp_len) {
        *resp_len = 0u;
    }

    static const uint8_t empty_map[1] = {0xA0u};
    const uint8_t *pp = (params_cbor && params_len > 0u) ? params_cbor : empty_map;
    size_t pl = (params_cbor && params_len > 0u) ? params_len : 1u;

    uint32_t req_id = c->next_req_id++;
    if (c->next_req_id == 0u) {
        c->next_req_id = 1u;
    }

    uint8_t *buf = (uint8_t *)malloc(4u + CTRL_MAX_MSG);
    if (!buf) {
        return CNET_E_NOMEM;
    }

    cbor_w w;
    cbor_w_init(&w, buf + 4u, CTRL_MAX_MSG);
    cbor_w_map(&w, 3u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, req_id);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, command);
    cbor_w_uint(&w, 3u);
    cbor_w_raw(&w, pp, pl);

    if (!cbor_w_ok(&w)) {
        free(buf);
        return CNET_E_OVERFLOW;
    }

    size_t msg_len = cbor_w_len(&w);
    put_le32(buf, (uint32_t)msg_len);

    cnet_status st = write_all(c->fd, buf, 4u + msg_len);
    if (st != CNET_OK) {
        free(buf);
        return st;
    }

    uint8_t len_hdr[4];
    st = read_exact(c->fd, len_hdr, 4u, timeout_ms);
    if (st != CNET_OK) {
        free(buf);
        return st;
    }
    uint32_t rlen = get_le32(len_hdr);
    if (rlen == 0u || rlen > CTRL_MAX_MSG) {
        free(buf);
        return CNET_E_PROTO;
    }
    st = read_exact(c->fd, buf, rlen, timeout_ms);
    if (st != CNET_OK) {
        free(buf);
        return st;
    }

    cbor_r r;
    cbor_r_init(&r, buf, rlen);
    size_t n_pairs = 0u;
    if (!cbor_r_map(&r, &n_pairs)) {
        free(buf);
        return CNET_E_PROTO;
    }

    uint32_t got_id = 0u;
    int64_t status_val = 0;
    const uint8_t *res_p = NULL;
    size_t res_n = 0u;
    uint8_t seen = 0u;

    for (size_t i = 0u; i < n_pairs; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(&r, &k)) {
            free(buf);
            return CNET_E_PROTO;
        }
        if (k == 1u) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFFFFFFFull) {
                free(buf);
                return CNET_E_PROTO;
            }
            got_id = (uint32_t)v;
            seen |= 0x01u;
        } else if (k == 2u) {
            if (!cbor_r_int(&r, &status_val)) {
                free(buf);
                return CNET_E_PROTO;
            }
            seen |= 0x02u;
        } else if (k == 3u) {
            if (!cbor_r_item_raw(&r, &res_p, &res_n)) {
                free(buf);
                return CNET_E_PROTO;
            }
            seen |= 0x04u;
        } else if (!cbor_r_skip(&r)) {
            free(buf);
            return CNET_E_PROTO;
        }
    }

    if ((seen & 0x07u) != 0x07u || !cbor_r_at_end(&r) || got_id != req_id) {
        free(buf);
        return CNET_E_PROTO;
    }

    if (resp_len) {
        *resp_len = res_n;
    }
    if (resp && res_n > 0u) {
        if (res_n > resp_cap) {
            free(buf);
            return CNET_E_OVERFLOW;
        }
        memcpy(resp, res_p, res_n);
    }

    free(buf);
    return (cnet_status)status_val;
}

cnet_status cnet_client_call(cnet_client *c, const char *peer, const char *ability, uint16_t instance,
                             const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                             uint8_t *results, size_t results_cap, size_t *results_len)
{
    if (!c || !peer || !ability || !op || (n_kv > 0u && !kv)) {
        return CNET_E_INVAL;
    }
    if (results_len) {
        *results_len = 0u;
    }

    uint32_t dms = (op_timeout_ms == 0u) ? CNET_DEFAULT_OP_TIMEOUT_MS : op_timeout_ms;
    uint8_t *pbuf = (uint8_t *)malloc(CTRL_MAX_MSG);
    if (!pbuf) {
        return CNET_E_NOMEM;
    }

    cbor_w pw;
    cbor_w_init(&pw, pbuf, CTRL_MAX_MSG);
    cbor_w_map(&pw, 6u);
    cbor_w_cstr(&pw, "peer");
    cbor_w_cstr(&pw, peer);
    cbor_w_cstr(&pw, "ability");
    cbor_w_cstr(&pw, ability);
    cbor_w_cstr(&pw, "inst");
    cbor_w_uint(&pw, instance);
    cbor_w_cstr(&pw, "op");
    cbor_w_cstr(&pw, op);
    cbor_w_cstr(&pw, "kv");
    cbor_w_array(&pw, n_kv);
    for (size_t i = 0u; i < n_kv; i++) {
        cbor_w_cstr(&pw, kv[i] ? kv[i] : "");
    }
    cbor_w_cstr(&pw, "op_timeout_ms");
    cbor_w_uint(&pw, dms);

    if (!cbor_w_ok(&pw)) {
        free(pbuf);
        return CNET_E_OVERFLOW;
    }

    uint8_t *rbuf = (uint8_t *)malloc(CTRL_MAX_MSG);
    if (!rbuf) {
        free(pbuf);
        return CNET_E_NOMEM;
    }
    size_t rlen = 0u;
    cnet_status env_st = cnet_client_request(c, "call", pbuf, cbor_w_len(&pw),
                                             rbuf, CTRL_MAX_MSG, &rlen, dms + 2000u);
    free(pbuf);
    if (env_st != CNET_OK) {
        free(rbuf);
        return env_st;
    }

    cbor_r r;
    cbor_r_init(&r, rbuf, rlen);
    size_t npairs = 0u;
    if (!cbor_r_map(&r, &npairs)) {
        free(rbuf);
        return CNET_E_PROTO;
    }

    int64_t call_st = 0;
    const uint8_t *res_arr = NULL;
    size_t res_arr_len = 0u;
    bool has_st = false, has_res = false;

    for (size_t i = 0u; i < npairs; i++) {
        const char *kp = NULL;
        size_t kn = 0u;
        if (!cbor_r_tstr(&r, &kp, &kn)) {
            free(rbuf);
            return CNET_E_PROTO;
        }
        if (kn == 6u && memcmp(kp, "status", 6u) == 0) {
            if (!cbor_r_int(&r, &call_st)) {
                free(rbuf);
                return CNET_E_PROTO;
            }
            has_st = true;
        } else if (kn == 7u && memcmp(kp, "results", 7u) == 0) {
            if (!cbor_r_item_raw(&r, &res_arr, &res_arr_len)) {
                free(rbuf);
                return CNET_E_PROTO;
            }
            has_res = true;
        } else if (!cbor_r_skip(&r)) {
            free(rbuf);
            return CNET_E_PROTO;
        }
    }

    if (!has_st || !has_res) {
        free(rbuf);
        return CNET_E_PROTO;
    }

    if (results_len) {
        *results_len = res_arr_len;
    }
    if (results && res_arr_len > 0u) {
        if (res_arr_len > results_cap) {
            free(rbuf);
            return CNET_E_OVERFLOW;
        }
        memcpy(results, res_arr, res_arr_len);
    }

    free(rbuf);
    return (cnet_status)call_st;
}

/* ---------------- diagnostic CBOR printer (iterative, no recursion) ---------------- */

typedef struct diag_buf {
    char  *out;
    size_t cap;
    size_t len;
} diag_buf;

static void db_putc(diag_buf *b, char ch)
{
    if (b->cap > 0u && b->len + 1u < b->cap) {
        b->out[b->len] = ch;
    }
    b->len++;
}

static void db_puts(diag_buf *b, const char *s)
{
    while (*s != '\0') {
        db_putc(b, *s++);
    }
}

static void db_put_escaped(diag_buf *b, const char *s, size_t n)
{
    db_putc(b, '"');
    for (size_t i = 0u; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '"') {
            db_puts(b, "\\\"");
        } else if (ch == '\\') {
            db_puts(b, "\\\\");
        } else if (ch == '\n') {
            db_puts(b, "\\n");
        } else if (ch == '\r') {
            db_puts(b, "\\r");
        } else if (ch == '\t') {
            db_puts(b, "\\t");
        } else if (ch < 0x20u || ch >= 0x7Fu) {
            char tmp[8];
            snprintf(tmp, sizeof(tmp), "\\x%02x", (unsigned)ch);
            db_puts(b, tmp);
        } else {
            db_putc(b, (char)ch);
        }
    }
    db_putc(b, '"');
}

typedef struct diag_frame {
    bool   is_map;
    size_t rem;     /* items remaining (2*pairs for map) */
    bool   need_colon;
    bool   first;
} diag_frame;

size_t cnet_cbor_diag(const uint8_t *cbor, size_t n, char *out, size_t cap)
{
    diag_buf db;
    db.out = out;
    db.cap = cap;
    db.len = 0u;

    if (!cbor || n == 0u) {
        if (out && cap > 0u) {
            out[0] = '\0';
        }
        return 0u;
    }

    cbor_r r;
    cbor_r_init(&r, cbor, n);

    diag_frame stk[16];
    size_t depth = 0u;

    for (;;) {
        while (depth > 0u && stk[depth - 1u].rem == 0u) {
            db_putc(&db, stk[depth - 1u].is_map ? '}' : ']');
            depth--;
            if (depth > 0u && stk[depth - 1u].is_map) {
                stk[depth - 1u].need_colon = ((stk[depth - 1u].rem & 1u) != 0u);
            }
        }
        if (depth == 0u && (db.len > 0u || cbor_r_at_end(&r))) {
            break;
        }
        if (depth > 0u) {
            diag_frame *top = &stk[depth - 1u];
            if (top->is_map && top->need_colon) {
                db_puts(&db, ": ");
                top->need_colon = false;
            } else {
                if (!top->first) {
                    db_puts(&db, ", ");
                }
                top->first = false;
                if (top->is_map) {
                    top->need_colon = true;
                }
            }
            top->rem--;
        }

        cbor_type t = cbor_r_peek(&r);
        if (t == CBOR_T_UINT) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v)) {
                db_puts(&db, "<err>");
                break;
            }
            char tmp[32];
            snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
            db_puts(&db, tmp);
        } else if (t == CBOR_T_NINT) {
            int64_t v = 0;
            if (!cbor_r_int(&r, &v)) {
                db_puts(&db, "<err>");
                break;
            }
            char tmp[32];
            snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
            db_puts(&db, tmp);
        } else if (t == CBOR_T_BOOL) {
            bool bv = false;
            if (!cbor_r_bool(&r, &bv)) {
                db_puts(&db, "<err>");
                break;
            }
            db_puts(&db, bv ? "true" : "false");
        } else if (t == CBOR_T_NULL) {
            const uint8_t *np = NULL;
            size_t nn = 0u;
            if (!cbor_r_item_raw(&r, &np, &nn)) {
                db_puts(&db, "<err>");
                break;
            }
            db_puts(&db, "null");
        } else if (t == CBOR_T_FLOAT) {
            double dv = 0.0;
            if (!cbor_r_f64(&r, &dv)) {
                db_puts(&db, "<err>");
                break;
            }
            char tmp[48];
            snprintf(tmp, sizeof(tmp), "%.6g", dv);
            db_puts(&db, tmp);
        } else if (t == CBOR_T_TSTR) {
            const char *sp = NULL;
            size_t sn = 0u;
            if (!cbor_r_tstr(&r, &sp, &sn)) {
                db_puts(&db, "<err>");
                break;
            }
            db_put_escaped(&db, sp, sn);
        } else if (t == CBOR_T_BSTR) {
            const uint8_t *bp = NULL;
            size_t bn = 0u;
            if (!cbor_r_bstr(&r, &bp, &bn)) {
                db_puts(&db, "<err>");
                break;
            }
            db_puts(&db, "h'");
            for (size_t i = 0u; i < bn; i++) {
                char hx[4];
                snprintf(hx, sizeof(hx), "%02x", (unsigned)bp[i]);
                db_puts(&db, hx);
            }
            db_putc(&db, '\'');
        } else if (t == CBOR_T_ARRAY || t == CBOR_T_MAP) {
            bool is_m = (t == CBOR_T_MAP);
            size_t cnt = 0u;
            bool ok = is_m ? cbor_r_map(&r, &cnt) : cbor_r_array(&r, &cnt);
            if (!ok) {
                db_puts(&db, "<err>");
                break;
            }
            if (depth >= 16u) {
                db_puts(&db, is_m ? "{...}" : "[...]");
                break;
            }
            db_putc(&db, is_m ? '{' : '[');
            stk[depth].is_map = is_m;
            stk[depth].rem = is_m ? (cnt * 2u) : cnt;
            stk[depth].need_colon = false;
            stk[depth].first = true;
            depth++;
        } else {
            db_puts(&db, "<err>");
            break;
        }
    }

    if (out && cap > 0u) {
        size_t term = (db.len < cap) ? db.len : (cap - 1u);
        out[term] = '\0';
    }
    return db.len;
}
