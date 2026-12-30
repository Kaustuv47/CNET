#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "wifi_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef enum {
    CONN_FREE = 0,
    CONN_WANT_CONNECT,
    CONN_CONNECTING,
    CONN_OPEN,
    CONN_DEAD_WAIT_CORE
} wifi_conn_state;

typedef struct wifi_conn {
    wifi_conn_state state;
    wifi_tcp_state *owner;
    int             fd;
    bool            initiator;
    bool            want_close;
    cnet_addr       remote;

    /* TX ring shared under owner->mtx */
#ifdef CNET_PROFILE_FULL
    uint8_t        *tx_buf;
#else
    uint8_t         tx_buf[CNET_WIFI_TX_CAP];
#endif
    size_t          tx_head;
    size_t          tx_tail;
    size_t          tx_len;

    /* RX backpressure buffer: I/O thread only */
    uint8_t         rx_pend[CNET_BLK_SIZE];
    size_t          rx_pend_len;
    uint32_t        rx_pause_until_ms;
} wifi_conn;

struct wifi_tcp_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    pthread_mutex_t  mtx;
    bool             mtx_init;
    int              listen_fd;
    int              wake_pipe[2];
    uint16_t         listen_port;
    uint16_t         bound_port;
    bool             running;
    bool             stopping;
    pthread_t        io_thread;
#ifdef CNET_PROFILE_FULL
    uint8_t         *tx_arena;
#endif
    wifi_conn        conns[CNET_WIFI_MAX_CONN];
};

static void wake_io(wifi_tcp_state *st)
{
    if (st->wake_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t r = write(st->wake_pipe[1], &b, 1u);
        (void)r;
    }
}

static void drain_wake(int fd)
{
    uint8_t buf[64];
    while (read(fd, buf, sizeof(buf)) > 0) {
    }
}

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void tune_conn_socket(int fd)
{
    (void)set_nonblock(fd);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, (socklen_t)sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
#endif
}

static void fill_addr_v4(cnet_addr *out, const struct sockaddr_in *sa)
{
    memset(out, 0, sizeof(*out));
    out->kind = 1u;
    out->len = 6u;
    memcpy(out->bytes, &sa->sin_addr.s_addr, 4u);
    memcpy(out->bytes + 4u, &sa->sin_port, 2u);
}

static wifi_conn *alloc_conn_locked(wifi_tcp_state *st)
{
    for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
        wifi_conn *c = &st->conns[i];
        if (c->state == CONN_FREE) {
            c->owner = st;
            c->fd = -1;
            c->initiator = false;
            c->want_close = false;
            memset(&c->remote, 0, sizeof(c->remote));
            c->tx_head = 0u;
            c->tx_tail = 0u;
            c->tx_len = 0u;
            c->rx_pend_len = 0u;
            c->rx_pause_until_ms = 0u;
            return c;
        }
    }
    return NULL;
}

static void io_close_conn(wifi_tcp_state *st, wifi_conn *c, cnet_status down_reason, bool notify_down)
{
    int fd_to_close = -1;
    bool free_now = false;

    pthread_mutex_lock(&st->mtx);
    fd_to_close = c->fd;
    c->fd = -1;
    c->tx_head = 0u;
    c->tx_tail = 0u;
    c->tx_len = 0u;
    if (c->want_close || !notify_down) {
        c->state = CONN_FREE;
        c->want_close = false;
        free_now = true;
    } else {
        c->state = CONN_DEAD_WAIT_CORE;
    }
    pthread_mutex_unlock(&st->mtx);

    if (fd_to_close >= 0) {
        close(fd_to_close);
    }
    c->rx_pend_len = 0u;
    c->rx_pause_until_ms = 0u;

    if (notify_down && !free_now && st->link) {
        st->host->link_conn_down(st->link, c, down_reason);
    }
}

static void io_start_connects(wifi_tcp_state *st)
{
    for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
        wifi_conn *c = &st->conns[i];
        pthread_mutex_lock(&st->mtx);
        if (c->state != CONN_WANT_CONNECT) {
            pthread_mutex_unlock(&st->mtx);
            continue;
        }
        if (c->want_close) {
            c->state = CONN_FREE;
            c->want_close = false;
            pthread_mutex_unlock(&st->mtx);
            continue;
        }
        cnet_addr dst = c->remote;
        pthread_mutex_unlock(&st->mtx);

        if (dst.kind != 1u || dst.len != 6u) {
            io_close_conn(st, c, CNET_E_INVAL, false);
            continue;
        }

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            io_close_conn(st, c, CNET_E_IO, false);
            continue;
        }
        tune_conn_socket(fd);

        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        memcpy(&sa.sin_addr.s_addr, dst.bytes, 4u);
        memcpy(&sa.sin_port, dst.bytes + 4u, 2u);

        int rc = connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa));
        if (rc == 0) {
            pthread_mutex_lock(&st->mtx);
            if (c->want_close) {
                c->state = CONN_FREE;
                c->want_close = false;
                pthread_mutex_unlock(&st->mtx);
                close(fd);
                continue;
            }
            c->fd = fd;
            c->state = CONN_OPEN;
            pthread_mutex_unlock(&st->mtx);

            if (st->host->link_conn_up(st->link, c, true, &dst) != CNET_OK) {
                io_close_conn(st, c, CNET_E_BUSY, false);
            }
        } else if (errno == EINPROGRESS || errno == EWOULDBLOCK) {
            pthread_mutex_lock(&st->mtx);
            if (c->want_close) {
                c->state = CONN_FREE;
                c->want_close = false;
                pthread_mutex_unlock(&st->mtx);
                close(fd);
                continue;
            }
            c->fd = fd;
            c->state = CONN_CONNECTING;
            pthread_mutex_unlock(&st->mtx);
        } else {
            st->host->log(1 /* WARN */, "link", "wifi connect failed errno=%d (%s)", errno, strerror(errno));
            close(fd);
            pthread_mutex_lock(&st->mtx);
            c->state = CONN_FREE;
            c->want_close = false;
            pthread_mutex_unlock(&st->mtx);
            if (st->link) {
                st->host->link_conn_down(st->link, c, CNET_E_IO);
            }
        }
    }
}

static void io_handle_accepts(wifi_tcp_state *st)
{
    for (;;) {
        struct sockaddr_in peer_sa;
        socklen_t slen = (socklen_t)sizeof(peer_sa);
        int afd = accept(st->listen_fd, (struct sockaddr *)&peer_sa, &slen);
        if (afd < 0) {
            break;
        }
        tune_conn_socket(afd);

        pthread_mutex_lock(&st->mtx);
        wifi_conn *c = alloc_conn_locked(st);
        if (!c) {
            pthread_mutex_unlock(&st->mtx);
            close(afd);
            continue;
        }
        c->fd = afd;
        c->initiator = false;
        fill_addr_v4(&c->remote, &peer_sa);
        c->state = CONN_OPEN;
        cnet_addr raddr = c->remote;
        pthread_mutex_unlock(&st->mtx);

        if (st->host->link_conn_up(st->link, c, false, &raddr) != CNET_OK) {
            io_close_conn(st, c, CNET_E_BUSY, false);
        }
    }
}

static void io_flush_tx(wifi_tcp_state *st, wifi_conn *c, int fd)
{
    for (;;) {
        uint8_t chunk[4096];
        size_t to_send = 0u;

        pthread_mutex_lock(&st->mtx);
        if (c->tx_len == 0u || c->want_close || c->state != CONN_OPEN) {
            pthread_mutex_unlock(&st->mtx);
            break;
        }
        size_t contig = CNET_WIFI_TX_CAP - c->tx_head;
        to_send = (c->tx_len < contig) ? c->tx_len : contig;
        if (to_send > sizeof(chunk)) {
            to_send = sizeof(chunk);
        }
        memcpy(chunk, c->tx_buf + c->tx_head, to_send);
        pthread_mutex_unlock(&st->mtx);

        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, chunk, to_send, flags);
        if (n > 0) {
            pthread_mutex_lock(&st->mtx);
            size_t sent = (size_t)n;
            if (sent <= c->tx_len) {
                c->tx_head = (c->tx_head + sent) % CNET_WIFI_TX_CAP;
                c->tx_len -= sent;
            } else {
                c->tx_head = 0u;
                c->tx_tail = 0u;
                c->tx_len = 0u;
            }
            pthread_mutex_unlock(&st->mtx);
            if ((size_t)n < to_send) {
                break;
            }
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            break;
        } else {
            io_close_conn(st, c, CNET_E_PEERLOST, true);
            break;
        }
    }
}

static void io_pump_rx(wifi_tcp_state *st, wifi_conn *c, int fd, bool fd_readable, uint32_t now_ms)
{
    if (c->rx_pend_len > 0u) {
        if ((int32_t)(now_ms - c->rx_pause_until_ms) < 0) {
            return;
        }
        cnet_status rxst = st->host->link_rx(st->link, c, c->rx_pend, c->rx_pend_len);
        if (rxst == CNET_E_BUSY) {
            c->rx_pause_until_ms = now_ms + 10u;
            return;
        }
        c->rx_pend_len = 0u;
        c->rx_pause_until_ms = 0u;
        if (rxst != CNET_OK) {
            io_close_conn(st, c, rxst, true);
            return;
        }
    }

    if (!fd_readable) {
        return;
    }

    for (int rounds = 0; rounds < 8; rounds++) {
        uint8_t buf[CNET_BLK_SIZE];
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            cnet_status rxst = st->host->link_rx(st->link, c, buf, (size_t)n);
            if (rxst == CNET_E_BUSY) {
                memcpy(c->rx_pend, buf, (size_t)n);
                c->rx_pend_len = (size_t)n;
                c->rx_pause_until_ms = st->host->now_ms() + 10u;
                break;
            }
            if (rxst != CNET_OK) {
                io_close_conn(st, c, rxst, true);
                break;
            }
        } else if (n == 0) {
            io_close_conn(st, c, CNET_E_PEERLOST, true);
            break;
        } else {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            io_close_conn(st, c, CNET_E_PEERLOST, true);
            break;
        }
    }
}

static void *wifi_io_thread(void *arg)
{
    wifi_tcp_state *st = (wifi_tcp_state *)arg;

    for (;;) {
        pthread_mutex_lock(&st->mtx);
        bool stop = st->stopping;
        pthread_mutex_unlock(&st->mtx);
        if (stop) {
            break;
        }

        /* Process any core-requested disconnects first */
        for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
            wifi_conn *c = &st->conns[i];
            pthread_mutex_lock(&st->mtx);
            bool close_req = (c->state == CONN_CONNECTING || c->state == CONN_OPEN) && c->want_close;
            pthread_mutex_unlock(&st->mtx);
            if (close_req) {
                io_close_conn(st, c, CNET_OK, false);
            }
        }

        io_start_connects(st);

        struct pollfd pfds[2u + CNET_WIFI_MAX_CONN];
        size_t conn_idx[CNET_WIFI_MAX_CONN];
        size_t nfds = 0u;

        pfds[nfds].fd = st->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        size_t listen_pfd_idx = SIZE_MAX;
        if (st->listen_fd >= 0) {
            listen_pfd_idx = nfds;
            pfds[nfds].fd = st->listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        uint32_t now_ms = st->host->now_ms();
        int timeout_ms = 500;
        size_t base = nfds;
        size_t n_conn_pfds = 0u;

        for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
            wifi_conn *c = &st->conns[i];
            pthread_mutex_lock(&st->mtx);
            wifi_conn_state cst = c->state;
            int cfd = c->fd;
            bool has_tx = (c->tx_len > 0u);
            pthread_mutex_unlock(&st->mtx);

            if ((cst == CONN_CONNECTING || cst == CONN_OPEN) && cfd >= 0) {
                short ev = 0;
                if (cst == CONN_CONNECTING) {
                    ev = POLLOUT;
                } else {
                    if (c->rx_pend_len == 0u) {
                        ev |= POLLIN;
                    } else {
                        int32_t rem = (int32_t)(c->rx_pause_until_ms - now_ms);
                        int wait = (rem <= 0) ? 0 : (int)rem;
                        if (wait < timeout_ms) {
                            timeout_ms = wait;
                        }
                    }
                    if (has_tx) {
                        ev |= POLLOUT;
                    }
                }
                conn_idx[n_conn_pfds++] = i;
                pfds[nfds].fd = cfd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int prc = poll(pfds, (nfds_t)nfds, timeout_ms);
        if (prc < 0 && errno != EINTR) {
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            drain_wake(st->wake_pipe[0]);
        }

        if (listen_pfd_idx != SIZE_MAX && (pfds[listen_pfd_idx].revents & POLLIN) != 0) {
            io_handle_accepts(st);
        }

        now_ms = st->host->now_ms();
        for (size_t k = 0u; k < n_conn_pfds; k++) {
            wifi_conn *c = &st->conns[conn_idx[k]];
            short rev = pfds[base + k].revents;

            pthread_mutex_lock(&st->mtx);
            wifi_conn_state cst = c->state;
            int cfd = c->fd;
            bool wclose = c->want_close;
            pthread_mutex_unlock(&st->mtx);

            if (wclose) {
                io_close_conn(st, c, CNET_OK, false);
                continue;
            }
            if (cfd < 0) {
                continue;
            }

            if (cst == CONN_CONNECTING) {
                if ((rev & (POLLOUT | POLLERR | POLLHUP)) != 0) {
                    int soerr = 0;
                    socklen_t sl = (socklen_t)sizeof(soerr);
                    if (getsockopt(cfd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
                        st->host->log(1 /* WARN */, "link", "wifi async connect failed err=%d", soerr);
                        io_close_conn(st, c, CNET_E_IO, false);
                        if (st->link) {
                            st->host->link_conn_down(st->link, c, CNET_E_IO);
                        }
                    } else {
                        pthread_mutex_lock(&st->mtx);
                        c->state = CONN_OPEN;
                        cnet_addr raddr = c->remote;
                        pthread_mutex_unlock(&st->mtx);
                        if (st->host->link_conn_up(st->link, c, true, &raddr) != CNET_OK) {
                            io_close_conn(st, c, CNET_E_BUSY, false);
                        }
                    }
                }
                continue;
            }

            if (cst == CONN_OPEN) {
                if ((rev & POLLOUT) != 0) {
                    io_flush_tx(st, c, cfd);
                }
                pthread_mutex_lock(&st->mtx);
                bool still_open = (c->state == CONN_OPEN && c->fd >= 0);
                pthread_mutex_unlock(&st->mtx);
                if (still_open) {
                    if ((rev & (POLLERR | POLLNVAL)) != 0) {
                        io_close_conn(st, c, CNET_E_PEERLOST, true);
                    } else {
                        io_pump_rx(st, c, cfd, (rev & (POLLIN | POLLHUP)) != 0, now_ms);
                    }
                }
            }
        }
    }

    return NULL;
}

/* ---------------- cnet_link_ops ---------------- */

static void parse_static_peers(wifi_tcp_state *st, const char *csv)
{
    if (!csv || csv[0] == '\0' || !st->link) {
        return;
    }
    const char *p = csv;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        while (len > 0u && (p[len - 1u] == ' ' || p[len - 1u] == '\t')) {
            len--;
        }
        if (len > 0u && len < 64u) {
            char tok[64];
            memcpy(tok, p, len);
            tok[len] = '\0';
            char *colon = strrchr(tok, ':');
            if (colon && colon != tok) {
                *colon = '\0';
                unsigned long port_ul = strtoul(colon + 1, NULL, 10);
                struct in_addr ina;
                if (port_ul > 0ul && port_ul <= 65535ul && inet_pton(AF_INET, tok, &ina) == 1) {
                    struct sockaddr_in sa;
                    memset(&sa, 0, sizeof(sa));
                    sa.sin_addr = ina;
                    sa.sin_port = htons((uint16_t)port_ul);
                    cnet_addr a;
                    fill_addr_v4(&a, &sa);
                    st->host->link_peer_found(st->link, &a);
                }
            }
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }
}

static void close_wake_pipe(wifi_tcp_state *st)
{
    if (st->wake_pipe[0] >= 0) {
        close(st->wake_pipe[0]);
        st->wake_pipe[0] = -1;
    }
    if (st->wake_pipe[1] >= 0) {
        close(st->wake_pipe[1]);
        st->wake_pipe[1] = -1;
    }
}

static cnet_status tcp_op_open(cnet_link *l, void *user)
{
    wifi_tcp_state *st = (wifi_tcp_state *)user;
    if (!st || st->running) {
        return CNET_E_STATE;
    }
    st->link = l;

    if (pipe(st->wake_pipe) != 0) {
        return CNET_E_IO;
    }
    (void)set_nonblock(st->wake_pipe[0]);
    (void)set_nonblock(st->wake_pipe[1]);

    uint16_t port = 7420u;
    const char *ps = st->host->cfg_get(st->ctx, "wifi.port");
    if (ps && ps[0] != '\0') {
        unsigned long v = strtoul(ps, NULL, 10);
        if (v <= 65535ul) {
            port = (uint16_t)v;
        }
    }
    st->listen_port = port;

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        close_wake_pipe(st);
        return CNET_E_IO;
    }
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
    (void)set_nonblock(lfd);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);

    if (bind(lfd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0 ||
        listen(lfd, 16) != 0) {
        close(lfd);
        close_wake_pipe(st);
        return CNET_E_IO;
    }

    struct sockaddr_in bound_sa;
    socklen_t blen = (socklen_t)sizeof(bound_sa);
    if (getsockname(lfd, (struct sockaddr *)&bound_sa, &blen) == 0) {
        st->bound_port = ntohs(bound_sa.sin_port);
    } else {
        st->bound_port = port;
    }

    st->listen_fd = lfd;
    st->stopping = false;
    if (pthread_create(&st->io_thread, NULL, wifi_io_thread, st) != 0) {
        close(st->listen_fd);
        st->listen_fd = -1;
        close_wake_pipe(st);
        return CNET_E_IO;
    }
    st->running = true;

    const char *peers_csv = st->host->cfg_get(st->ctx, "wifi.static_peers");
    parse_static_peers(st, peers_csv);

    st->host->log(2 /* INFO */, "link", "wifi-tcp listening on port %u", (unsigned)st->bound_port);
    return CNET_OK;
}

static void tcp_op_close(cnet_link *l, void *user)
{
    (void)l;
    wifi_tcp_state *st = (wifi_tcp_state *)user;
    if (!st) {
        return;
    }
    if (st->running) {
        pthread_mutex_lock(&st->mtx);
        st->stopping = true;
        pthread_mutex_unlock(&st->mtx);
        wake_io(st);
        pthread_join(st->io_thread, NULL);
        st->running = false;
    }
    for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
        wifi_conn *c = &st->conns[i];
        if (c->fd >= 0) {
            close(c->fd);
            c->fd = -1;
        }
        c->state = CONN_FREE;
        c->want_close = false;
        c->tx_head = 0u;
        c->tx_tail = 0u;
        c->tx_len = 0u;
    }
    if (st->listen_fd >= 0) {
        close(st->listen_fd);
        st->listen_fd = -1;
    }
    close_wake_pipe(st);
}

static cnet_status tcp_op_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    (void)l;
    wifi_tcp_state *st = (wifi_tcp_state *)user;
    if (!st || !st->running || !peer || peer->kind != 1u || peer->len != 6u) {
        return CNET_E_INVAL;
    }
    pthread_mutex_lock(&st->mtx);
    wifi_conn *c = alloc_conn_locked(st);
    if (!c) {
        pthread_mutex_unlock(&st->mtx);
        return CNET_E_FULL;
    }
    c->initiator = true;
    c->remote = *peer;
    c->state = CONN_WANT_CONNECT;
    pthread_mutex_unlock(&st->mtx);

    wake_io(st);
    return CNET_OK;
}

static cnet_status tcp_op_send(void *conn, const uint8_t *data, size_t n)
{
    wifi_conn *c = (wifi_conn *)conn;
    if (!c || !c->owner || (!data && n > 0u)) {
        return CNET_E_INVAL;
    }
    if (n == 0u) {
        return CNET_OK;
    }
    wifi_tcp_state *st = c->owner;
    pthread_mutex_lock(&st->mtx);
    if (c->state != CONN_OPEN || c->want_close || c->fd < 0) {
        pthread_mutex_unlock(&st->mtx);
        return CNET_E_PEERLOST;
    }
    if (n > CNET_WIFI_TX_CAP - c->tx_len) {
        pthread_mutex_unlock(&st->mtx);
        return CNET_E_BUSY;
    }

    bool was_empty = (c->tx_len == 0u);
    size_t first = CNET_WIFI_TX_CAP - c->tx_tail;
    if (first > n) {
        first = n;
    }
    memcpy(c->tx_buf + c->tx_tail, data, first);
    if (n > first) {
        memcpy(c->tx_buf, data + first, n - first);
    }
    c->tx_tail = (c->tx_tail + n) % CNET_WIFI_TX_CAP;
    c->tx_len += n;
    pthread_mutex_unlock(&st->mtx);

    if (was_empty) {
        wake_io(st);
    }
    return CNET_OK;
}

static void tcp_op_disconnect(void *conn)
{
    wifi_conn *c = (wifi_conn *)conn;
    if (!c || !c->owner) {
        return;
    }
    wifi_tcp_state *st = c->owner;
    bool need_wake = false;

    pthread_mutex_lock(&st->mtx);
    if (c->state == CONN_DEAD_WAIT_CORE) {
        c->state = CONN_FREE;
        c->want_close = false;
        c->tx_head = 0u;
        c->tx_tail = 0u;
        c->tx_len = 0u;
    } else if (c->state == CONN_OPEN || c->state == CONN_CONNECTING || c->state == CONN_WANT_CONNECT) {
        c->want_close = true;
        need_wake = true;
    }
    pthread_mutex_unlock(&st->mtx);

    if (need_wake) {
        wake_io(st);
    }
}

static size_t tcp_op_writable(void *conn)
{
    wifi_conn *c = (wifi_conn *)conn;
    if (!c || !c->owner) {
        return 0u;
    }
    wifi_tcp_state *st = c->owner;
    size_t avail = 0u;
    pthread_mutex_lock(&st->mtx);
    if (c->state == CONN_OPEN && !c->want_close && c->fd >= 0) {
        size_t cap = CNET_WIFI_TX_CAP;
#ifdef CNET_PROFILE_FULL
        if (cap > (size_t)CNET_MAX_FRAME * 2u) {
            cap = (size_t)CNET_MAX_FRAME * 2u;
        }
#endif
        if (c->tx_len < cap) {
            avail = cap - c->tx_len;
        }
    }
    pthread_mutex_unlock(&st->mtx);
    return avail;
}

static uint16_t tcp_op_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

static const cnet_link_ops s_wifi_tcp_ops = {
    sizeof(cnet_link_ops),
    "wifi-tcp",
    {
        .base_pref = 220u,
        .standby_mode = CNET_STBY_HOT,
        .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 1u,
        .power_units = 3u,
        .dial_delay_ms = 0u,
        .max_frame_hint = 0u,
        .reserved = 0u,
        .resource_mask = CNET_RES_RF_2G4,
        .bw_kbps = 10000u,
        .probe_ms = 500u,
        .dead_ms = 1500u,
        .setup_ms = 3000u,
    },
    tcp_op_open,
    tcp_op_close,
    tcp_op_connect,
    tcp_op_writable,
    tcp_op_send,
    tcp_op_disconnect,
    tcp_op_max_chunk
};

const cnet_link_ops *wifi_tcp_link_ops(void)
{
    return &s_wifi_tcp_ops;
}

#ifndef CNET_PROFILE_FULL
#  define CNET_LITE_WIFI_MAX 4u
static wifi_tcp_state s_lite_tcp_pool[CNET_LITE_WIFI_MAX];
static bool           s_lite_tcp_used[CNET_LITE_WIFI_MAX];
#endif

cnet_status wifi_tcp_create(cnet_ctx *ctx, const cnet_host *host, wifi_tcp_state **out)
{
    if (!ctx || !host || !out) {
        return CNET_E_INVAL;
    }
    wifi_tcp_state *st = NULL;
#ifdef CNET_PROFILE_FULL
    st = (wifi_tcp_state *)calloc(1u, sizeof(*st));
    if (!st) {
        return CNET_E_NOMEM;
    }
    st->tx_arena = (uint8_t *)calloc(CNET_WIFI_MAX_CONN, CNET_WIFI_TX_CAP);
    if (!st->tx_arena) {
        free(st);
        return CNET_E_NOMEM;
    }
    for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
        st->conns[i].tx_buf = st->tx_arena + i * CNET_WIFI_TX_CAP;
        st->conns[i].fd = -1;
        st->conns[i].owner = st;
    }
#else
    for (size_t slot = 0u; slot < CNET_LITE_WIFI_MAX; slot++) {
        if (!s_lite_tcp_used[slot]) {
            s_lite_tcp_used[slot] = true;
            st = &s_lite_tcp_pool[slot];
            break;
        }
    }
    if (!st) {
        return CNET_E_BUSY;
    }
    memset(st, 0, sizeof(*st));
    for (size_t i = 0u; i < CNET_WIFI_MAX_CONN; i++) {
        st->conns[i].fd = -1;
        st->conns[i].owner = st;
    }
#endif
    st->ctx = ctx;
    st->host = host;
    st->listen_fd = -1;
    st->wake_pipe[0] = -1;
    st->wake_pipe[1] = -1;
    if (pthread_mutex_init(&st->mtx, NULL) != 0) {
#ifdef CNET_PROFILE_FULL
        free(st->tx_arena);
        free(st);
#else
        for (size_t slot = 0u; slot < CNET_LITE_WIFI_MAX; slot++) {
            if (&s_lite_tcp_pool[slot] == st) {
                s_lite_tcp_used[slot] = false;
            }
        }
#endif
        return CNET_E_IO;
    }
    st->mtx_init = true;
    *out = st;
    return CNET_OK;
}

void wifi_tcp_destroy(wifi_tcp_state *st)
{
    if (!st) {
        return;
    }
    tcp_op_close(st->link, st);
    if (st->mtx_init) {
        pthread_mutex_destroy(&st->mtx);
        st->mtx_init = false;
    }
#ifdef CNET_PROFILE_FULL
    free(st->tx_arena);
    free(st);
#else
    for (size_t slot = 0u; slot < CNET_LITE_WIFI_MAX; slot++) {
        if (&s_lite_tcp_pool[slot] == st) {
            s_lite_tcp_used[slot] = false;
        }
    }
#endif
}

uint16_t wifi_tcp_bound_port(const wifi_tcp_state *st)
{
    return st ? st->bound_port : 0u;
}

void wifi_tcp_set_link(wifi_tcp_state *st, cnet_link *link)
{
    if (st) {
        st->link = link;
    }
}
