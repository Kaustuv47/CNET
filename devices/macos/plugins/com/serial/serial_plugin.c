#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnet/cnet_plugin.h"
#include "cnet_serial_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#if defined(__APPLE__)
#  include <IOKit/serial/ioss.h>
#endif

#define CNET_SER_MAX_PORTS 4u
#define CNET_SER_PATH_MAX  128u
#ifdef CNET_PROFILE_FULL
#  define CNET_SER_TX_CAP  16384u
#else
#  define CNET_SER_TX_CAP  4096u
#endif

typedef struct serial_port_conn {
    struct serial_state *owner;
    char                 path[CNET_SER_PATH_MAX];
    int                  fd;
    uint32_t             baud;
    uint32_t             next_open_ms;
    bool                 open_wait;
    bool                 active;

    cnet_ser_link        link_st;
    cnet_ser_rx          rx;

    uint32_t             pending_downs;
    bool                 want_core_reset;

    uint8_t              tx_buf[CNET_SER_TX_CAP];
    size_t               tx_head;
    size_t               tx_tail;
    size_t               tx_len;

    uint8_t              rx_pend[CNET_SER_DATA_MAX];
    size_t               rx_pend_len;
    uint32_t             rx_pause_until_ms;

    uint8_t              rd_buf[512];
    size_t               rd_pos;
    size_t               rd_len;
} serial_port_conn;

typedef struct serial_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;

    pthread_mutex_t  mtx;
    bool             mtx_init;
    pthread_t        io_thread;
    bool             running;
    bool             stopping;
    int              wake_pipe[2];

    serial_port_conn ports[CNET_SER_MAX_PORTS];
    size_t           n_ports;
} serial_state;

#ifndef CNET_PROFILE_FULL
static serial_state s_lite_serial_state;
static bool         s_lite_serial_used = false;
#endif

static uint32_t rng_epoch(const serial_state *st, uint32_t salt)
{
    uint32_t now = st->host ? st->host->now_ms() : 1u;
    uint32_t v = (now * 2654435761u) ^ (salt * 2246822519u) ^ 0xA55A1357u;
    return (v == 0u) ? 1u : v;
}

static void wake_io(serial_state *st)
{
    if (st && st->wake_pipe[1] >= 0) {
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

static void close_wake_pipe(serial_state *st)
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

static bool tx_push_locked(serial_port_conn *c, const uint8_t *wire, size_t n)
{
    if (n == 0u || n > CNET_SER_TX_CAP - c->tx_len) {
        return false;
    }
    size_t first = CNET_SER_TX_CAP - c->tx_tail;
    if (first > n) {
        first = n;
    }
    memcpy(c->tx_buf + c->tx_tail, wire, first);
    if (n > first) {
        memcpy(c->tx_buf, wire + first, n - first);
    }
    c->tx_tail = (c->tx_tail + n) % CNET_SER_TX_CAP;
    c->tx_len += n;
    return true;
}

static void queue_ctrl_hello_locked(serial_port_conn *c)
{
    uint8_t wire[CNET_SER_WIRE_MAX];
    size_t wlen = 0u;
    if (cnet_ser_link_encode_hello(&c->link_st, wire, sizeof(wire), &wlen)) {
        (void)tx_push_locked(c, wire, wlen);
    }
}

static void queue_ctrl_reset_locked(serial_port_conn *c)
{
    uint8_t wire[CNET_SER_WIRE_MAX];
    size_t wlen = 0u;
    if (cnet_ser_link_encode_reset(&c->link_st, wire, sizeof(wire), &wlen)) {
        (void)tx_push_locked(c, wire, wlen);
    }
}

static void configure_port_fd(int fd, uint32_t baud)
{
    (void)set_nonblock(fd);

    struct termios tio;
    if (tcgetattr(fd, &tio) == 0) {
        cfmakeraw(&tio);
        tio.c_cflag |= (tcflag_t)(CLOCAL | CREAD | CS8);
        tio.c_cflag &= (tcflag_t)~(PARENB | CSTOPB | HUPCL);
#ifdef CRTSCTS
        tio.c_cflag &= (tcflag_t)~CRTSCTS;
#endif
        tio.c_cc[VMIN] = 1;
        tio.c_cc[VTIME] = 0;

        speed_t sp = B115200;
        switch (baud) {
        case 9600u:   sp = B9600;   break;
        case 19200u:  sp = B19200;  break;
        case 38400u:  sp = B38400;  break;
        case 57600u:  sp = B57600;  break;
        case 115200u: sp = B115200; break;
#ifdef B230400
        case 230400u: sp = B230400; break;
#endif
        default:      sp = B115200; break;
        }
        (void)cfsetspeed(&tio, sp);
        (void)tcsetattr(fd, TCSANOW, &tio);

#if defined(__APPLE__) && defined(IOSSIOSPEED)
        if (baud > 230400u) {
            speed_t exact = (speed_t)baud;
            (void)ioctl(fd, IOSSIOSPEED, &exact);
        }
#endif
    }

#if defined(TIOCMGET) && defined(TIOCMSET)
    /* Keep DTR and RTS matched (both cleared) so ESP32 auto-reset circuit runs normally. */
    int mstat = 0;
    if (ioctl(fd, TIOCMGET, &mstat) == 0) {
        mstat &= ~(TIOCM_DTR | TIOCM_RTS);
        (void)ioctl(fd, TIOCMSET, &mstat);
    }
#endif
    (void)tcflush(fd, TCIOFLUSH);
}

static void fill_serial_addr(const serial_port_conn *c, cnet_addr *addr)
{
    memset(addr, 0, sizeof(*addr));
    addr->kind = 4u; /* serial */
    size_t plen = strlen(c->path);
    size_t copy = (plen > sizeof(addr->bytes)) ? sizeof(addr->bytes) : plen;
    addr->len = (uint8_t)copy;
    if (copy > 0u) {
        memcpy(addr->bytes, c->path, copy);
    }
    snprintf(addr->name, sizeof(addr->name), "serial");
}

static void close_port_fd(serial_state *st, serial_port_conn *c, cnet_status reason, const char *why)
{
    int close_fd = -1;
    bool notify_down = false;

    pthread_mutex_lock(&st->mtx);
    if (c->fd >= 0) {
        close_fd = c->fd;
        c->fd = -1;
    }
    if (c->link_st.up) {
        notify_down = true;
        c->pending_downs++;
    }
    cnet_ser_link_reset(&c->link_st, rng_epoch(st, c->link_st.my_epoch), st->host->now_ms());
    cnet_ser_rx_reset(&c->rx);
    c->tx_head = 0u;
    c->tx_tail = 0u;
    c->tx_len = 0u;
    c->rx_pend_len = 0u;
    c->rx_pause_until_ms = 0u;
    c->rd_pos = 0u;
    c->rd_len = 0u;
    c->want_core_reset = false;
    c->open_wait = true;
    c->next_open_ms = st->host->now_ms() + 500u;
    pthread_mutex_unlock(&st->mtx);

    if (close_fd >= 0) {
        close(close_fd);
        st->host->log(1 /* WARN */, "link", "serial closed %s (%s)", c->path, why ? why : "?");
    }
    if (notify_down && st->link) {
        st->host->link_conn_down(st->link, c, reason);
    }
}

static void try_open_ports(serial_state *st, uint32_t now_ms)
{
    for (size_t i = 0u; i < st->n_ports; i++) {
        serial_port_conn *c = &st->ports[i];
        if (c->fd >= 0 || (c->open_wait && (int32_t)(now_ms - c->next_open_ms) < 0)) {
            continue;
        }
        int fd = open(c->path, O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (fd < 0) {
            c->open_wait = true;
            c->next_open_ms = now_ms + 500u;
            continue;
        }
        c->open_wait = false;
        configure_port_fd(fd, c->baud);

        pthread_mutex_lock(&st->mtx);
        c->fd = fd;
        cnet_ser_rx_reset(&c->rx);
        cnet_ser_link_reset(&c->link_st, rng_epoch(st, (uint32_t)i + 1u), now_ms);
        c->tx_head = 0u;
        c->tx_tail = 0u;
        c->tx_len = 0u;
        c->rx_pend_len = 0u;
        c->rx_pause_until_ms = 0u;
        c->rd_pos = 0u;
        c->rd_len = 0u;
        c->want_core_reset = false;
        queue_ctrl_hello_locked(c);
        pthread_mutex_unlock(&st->mtx);

        st->host->log(2 /* INFO */, "link", "serial opened %s (%u baud)",
                      c->path, (unsigned)c->baud);
    }
}

static void apply_link_actions(serial_state *st, serial_port_conn *c, uint32_t act)
{
    if ((act & CNET_SER_ACT_DOWN) != 0u) {
        pthread_mutex_lock(&st->mtx);
        c->pending_downs++;
        c->rx_pend_len = 0u;
        c->rd_pos = 0u;
        c->rd_len = 0u;
        c->tx_head = 0u;
        c->tx_tail = 0u;
        c->tx_len = 0u;
        if ((act & CNET_SER_ACT_SEND_HELLO) != 0u) {
            queue_ctrl_hello_locked(c);
        }
        pthread_mutex_unlock(&st->mtx);

        if (st->link) {
            st->host->link_conn_down(st->link, c, CNET_E_PEERLOST);
        }
        return;
    }

    if ((act & CNET_SER_ACT_SEND_HELLO) != 0u) {
        pthread_mutex_lock(&st->mtx);
        queue_ctrl_hello_locked(c);
        pthread_mutex_unlock(&st->mtx);
    }

    if ((act & CNET_SER_ACT_UP) != 0u && st->link) {
        pthread_mutex_lock(&st->mtx);
        bool init = c->link_st.initiator;
        pthread_mutex_unlock(&st->mtx);

        cnet_addr raddr;
        fill_serial_addr(c, &raddr);
        if (st->host->link_conn_up(st->link, c, init, &raddr) != CNET_OK) {
            pthread_mutex_lock(&st->mtx);
            cnet_ser_link_reset(&c->link_st, rng_epoch(st, c->link_st.my_epoch), st->host->now_ms());
            pthread_mutex_unlock(&st->mtx);
        }
    }
}

static void handle_serial_packet(serial_state *st, serial_port_conn *c, uint8_t pkt_type,
                                 const uint8_t *payload, size_t plen, uint32_t now_ms)
{
    if (pkt_type == CNET_SER_PKT_HELLO) {
        pthread_mutex_lock(&st->mtx);
        uint32_t act = cnet_ser_link_on_hello(&c->link_st, payload, plen,
                                              rng_epoch(st, c->link_st.my_epoch), now_ms);
        pthread_mutex_unlock(&st->mtx);
        apply_link_actions(st, c, act);
        return;
    }

    if (pkt_type == CNET_SER_PKT_RESET) {
        pthread_mutex_lock(&st->mtx);
        uint32_t act = cnet_ser_link_on_reset(&c->link_st, payload, plen,
                                              rng_epoch(st, c->link_st.my_epoch), now_ms);
        pthread_mutex_unlock(&st->mtx);
        apply_link_actions(st, c, act);
        return;
    }

    if (pkt_type == CNET_SER_PKT_DATA && plen > 0u) {
        pthread_mutex_lock(&st->mtx);
        bool is_up = c->link_st.up;
        pthread_mutex_unlock(&st->mtx);
        if (!is_up || !st->link) {
            return;
        }
        cnet_status rxst = st->host->link_rx(st->link, c, payload, plen);
        if (rxst == CNET_E_BUSY) {
            memcpy(c->rx_pend, payload, plen);
            c->rx_pend_len = plen;
            c->rx_pause_until_ms = now_ms + 5u;
        }
    }
}

static void flush_tx_conn(serial_state *st, serial_port_conn *c)
{
    for (;;) {
        uint8_t chunk[512];
        size_t n = 0u;
        int fd = -1;

        pthread_mutex_lock(&st->mtx);
        fd = c->fd;
        if (fd < 0 || c->tx_len == 0u) {
            pthread_mutex_unlock(&st->mtx);
            return;
        }
        n = (c->tx_len < sizeof(chunk)) ? c->tx_len : sizeof(chunk);
        size_t first = CNET_SER_TX_CAP - c->tx_head;
        if (first >= n) {
            memcpy(chunk, c->tx_buf + c->tx_head, n);
        } else {
            memcpy(chunk, c->tx_buf + c->tx_head, first);
            memcpy(chunk + first, c->tx_buf, n - first);
        }
        pthread_mutex_unlock(&st->mtx);

        ssize_t wr = write(fd, chunk, n);
        if (wr > 0) {
            pthread_mutex_lock(&st->mtx);
            c->tx_head = (c->tx_head + (size_t)wr) % CNET_SER_TX_CAP;
            c->tx_len -= (size_t)wr;
            pthread_mutex_unlock(&st->mtx);
            if ((size_t)wr < n) {
                return;
            }
        } else if (wr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            return;
        } else {
            char ebuf[32];
            snprintf(ebuf, sizeof(ebuf), "write errno=%d", errno);
            close_port_fd(st, c, CNET_E_PEERLOST, ebuf);
            return;
        }
    }
}

static void *serial_io_thread(void *arg)
{
    serial_state *st = (serial_state *)arg;

    for (;;) {
        pthread_mutex_lock(&st->mtx);
        bool stopping = st->stopping;
        pthread_mutex_unlock(&st->mtx);
        if (stopping) {
            break;
        }

        uint32_t now_ms = st->host->now_ms();
        try_open_ports(st, now_ms);

        struct pollfd pfds[1u + CNET_SER_MAX_PORTS];
        int pfd_port[CNET_SER_MAX_PORTS];
        size_t nfds = 0u;

        pfds[nfds].fd = st->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        bool need_fast_poll = false;
        for (size_t i = 0u; i < st->n_ports; i++) {
            serial_port_conn *c = &st->ports[i];

            pthread_mutex_lock(&st->mtx);
            bool do_reset = c->want_core_reset;
            if (do_reset) {
                c->want_core_reset = false;
                if (c->link_st.up) {
                    queue_ctrl_reset_locked(c);
                }
                cnet_ser_link_reset(&c->link_st, rng_epoch(st, c->link_st.my_epoch), now_ms);
                c->rx_pend_len = 0u;
            }
            uint32_t tick_act = (c->fd >= 0) ? cnet_ser_link_tick(&c->link_st, now_ms) : CNET_SER_ACT_NONE;
            int fd = c->fd;
            bool has_tx = (c->tx_len > 0u);
            bool rx_paused = (c->rx_pend_len > 0u);
            bool has_unparsed_rd = (c->rd_pos < c->rd_len);
            bool is_up = c->link_st.up;
            pthread_mutex_unlock(&st->mtx);

            if (tick_act != CNET_SER_ACT_NONE) {
                apply_link_actions(st, c, tick_act);
                pthread_mutex_lock(&st->mtx);
                has_tx = (c->tx_len > 0u);
                pthread_mutex_unlock(&st->mtx);
            }

            if (!is_up || rx_paused || has_unparsed_rd) {
                need_fast_poll = true;
            }

            if (fd >= 0) {
                short ev = 0;
                if (!rx_paused && !has_unparsed_rd) {
                    ev |= POLLIN;
                }
                if (has_tx) {
                    ev |= POLLOUT;
                }
                pfds[nfds].fd = fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                pfd_port[nfds - 1u] = (int)i;
                nfds++;
            }
        }

        int wait_ms = need_fast_poll ? 20 : 100;
        int rc = poll(pfds, (nfds_t)nfds, wait_ms);
        if (rc < 0 && errno != EINTR) {
            break;
        }
        if ((pfds[0].revents & POLLIN) != 0) {
            drain_wake(st->wake_pipe[0]);
        }

        now_ms = st->host->now_ms();

        /* Retry any backpressured RX packet and drain any leftover unparsed read bytes */
        for (size_t i = 0u; i < st->n_ports; i++) {
            serial_port_conn *c = &st->ports[i];
            if (c->rx_pend_len > 0u && (int32_t)(now_ms - c->rx_pause_until_ms) >= 0) {
                pthread_mutex_lock(&st->mtx);
                bool up = c->link_st.up;
                pthread_mutex_unlock(&st->mtx);
                if (!up) {
                    c->rx_pend_len = 0u;
                } else if (st->link && st->host->link_rx(st->link, c, c->rx_pend, c->rx_pend_len) == CNET_OK) {
                    c->rx_pend_len = 0u;
                } else {
                    c->rx_pause_until_ms = now_ms + 5u;
                }
            }
            while (c->fd >= 0 && c->rx_pend_len == 0u && c->rd_pos < c->rd_len) {
                uint8_t ptype = 0u;
                const uint8_t *pp = NULL;
                size_t plen = 0u;
                uint8_t bval = c->rd_buf[c->rd_pos++];
                if (cnet_ser_rx_feed_byte(&c->rx, bval, &ptype, &pp, &plen) == CNET_SER_RX_PACKET) {
                    handle_serial_packet(st, c, ptype, pp, plen, now_ms);
                }
            }
        }

        for (size_t k = 1u; k < nfds; k++) {
            serial_port_conn *c = &st->ports[pfd_port[k - 1u]];
            if ((pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                char wbuf[32];
                snprintf(wbuf, sizeof(wbuf), "poll revents=0x%x", (unsigned)pfds[k].revents);
                close_port_fd(st, c, CNET_E_PEERLOST, wbuf);
                continue;
            }
            if ((pfds[k].revents & POLLOUT) != 0) {
                flush_tx_conn(st, c);
            }
            if ((pfds[k].revents & POLLIN) != 0 && c->rx_pend_len == 0u && c->rd_pos >= c->rd_len) {
                for (;;) {
                    if (c->rx_pend_len > 0u || c->rd_pos < c->rd_len) {
                        break;
                    }
                    pthread_mutex_lock(&st->mtx);
                    int fd = c->fd;
                    pthread_mutex_unlock(&st->mtx);
                    if (fd < 0) {
                        break;
                    }
                    ssize_t rd = read(fd, c->rd_buf, sizeof(c->rd_buf));
                    if (rd > 0) {
                        c->rd_pos = 0u;
                        c->rd_len = (size_t)rd;
                        while (c->rd_pos < c->rd_len && c->rx_pend_len == 0u) {
                            uint8_t ptype = 0u;
                            const uint8_t *pp = NULL;
                            size_t plen = 0u;
                            uint8_t bval = c->rd_buf[c->rd_pos++];
                            if (cnet_ser_rx_feed_byte(&c->rx, bval, &ptype, &pp, &plen) == CNET_SER_RX_PACKET) {
                                handle_serial_packet(st, c, ptype, pp, plen, now_ms);
                            }
                        }
                    } else if (rd == 0) {
                        close_port_fd(st, c, CNET_E_PEERLOST, "read EOF");
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        break;
                    } else {
                        char ebuf[32];
                        snprintf(ebuf, sizeof(ebuf), "read errno=%d", errno);
                        close_port_fd(st, c, CNET_E_PEERLOST, ebuf);
                        break;
                    }
                }
            }
        }
    }
    return NULL;
}

static cnet_status serial_op_open(cnet_link *l, void *user)
{
    serial_state *st = (serial_state *)user;
    if (!st || st->running) {
        return CNET_E_STATE;
    }
    st->link = l;
    if (pipe(st->wake_pipe) != 0) {
        return CNET_E_IO;
    }
    (void)set_nonblock(st->wake_pipe[0]);
    (void)set_nonblock(st->wake_pipe[1]);

    st->stopping = false;
    if (pthread_create(&st->io_thread, NULL, serial_io_thread, st) != 0) {
        close_wake_pipe(st);
        return CNET_E_IO;
    }
    st->running = true;
    return CNET_OK;
}

static void serial_op_close(cnet_link *l, void *user)
{
    (void)l;
    serial_state *st = (serial_state *)user;
    if (!st) {
        return;
    }
    if (st->running) {
        pthread_mutex_lock(&st->mtx);
        for (size_t i = 0u; i < st->n_ports; i++) {
            serial_port_conn *c = &st->ports[i];
            if (c->fd >= 0 && c->link_st.up) {
                uint8_t wire[CNET_SER_WIRE_MAX];
                size_t wlen = 0u;
                if (cnet_ser_link_encode_reset(&c->link_st, wire, sizeof(wire), &wlen)) {
                    ssize_t r = write(c->fd, wire, wlen);
                    (void)r;
                }
            }
        }
        st->stopping = true;
        pthread_mutex_unlock(&st->mtx);
        wake_io(st);
        pthread_join(st->io_thread, NULL);
        st->running = false;
    }

    for (size_t i = 0u; i < st->n_ports; i++) {
        if (st->ports[i].fd >= 0) {
            close(st->ports[i].fd);
            st->ports[i].fd = -1;
        }
        st->ports[i].rx_pend_len = 0u;
        st->ports[i].tx_head = 0u;
        st->ports[i].tx_tail = 0u;
        st->ports[i].tx_len = 0u;
    }
    close_wake_pipe(st);
}

static cnet_status serial_op_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    (void)l;
    (void)user;
    (void)peer;
    return CNET_E_UNSUPPORTED;
}

static cnet_status serial_op_send(void *conn, const uint8_t *data, size_t n)
{
    serial_port_conn *c = (serial_port_conn *)conn;
    if (!c || !c->owner || (!data && n > 0u)) {
        return CNET_E_INVAL;
    }
    if (n == 0u) {
        return CNET_OK;
    }
    serial_state *st = c->owner;

    size_t total_enc = 0u;
    size_t off = 0u;
    while (off < n) {
        size_t chunk = n - off;
        if (chunk > CNET_SER_DATA_MAX) {
            chunk = CNET_SER_DATA_MAX;
        }
        total_enc += cnet_ser_encoded_size(CNET_SER_PKT_DATA, data + off, chunk);
        off += chunk;
    }

    pthread_mutex_lock(&st->mtx);
    if (c->fd < 0 || !c->link_st.up || c->want_core_reset) {
        pthread_mutex_unlock(&st->mtx);
        return CNET_E_PEERLOST;
    }
    if (total_enc > CNET_SER_TX_CAP - c->tx_len) {
        pthread_mutex_unlock(&st->mtx);
        return CNET_E_BUSY;
    }

    bool was_empty = (c->tx_len == 0u);
    off = 0u;
    while (off < n) {
        size_t chunk = n - off;
        if (chunk > CNET_SER_DATA_MAX) {
            chunk = CNET_SER_DATA_MAX;
        }
        uint8_t wire[CNET_SER_WIRE_MAX];
        size_t wlen = 0u;
        if (!cnet_ser_encode_packet(CNET_SER_PKT_DATA, data + off, chunk, wire, sizeof(wire), &wlen) ||
            !tx_push_locked(c, wire, wlen)) {
            pthread_mutex_unlock(&st->mtx);
            return CNET_E_IO;
        }
        off += chunk;
    }
    pthread_mutex_unlock(&st->mtx);

    if (was_empty) {
        wake_io(st);
    }
    return CNET_OK;
}

static void serial_op_disconnect(void *conn)
{
    serial_port_conn *c = (serial_port_conn *)conn;
    if (!c || !c->owner) {
        return;
    }
    serial_state *st = c->owner;
    bool need_wake = false;

    pthread_mutex_lock(&st->mtx);
    if (c->pending_downs > 0u) {
        c->pending_downs--;
    } else if (c->fd >= 0) {
        c->want_core_reset = true;
        need_wake = true;
    }
    pthread_mutex_unlock(&st->mtx);

    if (need_wake) {
        wake_io(st);
    }
}

static size_t serial_op_writable(void *conn)
{
    serial_port_conn *c = (serial_port_conn *)conn;
    if (!c || !c->owner) {
        return 0u;
    }
    serial_state *st = c->owner;
    size_t avail = 0u;
    pthread_mutex_lock(&st->mtx);
    if (c->fd >= 0 && c->link_st.up && !c->want_core_reset && c->tx_len < CNET_SER_TX_CAP) {
        size_t free_b = CNET_SER_TX_CAP - c->tx_len;
        if (free_b > 64u) {
            avail = free_b - (free_b / 16u) - 32u;
        }
    }
    pthread_mutex_unlock(&st->mtx);
    return avail;
}

static uint16_t serial_op_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

static const cnet_link_ops s_serial_link_ops = {
    sizeof(cnet_link_ops),
    "serial",
    {
        .base_pref = 200u,
        .standby_mode = CNET_STBY_HOT,
        .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 0u,
        .power_units = 0u,
        .dial_delay_ms = 0u,
        .max_frame_hint = 0u,
        .reserved = 0u,
        .resource_mask = 0u,
        .bw_kbps = 115u,
        .probe_ms = 500u,
        .dead_ms = 1500u,
        .setup_ms = 3000u,
    },
    serial_op_open,
    serial_op_close,
    serial_op_connect,
    serial_op_writable,
    serial_op_send,
    serial_op_disconnect,
    serial_op_max_chunk
};

static bool parse_ports_csv(const char *csv, serial_state *st, uint32_t baud, uint8_t role)
{
    if (!csv || csv[0] == '\0') {
        return false;
    }
    const char *p = csv;
    while (*p != '\0' && st->n_ports < CNET_SER_MAX_PORTS) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        while (len > 0u && (*p == ' ' || *p == '\t')) {
            p++;
            len--;
        }
        while (len > 0u && (p[len - 1u] == ' ' || p[len - 1u] == '\t')) {
            len--;
        }
        if (len > 0u && len < CNET_SER_PATH_MAX) {
            serial_port_conn *c = &st->ports[st->n_ports++];
            memset(c, 0, sizeof(*c));
            c->owner = st;
            c->fd = -1;
            c->baud = baud;
            memcpy(c->path, p, len);
            c->path[len] = '\0';
            cnet_ser_rx_init(&c->rx);
            cnet_ser_link_init(&c->link_st, role, rng_epoch(st, (uint32_t)st->n_ports),
                               st->host->now_ms());
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }
    return st->n_ports > 0u;
}

static cnet_status serial_plugin_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    const char *ports_cfg = host->cfg_get(ctx, "serial.ports");
    if (!ports_cfg || ports_cfg[0] == '\0') {
        ports_cfg = host->cfg_get(ctx, "serial.port");
    }
    if (!ports_cfg || ports_cfg[0] == '\0') {
        *state = NULL;
        return CNET_OK;
    }

    uint32_t baud = 115200u;
    const char *baud_s = host->cfg_get(ctx, "serial.baud");
    if (baud_s && baud_s[0] != '\0') {
        unsigned long b = strtoul(baud_s, NULL, 10);
        if (b > 0ul && b <= 4000000ul) {
            baud = (uint32_t)b;
        }
    }

    uint8_t role = (CNET_PROFILE_ID == CNET_PROFILE_ID_FULL)
                       ? (uint8_t)CNET_SER_ROLE_INITIATOR
                       : (uint8_t)CNET_SER_ROLE_RESPONDER;
    const char *role_s = host->cfg_get(ctx, "serial.role");
    if (role_s && role_s[0] != '\0') {
        if (strcmp(role_s, "initiator") == 0) {
            role = (uint8_t)CNET_SER_ROLE_INITIATOR;
        } else if (strcmp(role_s, "responder") == 0) {
            role = (uint8_t)CNET_SER_ROLE_RESPONDER;
        } else if (strcmp(role_s, "auto") == 0) {
            role = (uint8_t)CNET_SER_ROLE_AUTO;
        }
    }

    serial_state *st = NULL;
#ifdef CNET_PROFILE_FULL
    st = (serial_state *)calloc(1u, sizeof(*st));
    if (!st) {
        return CNET_E_NOMEM;
    }
#else
    if (s_lite_serial_used) {
        return CNET_E_BUSY;
    }
    st = &s_lite_serial_state;
    memset(st, 0, sizeof(*st));
    s_lite_serial_used = true;
#endif

    st->ctx = ctx;
    st->host = host;
    st->wake_pipe[0] = -1;
    st->wake_pipe[1] = -1;
    for (size_t i = 0u; i < CNET_SER_MAX_PORTS; i++) {
        st->ports[i].fd = -1;
    }

    if (!parse_ports_csv(ports_cfg, st, baud, role)) {
#ifdef CNET_PROFILE_FULL
        free(st);
#else
        s_lite_serial_used = false;
#endif
        *state = NULL;
        return CNET_OK;
    }

    if (pthread_mutex_init(&st->mtx, NULL) != 0) {
#ifdef CNET_PROFILE_FULL
        free(st);
#else
        s_lite_serial_used = false;
#endif
        return CNET_E_IO;
    }
    st->mtx_init = true;

    cnet_status rc = host->link_register(ctx, &s_serial_link_ops, st, &st->link);
    if (rc != CNET_OK) {
        pthread_mutex_destroy(&st->mtx);
#ifdef CNET_PROFILE_FULL
        free(st);
#else
        s_lite_serial_used = false;
#endif
        return rc;
    }

    *state = st;
    return CNET_OK;
}

static void serial_plugin_stop(void *state)
{
    serial_state *st = (serial_state *)state;
    if (!st) {
        return;
    }
    serial_op_close(st->link, st);
    if (st->mtx_init) {
        pthread_mutex_destroy(&st->mtx);
        st->mtx_init = false;
    }
#ifdef CNET_PROFILE_FULL
    free(st);
#else
    s_lite_serial_used = false;
#endif
}

static const cnet_plugin s_serial_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_COM,
    "serial",
    "1.0.0",
    serial_plugin_init,
    NULL,
    serial_plugin_stop,
    NULL
};

CNET_COM_PLUGIN(serial, s_serial_plugin)
