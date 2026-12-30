#include "wifi_internal.h"

#if defined(__APPLE__)

#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <dns_sd.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MDNS_MAX_PEERS 32u

typedef struct mdns_peer {
    bool             used;
    bool             resolved;
    bool             reported;
    char             svc_name[128];
    char             regtype[64];
    char             domain[64];
    uint16_t         port_be;
    cnet_addr        addr;
    DNSServiceRef    res_ref;
    DNSServiceRef    addr_ref;
    wifi_mdns_state *ms;
} mdns_peer;

struct wifi_mdns_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    uint16_t         port;
    bool             has_self_id;
    uint8_t          self_id[CNET_NODE_ID_LEN];
    char             self_name[CNET_NAME_MAX + 1];
    DNSServiceRef    reg_ref;
    DNSServiceRef    browse_ref;
    int              wake_pipe[2];
    bool             stopping;
    bool             thread_running;
    pthread_t        thread;
    mdns_peer        peers[MDNS_MAX_PEERS];
};

static int hex_val(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

static bool parse_hex_id(const char *s, size_t n, uint8_t out[CNET_NODE_ID_LEN])
{
    if (!s || n != CNET_NODE_ID_LEN * 2u) {
        return false;
    }
    for (size_t i = 0u; i < CNET_NODE_ID_LEN; i++) {
        int hi = hex_val(s[i * 2u]);
        int lo = hex_val(s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void free_peer_slot(mdns_peer *p)
{
    if (p->addr_ref) {
        DNSServiceRefDeallocate(p->addr_ref);
        p->addr_ref = NULL;
    }
    if (p->res_ref) {
        DNSServiceRefDeallocate(p->res_ref);
        p->res_ref = NULL;
    }
    memset(p, 0, sizeof(*p));
}

static mdns_peer *find_peer(wifi_mdns_state *ms, const char *name, const char *type, const char *dom)
{
    for (size_t i = 0u; i < MDNS_MAX_PEERS; i++) {
        mdns_peer *p = &ms->peers[i];
        if (p->used && strcmp(p->svc_name, name) == 0 &&
            strcmp(p->regtype, type) == 0 && strcmp(p->domain, dom) == 0) {
            return p;
        }
    }
    return NULL;
}

static void DNSSD_API addrinfo_cb(DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
                                  DNSServiceErrorType errorCode, const char *hostname,
                                  const struct sockaddr *address, uint32_t ttl, void *context)
{
    (void)sdRef;
    (void)interfaceIndex;
    (void)hostname;
    (void)ttl;
    mdns_peer *p = (mdns_peer *)context;
    if (!p || !p->ms) {
        return;
    }
    if (errorCode != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsAdd) ||
        !address || address->sa_family != AF_INET) {
        return;
    }
    if (p->reported) {
        return;
    }
    const struct sockaddr_in *sin = (const struct sockaddr_in *)address;
    p->addr.kind = 1u;
    p->addr.len = 6u;
    memcpy(p->addr.bytes, &sin->sin_addr.s_addr, 4u);
    memcpy(p->addr.bytes + 4u, &p->port_be, 2u);
    p->reported = true;
    p->ms->host->link_peer_found(p->ms->link, &p->addr);
}

static void DNSSD_API resolve_cb(DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
                                 DNSServiceErrorType errorCode, const char *fullname,
                                 const char *hosttarget, uint16_t port,
                                 uint16_t txtLen, const unsigned char *txtRecord, void *context)
{
    (void)sdRef;
    (void)flags;
    (void)fullname;
    mdns_peer *p = (mdns_peer *)context;
    if (!p || !p->ms || errorCode != kDNSServiceErr_NoError || !hosttarget) {
        return;
    }

    p->port_be = port;
    memset(&p->addr, 0, sizeof(p->addr));

    uint8_t val_len = 0u;
    const void *val = TXTRecordGetValuePtr(txtLen, txtRecord, "id", &val_len);
    if (val && val_len == 16u) {
        if (parse_hex_id((const char *)val, val_len, p->addr.node_id)) {
            p->addr.has_node_id = true;
            if (p->ms->has_self_id &&
                memcmp(p->addr.node_id, p->ms->self_id, CNET_NODE_ID_LEN) == 0) {
                return;
            }
        }
    }

    val = TXTRecordGetValuePtr(txtLen, txtRecord, "n", &val_len);
    if (val && val_len > 0u) {
        size_t cl = (val_len > CNET_NAME_MAX) ? CNET_NAME_MAX : val_len;
        memcpy(p->addr.name, val, cl);
        p->addr.name[cl] = '\0';
    }

    if (p->addr_ref) {
        DNSServiceRefDeallocate(p->addr_ref);
        p->addr_ref = NULL;
    }
    p->resolved = true;
    (void)DNSServiceGetAddrInfo(&p->addr_ref, 0u, interfaceIndex, kDNSServiceProtocol_IPv4,
                                hosttarget, addrinfo_cb, p);
}

static void DNSSD_API browse_cb(DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
                                DNSServiceErrorType errorCode, const char *serviceName,
                                const char *regtype, const char *replyDomain, void *context)
{
    (void)sdRef;
    wifi_mdns_state *ms = (wifi_mdns_state *)context;
    if (!ms || errorCode != kDNSServiceErr_NoError || !serviceName || !regtype || !replyDomain) {
        return;
    }

    mdns_peer *p = find_peer(ms, serviceName, regtype, replyDomain);
    if ((flags & kDNSServiceFlagsAdd) != 0u) {
        if (!p) {
            for (size_t i = 0u; i < MDNS_MAX_PEERS; i++) {
                if (!ms->peers[i].used) {
                    p = &ms->peers[i];
                    break;
                }
            }
        }
        if (!p) {
            return;
        }
        if (!p->used) {
            memset(p, 0, sizeof(*p));
            p->used = true;
            p->ms = ms;
            snprintf(p->svc_name, sizeof(p->svc_name), "%s", serviceName);
            snprintf(p->regtype, sizeof(p->regtype), "%s", regtype);
            snprintf(p->domain, sizeof(p->domain), "%s", replyDomain);
        }
        if (!p->res_ref) {
            (void)DNSServiceResolve(&p->res_ref, 0u, interfaceIndex, serviceName, regtype,
                                    replyDomain, resolve_cb, p);
        }
    } else if (p) {
        if (p->reported) {
            ms->host->link_peer_lost(ms->link, &p->addr);
        }
        free_peer_slot(p);
    }
}

static void DNSSD_API register_cb(DNSServiceRef sdRef, DNSServiceFlags flags,
                                  DNSServiceErrorType errorCode, const char *name,
                                  const char *regtype, const char *domain, void *context)
{
    (void)sdRef;
    (void)flags;
    (void)regtype;
    (void)domain;
    wifi_mdns_state *ms = (wifi_mdns_state *)context;
    if (ms && errorCode != kDNSServiceErr_NoError) {
        ms->host->log(1 /* WARN */, "link", "mdns register failed for %s: %d",
                      name ? name : "?", (int)errorCode);
    }
}

static void *mdns_thread_fn(void *arg)
{
    wifi_mdns_state *ms = (wifi_mdns_state *)arg;

    for (;;) {
        if (ms->stopping) {
            break;
        }
        struct pollfd pfds[3u + MDNS_MAX_PEERS * 2u];
        DNSServiceRef refs[3u + MDNS_MAX_PEERS * 2u];
        size_t nfds = 0u;

        pfds[nfds].fd = ms->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        refs[nfds] = NULL;
        nfds++;

        if (ms->reg_ref) {
            int fd = DNSServiceRefSockFD(ms->reg_ref);
            if (fd >= 0) {
                pfds[nfds].fd = fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                refs[nfds] = ms->reg_ref;
                nfds++;
            }
        }
        if (ms->browse_ref) {
            int fd = DNSServiceRefSockFD(ms->browse_ref);
            if (fd >= 0) {
                pfds[nfds].fd = fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                refs[nfds] = ms->browse_ref;
                nfds++;
            }
        }
        for (size_t i = 0u; i < MDNS_MAX_PEERS; i++) {
            mdns_peer *p = &ms->peers[i];
            if (!p->used) {
                continue;
            }
            if (p->res_ref) {
                int fd = DNSServiceRefSockFD(p->res_ref);
                if (fd >= 0) {
                    pfds[nfds].fd = fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    refs[nfds] = p->res_ref;
                    nfds++;
                }
            }
            if (p->addr_ref) {
                int fd = DNSServiceRefSockFD(p->addr_ref);
                if (fd >= 0) {
                    pfds[nfds].fd = fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    refs[nfds] = p->addr_ref;
                    nfds++;
                }
            }
        }

        int rc = poll(pfds, (nfds_t)nfds, 250);
        if (rc < 0 && errno != EINTR) {
            break;
        }
        if ((pfds[0].revents & POLLIN) != 0) {
            uint8_t tmp[32];
            while (read(ms->wake_pipe[0], tmp, sizeof(tmp)) > 0) {
            }
        }
        for (size_t k = 1u; k < nfds; k++) {
            if ((pfds[k].revents & POLLIN) != 0 && refs[k]) {
                if (DNSServiceProcessResult(refs[k]) != kDNSServiceErr_NoError) {
                    if (refs[k] == ms->browse_ref) {
                        DNSServiceRefDeallocate(ms->browse_ref);
                        ms->browse_ref = NULL;
                    } else if (refs[k] == ms->reg_ref) {
                        DNSServiceRefDeallocate(ms->reg_ref);
                        ms->reg_ref = NULL;
                    }
                }
            }
        }
    }
    return NULL;
}

cnet_status wifi_mdns_start(cnet_ctx *ctx, const cnet_host *host, cnet_link *link,
                            uint16_t port, wifi_mdns_state **out)
{
    if (!ctx || !host || !link || !out) {
        return CNET_E_INVAL;
    }
    *out = NULL;

    const char *enabled = host->cfg_get(ctx, "wifi.mdns");
    if (enabled && (strcmp(enabled, "0") == 0 || strcmp(enabled, "false") == 0 ||
                    strcmp(enabled, "off") == 0)) {
        return CNET_OK;
    }

    wifi_mdns_state *ms = (wifi_mdns_state *)calloc(1u, sizeof(*ms));
    if (!ms) {
        return CNET_E_NOMEM;
    }
    ms->ctx = ctx;
    ms->host = host;
    ms->link = link;
    ms->port = port;
    ms->wake_pipe[0] = -1;
    ms->wake_pipe[1] = -1;

    if (pipe(ms->wake_pipe) != 0) {
        free(ms);
        return CNET_OK;
    }
    (void)fcntl(ms->wake_pipe[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(ms->wake_pipe[1], F_SETFL, O_NONBLOCK);

    const char *nid_hex = host->cfg_get(ctx, "node.id");
    char id_buf[17] = "0000000000000000";
    if (nid_hex && parse_hex_id(nid_hex, strlen(nid_hex), ms->self_id)) {
        ms->has_self_id = true;
        memcpy(id_buf, nid_hex, 16u);
        id_buf[16] = '\0';
    }

    const char *nname = host->cfg_get(ctx, "node.name");
    if (nname && nname[0] != '\0') {
        snprintf(ms->self_name, sizeof(ms->self_name), "%s", nname);
    } else {
        snprintf(ms->self_name, sizeof(ms->self_name), "cnet-%u", (unsigned)port);
    }

    const char *prof = host->cfg_get(ctx, "node.profile");
    const char *p_val = (prof && strcmp(prof, "0") == 0) ? "0" : "1";

    TXTRecordRef txt;
    char txt_storage[128];
    TXTRecordCreate(&txt, (uint16_t)sizeof(txt_storage), txt_storage);
    (void)TXTRecordSetValue(&txt, "v", 1u, "1");
    (void)TXTRecordSetValue(&txt, "id", 16u, id_buf);
    (void)TXTRecordSetValue(&txt, "p", 1u, p_val);
    (void)TXTRecordSetValue(&txt, "n", (uint8_t)strlen(ms->self_name), ms->self_name);

    DNSServiceErrorType rerr = DNSServiceRegister(&ms->reg_ref, 0u, 0u, ms->self_name,
                                                  "_cnet._tcp", NULL, NULL, htons(port),
                                                  TXTRecordGetLength(&txt), TXTRecordGetBytesPtr(&txt),
                                                  register_cb, ms);
    TXTRecordDeallocate(&txt);

    DNSServiceErrorType berr = DNSServiceBrowse(&ms->browse_ref, 0u, 0u, "_cnet._tcp",
                                                NULL, browse_cb, ms);
    if (rerr != kDNSServiceErr_NoError && berr != kDNSServiceErr_NoError) {
        host->log(1 /* WARN */, "link", "mDNS unavailable (%d/%d), continuing with static peers",
                  (int)rerr, (int)berr);
        if (ms->reg_ref) {
            DNSServiceRefDeallocate(ms->reg_ref);
        }
        if (ms->browse_ref) {
            DNSServiceRefDeallocate(ms->browse_ref);
        }
        close(ms->wake_pipe[0]);
        close(ms->wake_pipe[1]);
        free(ms);
        return CNET_OK;
    }

    if (pthread_create(&ms->thread, NULL, mdns_thread_fn, ms) == 0) {
        ms->thread_running = true;
    }

    *out = ms;
    return CNET_OK;
}

void wifi_mdns_stop(wifi_mdns_state *ms)
{
    if (!ms) {
        return;
    }
    if (ms->thread_running) {
        ms->stopping = true;
        if (ms->wake_pipe[1] >= 0) {
            uint8_t b = 1u;
            ssize_t r = write(ms->wake_pipe[1], &b, 1u);
            (void)r;
        }
        pthread_join(ms->thread, NULL);
        ms->thread_running = false;
    }
    for (size_t i = 0u; i < MDNS_MAX_PEERS; i++) {
        if (ms->peers[i].used) {
            free_peer_slot(&ms->peers[i]);
        }
    }
    if (ms->reg_ref) {
        DNSServiceRefDeallocate(ms->reg_ref);
        ms->reg_ref = NULL;
    }
    if (ms->browse_ref) {
        DNSServiceRefDeallocate(ms->browse_ref);
        ms->browse_ref = NULL;
    }
    if (ms->wake_pipe[0] >= 0) {
        close(ms->wake_pipe[0]);
    }
    if (ms->wake_pipe[1] >= 0) {
        close(ms->wake_pipe[1]);
    }
    free(ms);
}

#else

cnet_status wifi_mdns_start(cnet_ctx *ctx, const cnet_host *host, cnet_link *link,
                            uint16_t port, wifi_mdns_state **out)
{
    (void)ctx;
    (void)host;
    (void)link;
    (void)port;
    if (out) {
        *out = NULL;
    }
    return CNET_OK;
}

void wifi_mdns_stop(wifi_mdns_state *ms)
{
    (void)ms;
}

#endif
