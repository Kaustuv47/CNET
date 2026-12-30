#ifndef CNET_INTERNAL_H
#define CNET_INTERNAL_H

#include "cnet/cnet_core.h"

/* Process at most one queued event without running periodic timers (used while waiting on unload). */
void        cnet_core_drain_one_event(cnet_core *c, uint32_t max_wait_ms);

/* Handshake / runtime ability-set synchronization (cnet_hs.c). */
cnet_status cnet_hs_send_update_all(cnet_core *c);
cnet_status cnet_hs_on_update(cnet_core *c, cnet_session *s, cbor_r *r);

#endif /* CNET_INTERNAL_H */
