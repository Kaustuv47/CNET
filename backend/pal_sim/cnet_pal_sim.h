#ifndef CNET_PAL_SIM_H
#define CNET_PAL_SIM_H

#include <stddef.h>
#include <stdint.h>
#include "cnet/cnet_config.h"

void        cnet_pal_sim_reset(void);
void        cnet_pal_sim_advance(uint32_t ms);
void        cnet_pal_sim_set_random(const uint8_t *bytes, size_t n);
void        cnet_pal_sim_set_identity(const uint8_t id[CNET_NODE_ID_LEN], const char *name);
void        cnet_pal_sim_run_workers(void);

size_t      cnet_pal_sim_task_count(void);
void        cnet_pal_sim_run_task(size_t idx);
size_t      cnet_pal_sim_log_count(void);
const char *cnet_pal_sim_log_at(size_t idx);

#endif /* CNET_PAL_SIM_H */
