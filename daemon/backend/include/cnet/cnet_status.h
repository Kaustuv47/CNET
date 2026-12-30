/* cnet_status.h - status codes. Codes -1..-11 may appear on the wire; codes <= -20 are internal. */
#ifndef CNET_STATUS_H
#define CNET_STATUS_H

#include <stdint.h>

typedef int32_t cnet_status;

enum {
    CNET_OK            = 0,
    /* wire-visible (REPLY status, CLOSE reason, ERROR code) */
    CNET_E_PERM        = -1,   /* ability/operation not exported to this peer */
    CNET_E_NOENT       = -2,   /* no such ability, instance or operation */
    CNET_E_ARGS        = -3,   /* arguments do not match the signature */
    CNET_E_TIMEOUT     = -4,   /* deadline exceeded */
    CNET_E_BUSY        = -5,   /* resource in use or queue full */
    CNET_E_PEERLOST    = -6,   /* session lost */
    CNET_E_VERSION     = -7,   /* no compatible version */
    CNET_E_GONE        = -8,   /* ability removed (plugin unloaded) */
    CNET_E_AUTH        = -9,   /* authentication failed */
    CNET_E_IO            = -10,  /* plugin or hardware failure */
    CNET_E_UNSUPPORTED   = -11,
    CNET_E_INDETERMINATE = -12,  /* mutating call may have run; outcome unknown */
    CNET_E_SUPERSEDED    = -13,  /* not run; newer mutating command ran on same (aid, inst) */
    CNET_E_TOO_BIG       = -14,  /* frame exceeds active path's max_frame */
    CNET_E_DUP_ID        = -15,  /* duplicate/cloned node_id detected */
    CNET_E_CANCELLED     = -16,  /* cancelled before execution; definitely not run */
    /* internal only (mapped to CNET_E_IO if they must go on the wire; PROTO may go in ERROR) */
    CNET_E_NOMEM       = -20,
    CNET_E_PROTO       = -21,  /* malformed frame or protocol violation */
    CNET_E_STATE       = -22,  /* operation not valid in current state */
    CNET_E_OVERFLOW    = -23,  /* buffer too small */
    CNET_E_INVAL       = -24,  /* invalid argument to an internal API */
    CNET_E_FULL        = -25   /* fixed table or pool exhausted */
};

const char *cnet_status_str(cnet_status s);

static inline cnet_status cnet_status_to_wire(cnet_status s)
{
    return (s >= CNET_E_CANCELLED && s <= CNET_OK) ? s : CNET_E_IO;
}

#endif /* CNET_STATUS_H */
