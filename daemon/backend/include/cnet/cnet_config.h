/* cnet_config.h - protocol constants (normative) and per-profile limits.
 * Build with exactly one of -DCNET_PROFILE_LITE or -DCNET_PROFILE_FULL.
 * Limits may be overridden with -D or Kconfig (each is wrapped in #ifndef). */
#ifndef CNET_CONFIG_H
#define CNET_CONFIG_H

#include <stdint.h>

#if defined(CNET_PROFILE_LITE) && defined(CNET_PROFILE_FULL)
#error "Define exactly one of CNET_PROFILE_LITE or CNET_PROFILE_FULL"
#elif !defined(CNET_PROFILE_LITE) && !defined(CNET_PROFILE_FULL)
#error "Define one of CNET_PROFILE_LITE or CNET_PROFILE_FULL"
#endif

/* ---------- protocol constants (do not change without a version bump) ---------- */
#define CNET_PROTO_VERSION     6
#define CNET_WIRE_VERSION      3
#define CNET_ABI_VERSION       6

#define CNET_NODE_ID_LEN       8
#define CNET_NONCE_LEN         16
#define CNET_HASH_LEN          8
#define CNET_HDR_SIZE          10
#define CNET_TAG_SIZE          16
#define CNET_AEAD_KEY_LEN      16
#define CNET_AEAD_IV_LEN       4
#define CNET_AEAD_NONCE_LEN    12
#define CNET_MAC_LEN           32

#define CNET_NAME_MAX          24      /* node name, without NUL */
#define CNET_ABIL_NAME_MAX     31      /* ability name, without NUL */
#define CNET_ABIL_VER_LEN      4       /* ability version byte length */
#define CNET_ABIL_DESC_MAX     128     /* ability description, without NUL */
#define CNET_INST_NAME_MAX     31      /* instance label, without NUL */
#define CNET_OP_NAME_MAX       15      /* operation name, without NUL */
#define CNET_PSK_MAX           32
#define CNET_MAX_INST_RANGES   8

#define CNET_PROFILE_ID_LITE   0       /* value of HELLO key 4 */
#define CNET_PROFILE_ID_FULL   1

#define CNET_FEAT_ENC          0x01u   /* HELLO feature bits */
#define CNET_FEAT_UPDATE       0x02u
#define CNET_FEAT_EVENTS       0x04u

#define CNET_AUTH_NONE         0x01u   /* HELLO auth_modes bitmap and AUTH mode value */
#define CNET_AUTH_PSK          0x02u

#define CNET_COM_PLUGIN_ENTRY_SYMBOL "cnet_com_plugin_entry"
#define CNET_APP_PLUGIN_ENTRY_SYMBOL "cnet_app_plugin_entry"

/* ---------- timing defaults ---------- */
#ifndef CNET_HANDSHAKE_TIMEOUT_MS
#define CNET_HANDSHAKE_TIMEOUT_MS 5000u
#endif
#ifndef CNET_KEEPALIVE_MS
#define CNET_KEEPALIVE_MS         2000u
#endif
#ifndef CNET_MISSED_PONGS_MAX
#define CNET_MISSED_PONGS_MAX     3u
#endif
#ifndef CNET_DEFAULT_OP_TIMEOUT_MS
#define CNET_DEFAULT_OP_TIMEOUT_MS 1000u  /* used when a CALL carries op_timeout_ms == 0 */
#endif
#ifndef CNET_MAX_OP_TIMEOUT_MS
#define CNET_MAX_OP_TIMEOUT_MS     60000u
#endif
#ifndef CNET_TICK_MS
#define CNET_TICK_MS              50u     /* session housekeeping period */
#endif
#ifndef CNET_HOLD_MS
#define CNET_HOLD_MS              5000u   /* safety hold expiry after last auth RX */
#endif
#ifndef CNET_SESSION_MS
#define CNET_SESSION_MS           30000u  /* session expiry after last auth RX (> HOLD_MS) */
#endif
#ifndef CNET_RESERVED_CTRL_BLKS
#define CNET_RESERVED_CTRL_BLKS   2u      /* pool blocks reserved exclusively for Lane 0 / control */
#endif
#ifndef CNET_CW_BITS
#define CNET_CW_BITS              64u     /* sliding call_id dedup/cancel window bits */
#endif
#ifndef CNET_MAX_LAST_MUT
#define CNET_MAX_LAST_MUT         16u     /* per-(aid, instance) last_mut entries per session */
#endif
#ifndef CNET_SREL_NUM_CH
#define CNET_SREL_NUM_CH          2u      /* ch 0 = REL (lane 1), ch 1 = BULK (lane 2) */
#endif

/* ---------- per-profile limits ---------- */
#ifdef CNET_PROFILE_LITE
#  define CNET_PROFILE_ID              CNET_PROFILE_ID_LITE
#  ifndef CNET_MAX_FRAME
#    define CNET_MAX_FRAME             512     /* max total frame bytes on the wire */
#  endif
#  ifndef CNET_MAX_SESSIONS
#    define CNET_MAX_SESSIONS          4
#  endif
#  ifndef CNET_MAX_CALLS
#    define CNET_MAX_CALLS             8       /* per direction, per session */
#  endif
#  ifndef CNET_MAX_LOCAL_ABILITIES
#    define CNET_MAX_LOCAL_ABILITIES   8
#  endif
#  ifndef CNET_MAX_LOCAL_INSTANCES
#    define CNET_MAX_LOCAL_INSTANCES   16
#  endif
#  ifndef CNET_MAX_PEER_ABILITIES
#    define CNET_MAX_PEER_ABILITIES    8       /* per session */
#  endif
#  ifndef CNET_MAX_PEER_INSTANCES
#    define CNET_MAX_PEER_INSTANCES    16      /* per session */
#  endif
#  ifndef CNET_MAX_PEER_OPS
#    define CNET_MAX_PEER_OPS          8       /* per peer ability */
#  endif
#  ifndef CNET_MAX_PLUGINS
#    define CNET_MAX_PLUGINS           8
#  endif
#  ifndef CNET_MAX_COM_PLUGINS
#    define CNET_MAX_COM_PLUGINS       4
#  endif
#  ifndef CNET_MAX_LINKS
#    define CNET_MAX_LINKS             16
#  endif
#  ifndef CNET_MAX_PATHS
#    define CNET_MAX_PATHS             6
#  endif
#  ifndef CNET_MAX_CANDS
#    define CNET_MAX_CANDS             32
#  endif
#  ifndef CNET_MAX_STANDBY
#    define CNET_MAX_STANDBY           1
#  endif
#  ifndef CNET_MAX_DIALS_PEER
#    define CNET_MAX_DIALS_PEER        2
#  endif
#  ifndef CNET_MAX_DIALS_NODE
#    define CNET_MAX_DIALS_NODE        4
#  endif
#  ifndef CNET_MAX_PENDING_BIND
#    define CNET_MAX_PENDING_BIND      1
#  endif
#  ifndef CNET_DEDUP_SLOTS
#    define CNET_DEDUP_SLOTS           8
#  endif
#  ifndef CNET_MAX_KNOWN_PEERS
#    define CNET_MAX_KNOWN_PEERS       4
#  endif
#  ifndef CNET_MAX_TIMERS
#    define CNET_MAX_TIMERS            32
#  endif
#  ifndef CNET_EVENT_QUEUE_DEPTH
#    define CNET_EVENT_QUEUE_DEPTH     32
#  endif
#  ifndef CNET_BLK_COUNT
#    define CNET_BLK_COUNT             16
#  endif
#  ifndef CNET_SREL_WIN
#    define CNET_SREL_WIN              2u      /* unacked SREL frames per reliable channel */
#  endif
#  ifndef CNET_KEEP_PEER_DESC
#    define CNET_KEEP_PEER_DESC        0       /* LITE does not store raw peer descriptors */
#  endif
#else /* FULL */
#  define CNET_PROFILE_ID              CNET_PROFILE_ID_FULL
#  ifndef CNET_MAX_FRAME
#    define CNET_MAX_FRAME             16384
#  endif
#  ifndef CNET_MAX_SESSIONS
#    define CNET_MAX_SESSIONS          64
#  endif
#  ifndef CNET_MAX_CALLS
#    define CNET_MAX_CALLS             64
#  endif
#  ifndef CNET_MAX_LOCAL_ABILITIES
#    define CNET_MAX_LOCAL_ABILITIES   32      /* hard ceiling: export masks are uint32_t */
#  endif
#  ifndef CNET_MAX_LOCAL_INSTANCES
#    define CNET_MAX_LOCAL_INSTANCES   64
#  endif
#  ifndef CNET_MAX_PEER_ABILITIES
#    define CNET_MAX_PEER_ABILITIES    32
#  endif
#  ifndef CNET_MAX_PEER_INSTANCES
#    define CNET_MAX_PEER_INSTANCES    64
#  endif
#  ifndef CNET_MAX_PEER_OPS
#    define CNET_MAX_PEER_OPS          32
#  endif
#  ifndef CNET_MAX_PLUGINS
#    define CNET_MAX_PLUGINS           32
#  endif
#  ifndef CNET_MAX_COM_PLUGINS
#    define CNET_MAX_COM_PLUGINS       8
#  endif
#  ifndef CNET_MAX_LINKS
#    define CNET_MAX_LINKS             64
#  endif
#  ifndef CNET_MAX_PATHS
#    define CNET_MAX_PATHS             128
#  endif
#  ifndef CNET_MAX_CANDS
#    define CNET_MAX_CANDS             512
#  endif
#  ifndef CNET_MAX_STANDBY
#    define CNET_MAX_STANDBY           2
#  endif
#  ifndef CNET_MAX_DIALS_PEER
#    define CNET_MAX_DIALS_PEER        4
#  endif
#  ifndef CNET_MAX_DIALS_NODE
#    define CNET_MAX_DIALS_NODE        16
#  endif
#  ifndef CNET_MAX_PENDING_BIND
#    define CNET_MAX_PENDING_BIND      4
#  endif
#  ifndef CNET_DEDUP_SLOTS
#    define CNET_DEDUP_SLOTS           32
#  endif
#  ifndef CNET_MAX_KNOWN_PEERS
#    define CNET_MAX_KNOWN_PEERS       64
#  endif
#  ifndef CNET_MAX_TIMERS
#    define CNET_MAX_TIMERS            256
#  endif
#  ifndef CNET_EVENT_QUEUE_DEPTH
#    define CNET_EVENT_QUEUE_DEPTH     1024
#  endif
#  ifndef CNET_BLK_COUNT
#    define CNET_BLK_COUNT             256
#  endif
#  ifndef CNET_SREL_WIN
#    define CNET_SREL_WIN              16u     /* unacked SREL frames per reliable channel */
#  endif
#  ifndef CNET_KEEP_PEER_DESC
#    define CNET_KEEP_PEER_DESC        1
#  endif
#endif

/* ---------- derived ---------- */
#define CNET_MAX_PAYLOAD   (CNET_MAX_FRAME - CNET_HDR_SIZE - CNET_TAG_SIZE)
/* RX links may hand up to one complete on-wire frame per link_rx() call. */
#define CNET_BLK_SIZE      CNET_MAX_FRAME

_Static_assert(CNET_MAX_LOCAL_ABILITIES <= 32, "export masks are uint32_t");
_Static_assert(CNET_MAX_PLUGINS <= 32, "instance owner masks are uint32_t");
_Static_assert(CNET_MAX_COM_PLUGINS > 0 && CNET_MAX_COM_PLUGINS < CNET_MAX_PLUGINS, "reserved com plugin slots invalid");
_Static_assert(CNET_MAX_LINKS <= 64, "link bitmasks are uint64_t");
_Static_assert(CNET_MAX_PAYLOAD > 128 && CNET_MAX_PAYLOAD <= 65535, "payload length is a u16");
_Static_assert(CNET_SESSION_MS > CNET_HOLD_MS, "session_ms must exceed hold_ms");
_Static_assert(CNET_BLK_COUNT > CNET_RESERVED_CTRL_BLKS, "pool must exceed reserved control blocks");

#endif /* CNET_CONFIG_H */
