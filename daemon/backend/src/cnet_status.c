#include "cnet/cnet_status.h"

const char *cnet_status_str(cnet_status s)
{
    switch (s) {
    case CNET_OK:
        return "OK";
    case CNET_E_PERM:
        return "E_PERM";
    case CNET_E_NOENT:
        return "E_NOENT";
    case CNET_E_ARGS:
        return "E_ARGS";
    case CNET_E_TIMEOUT:
        return "E_TIMEOUT";
    case CNET_E_BUSY:
        return "E_BUSY";
    case CNET_E_PEERLOST:
        return "E_PEERLOST";
    case CNET_E_VERSION:
        return "E_VERSION";
    case CNET_E_GONE:
        return "E_GONE";
    case CNET_E_AUTH:
        return "E_AUTH";
    case CNET_E_IO:
        return "E_IO";
    case CNET_E_UNSUPPORTED:
        return "E_UNSUPPORTED";
    case CNET_E_INDETERMINATE:
        return "E_INDETERMINATE";
    case CNET_E_SUPERSEDED:
        return "E_SUPERSEDED";
    case CNET_E_TOO_BIG:
        return "E_TOO_BIG";
    case CNET_E_DUP_ID:
        return "E_DUP_ID";
    case CNET_E_CANCELLED:
        return "E_CANCELLED";
    case CNET_E_NOMEM:
        return "E_NOMEM";
    case CNET_E_PROTO:
        return "E_PROTO";
    case CNET_E_STATE:
        return "E_STATE";
    case CNET_E_OVERFLOW:
        return "E_OVERFLOW";
    case CNET_E_INVAL:
        return "E_INVAL";
    case CNET_E_FULL:
        return "E_FULL";
    default:
        return "E_UNKNOWN";
    }
}
