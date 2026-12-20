#ifndef LICENSE_HEARTBEAT_IPC_H
#define LICENSE_HEARTBEAT_IPC_H

#include <stdint.h>

/* Private local IPC protocol shared by client_loader and liblicense_heartbeat.
 * Transport: socketpair(AF_UNIX, SOCK_SEQPACKET, 0, ...).
 * Each packet is exactly one byte; the TCP licensing protocol is unchanged.
 */
enum {
    LICENSE_HB_IPC_TICK_REQUEST  = 0x51,
    LICENSE_HB_IPC_TICK_SUCCESS  = 0x52,
    LICENSE_HB_IPC_TICK_FAILURE  = 0x53
};

#endif /* LICENSE_HEARTBEAT_IPC_H */
