#ifndef AGENTOS_SERVICE_READY_H
#define AGENTOS_SERVICE_READY_H

#include "abi.h"
#include "service_protocol.h"

#define MAX_MS 0x7fffffffffffffffUL
static inline void close_unrelated(void) {
    for (long fd=3;fd<32;fd++) {
        if (fd!=SVC_CHANNEL_FD) (void)os_call(SYS_CLOSE,fd,0,0);
    }
}
static inline int serviceReady(unsigned id) {
    close_unrelated();
    /* READY means that the service has exercised its own required kernel
     * time source and an actual scheduler-backed delay. Merely starting an
     * ELF is not sufficient to claim operational readiness. No READY packet
     * must escape on clock failure, premature wakeup or overflow.
     * Real storage/accounts/login health checks are separate future work.
     */
    long checked_at=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (checked_at<0 || (unsigned long)checked_at>MAX_MS-20) return 126;
    if (os_call(SYS_SLEEP_UNTIL,checked_at+20,0,0)!=0) return 127;
    long after_check=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (after_check<checked_at+20) return 128;
    struct svc_request ready;
    if (!svcMakeRequest(&ready,SVC_OP_READY,0)) return 121;
    if (os_call(SYS_IPC_SEND,SVC_CHANNEL_FD,(long)&ready,sizeof(ready))!=
        sizeof(ready)) return 121;
    struct svc_received_response reply;
    if (os_call(SYS_IPC_RECV,SVC_CHANNEL_FD,(long)&reply,
                sizeof(reply.data))!=sizeof(reply.data) ||
        reply.peer.pid==0 || reply.peer.uid!=1000 || reply.peer.gid!=1000 ||
        !svcResponseValid(&reply.data) || reply.data.result!=SVC_OK ||
        reply.data.ready_slot!=id || reply.data.states[id]!=SVC_RUNNING) return 122;
    return 0;
}

static inline void serviceCloseStdio(void) {
    (void)os_call(SYS_CLOSE,0,0,0);
    (void)os_call(SYS_CLOSE,1,0,0);
    (void)os_call(SYS_CLOSE,2,0,0);
}
#endif
