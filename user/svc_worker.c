#include "service_ready.h"

int runServiceWorker(void) {
    int pStatus=serviceReady(SVC_CORE);
    if (pStatus) return pStatus;
    serviceCloseStdio();
    // A ready stable service has no periodic work. Its manager keeps this
    // lifetime endpoint open; closure is an orderly end of ownership. A
    // protocol violation is a service failure, never a busy receive loop.
    unsigned char pPacket[sizeof(struct ipc_peer)+IPC_MAX_MESSAGE];
    long pReceived=os_call(SYS_IPC_RECV,SVC_CHANNEL_FD,(long)pPacket,IPC_MAX_MESSAGE);
    return pReceived==0 ? 0 : 129;
}
