/* Separate native failure fixture. This ELF is never in the distribution. */
#include "../../user/service_ready.h"

int runFlakyWorker(void) {
    int pStatus=serviceReady(SVC_OPTIONAL);
    if (pStatus) return pStatus;
    if (os_call(SYS_CLOSE,SVC_CHANNEL_FD,0,0)!=0) return 123;
    serviceCloseStdio();
    long now=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (now<0 || (unsigned long)now>MAX_MS-100) return 124;
    if (os_call(SYS_SLEEP_UNTIL,now+100,0,0)!=0) return 125;
    // This exit is reachable only after real authenticated READY/ACK.
    return 42;
}
