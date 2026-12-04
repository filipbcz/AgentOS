#include "abi.h"
#include "service_protocol.h"
#include "write_all.h"

/* The shell is the *only* authenticated command peer of the CPU-root
 * service manager. The endpoint is inherited at a documented fixed fd,
 * never located by poking at kernel descriptor or process structures.
 */
static unsigned long supervisor_pid;
static unsigned length(const char *string) {
    unsigned n=0;while(string[n])n++;return n;
}
static int write_text(const char *s) {
    unsigned n=length(s);
    return writeAll(s,n);
}
static int write_number(unsigned long value) {
    char digits[20];
    unsigned pos=sizeof(digits);
    do {digits[--pos]=(char)('0'+value%10);value/=10;}while(value);
    return writeAll(digits+pos,sizeof(digits)-pos);
}

/* Use unsigned magnitude even for LONG_MIN. Negative results are actual
 * observed errors, not converted into unsigned process exit statuses. */
static int writeResult(long aResult) {
    return (aResult>=0 || write_text("-")) &&
        write_number(aResult<0?-(unsigned long)aResult:(unsigned long)aResult);
}

static int exchange(unsigned op,const char *aName,struct svc_response *out) {
    struct svc_request request;
    if (!svcMakeRequest(&request,op,aName)) return 0;
    if (os_call(SYS_IPC_SEND,SVC_CHANNEL_FD,(long)&request,
                sizeof(request))!=sizeof(request)) return 0;
    struct svc_received_response reply;
    if (os_call(SYS_IPC_RECV,SVC_CHANNEL_FD,(long)&reply,
                sizeof(reply.data))!=sizeof(reply.data) ||
        reply.peer.pid==0 || reply.peer.uid!=1000 || reply.peer.gid!=1000 ||
        (supervisor_pid && reply.peer.pid!=supervisor_pid) ||
        !svcResponseValid(&reply.data) ||
        (op==SVC_OP_READY ? reply.data.ready_slot!=SVC_SHELL :
                            reply.data.ready_slot!=SVC_NO_SLOT)) return 0;
    supervisor_pid=reply.peer.pid;
    *out=reply.data;
    return 1;
}

int manager_connect(void) {
    for(long fd=3;fd<32;fd++)
        if(fd!=SVC_CHANNEL_FD) (void)os_call(SYS_CLOSE,fd,0,0);
    struct svc_response result;
    return exchange(SVC_OP_READY,0,&result) &&
           result.result==SVC_OK &&
           result.states[SVC_SHELL]==SVC_RUNNING;
}

int manager_command(unsigned op,const char *aName) {
    static const char *states[]={
        "down","starting","running","backoff","failed","stopped","unavailable","completed"
    };
    const int pDetail=op==SVC_OP_STATUS && aName;
    unsigned pLength=pDetail?length(aName):0;
    if (pDetail && !svcNameValid(aName,pLength))
        return write_text("service: invalid request\r\n");
    struct svc_response response;
    /* STATUS is a single authenticated, nameless registry snapshot in
     * SVC2. Filter that validated snapshot locally, without a second query. */
    if (!exchange(op,pDetail?0:aName,&response))
        return write_text("service: manager IPC failed\r\n");
    if (response.result!=SVC_OK) {
        const char *message="service: invalid request\r\n";
        if(response.result==SVC_BAD_DEPENDENCY)
            message="service: dependency active or unavailable\r\n";
        else if(response.result==SVC_ALREADY_RUNNING)
            message="service: already running\r\n";
        else if(response.result==SVC_INTERNAL_ERROR)
            message="service: kernel operation failed\r\n";
        else if(response.result==SVC_NOT_AVAILABLE)
            message="service: unavailable\r\n";
        return write_text(message);
    }
    for(unsigned i=0;i<SVC_COUNT;i++) {
        if (pDetail && (response.states[i]==SVC_UNAVAILABLE ||
            !svcNameEqual(aName,pLength,response.names[i],response.name_lengths[i]))) continue;
        if (!(response.states[i]==SVC_UNAVAILABLE ? write_text("optional") :
              writeAll(response.names[i],response.name_lengths[i])) || !write_text(": ") ||
           !write_text(states[response.states[i]]) ||
           !write_text(" (attempts=") ||
           !write_number(response.attempts[i])) return 0;
        if (pDetail && (!write_text(", last-result=") ||
            !(response.last_result_valid[i]?writeResult(response.last_results[i]):write_text("none"))))
            return 0;
        if (!write_text(")\r\n")) return 0;
        if (pDetail) return 1;
    }
    return pDetail?write_text("service: unavailable\r\n"):1;
}
