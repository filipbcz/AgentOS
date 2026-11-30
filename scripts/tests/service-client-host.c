/* Isolated actual SVC2 shell client: only native syscalls are substituted. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../../user/abi.h"
static long mockCall(long,long,long,long);
#define os_call mockCall
#include "../../user/service_client.c"
#undef os_call

static struct svc_received_response gReply;
static struct svc_request gRequest;
static char gOutput[512];
static unsigned gUsed,gSends,gCloses;
static long gReceiveSize;

static long mockCall(long aOp,long aFd,long aBuffer,long aSize) {
    if (aOp==SYS_CLOSE) {
        assert(aFd>=3 && aFd<32 && aFd!=SVC_CHANNEL_FD);gCloses++;return 0;
    }
    if (aOp==SYS_IPC_SEND) {
        assert(aFd==SVC_CHANNEL_FD && aSize==sizeof(gRequest));
        memcpy(&gRequest,(const void *)aBuffer,sizeof(gRequest));
        assert(svcRequestValid(&gRequest));gSends++;return aSize;
    }
    if (aOp==SYS_IPC_RECV) {
        assert(aFd==SVC_CHANNEL_FD && aSize==sizeof(gReply.data));
        memcpy((void *)aBuffer,&gReply,sizeof(gReply));return gReceiveSize;
    }
    assert(aOp==SYS_WRITE && aFd==1 && aSize>0);
    unsigned pCount=aSize>2?2:(unsigned)aSize;
    assert(gUsed+pCount<sizeof(gOutput));
    memcpy(gOutput+gUsed,(const void *)aBuffer,pCount);gUsed+=pCount;
    gOutput[gUsed]=0;return pCount;
}
static void makeReply(const char *aName,unsigned aState,unsigned aReadySlot) {
    memset(&gReply,0,sizeof(gReply));
    gReply.peer.pid=42;gReply.peer.uid=1000;gReply.peer.gid=1000;
    struct svc_response *p=&gReply.data;
    p->magic=SVC_MAGIC;p->version=SVC_VERSION;p->ready_slot=(unsigned short)aReadySlot;
    const char *pNames[SVC_COUNT]={"core",aName,"shell"};
    for (unsigned i=0;i<SVC_COUNT;i++) {
        p->states[i]=SVC_RUNNING;p->attempts[i]=1;
        p->name_lengths[i]=(unsigned char)strlen(pNames[i]);
        memcpy(p->names[i],pNames[i],p->name_lengths[i]);
    }
    p->states[SVC_OPTIONAL]=(unsigned char)aState;
    if (aState==SVC_UNAVAILABLE || aState==SVC_STOPPED) p->attempts[SVC_OPTIONAL]=0;
    if (aState==SVC_COMPLETED) p->last_result_valid[SVC_OPTIONAL]=1;
    gReceiveSize=sizeof(gReply.data);gUsed=0;gOutput[0]=0;
    assert(svcResponseValid(p));
}
static void expectError(void) {
    assert(manager_command(SVC_OP_STATUS,0));
    assert(!strcmp(gOutput,"service: manager IPC failed\r\n"));
}
int main(void) {
    makeReply("telemetry",SVC_STOPPED,SVC_SHELL);
    assert(manager_connect() && gCloses==28 && gSends==1);
    assert(gRequest.operation==SVC_OP_READY && !gRequest.name_length);
    makeReply("telemetry",SVC_STARTING,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_START,"telemetry"));
    assert(gRequest.operation==SVC_OP_START && gRequest.name_length==9 &&
           !memcmp(gRequest.name,"telemetry",9));
    assert(!strcmp(gOutput,"core: running (attempts=1)\r\ntelemetry: starting (attempts=1)\r\nshell: running (attempts=1)\r\n"));
    char pName[SVC_NAME_MAX+1];memset(pName,'a',SVC_NAME_MAX);pName[SVC_NAME_MAX]=0;
    makeReply(pName,SVC_STOPPED,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_STATUS,0) && strstr(gOutput,pName));
    makeReply("",SVC_UNAVAILABLE,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_STATUS,0) && strstr(gOutput,"optional: unavailable (attempts=0)\r\n"));
    makeReply("",SVC_UNAVAILABLE,SVC_NO_SLOT);gReply.data.result=SVC_NOT_AVAILABLE;
    assert(manager_command(SVC_OP_START,"telemetry") && !strcmp(gOutput,"service: unavailable\r\n"));
    makeReply("telemetry",SVC_COMPLETED,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_STATUS,0) && strstr(gOutput,"telemetry: completed (attempts=1)\r\n"));
    makeReply("telemetry",SVC_COMPLETED,SVC_NO_SLOT);gReply.data.last_result_valid[SVC_OPTIONAL]=0;expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);gReply.data.names[SVC_OPTIONAL][9]='x';expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);gReply.data.name_lengths[SVC_OPTIONAL]=65;expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);gReply.data.version=1;expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);gReply.peer.pid=43;expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);gReply.peer.uid=0;expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);gReceiveSize--;expectError();
    makeReply("telemetry",SVC_STOPPED,SVC_SHELL);expectError();
    makeReply("telemetry",SVC_FAILED,SVC_NO_SLOT);
    gReply.data.last_result_valid[SVC_OPTIONAL]=1;
    gReply.data.last_results[SVC_OPTIONAL]=42;
    assert(manager_command(SVC_OP_STATUS,"telemetry"));
    assert(gRequest.operation==SVC_OP_STATUS && gRequest.name_length==0);
    assert(!strcmp(gOutput,"telemetry: failed (attempts=1, last-result=42)\r\n"));
    makeReply("telemetry",SVC_FAILED,SVC_NO_SLOT);
    gReply.data.last_result_valid[SVC_OPTIONAL]=1;
    gReply.data.last_results[SVC_OPTIONAL]=-9223372036854775807L-1;
    assert(manager_command(SVC_OP_STATUS,"telemetry") &&
           !strcmp(gOutput,"telemetry: failed (attempts=1, last-result=-9223372036854775808)\r\n"));
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_STATUS,"telemetry") &&
           !strcmp(gOutput,"telemetry: stopped (attempts=0, last-result=none)\r\n"));
    makeReply("telemetry",SVC_COMPLETED,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_STATUS,"telemetry") &&
           !strcmp(gOutput,"telemetry: completed (attempts=1, last-result=0)\r\n"));
    makeReply("",SVC_UNAVAILABLE,SVC_NO_SLOT);
    assert(manager_command(SVC_OP_STATUS,"telemetry") && !strcmp(gOutput,"service: unavailable\r\n"));
    makeReply("telemetry",SVC_STOPPED,SVC_NO_SLOT);
    unsigned pSends=gSends;
    assert(manager_command(SVC_OP_STATUS,"Bad name") && gSends==pSends &&
           !strcmp(gOutput,"service: invalid request\r\n"));
    puts("service client named protocol, states, peer and malformed reply checks PASS");
    return 0;
}
