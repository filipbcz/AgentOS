/* Run the REAL persistent service_manager.c through deterministic native
 * syscalls, including boot dependency ordering, timed worker failures,
 * multi-service READY IPC, bounded retries and graceful shell/root cleanup.
 * No real kernel instructions or VirtualBox are executed in this host test.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../user/abi.h"
#include "../../user/service_protocol.h"
static long mock_call(long,long,long,long);
#define os_call mock_call
#include "../../user/service_manager.c"
#undef os_call

enum { MAX_CHILDREN=20, LOG_SIZE=16384 };
struct worker {
    long pid,start; int kind,channel,ready_sent,ack,reaped,killed;
};
static struct worker workers[MAX_CHILDREN];
static unsigned count, channel_count, sleeps, total_exits, total_kills;
static long ticks, next_pid, times[3];
static unsigned openfds[32], fdchannel[32], chars;
static char log_text[LOG_SIZE];
static unsigned gWriteChunk, gWriteCalls, gWriteFailCall;
static long gWriteFailure;
static int failure_mode, clock_failure_at, spoof_ready, never_ready;
static int spoof_control, spoof_control_sent, shell_disconnect;
static long core_crash_at;
static unsigned core_crashes;
static long kill_order[MAX_CHILDREN];
struct control {
    unsigned operation, service;
    long at;
    int sent, answered;
    unsigned result, state, attempts;
    long answered_at;
};
static struct control controls[8];
static unsigned control_count;
static long shell_exit_at, response_failure, gOptionalExitStatus;
static int oversized_control;
/* A remote SYS_KILL accepts a stop request before its owner CPU publishes
 * the zombie. These controls model that interleaving separately from reap. */
static long gKillDelayMs, gWaitChildError, gWaitNaturalStatus;
static long gKillAcknowledgeAt[MAX_CHILDREN], gNaturalStatus[MAX_CHILDREN];
static unsigned gChildWaitCalls, gPendingKillProbes, gScopeWaitProbes;
static long gScopeDrainAt[MAX_CHILDREN];
static unsigned gScopeFlags[MAX_CHILDREN], gDetached[MAX_CHILDREN];
static long gDetachProbePid,gDetachKillPid,gDetachWaitPid,gUnexpectedProbePid;
static int gShellExitOnProbe;
static const char gResidentConfig[]="AGENTOS-SERVICE 1\nname=flaky\nexec=/svc_flaky\nmode=resident\nchannel=release\nrestart-limit=3\n";
static const char gOneshotConfig[]="AGENTOS-SERVICE 1\nname=maintenance\nexec=/svc_flaky\nmode=oneshot\nchannel=release\nrestart-limit=1\n";
static const char *gConfig;
static unsigned gConfigOffset,gConfigReads;
static long gConfigOpenError,gConfigExecError;

static void reset(void) {
    memset(workers,0,sizeof(workers));
    memset(openfds,0,sizeof(openfds));memset(fdchannel,0,sizeof(fdchannel));
    memset(log_text,0,sizeof(log_text));memset(times,0,sizeof(times));
    memset(kill_order,0,sizeof(kill_order));
    memset(controls,0,sizeof(controls));
    count=channel_count=sleeps=total_exits=total_kills=chars=0;
    gWriteChunk=gWriteCalls=gWriteFailCall=0;gWriteFailure=0;
    ticks=0;next_pid=101;
    failure_mode=clock_failure_at=spoof_ready=never_ready=0;
    spoof_control=spoof_control_sent=shell_disconnect=0;
    core_crash_at=0;core_crashes=0;
    control_count=0;response_failure=0;oversized_control=0;shell_exit_at=1000;
    gOptionalExitStatus=42;
    gConfig=gResidentConfig;gConfigOffset=gConfigReads=0;
    gConfigOpenError=gConfigExecError=0;
    gKillDelayMs=gWaitChildError=0;gWaitNaturalStatus=-1;
    gChildWaitCalls=gPendingKillProbes=gScopeWaitProbes=0;gShellExitOnProbe=0;
    memset(gScopeDrainAt,0,sizeof(gScopeDrainAt));
    memset(gScopeFlags,0,sizeof(gScopeFlags));
    memset(gDetached,0,sizeof(gDetached));
    gDetachProbePid=gDetachKillPid=gDetachWaitPid=gUnexpectedProbePid=0;
    memset(gKillAcknowledgeAt,0,sizeof(gKillAcknowledgeAt));
    for (unsigned pIndex=0;pIndex<MAX_CHILDREN;pIndex++) gNaturalStatus[pIndex]=-1;
    owner_pid=0;shell_active=shutdown_requested=fatal_error=online_announced=0;
    registry[SVC_CORE]=(struct record){
        "core","svc_alive",4,9,SVC_COUNT,1,SVC_DOWN,0,MAX_ATTEMPTS,0,
        0,-1,0,0,0,-1,0,0,serviceResident};
    registry[SVC_OPTIONAL]=(struct record){
        "flaky","svc_flaky",5,9,SVC_CORE,1,SVC_DOWN,0,MAX_ATTEMPTS,0,
        0,-1,0,0,0,-1,1,0,serviceResident};
    registry[SVC_SHELL]=(struct record){
        "shell","shell",5,5,SVC_CORE,1,SVC_DOWN,0,MAX_ATTEMPTS,0,
        0,-1,0,0,0,-1,0,0,serviceResident};
}
static struct worker *from_pid(long pid) {
    for(unsigned i=0;i<count;i++) if(workers[i].pid==pid) return &workers[i];
    return NULL;
}
static struct worker *from_channel(unsigned channel) {
    for(unsigned i=0;i<count;i++) if((unsigned)workers[i].channel==channel && !workers[i].reaped)
        return &workers[i];
    return NULL;
}
static struct control *next_control(void) {
    for (unsigned i=0;i<control_count;i++)
        if (!controls[i].answered) return &controls[i];
    return NULL;
}
static struct svc_request hostRequest(unsigned aOperation,unsigned aSlot) {
    struct svc_request pRequest;
    const char *pName=0;
    if (aOperation>=SVC_OP_START)
        pName=aSlot<SVC_COUNT && registry[aSlot].name?registry[aSlot].name:
              aSlot==SVC_OPTIONAL?"flaky":"missing";
    assert(svcMakeRequest(&pRequest,aOperation,pName));
    return pRequest;
}
static void add_control(unsigned operation,unsigned service,long at) {
    assert(control_count<8);
    controls[control_count++]=(struct control){operation,service,at,0,0,0,0,0,0};
}
static long mock_call(long op,long a,long b,long c) {
    switch(op) {
        case SYS_GETPID: return 100;
        case SYS_OPEN:
            assert(c==0 && a && b>0);
            if (b==sizeof(SERVICE_CONFIG_PATH)-1 &&
                !memcmp((const char *)a,SERVICE_CONFIG_PATH,(unsigned)b)) {
                if (gConfigOpenError) return gConfigOpenError;
                if (!gConfig) return -2;
                assert(!openfds[3]);openfds[3]=1;return 3;
            }
            if (gConfigExecError) return gConfigExecError;
            assert(!openfds[3]);openfds[3]=1;return 3;
        case SYS_READ: {
            assert(a==3 && openfds[3] && gConfig && c>0);
            unsigned pLength=(unsigned)strlen(gConfig);
            unsigned pCount=pLength-gConfigOffset;
            if (pCount>(unsigned)c) pCount=(unsigned)c;
            if (pCount>7) pCount=7;
            memcpy((void *)b,gConfig+gConfigOffset,pCount);
            gConfigOffset+=pCount;gConfigReads++;
            return pCount;
        }
        case SYS_MONOTONIC_MS: return ticks;
        case SYS_WRITE:
            assert(a==1 && b && c>0 && c<=256);
            if (++gWriteCalls==gWriteFailCall) return gWriteFailure;
            if (gWriteChunk && (unsigned)c>gWriteChunk) c=gWriteChunk;
            assert(chars+(unsigned)c<LOG_SIZE);
            memcpy(log_text+chars,(const char *)b,(unsigned)c);chars+=(unsigned)c;
            return c;
        case SYS_IPC_PAIR: {
            int first=-1,second=-1;
            for(int fd=3;fd<32;fd++) {
                if(openfds[fd]) continue;
                if(first<0)first=fd;else{second=fd;break;}
            }
            assert(first>0 && second>0 && channel_count<MAX_CHILDREN);
            unsigned channel=++channel_count;
            openfds[first]=openfds[second]=1;
            fdchannel[first]=fdchannel[second]=channel;
            *(unsigned long *)a=(unsigned)first|((unsigned long)(unsigned)second<<32);
            return 0;
        }
        case SYS_DUP2:
            assert(a>=3 && a<32 && b==SVC_CHANNEL_FD && openfds[a]);
            openfds[b]=1;fdchannel[b]=fdchannel[a];return b;
        case SYS_CLOSE:
            if(a>=3 && a<32) {openfds[a]=0;fdchannel[a]=0;}
            return 0;
        case SYS_SPAWN:
        case SYS_SPAWN_FLAGS: {
            assert(count<MAX_CHILDREN && openfds[SVC_CHANNEL_FD]);
            int kind=-1;
            if(b==9 && !memcmp((const void *)a,"svc_alive",9))kind=SVC_CORE;
            if((b==9 && !memcmp((const void *)a,"svc_flaky",9)) ||
               (b==10 && !memcmp((const void *)a,"/svc_flaky",10)))kind=SVC_OPTIONAL;
            if(b==5 && !memcmp((const void *)a,"shell",5))kind=SVC_SHELL;
            assert(kind>=0);
            assert(kind==SVC_SHELL?(op==SYS_SPAWN && c==0):
                                   (op==SYS_SPAWN_FLAGS && c==SPAWN_LIFETIME_SCOPE));
            if(failure_mode==1 || (failure_mode==2 && kind==SVC_OPTIONAL)) return -12;
            if(kind==SVC_OPTIONAL) {
                assert(registry[SVC_CORE].state==SVC_RUNNING);
                unsigned attempt=registry[SVC_OPTIONAL].attempts-1;
                assert(attempt<3);
                if(attempt>0) {
                    long previous=times[attempt-1];
                    long required=RESTART_BASE_MS<<(attempt-1);
                    assert(ticks-previous>=required);
                }
                times[attempt]=ticks;
            }
            if(kind==SVC_SHELL)
                assert(registry[SVC_CORE].state==SVC_RUNNING);
            gScopeFlags[count]=(unsigned)c;
            struct worker *w=&workers[count++];
            *w=(struct worker){next_pid++,ticks,kind,(int)fdchannel[SVC_CHANNEL_FD],0,0,0,0};
            return w->pid;
        }
        case SYS_IPC_TRY_RECV: {
            assert(a>=3 && a<32 && openfds[a] && b && c==IPC_MAX_MESSAGE);
            struct worker *w=from_channel(fdchannel[a]);
            if(!w)return -11;
            if(gNaturalStatus[w-workers]>=0)return 0; // exit closed its final endpoint
            if(w->ack && w->kind==SVC_SHELL && shell_disconnect &&
               ticks>=w->start+80) return 0; // peer EOF without process exit
            struct svc_received_request *packet=(struct svc_received_request *)b;
            struct control *command=next_control();
            if(w->ack && w->kind==SVC_SHELL && command &&
               !command->sent && ticks>=command->at) {
                command->sent=1;
                memset(packet,0,sizeof(*packet));
                packet->peer=(struct ipc_peer){(unsigned long)w->pid,1000,1000};
                packet->data=hostRequest(command->operation,command->service);
                return oversized_control?IPC_MAX_MESSAGE:sizeof(packet->data);
            }
            if(w->ready_sent && w->kind==SVC_SHELL &&
               spoof_control && !spoof_control_sent && ticks>=w->start+80) {
                spoof_control_sent=1;
                memset(packet,0,sizeof(*packet));
                packet->peer=(struct ipc_peer){(unsigned long)w->pid+1,1000,1000};
                packet->data=hostRequest(SVC_OP_STOP,SVC_CORE);
                return sizeof(packet->data);
            }
            if(w->ready_sent || never_ready || ticks<w->start+20)return -11;
            memset(packet,0,sizeof(*packet));
            packet->peer=(struct ipc_peer){(unsigned long)w->pid,1000,1000};
            if(spoof_ready && w->kind==SVC_CORE)packet->peer.pid++;
            packet->data=hostRequest(SVC_OP_READY,(unsigned)w->kind);
            w->ready_sent=1;
            return sizeof(packet->data);
        }
        case SYS_IPC_TRY_SEND: {
            assert(a>=3 && a<32 && openfds[a] && c==sizeof(struct svc_response));
            struct worker *w=from_channel(fdchannel[a]);
            assert(w && w->ready_sent);
            const struct svc_response *response=(const struct svc_response *)b;
            assert(svcResponseValid(response));
            for (unsigned pId=0;pId<SVC_COUNT;pId++) {
                assert(svcNameEqual(response->names[pId],response->name_lengths[pId],
                    registry[pId].name,registry[pId].name_length));
                assert(response->last_result_valid[pId]==registry[pId].statusKnown);
                if (registry[pId].statusKnown) assert(response->last_results[pId]==registry[pId].last_status);
            }
            if (w->ack) {
                assert(response->ready_slot==SVC_NO_SLOT);
                struct control *command=next_control();
                assert(w->kind==SVC_SHELL && command && command->sent);
                command->answered=1;
                command->answered_at=ticks;
                command->result=response->result;
                command->state=response->states[command->service];
                command->attempts=response->attempts[command->service];
                if (response_failure) { long failure=response_failure;response_failure=0;return failure; }
                return c;
            }
            assert(response->magic==SVC_MAGIC && response->version==SVC_VERSION &&
                   response->result==SVC_OK &&
                   response->states[w->kind]==SVC_RUNNING && response->ready_slot==(unsigned)w->kind);
            w->ack=1;
            return c;
        }
        case SYS_TRY_WAIT: {
            struct worker *w=from_pid(a);
            assert(w && !w->reaped);
            unsigned pIndex=(unsigned)(w-workers);
            if(a==gDetachProbePid)gDetached[pIndex]=1;
            if(gDetached[pIndex] || a==gUnexpectedProbePid)return -10;
            if(gScopeDrainAt[pIndex]>ticks) {
                assert(gScopeFlags[pIndex]==SPAWN_LIFETIME_SCOPE);
                gScopeWaitProbes++;return -11;
            }
            if(gShellExitOnProbe==1 && w->kind==SVC_SHELL && w->ack) {
                // The status probe observes a live shell. Immediately after
                // its return another CPU commits exit 0 and endpoint EOF.
                gShellExitOnProbe=2;gNaturalStatus[pIndex]=0;return -11;
            }
            if(gNaturalStatus[pIndex]>=0) {
                w->reaped=1;total_exits++;return gNaturalStatus[pIndex];
            }
            if(w->killed) {
                if(ticks<gKillAcknowledgeAt[pIndex]) {gPendingKillProbes++;return -11;}
                w->reaped=1;total_exits++;return 137;
            }
            if(w->kind==99 && w->ack) {
                w->reaped=1;total_exits++;return 42; // exited adopted grandchild
            }
            if(w->kind==SVC_CORE && w->ack && core_crash_at>0 &&
               ticks>=core_crash_at) {
                core_crash_at=0;
                core_crashes++;
                w->reaped=1;total_exits++;
                return 73;
            }
            if(w->kind==SVC_OPTIONAL && w->ack && ticks>=w->start+100) {
                w->reaped=1;total_exits++;return gOptionalExitStatus;
            }
            if(w->kind==SVC_SHELL && w->ack && ticks>=shell_exit_at) {
                w->reaped=1;total_exits++;return 0;
            }
            return -11;
        }
        case SYS_CHILD_AFTER: {
            assert(b==0 && c==0 && a>=0);
            long found=0;
            for (unsigned i=0;i<count;i++) {
                if (workers[i].reaped || gDetached[i] || workers[i].pid<=a)continue;
                if (!found || workers[i].pid<found) found=workers[i].pid;
            }
            return found ? found : -10;
        }
        case SYS_KILL: {
            struct worker *w=from_pid(a);
            assert(w && !w->reaped);
            unsigned pIndex=(unsigned)(w-workers);
            if(a==gDetachKillPid)gDetached[pIndex]=1;
            if(gDetached[pIndex])return -3;
            if(gNaturalStatus[pIndex]>=0)return 1;
            if(!w->killed) {
                w->killed=1;kill_order[total_kills++]=a;
                gKillAcknowledgeAt[pIndex]=ticks+gKillDelayMs;
            }
            return 0;
        }
        case SYS_WAIT_CHILD_UNTIL: {
            struct worker *pWorker=from_pid(a);
            assert(pWorker && !pWorker->reaped && b>=ticks && c==0);
            assert((unsigned long)b-(unsigned long)ticks<=5000);
            gChildWaitCalls++;
            // Registered ownership and descriptors must survive the whole
            // blocked wait, including an error/timeout return.
            for(unsigned pId=0;pId<SVC_COUNT;pId++) if(registry[pId].pid==a) {
                assert(registry[pId].fd<0 || openfds[registry[pId].fd]);
            }
            unsigned pIndex=(unsigned)(pWorker-workers);
            if(a==gDetachWaitPid)gDetached[pIndex]=1;
            long pStatus=mock_call(SYS_TRY_WAIT,a,0,0);
            if(pStatus!=-11)return pStatus;
            if(gWaitChildError)return gWaitChildError;
            assert(pWorker->killed || gNaturalStatus[pIndex]>=0);
            long pReadyAt=ticks;
            if(gKillAcknowledgeAt[pIndex]>pReadyAt)pReadyAt=gKillAcknowledgeAt[pIndex];
            if(gScopeDrainAt[pIndex]>pReadyAt)pReadyAt=gScopeDrainAt[pIndex];
            if(pReadyAt>b) {ticks=b;return -110;}
            ticks=pReadyAt;
            if(gWaitNaturalStatus>=0)gNaturalStatus[pIndex]=gWaitNaturalStatus;
            return mock_call(SYS_TRY_WAIT,a,0,0);
        }
        case SYS_WAIT_EVENTS_UNTIL: {
            assert(a>=0 && (unsigned long)a<=0xffffffffUL && b>=ticks && c==0);
            sleeps++;
            if(clock_failure_at && sleeps==(unsigned)clock_failure_at)return -5;
            long next=b;
            for(unsigned i=0;i<count;i++) {
                const struct worker *w=&workers[i];
                if(w->reaped || w->killed)continue;
                long candidate=0;
                if(!w->ready_sent && !never_ready)candidate=w->start+20;
                else if(w->ack && w->kind==SVC_OPTIONAL)candidate=w->start+100;
                else if(w->ack && w->kind==SVC_SHELL)candidate=shell_exit_at;
                if(candidate>ticks && candidate<next)next=candidate;
                if(w->ack && w->kind==SVC_CORE && core_crash_at>ticks &&
                   core_crash_at<next)next=core_crash_at;
                if(w->ack && w->kind==SVC_SHELL &&
                   (shell_disconnect || (spoof_control && !spoof_control_sent)) &&
                   w->start+80>ticks && w->start+80<next)
                    next=w->start+80;
                struct control *command=next_control();
                if(w->ack && w->kind==SVC_SHELL && command && !command->sent &&
                   command->at>ticks && command->at<next) next=command->at;
            }
            ticks=next;
            unsigned long events=0;
            for(unsigned fd=0;fd<32;fd++)if(((unsigned long)a&(1UL<<fd))!=0) {
                assert(openfds[fd]);
                struct worker *w=from_channel(fdchannel[fd]);
                if(w && !w->reaped &&
                   ((!w->ready_sent && !never_ready && ticks>=w->start+20) ||
                    (w->ack && w->kind==SVC_SHELL &&
                     (shell_disconnect || (spoof_control && !spoof_control_sent)) &&
                     ticks>=w->start+80)))
                    events|=1UL<<fd;
                struct control *command=next_control();
                if(w && w->ack && w->kind==SVC_SHELL && command && !command->sent &&
                   ticks>=command->at) events|=1UL<<fd;
            }
            for(unsigned i=0;i<count;i++) {
                const struct worker *w=&workers[i];
                if(w->reaped || w->killed || !w->ack)continue;
                if((w->kind==SVC_OPTIONAL && ticks>=w->start+100) ||
                   (w->kind==SVC_SHELL && ticks>=shell_exit_at) ||
                   (w->kind==SVC_CORE && core_crash_at>0 && ticks>=core_crash_at))
                    events|=1UL<<32;
            }
            assert(sleeps<1000);
            return (long)events;
        }
    }
    fprintf(stderr,"Unexpected manager syscall %ld(%ld,%ld,%ld)\n",op,a,b,c);
    abort();
}

static void fragmentedManagerOutput(void) {
    const char pBegin[]="AGENTOS MANAGER BEGIN ROOT=0000000000000064 COUNT=00000003\r\n";
    const char pStart[]="AGENTOS MANAGER START ROOT=0000000000000064 SERVICE=core  PID=0000000000000065 ATTEMPT=00000001\r\n";
    char pExpected[LOG_SIZE];
    reset();
    assert(runServiceManager()==0);
    unsigned pLength=chars, pWrites=gWriteCalls;
    memcpy(pExpected,log_text,pLength+1);
    assert(pLength>=sizeof(pBegin)+sizeof(pStart)-2);
    assert(!memcmp(pExpected,pBegin,sizeof(pBegin)-1));
    assert(!memcmp(pExpected+sizeof(pBegin)-1,pStart,sizeof(pStart)-1));
    const unsigned pChunks[]={1,2,7};
    for (unsigned pIndex=0;pIndex<sizeof(pChunks)/sizeof(pChunks[0]);pIndex++) {
        reset();gWriteChunk=pChunks[pIndex];
        assert(runServiceManager()==0);
        assert(chars==pLength && !memcmp(log_text,pExpected,pLength));
        assert(gWriteCalls>pWrites && count==2 && total_exits==2 && total_kills==1);
    }
    const long pFailures[]={0,-5,257};
    for (unsigned pIndex=0;pIndex<sizeof(pFailures)/sizeof(pFailures[0]);pIndex++) {
        reset();gWriteChunk=7;gWriteFailCall=2;gWriteFailure=pFailures[pIndex];
        assert(runServiceManager()==80 && count==0 && chars==7 && gWriteCalls==2);
        assert(!memcmp(log_text,pBegin,7));
        reset();gWriteChunk=7;gWriteFailCall=(sizeof(pBegin)-1+6)/7+2;
        gWriteFailure=pFailures[pIndex];
        assert(runServiceManager()==81 && count==1 && total_exits==1 && total_kills==1);
        assert(!memcmp(log_text,pExpected,sizeof(pBegin)-1+7));
        assert(!strcmp(log_text+sizeof(pBegin)-1+7,
            "AGENTOS MANAGER ERROR ROOT=0000000000000064 OP=registry RESULT=ffffffffffffffff\r\n"
            "AGENTOS MANAGER SHUTD ROOT=0000000000000064 COUNT=00000003\r\n"
            "AGENTOS MANAGER ENDED ROOT=0000000000000064 COUNT=00000003\r\n"));
    }
}

/* Exercise the real registry and log writer, without changing the wire
 * protocol or the existing fixed services' boot policy. */
static void registryIdentityAndDiagnostics(void) {
    reset();
    struct record *pService=&registry[SVC_OPTIONAL];
    char pLong[serviceNameMax+1];
    memset(pLong,'a',serviceNameMax);pLong[serviceNameMax]=0;
    owner_pid=100;pService->pid=101;pService->attempts=1;
    pService->name="x";pService->name_length=1;
    assert(registry_valid() && manager_event("READY",SVC_OPTIONAL));
    assert(!strcmp(log_text,"AGENTOS MANAGER READY ROOT=0000000000000064 SERVICE=x     PID=0000000000000065 ATTEMPT=00000001\r\n"));
    pService->name=pLong;pService->name_length=serviceNameMax;
    gWriteChunk=7;
    unsigned pBefore=chars;
    assert(registry_valid() && manager_event("START",SVC_OPTIONAL));
    char pExpected[256];
    int pLength=snprintf(pExpected,sizeof(pExpected),
        "AGENTOS MANAGER START ROOT=0000000000000064 SERVICE=%s PID=0000000000000065 ATTEMPT=00000001\r\n",pLong);
    assert(pLength>0 && (unsigned)pLength<sizeof(pExpected));
    assert(chars-pBefore==(unsigned)pLength && !strcmp(log_text+pBefore,pExpected));

    pBefore=chars;pService->name_length=serviceNameMax+1;
    assert(!registry_valid() && !manager_event("READY",SVC_OPTIONAL) && chars==pBefore);
    pService->name="";pService->name_length=0;
    assert(!registry_valid());
    pService->name="a";pService->name_length=2;
    assert(!registry_valid());
    pService->name="abc";pService->name_length=2;
    assert(!registry_valid());
    pService->name=NULL;pService->name_length=1;
    assert(!registry_valid());
    pService->name="a\nb";pService->name_length=3;
    assert(!registry_valid() && !manager_event("READY",SVC_OPTIONAL) && chars==pBefore);
    pService->name="a b";pService->name_length=3;
    assert(!registry_valid());
    pService->name="core";pService->name_length=4;
    assert(!registry_valid()); // duplicate name
    pService->name="flaky";pService->name_length=5;
    assert(registry_valid());
    pService->elf=pLong;pService->elf_length=legacySpawnPathMax;
    assert(registry_valid());
    pService->elf_length=legacySpawnPathMax+1;
    assert(!registry_valid());
    pService->elf="";pService->elf_length=0;
    assert(!registry_valid());
    pService->elf="svc_flaky";pService->elf_length=9;
    pService->limit=MAX_ATTEMPTS+1;
    assert(!registry_valid());
    pService->limit=MAX_ATTEMPTS;
    pService->releaseAfterReady=2;
    assert(!registry_valid());
    pService->releaseAfterReady=1;
    registry[SVC_SHELL].releaseAfterReady=1;
    assert(!registry_valid()); // shell must retain authenticated control
}

static void readinessChannelPolicy(void) {
    /* Deliberately exercise each policy on a different registry slot
     * through the real spawn/READY/ACK path and the descriptor model. */
    reset();owner_pid=100;
    registry[SVC_CORE].releaseAfterReady=1;
    assert(registry_valid() && start_entry(SVC_CORE,0)==1);
    long pFd=registry[SVC_CORE].fd;
    ticks=20;
    assert(finish_start(SVC_CORE,ticks)==1 && workers[0].ack);
    assert(registry[SVC_CORE].fd==-1 && !openfds[pFd]);
    assert(kill_and_reap(&registry[SVC_CORE]));

    reset();owner_pid=100;
    registry[SVC_CORE].state=SVC_RUNNING;
    registry[SVC_OPTIONAL].releaseAfterReady=0;
    assert(registry_valid() && start_entry(SVC_OPTIONAL,0)==1);
    pFd=registry[SVC_OPTIONAL].fd;
    ticks=20;
    assert(finish_start(SVC_OPTIONAL,ticks)==1 && workers[0].ack);
    assert(registry[SVC_OPTIONAL].fd==pFd && openfds[pFd]);
    assert(kill_and_reap(&registry[SVC_OPTIONAL]) && !openfds[pFd]);
}

static void namedControlAndWireValidation(void) {
    reset();owner_pid=100;
    struct record *pService=&registry[SVC_OPTIONAL];
    pService->name="telemetry";pService->name_length=9;
    registry[SVC_CORE].state=SVC_RUNNING;
    pService->desired=0;pService->state=SVC_STOPPED;
    struct svc_request pRequest;
    assert(svcMakeRequest(&pRequest,SVC_OP_START,"flaky"));
    assert(apply_command(&pRequest,0)==SVC_NOT_AVAILABLE && !count);
    assert(svcMakeRequest(&pRequest,SVC_OP_START,"telemetry"));
    pRequest.name[9]='x'; // noncanonical tail
    assert(apply_command(&pRequest,0)==SVC_BAD_REQUEST && !count);
    pRequest.name[9]=0;pRequest.version=1;
    assert(apply_command(&pRequest,0)==SVC_BAD_REQUEST && !count);
    pRequest.version=SVC_VERSION;pRequest.reserved=1;
    assert(apply_command(&pRequest,0)==SVC_BAD_REQUEST && !count);
    pRequest.reserved=0;pRequest.name_length=65;
    assert(apply_command(&pRequest,0)==SVC_BAD_REQUEST && !count);
    assert(svcMakeRequest(&pRequest,SVC_OP_START,"telemetry"));
    assert(apply_command(&pRequest,0)==SVC_OK && count==1);
    ticks=20;
    assert(finish_start(SVC_OPTIONAL,ticks)==1 && workers[0].ack);
    assert(kill_and_reap(pService) && pService->statusKnown && pService->last_status==137);
    assert(!svcMakeRequest(&pRequest,SVC_OP_STATUS,"telemetry"));
    assert(!svcMakeRequest(&pRequest,SVC_OP_READY,"telemetry"));
    assert(!svcMakeRequest(&pRequest,SVC_OP_START,""));
    assert(!svcMakeRequest(&pRequest,SVC_OP_START,"bad name"));
}

static void normal_session(void) {
    reset();
    assert(runServiceManager()==0);
    assert(count==2 && total_exits==2 && total_kills==1);
    assert(ticks>=1000 && sleeps>0 && sleeps<50);
    assert(registry[SVC_CORE].state==SVC_STOPPED &&
           registry[SVC_OPTIONAL].state==SVC_STOPPED &&
           registry[SVC_SHELL].state==SVC_STOPPED);
    assert(registry[SVC_CORE].attempts==1 && registry[SVC_OPTIONAL].attempts==0 &&
           registry[SVC_SHELL].attempts==1);
    assert(strstr(log_text,"AGENTOS MANAGER BEGIN ROOT=0000000000000064"));
    assert(strstr(log_text,"AGENTOS MANAGER ONLIN ROOT=0000000000000064"));
    assert(strstr(log_text,"AGENTOS SHELL START PID=0000000000000066"));
    assert(strstr(log_text,"AGENTOS MANAGER SHUTD ROOT=0000000000000064"));
    assert(strstr(log_text,"AGENTOS MANAGER ENDED ROOT=0000000000000064"));
    unsigned ready_count=0;
    const char *scan=log_text;
    while((scan=strstr(scan,"AGENTOS MANAGER READY"))){ready_count++;scan++;}
    assert(ready_count==1); // core once; shell handshake separate; optional never started
    reset();spoof_control=1;
    assert(runServiceManager()==0 && spoof_control_sent &&
           total_kills==1 && registry[SVC_CORE].state==SVC_STOPPED);
}
static void failure_injection(void) {
    reset();failure_mode=1;
    assert(runServiceManager()==81 && !count && !total_kills);
    assert(strstr(log_text,"OP=registry RESULT=ffffffffffffffff\r\n"));
    reset();clock_failure_at=2;
    assert(runServiceManager()==81 && total_kills==2); // both newly live services must be stopped
    assert(strstr(log_text,"OP=wait-events RESULT=fffffffffffffffb\r\n"));
    reset();owner_pid=100;
    long previous=ticks+1;
    assert(!refreshClock(&previous) && previous==ticks+1);
    assert(strstr(log_text,"OP=clock-refresh RESULT="));
    reset();spoof_ready=1;
    assert(runServiceManager()==81 && registry[SVC_CORE].attempts==3 &&
           total_kills==3 && !registry[SVC_SHELL].pid);
    reset();never_ready=1;
    assert(runServiceManager()==81 && registry[SVC_CORE].attempts==3 &&
           total_kills==3 && !registry[SVC_SHELL].pid);
    reset();shell_disconnect=1;
    assert(runServiceManager()==81 && registry[SVC_SHELL].attempts==3 &&
           total_kills>=4 && !registry[SVC_SHELL].pid);
}
static void dependency_failure_and_restart_window(void) {
    /* The operational shell must be stopped when its core dependency dies.
     * Its replacement must be a new child, with the same stable kernel-owned
     * registry; the failed optional worker must not be silently rearmed.
     */
    reset();
    core_crash_at=700;
    add_control(SVC_OP_START,SVC_OPTIONAL,100);
    assert(runServiceManager()==0);
    unsigned core_starts=0,shell_starts=0,flaky_starts=0;
    for (unsigned i=0;i<count;i++) {
        if (workers[i].kind==SVC_CORE) core_starts++;
        if (workers[i].kind==SVC_SHELL) shell_starts++;
        if (workers[i].kind==SVC_OPTIONAL) flaky_starts++;
    }
    assert(core_crashes==1 && core_starts==2 && shell_starts==2);
    assert(flaky_starts==3 && total_exits==count && total_kills==2);
    assert(registry[SVC_CORE].state==SVC_STOPPED &&
           registry[SVC_OPTIONAL].attempts==3 &&
           registry[SVC_SHELL].state==SVC_STOPPED);

    /* Long healthy uptime replenishes the bounded restart budget, whereas
     * three quick crashes in the same window remain terminal until START.
     */
    reset();
    owner_pid=100;
    registry[SVC_CORE].state=SVC_RUNNING;
    struct record *flaky=&registry[SVC_OPTIONAL];
    flaky->state=SVC_RUNNING;
    flaky->attempts=3;
    flaky->ready_since=10;
    assert(failed(SVC_OPTIONAL,RESTART_WINDOW_MS+10,42)==0);
    assert(flaky->attempts==0 && flaky->state==SVC_BACKOFF &&
           flaky->retry_at==RESTART_WINDOW_MS+10+RESTART_BASE_MS);
    ticks=flaky->retry_at;
    assert(start_entry(SVC_OPTIONAL,ticks)==1);
    assert(flaky->attempts==1 && flaky->ready_since<0);
    assert(flaky->pid>0);
    assert(kill_and_reap(flaky));
    reset();
    owner_pid=100;
    registry[SVC_CORE].state=SVC_RUNNING;
    flaky=&registry[SVC_OPTIONAL];
    flaky->state=SVC_RUNNING;
    flaky->attempts=3;
    flaky->ready_since=10;
    assert(failed(SVC_OPTIONAL,RESTART_WINDOW_MS+9,42)==0);
    assert(flaky->state==SVC_FAILED && flaky->attempts==3);
}

static void adopted_orphan_reaping(void) {
    reset();
    owner_pid=100;
    // One live unknown child, one registered service and one already-exited
    // adopted zombie. A living child must not obstruct collection of a
    // later PID, nor be killed by repeated normal passes.
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    workers[1]=(struct worker){202,0,SVC_CORE,0,0,0,0,0};
    workers[2]=(struct worker){203,0,99,0,0,1,0,0};
    count=3;
    registry[SVC_CORE].pid=202;
    assert(reap_unmanaged());
    assert(!workers[0].reaped && !workers[1].reaped && workers[2].reaped);
    assert(total_kills==0 && gChildWaitCalls==0 && total_exits==1);
    assert(strstr(log_text,"PID=00000000000000cb STATUS=000000000000002a\r\n"));
    unsigned pLogged=chars;
    for (unsigned pPass=0;pPass<3;pPass++) assert(reap_unmanaged());
    assert(total_kills==0 && gChildWaitCalls==0 && total_exits==1 && chars==pLogged);
    assert(!workers[0].reaped && !workers[0].killed && !workers[1].reaped);
    gNaturalStatus[0]=59;
    assert(reap_unmanaged() && workers[0].reaped && !workers[1].reaped);
    assert(total_kills==0 && gChildWaitCalls==0 && total_exits==2);
    assert(strstr(log_text,"PID=00000000000000c9 STATUS=000000000000003b\r\n"));
    pLogged=chars;
    assert(reap_unmanaged() && total_exits==2 && chars==pLogged);
}
static void dependency_graph_and_leaf_first_shutdown(void) {
    reset();
    assert(registry_valid());
    registry[SVC_CORE].dependency=SVC_OPTIONAL;
    assert(!registry_valid()); // cycle core -> flaky -> core
    registry[SVC_CORE].dependency=SVC_COUNT;
    registry[SVC_OPTIONAL].dependency=SVC_COUNT+1;
    assert(!registry_valid()); // invalid index, not an arbitrary pointer
    registry[SVC_OPTIONAL].dependency=SVC_SHELL;
    assert(registry_valid()); // nested core -> shell -> flaky
    assert(reaches(SVC_OPTIONAL,SVC_CORE)==1);
    assert(reaches(SVC_CORE,SVC_OPTIONAL)==0);
    owner_pid=100;
    workers[0]=(struct worker){101,0,SVC_SHELL,0,1,1,0,0};
    workers[1]=(struct worker){102,0,SVC_OPTIONAL,0,1,1,0,0};
    count=2;
    registry[SVC_CORE].state=SVC_RUNNING;
    registry[SVC_SHELL].state=SVC_RUNNING;
    registry[SVC_SHELL].pid=101;
    registry[SVC_OPTIONAL].state=SVC_RUNNING;
    registry[SVC_OPTIONAL].pid=102;
    shell_active=1;
    assert(suspend_dependents(SVC_CORE));
    assert(total_kills==2 && kill_order[0]==102 && kill_order[1]==101);
    assert(shell_active==0 && registry[SVC_SHELL].state==SVC_DOWN &&
           registry[SVC_OPTIONAL].state==SVC_DOWN);
    assert(workers[0].reaped && workers[1].reaped);
    reset();
    registry[SVC_OPTIONAL].dependency=SVC_SHELL;
    registry[SVC_CORE].state=SVC_RUNNING;
    registry[SVC_SHELL].desired=0;
    registry[SVC_OPTIONAL].desired=1;
    struct svc_request req=hostRequest(SVC_OP_STOP,SVC_CORE);
    assert(apply_command(&req,100)==SVC_BAD_DEPENDENCY);
    reset();
    registry[SVC_OPTIONAL].dependency=SVC_SHELL;
    owner_pid=100;
    workers[0]=(struct worker){201,0,SVC_CORE,0,1,1,0,0};
    workers[1]=(struct worker){202,0,SVC_SHELL,0,1,1,0,0};
    workers[2]=(struct worker){203,0,SVC_OPTIONAL,0,1,1,0,0};
    workers[3]=(struct worker){204,0,99,0,0,0,0,0};
    count=4;
    registry[SVC_CORE].pid=201;
    registry[SVC_SHELL].pid=202;
    registry[SVC_OPTIONAL].pid=203;
    assert(stop_all());
    assert(total_kills==4 && kill_order[0]==203 && kill_order[1]==202 &&
           kill_order[2]==201 && kill_order[3]==204);
    assert(total_exits==4 && workers[3].reaped);
    assert(strstr(log_text,"PID=00000000000000cc STATUS=0000000000000089\r\n"));
}
static void command_authorization_and_dependency(void) {
    reset();
    struct svc_request request=hostRequest(SVC_OP_STOP,SVC_CORE);
    registry[SVC_CORE].state=SVC_RUNNING;
    registry[SVC_SHELL].pid=999;
    registry[SVC_OPTIONAL].desired=1;
    assert(apply_command(&request,20)==SVC_BAD_DEPENDENCY);
    request=hostRequest(SVC_OP_START,SVC_OPTIONAL);
    registry[SVC_CORE].state=SVC_FAILED;
    registry[SVC_OPTIONAL].desired=0;
    registry[SVC_OPTIONAL].state=SVC_STOPPED;
    assert(apply_command(&request,20)==SVC_BAD_DEPENDENCY);
    request=hostRequest(SVC_OP_START,SVC_COUNT);
    assert(apply_command(&request,20)==SVC_NOT_AVAILABLE);
    request=hostRequest(SVC_OP_STATUS,SVC_COUNT);
    assert(apply_command(&request,20)==SVC_OK);
    request=hostRequest(SVC_OP_RESTART,SVC_SHELL);
    assert(apply_command(&request,20)==SVC_BAD_REQUEST);
    request.magic=0;
    assert(apply_command(&request,20)==SVC_BAD_REQUEST);

    // A stopped optional service can be explicitly re-armed. A successful
    // START or RESTART resets its entire bounded failure budget.
    reset();
    registry[SVC_CORE].state=SVC_RUNNING;
    registry[SVC_OPTIONAL].state=SVC_FAILED;
    registry[SVC_OPTIONAL].attempts=3;
    request=hostRequest(SVC_OP_STOP,SVC_OPTIONAL);
    assert(apply_command(&request,500)==SVC_OK &&
           registry[SVC_OPTIONAL].state==SVC_STOPPED &&
           registry[SVC_OPTIONAL].desired==0);
    request.operation=SVC_OP_START;
    ticks=520;
    assert(apply_command(&request,520)==SVC_OK &&
           registry[SVC_OPTIONAL].state==SVC_STARTING &&
           registry[SVC_OPTIONAL].desired==1 &&
           registry[SVC_OPTIONAL].attempts==1 && registry[SVC_OPTIONAL].pid>0);
    long first_pid=registry[SVC_OPTIONAL].pid;
    request.operation=SVC_OP_RESTART;
    ticks=540;
    assert(apply_command(&request,540)==SVC_OK &&
           registry[SVC_OPTIONAL].state==SVC_STARTING &&
           registry[SVC_OPTIONAL].attempts==1 && registry[SVC_OPTIONAL].pid!=first_pid);
    assert(from_pid(first_pid)->reaped);
    assert(kill_and_reap(&registry[SVC_OPTIONAL]));
}

static unsigned starts_of(unsigned kind) {
    unsigned result=0;
    for (unsigned i=0;i<count;i++) if ((unsigned)workers[i].kind==kind) result++;
    return result;
}
static void no_leaked_children_or_channels(void) {
    assert(total_exits==count);
    for (unsigned i=0;i<count;i++) assert(workers[i].reaped);
    for (unsigned fd=3;fd<32;fd++) assert(!openfds[fd]);
}
static void full_loop_command_lifecycle(void) {
    /* No STATUS request follows START/RESTART. Only the real worker READY
     * event may wake the manager; this catches the old sixty-second delay
     * which an extra status query would accidentally conceal. */
    for (unsigned operation=SVC_OP_START;operation<=SVC_OP_RESTART;operation+=2) {
        reset();shell_exit_at=1800;
        add_control(operation,SVC_OPTIONAL,600);
        assert(runServiceManager()==0);
        const struct control *command=&controls[0];
        assert(command->answered && command->answered_at==600 &&
               command->result==SVC_OK && command->state==SVC_STARTING &&
               command->attempts==1);
        assert(starts_of(SVC_OPTIONAL)==3);
        unsigned starts_at_command=0;
        for (unsigned i=0;i<count;i++)
            if (workers[i].kind==SVC_OPTIONAL && workers[i].start==600) starts_at_command++;
        assert(starts_at_command==1);
        no_leaked_children_or_channels();
    }
    /* Ordinary STOP is persistent intent. Later core recovery must restore
     * the terminal without reviving the deliberately stopped optional child. */
    reset();shell_exit_at=1200;core_crash_at=700;
    add_control(SVC_OP_START,SVC_OPTIONAL,100);
    add_control(SVC_OP_STOP,SVC_OPTIONAL,600);
    assert(runServiceManager()==0 && core_crashes==1);
    assert(controls[1].answered && controls[1].state==SVC_STOPPED &&
           controls[1].attempts==0 && controls[1].result==SVC_OK);
    assert(starts_of(SVC_CORE)==2 && starts_of(SVC_SHELL)==2 &&
           starts_of(SVC_OPTIONAL)==3);
    no_leaked_children_or_channels();

    // A dependent whose backoff elapsed while core is still starting cannot
    // make progress yet. Do not return an expired deadline and spin PID 1.
    reset();
    registry[SVC_CORE].state=SVC_STARTING;
    registry[SVC_CORE].pid=101;
    registry[SVC_CORE].ready_deadline=750;
    registry[SVC_OPTIONAL].state=SVC_BACKOFF;
    registry[SVC_OPTIONAL].retry_at=100;
    assert(event_deadline(200)==750);
}
static void bounded_control_failures(void) {
    reset();oversized_control=1;
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,600);
    assert(runServiceManager()==0 && controls[0].answered &&
           controls[0].result==SVC_BAD_REQUEST && starts_of(SVC_SHELL)==1);
    no_leaked_children_or_channels();
    const long failures[]={-11,-32};
    for (unsigned i=0;i<sizeof(failures)/sizeof(failures[0]);i++) {
        reset();response_failure=failures[i];
        add_control(SVC_OP_STATUS,SVC_OPTIONAL,600);
        assert(runServiceManager()==0 && starts_of(SVC_CORE)==1 &&
               starts_of(SVC_SHELL)==2 && registry[SVC_SHELL].attempts==2);
        no_leaked_children_or_channels();
    }
    // An optional allocation failure consumes a finite startup budget,
    // closes both channel ends, and leaves the diagnostic shell usable.
    reset();failure_mode=2;
    add_control(SVC_OP_START,SVC_OPTIONAL,100);
    assert(runServiceManager()==0 && starts_of(SVC_CORE)==1 &&
           starts_of(SVC_OPTIONAL)==0 && registry[SVC_OPTIONAL].attempts==3 &&
           starts_of(SVC_SHELL)==1);
    no_leaked_children_or_channels();
}
static struct record *startManagedChildForTest(unsigned aId) {
    owner_pid=100;ticks=100;
    if(aId!=SVC_CORE)registry[SVC_CORE].state=SVC_RUNNING;
    assert(start_entry(aId,ticks)==1);
    return &registry[aId];
}
static void remoteKillWaitsForActualOwnerExit(void) {
    reset();
    struct record *pService=startManagedChildForTest(SVC_CORE);
    long pPid=pService->pid,pFd=pService->fd;
    gKillDelayMs=25;
    assert(kill_and_reap(pService));
    assert(gChildWaitCalls==1 && gPendingKillProbes>0 && ticks==125);
    assert(from_pid(pPid)->reaped && pService->pid==0 && pService->fd==-1 &&
           pService->last_status==137 && !openfds[pFd]);

    // The same delayed acknowledgement must succeed in the complete real
    // shutdown path, not only when the helper is called directly.
    reset();gKillDelayMs=25;
    assert(runServiceManager()==0 && gChildWaitCalls==1);
    no_leaked_children_or_channels();
}
static void failedKillWaitPreservesIdentityAndEndpoint(void) {
    const long pErrors[]={-110,-5,-10};
    for(unsigned pCase=0;pCase<sizeof(pErrors)/sizeof(pErrors[0]);pCase++) {
        reset();
        struct record *pService=startManagedChildForTest(SVC_CORE);
        long pPid=pService->pid,pFd=pService->fd;
        pService->last_status=42;
        gKillDelayMs=pErrors[pCase]==-110?6000:25;
        gWaitChildError=pErrors[pCase]==-110?0:pErrors[pCase];
        assert(!kill_and_reap(pService));
        assert(gChildWaitCalls==1 && !from_pid(pPid)->reaped &&
               pService->pid==pPid && pService->fd==pFd && openfds[pFd] &&
               pService->last_status==42);
        if(pErrors[pCase]==-110)assert(ticks==5100);
    }
    // A missing or unrepresentable HPET deadline must fail without issuing
    // an unbounded wait or discarding ownership of the pending child.
    const long pClocks[]={-5,(long)(MAX_MS-100)};
    for(unsigned pCase=0;pCase<sizeof(pClocks)/sizeof(pClocks[0]);pCase++) {
        reset();
        struct record *pService=startManagedChildForTest(SVC_CORE);
        long pPid=pService->pid,pFd=pService->fd;
        ticks=pClocks[pCase];gKillDelayMs=25;
        assert(!kill_and_reap(pService));
        assert(gChildWaitCalls==0 && !from_pid(pPid)->reaped &&
               pService->pid==pPid && pService->fd==pFd && openfds[pFd]);
    }
}
static void naturalExitWinsAcceptedKillWithoutStatusRewrite(void) {
    reset();
    struct record *pService=startManagedChildForTest(SVC_CORE);
    gKillDelayMs=25;gWaitNaturalStatus=42;
    assert(kill_and_reap(pService));
    assert(total_kills==1 && gChildWaitCalls==1 && pService->last_status==42);

    reset();
    pService=startManagedChildForTest(SVC_CORE);
    gNaturalStatus[from_pid(pService->pid)-workers]=0;
    assert(kill_and_reap(pService));
    assert(total_kills==0 && pService->last_status==0);
}
static void remoteOrphanKillUsesBoundedOwnerWait(void) {
    reset();owner_pid=100;
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    count=1;gKillDelayMs=25;
    assert(reap_unmanaged() && !workers[0].reaped && !total_kills && !gChildWaitCalls);
    assert(stop_unmanaged());
    assert(gChildWaitCalls==1 && workers[0].reaped &&
           total_kills==1 && ticks==25);
    assert(strstr(log_text,"PID=00000000000000c9 STATUS=0000000000000089\r\n"));

    reset();owner_pid=100;
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    count=1;gKillDelayMs=6000;
    assert(!stop_unmanaged());
    assert(gChildWaitCalls==1 && !workers[0].reaped && ticks==5000 && chars==0);

    reset();owner_pid=100;
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    count=1;gKillDelayMs=25;gWaitNaturalStatus=57;
    assert(stop_unmanaged() && workers[0].reaped && total_kills==1);
    assert(strstr(log_text,"PID=00000000000000c9 STATUS=0000000000000039\r\n"));
}
static void shellExitBetweenStatusProbeAndEofShutsDown(void) {
    reset();
    struct record *pShell=startManagedChildForTest(SVC_SHELL);
    struct worker *pWorker=from_pid(pShell->pid);
    pShell->state=SVC_RUNNING;pShell->ready_once=1;
    pWorker->ack=pWorker->ready_sent=1;shell_active=1;
    for(unsigned pId=0;pId<SVC_COUNT;pId++)registry[pId].desired=0;
    gShellExitOnProbe=1;
    assert(advance_registry(ticks)==0 && gShellExitOnProbe==2 && !shutdown_requested);
    assert(check_control(ticks)==0);
    assert(shutdown_requested && !shell_active && pShell->state==SVC_STOPPED &&
           pShell->pid==0 && pShell->fd==-1 && pShell->last_status==0 &&
           total_kills==0 && pWorker->reaped);

    reset();gShellExitOnProbe=1;
    assert(runServiceManager()==0 && gShellExitOnProbe==2 &&
           starts_of(SVC_SHELL)==1 && ticks==shell_exit_at);
    no_leaked_children_or_channels();

    // A naturally finishing shell may also win after the stop request was
    // accepted. Its final zero status still means an orderly session exit.
    reset();pShell=startManagedChildForTest(SVC_SHELL);
    pWorker=from_pid(pShell->pid);
    pShell->state=SVC_RUNNING;pShell->ready_once=1;
    pWorker->ack=pWorker->ready_sent=1;shell_active=1;
    shell_disconnect=1;ticks=pWorker->start+80;
    gKillDelayMs=25;gWaitNaturalStatus=0;
    assert(check_control(ticks)==0 && shutdown_requested && !shell_active &&
           pShell->last_status==0 && pShell->state==SVC_STOPPED &&
           total_kills==1 && pWorker->reaped);
}
static void restartAndRecoveryUseTimeAfterRemoteStop(void) {
    reset();
    struct record *pService=startManagedChildForTest(SVC_OPTIONAL);
    long pOldPid=pService->pid;
    struct svc_request pRequest=hostRequest(SVC_OP_RESTART,SVC_OPTIONAL);
    gKillDelayMs=800;
    assert(apply_command(&pRequest,ticks)==SVC_OK);
    assert(ticks==900 && from_pid(pOldPid)->reaped && pService->pid!=pOldPid &&
           pService->ready_deadline==ticks+READY_TIMEOUT_MS);

    reset();pService=startManagedChildForTest(SVC_SHELL);
    struct worker *pWorker=from_pid(pService->pid);
    pService->state=SVC_RUNNING;pService->ready_once=1;
    pWorker->ack=pWorker->ready_sent=1;shell_active=1;
    shell_disconnect=1;ticks=pWorker->start+80;gKillDelayMs=800;
    assert(check_control(ticks)==0 && !shutdown_requested);
    assert(ticks==980 && pService->state==SVC_BACKOFF &&
           pService->retry_at==ticks+RESTART_BASE_MS);

    reset();pService=startManagedChildForTest(SVC_CORE);
    never_ready=1;ticks=pService->ready_deadline;gKillDelayMs=800;
    assert(advance_registry(ticks)==0);
    assert(ticks==100+READY_TIMEOUT_MS+800 && pService->state==SVC_BACKOFF &&
           pService->retry_at==ticks+RESTART_BASE_MS);

    // A core exit first stops its live dependent. Its own restart backoff
    // must start after that remote stop, not before the blocking traversal.
    reset();pService=startManagedChildForTest(SVC_CORE);
    pService->state=SVC_RUNNING;
    from_pid(pService->pid)->ack=1;
    struct record *pShell=startManagedChildForTest(SVC_SHELL);
    pShell->state=SVC_RUNNING;from_pid(pShell->pid)->ack=1;shell_active=1;
    core_crash_at=ticks;gKillDelayMs=800;
    assert(advance_registry(ticks)==0 && core_crashes==1);
    assert(ticks==900 && pService->last_status==73 && pService->state==SVC_BACKOFF &&
           pService->retry_at==ticks+RESTART_BASE_MS && pShell->pid==0 &&
           pShell->state==SVC_DOWN);
}
static void readinessFailureKeepsTheCollectedNaturalStatus(void) {
    for(unsigned pMalformed=0;pMalformed<2;pMalformed++) {
        const long pStatuses[]={0,42};
        for(unsigned pCase=0;pCase<sizeof(pStatuses)/sizeof(pStatuses[0]);pCase++) {
            reset();
            struct record *pService=startManagedChildForTest(SVC_CORE);
            long pPid=pService->pid;
            if(pMalformed) {spoof_ready=1;ticks+=20;}
            else {never_ready=1;ticks=pService->ready_deadline;}
            gKillDelayMs=25;gWaitNaturalStatus=pStatuses[pCase];
            assert(advance_registry(ticks)==0 && from_pid(pPid)->reaped);
            assert(pService->last_status==pStatuses[pCase] &&
                   pService->state==SVC_BACKOFF && pService->pid==0 &&
                   pService->retry_at==ticks+RESTART_BASE_MS);
        }
    }
}
/* Configure a generic one-shot policy in the actual registry, not in the
 * production boot configuration. All transitions below use the manager's
 * real native command, READY, wait, endpoint and dependency paths. */
static struct record *prepareOneshot(void) {
    struct record *pService=&registry[SVC_OPTIONAL];
    pService->name="maintenance";pService->name_length=11;
    pService->mode=serviceOneshot;pService->limit=1;
    pService->desired=0;pService->state=SVC_STOPPED;
    assert(registry_valid());
    return pService;
}

static struct record *startOneshot(void) {
    struct record *pService=prepareOneshot();
    owner_pid=100;ticks=100;
    registry[SVC_CORE].state=SVC_RUNNING;
    /* These direct lifecycle tests exercise apply_command after the command
     * has been authenticated; the full loop below also exercises IPC. */
    shell_active=1;online_announced=1;
    registry[SVC_SHELL].state=SVC_RUNNING;
    struct svc_request pRequest=hostRequest(SVC_OP_START,SVC_OPTIONAL);
    assert(apply_command(&pRequest,ticks)==SVC_OK && pService->pid>0 &&
           pService->state==SVC_STARTING && pService->attempts==1 &&
           !pService->statusKnown);
    return pService;
}

static void oneshotCommandAndExitLifecycle(void) {
    /* Real full manager loop: no optional autostart, two explicitly
     * requested executions, each READY/ACK and independently collected. */
    reset();gConfig=gOneshotConfig;gOptionalExitStatus=0;shell_exit_at=1400;
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,200);
    add_control(SVC_OP_START,SVC_OPTIONAL,300);
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,350);
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,450);
    add_control(SVC_OP_START,SVC_OPTIONAL,600);
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,750);
    assert(runServiceManager()==0);
    const unsigned pStates[]={SVC_STOPPED,SVC_STARTING,SVC_RUNNING,
                             SVC_COMPLETED,SVC_STARTING,SVC_COMPLETED};
    for(unsigned i=0;i<sizeof(pStates)/sizeof(pStates[0]);i++)
        assert(controls[i].answered && controls[i].result==SVC_OK &&
               controls[i].state==pStates[i] && controls[i].attempts==(i?1:0));
    assert(starts_of(SVC_CORE)==1 && starts_of(SVC_SHELL)==1 &&
           starts_of(SVC_OPTIONAL)==2 && registry[SVC_OPTIONAL].statusKnown &&
           registry[SVC_OPTIONAL].last_status==0);
    long pFirst=0,pSecond=0;
    for(unsigned i=0;i<count;i++) if(workers[i].kind==SVC_OPTIONAL) {
        assert(workers[i].ack && workers[i].reaped);
        if(workers[i].start==300)pFirst=workers[i].pid;
        if(workers[i].start==600)pSecond=workers[i].pid;
    }
    assert(pFirst>0 && pSecond>0 && pFirst!=pSecond);
    no_leaked_children_or_channels();

    /* A real zero before READY is failure. Nonzero or a fault after READY
     * is terminal too, including an invocation beyond the stable window. */
    const long pStatuses[]={0,42,270};
    for(unsigned i=0;i<sizeof(pStatuses)/sizeof(pStatuses[0]);i++) {
        reset();struct record *pService=startOneshot();
        long pPid=pService->pid,pFd=pService->fd;
        if(i) {
            ticks=120;
            assert(finish_start(SVC_OPTIONAL,ticks)==1 && from_pid(pPid)->ack);
            ticks=120+RESTART_WINDOW_MS;
        }
        gNaturalStatus[from_pid(pPid)-workers]=pStatuses[i];
        assert(advance_registry(ticks)==0 && from_pid(pPid)->reaped);
        assert(pService->state==SVC_FAILED && !pService->desired &&
               pService->attempts==1 && pService->statusKnown &&
               pService->last_status==pStatuses[i] && !pService->pid &&
               pService->fd==-1 && !openfds[pFd]);
        ticks+=RESTART_WINDOW_MS;
        assert(advance_registry(ticks)==0 && count==1);
    }

    /* Successful prior run is not evidence for the next invocation.
     * Explicit restart must create a distinct child and STOP collects it. */
    reset();struct record *pService=startOneshot();
    long pFirstPid=pService->pid;
    ticks=120;assert(finish_start(SVC_OPTIONAL,ticks)==1);
    gNaturalStatus[from_pid(pFirstPid)-workers]=0;
    assert(advance_registry(ticks)==0 && pService->state==SVC_COMPLETED &&
           pService->statusKnown && pService->last_status==0 && !pService->desired);
    struct svc_request pRequest=hostRequest(SVC_OP_RESTART,SVC_OPTIONAL);
    ticks=140;assert(apply_command(&pRequest,ticks)==SVC_OK &&
        pService->state==SVC_STARTING && pService->pid!=pFirstPid && !pService->statusKnown);
    pRequest=hostRequest(SVC_OP_STOP,SVC_OPTIONAL);
    assert(apply_command(&pRequest,ticks)==SVC_OK && pService->state==SVC_STOPPED &&
           !pService->desired && pService->statusKnown && pService->last_status==137);
    ticks+=RESTART_WINDOW_MS;assert(advance_registry(ticks)==0 && count==2);
    no_leaked_children_or_channels();
}

static void oneshotReadinessAndDependencyFailures(void) {
    /* No automatic retry after a start failure. No successful result from
     * a zero that raced a readiness timeout or prerequisite cancellation. */
    reset();struct record *pService=prepareOneshot();
    owner_pid=100;ticks=100;
    registry[SVC_CORE].state=SVC_RUNNING;
    registry[SVC_SHELL].state=SVC_RUNNING;shell_active=online_announced=1;
    failure_mode=2;
    struct svc_request pRequest=hostRequest(SVC_OP_START,SVC_OPTIONAL);
    assert(apply_command(&pRequest,ticks)==SVC_INTERNAL_ERROR &&
           pService->state==SVC_FAILED && !pService->desired &&
           pService->attempts==1 && pService->statusKnown && pService->last_status==-12);
    ticks+=RESTART_WINDOW_MS;assert(advance_registry(ticks)==0 && !count);
    no_leaked_children_or_channels();

    reset();pService=startOneshot();never_ready=1;
    ticks=pService->ready_deadline;gKillDelayMs=25;gWaitNaturalStatus=0;
    assert(advance_registry(ticks)==0 && pService->state==SVC_FAILED &&
           !pService->desired && pService->statusKnown && pService->last_status==0 &&
           !pService->pid && pService->fd==-1);
    ticks+=RESTART_WINDOW_MS;assert(advance_registry(ticks)==0 && count==1);
    no_leaked_children_or_channels();

    reset();pService=startOneshot();ticks=120;
    assert(finish_start(SVC_OPTIONAL,ticks)==1);
    gKillDelayMs=25;gWaitNaturalStatus=0;
    assert(suspend_dependents(SVC_CORE) && pService->state==SVC_FAILED &&
           !pService->desired && pService->attempts==1 && pService->statusKnown &&
           pService->last_status==0 && !pService->pid && pService->fd==-1);
    ticks+=RESTART_WINDOW_MS;assert(advance_registry(ticks)==0 && count==1);
    no_leaked_children_or_channels();

    reset();pService=prepareOneshot();pService->limit=2;assert(!registry_valid());
    pService->limit=1;pService->mode=2;assert(!registry_valid());
    pService->mode=serviceOneshot;
    registry[SVC_SHELL].dependency=SVC_OPTIONAL;assert(!registry_valid());
    registry[SVC_SHELL].dependency=SVC_CORE;
    pService->state=SVC_DOWN;pService->desired=1;
    registry[SVC_CORE].state=SVC_RUNNING;
    assert(!can_start(SVC_OPTIONAL,100) && can_start(SVC_SHELL,100));
}

static void manifestRegistrationAndManualActivation(void) {
    reset();gConfig=NULL;
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,100);
    add_control(SVC_OP_START,SVC_OPTIONAL,200);
    add_control(SVC_OP_STOP,SVC_OPTIONAL,300);
    add_control(SVC_OP_RESTART,SVC_OPTIONAL,400);
    assert(runServiceManager()==0 && registry_valid());
    assert(controls[0].answered && controls[0].state==SVC_UNAVAILABLE && !controls[0].attempts);
    for (unsigned i=1;i<4;i++)
        assert(controls[i].answered && controls[i].result==SVC_NOT_AVAILABLE &&
               controls[i].state==SVC_UNAVAILABLE);
    assert(starts_of(SVC_CORE)==1 && starts_of(SVC_SHELL)==1 &&
           !starts_of(SVC_OPTIONAL) && !gConfigReads &&
           registry[SVC_OPTIONAL].state==SVC_UNAVAILABLE);
    no_leaked_children_or_channels();

    reset();
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,100);
    add_control(SVC_OP_START,SVC_OPTIONAL,200);
    add_control(SVC_OP_STATUS,SVC_OPTIONAL,800);
    assert(runServiceManager()==0 && controls[0].state==SVC_STOPPED &&
           controls[1].state==SVC_STARTING && controls[2].state==SVC_FAILED &&
           controls[2].attempts==3 && starts_of(SVC_OPTIONAL)==3);
    assert(gConfigReads>1 && times[0]==200 && times[1]-times[0]>=140 &&
           times[2]-times[1]>=180);
    for(unsigned i=0;i<count;i++) if(workers[i].kind==SVC_OPTIONAL)
        assert(workers[i].start>=200 && workers[i].ack && workers[i].reaped);
    no_leaked_children_or_channels();

    const char *pInvalid[]={"bad",
        "AGENTOS-SERVICE 1\nname=other\nexec=/shell\nmode=resident\nchannel=retain\nrestart-limit=3\n"};
    for(unsigned i=0;i<sizeof(pInvalid)/sizeof(pInvalid[0]);i++) {
        reset();gConfig=pInvalid[i];
        assert(runServiceManager()==0 && registry[SVC_OPTIONAL].state==SVC_UNAVAILABLE &&
               !starts_of(SVC_OPTIONAL) && strstr(log_text,"AGENTOS MANAGER CONFIG ERROR STATUS=ffffffffffffffea"));
        no_leaked_children_or_channels();
    }
    reset();gConfigExecError=-2;
    assert(runServiceManager()==0 && registry[SVC_OPTIONAL].state==SVC_UNAVAILABLE &&
           !starts_of(SVC_OPTIONAL) && strstr(log_text,"AGENTOS MANAGER CONFIG ERROR STATUS=fffffffffffffffe"));
    no_leaked_children_or_channels();
}

/* The production manager cannot observe remote stack reclamation directly.
 * Model the documented kernel wait contract: even after leader exit/kill,
 * collection returns EAGAIN until the complete lifetime scope is drained.
 * Actual kernel/owner-queue behavior is separately tested in Rust. */
static void scopedCollectionGatesRestartAndCompletion(void) {
    reset();
    struct record *pService=startManagedChildForTest(SVC_OPTIONAL);
    long pOldPid=pService->pid;
    gKillDelayMs=25;gScopeDrainAt[from_pid(pOldPid)-workers]=900;
    struct svc_request pRequest=hostRequest(SVC_OP_RESTART,SVC_OPTIONAL);
    assert(apply_command(&pRequest,ticks)==SVC_OK && ticks==900);
    assert(gScopeWaitProbes && from_pid(pOldPid)->reaped && count==2 &&
           pService->pid!=pOldPid && from_pid(pService->pid)->start==900 &&
           pService->ready_deadline==900+READY_TIMEOUT_MS);
    assert(kill_and_reap(pService));
    no_leaked_children_or_channels();

    /* Actual zero status is not yet consumable while a member's stack
     * remains on a remote CPU. Neither COMPLETED nor rearm may precede it. */
    reset();pService=startOneshot();
    ticks=120;assert(finish_start(SVC_OPTIONAL,ticks)==1);
    pOldPid=pService->pid;
    unsigned pIndex=(unsigned)(from_pid(pOldPid)-workers);
    gNaturalStatus[pIndex]=0;gScopeDrainAt[pIndex]=300;
    assert(advance_registry(ticks)==0 && pService->pid==pOldPid &&
           pService->state==SVC_RUNNING && !pService->statusKnown);
    pRequest=hostRequest(SVC_OP_START,SVC_OPTIONAL);
    assert(apply_command(&pRequest,ticks)==SVC_ALREADY_RUNNING && count==1);
    ticks=300;
    assert(advance_registry(ticks)==0 && !pService->pid &&
           pService->state==SVC_COMPLETED && pService->statusKnown &&
           pService->last_status==0 && !pService->desired);
    no_leaked_children_or_channels();

    /* A prerequisite loss must wait for the same scope, including a
     * natural exit that races the cancellation. No successful oneshot. */
    reset();pService=startOneshot();ticks=120;
    assert(finish_start(SVC_OPTIONAL,ticks)==1);
    pOldPid=pService->pid;
    gNaturalStatus[from_pid(pOldPid)-workers]=0;
    gScopeDrainAt[from_pid(pOldPid)-workers]=700;
    assert(suspend_dependents(SVC_CORE) && ticks==700 &&
           !pService->pid && pService->state==SVC_FAILED &&
           pService->statusKnown && pService->last_status==0 &&
           !pService->desired && count==1);
    no_leaked_children_or_channels();
}

static void collectedCoreCannotBeWaitedTwiceOnDependencyTimeout(void) {
    reset();
    struct record *pCore=startManagedChildForTest(SVC_CORE);
    long pCorePid=pCore->pid,pCoreFd=pCore->fd;
    pCore->state=SVC_RUNNING;
    struct record *pOptional=startManagedChildForTest(SVC_OPTIONAL);
    long pOptionalPid=pOptional->pid;
    gNaturalStatus[from_pid(pCorePid)-workers]=73;
    gScopeDrainAt[from_pid(pOptionalPid)-workers]=6100;gKillDelayMs=25;
    assert(advance_registry(ticks)==-1 && ticks==5100);
    assert(from_pid(pCorePid)->reaped && !pCore->pid && pCore->fd==-1 &&
           !openfds[pCoreFd] && pCore->state==SVC_FAILED && !pCore->desired &&
           pCore->statusKnown && pCore->last_status==73);
    assert(pOptional->pid==pOptionalPid && !from_pid(pOptionalPid)->reaped && count==2);
    /* Shutdown can still collect the remaining scope without a second
     * wait or kill of the already-collected prerequisite. */
    assert(stop_all() && ticks==6100 && count==2);
    no_leaked_children_or_channels();
}

static void scopedStopTimeoutDoesNotRearm(void) {
    for(unsigned pMode=0;pMode<2;pMode++) {
        for(unsigned pOp=SVC_OP_STOP;pOp<=SVC_OP_RESTART;pOp++) {
            reset();
            struct record *pService=pMode?startOneshot():startManagedChildForTest(SVC_OPTIONAL);
            registry[SVC_SHELL].desired=0;
            long pPid=pService->pid,pFd=pService->fd;
            gScopeDrainAt[from_pid(pPid)-workers]=6100;gKillDelayMs=25;
            struct svc_request pRequest=hostRequest(pOp,SVC_OPTIONAL);
            assert(apply_command(&pRequest,ticks)==SVC_INTERNAL_ERROR && ticks==5100);
            assert(!pService->desired && pService->pid==pPid && pService->fd==pFd &&
                   openfds[pFd] && !from_pid(pPid)->reaped && count==1);
            pRequest=hostRequest(SVC_OP_START,SVC_OPTIONAL);
            assert(apply_command(&pRequest,ticks)==SVC_ALREADY_RUNNING && !pService->desired);
            /* Old READY deadline/EOF must not busy-loop or re-ACK a service
             * for which the operator already withdrew the restart intent. */
            assert(event_deadline(ticks)==ticks+QUIET_WAKE_MS && event_mask()==0);
            assert(advance_registry(ticks)==0 && count==1 && !pService->desired &&
                   !from_pid(pPid)->ready_sent);
            ticks=6100;
            assert(advance_registry(ticks)==0 && pService->state==SVC_STOPPED &&
                   !pService->pid && pService->fd==-1 && pService->attempts==0 &&
                   pService->statusKnown && pService->last_status==137);
            ticks+=RESTART_WINDOW_MS;
            assert(advance_registry(ticks)==0 && count==1);
            /* A new explicit invocation is now legitimate. */
            assert(apply_command(&pRequest,ticks)==SVC_OK &&
                   pService->pid!=pPid && count==2);
            assert(kill_and_reap(pService));
            no_leaked_children_or_channels();
        }
    }
}

static void adoptedScopeMemberMayDisappearBetweenSyscalls(void) {
    /* A real adoption remains collectable normally. If the kernel closes
     * its scope after enumeration, PID1 must not invent a reap or fail the
     * entire supervisor just because the enumerated child was detached. */
    reset();owner_pid=100;
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    workers[1]=(struct worker){202,0,99,0,0,1,0,0};
    count=2;gDetachProbePid=201;
    assert(reap_unmanaged() && gDetached[0] && workers[1].reaped &&
           total_exits==1 && !total_kills);
    assert(!strstr(log_text,"PID=00000000000000c9 ") &&
           strstr(log_text,"PID=00000000000000ca STATUS=000000000000002a"));
    reset();owner_pid=100;count=1;
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    gUnexpectedProbePid=201;
    assert(!reap_unmanaged() && !gDetached[0] && !chars);

    for(unsigned pPhase=0;pPhase<3;pPhase++) {
        reset();owner_pid=100;count=2;
        workers[0]=(struct worker){201,0,99,0,0,0,0,0};
        workers[1]=(struct worker){202,0,99,0,0,1,0,0};
        if(pPhase==0)gDetachProbePid=201;
        if(pPhase==1)gDetachKillPid=201;
        if(pPhase==2)gDetachWaitPid=201;
        assert(stop_unmanaged() && gDetached[0] && workers[1].reaped &&
               total_exits==1 && !strstr(log_text,"PID=00000000000000c9 "));
    }
    reset();owner_pid=100;count=1;
    workers[0]=(struct worker){201,0,99,0,0,0,0,0};
    gUnexpectedProbePid=201;
    assert(!stop_unmanaged() && !gDetached[0] && !chars);
}

int main(void){
    reset();
    registry[SVC_CORE].state=SVC_RUNNING;registry[SVC_CORE].pid=101;
    registry[SVC_OPTIONAL].state=SVC_RUNNING;registry[SVC_OPTIONAL].pid=102;
    registry[SVC_OPTIONAL].ready_since=100;
    assert(can_start(SVC_SHELL,100));
    assert(!can_start(SVC_OPTIONAL,100));
    assert(event_deadline(100)==100);
    shell_active=1;
    assert(can_start(SVC_OPTIONAL,100));
    remoteKillWaitsForActualOwnerExit();
    failedKillWaitPreservesIdentityAndEndpoint();
    naturalExitWinsAcceptedKillWithoutStatusRewrite();
    remoteOrphanKillUsesBoundedOwnerWait();
    shellExitBetweenStatusProbeAndEofShutsDown();
    restartAndRecoveryUseTimeAfterRemoteStop();
    readinessFailureKeepsTheCollectedNaturalStatus();
    fragmentedManagerOutput();
    registryIdentityAndDiagnostics();
    readinessChannelPolicy();
    namedControlAndWireValidation();
    puts("Persistent manager fragmented output, registry identity and readiness channel policy passed");
    normal_session();
    failure_injection();
    dependency_failure_and_restart_window();
    dependency_graph_and_leaf_first_shutdown();
    adopted_orphan_reaping();
    command_authorization_and_dependency();
    full_loop_command_lifecycle();
    bounded_control_failures();
    oneshotCommandAndExitLifecycle();
    oneshotReadinessAndDependencyFailures();
    manifestRegistrationAndManualActivation();
    scopedCollectionGatesRestartAndCompletion();
    collectedCoreCannotBeWaitedTwiceOnDependencyTimeout();
    scopedStopTimeoutDoesNotRearm();
    adoptedScopeMemberMayDisappearBetweenSyscalls();
    puts("Scoped services: explicit lifetime policy, collection-gated replacement and adoption races passed");
    puts("One-shot lifecycle: authenticated activation, real completion, no automatic retry, cancellation and cleanup passed");
    puts("Persistent manager lifecycle, asynchronous stops, exit races, bounded IPC, restart budget and shutdown passed");
    return 0;
}
