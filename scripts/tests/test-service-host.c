/* Exercise the actual standalone service, substituting only native syscalls.
 * This is a host unit test, not a native execution of pipe-runner. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../../user/abi.h"
#include "../../user/service_protocol.h"
static long mockCall(long,long,long,long);
#define os_call mockCall
#include "test-service.c"
#include "../../user/service_config.h"
#undef os_call

static long gTicks,gSpawnResult,gWaitResult,gKillResult,gCleanupResult,gProbeResult;
static unsigned gClocks,gSends,gReceives,gSpawns,gWaits,gKills,gWrites,gUsed,gShort;
static int gParentBad,gReadyBad,gCloseBad,gClockBad,gCleanupClockBad,gUnexpectedChild;
static int gOutputBad,gAlive,gReaped,gControlClosed,gInputClosed;
static int gScopeAlive,gScopeReaped,gScopeForks,gScopeFailure;
static long gScopeForkResult,gScopeWaitResult;
static char gOutput[2048];
static long gCurrentChild,gStageUntil;
static unsigned gStageWaits,gFailStage;

static void reset(void) {
    gTicks=100;gSpawnResult=5;gWaitResult=0;gKillResult=0;gCleanupResult=137;gProbeResult=-10;
    gClocks=gSends=gReceives=gSpawns=gWaits=gKills=gWrites=gUsed=gShort=0;
    gParentBad=gReadyBad=gCloseBad=gClockBad=gCleanupClockBad=gUnexpectedChild=0;
    gOutputBad=gAlive=gReaped=gControlClosed=gInputClosed=0;
    gScopeAlive=gScopeReaped=gScopeForks=gScopeFailure=0;
    gScopeForkResult=3;gScopeWaitResult=0;
    gCurrentChild=gStageUntil=0;gStageWaits=0;gFailStage=1;
    memset(gOutput,0,sizeof(gOutput));
}

static long mockCall(long aOp,long a,long b,long c) {
    switch(aOp) {
    case SYS_GETPID:return 2;
    case SYS_SCHED_STATS: {
        assert(b==64 && !c);
        unsigned long *pStats=(unsigned long *)a;
        memset(pStats,0,64);pStats[0]=1;pStats[6]=2;pStats[7]=gParentBad?5:1;
        return 0;
    }
    case SYS_CHILD_AFTER:
        assert(!a && !b && !c);
        return gScopeAlive?3:(gAlive?gCurrentChild:(gUnexpectedChild && gSpawns?6:-10));
    case SYS_CLOSE:
        assert(!b && !c);
        if(a==SVC_CHANNEL_FD) {
            assert(gReceives==1 && !gSpawns && !gControlClosed);
            if(gCloseBad)return -9;
            gControlClosed=1;
        } else if(a==0) {
            assert(gControlClosed && !gSpawns);gInputClosed=1;
        } else assert(a>=3 && a<32);
        return 0;
    case SYS_MONOTONIC_MS:
        gClocks++;
        if(gClocks==3 && gClockBad)return (long)(MAX_MS-clientBudgetMs+1);
        if(gClocks==4 && gCleanupClockBad)return -5;
        return gTicks;
    case SYS_SLEEP_UNTIL:
        assert(a==120 && !gSpawns && !gSends);gTicks=a;return 0;
    case SYS_IPC_SEND:
        assert(a==SVC_CHANNEL_FD && c==sizeof(struct svc_request) && !gSpawns);
        assert(svcRequestValid((const struct svc_request *)b));
        assert(((const struct svc_request *)b)->operation==SVC_OP_READY);
        gSends++;return c;
    case SYS_IPC_RECV: {
        assert(a==SVC_CHANNEL_FD && c==sizeof(struct svc_response) && gSends==1);
        struct svc_received_response *p=(struct svc_received_response *)b;
        memset(p,0,sizeof(*p));p->peer=(struct ipc_peer){1,1000,1000};
        p->data.magic=SVC_MAGIC;p->data.version=SVC_VERSION;
        p->data.ready_slot=SVC_OPTIONAL;
        const char *pNames[]={"core","test","shell"};
        for(unsigned i=0;i<SVC_COUNT;i++) {
            p->data.states[i]=SVC_RUNNING;p->data.attempts[i]=1;
            p->data.name_lengths[i]=(unsigned char)strlen(pNames[i]);
            memcpy(p->data.names[i],pNames[i],p->data.name_lengths[i]);
        }
        gReceives++;
        if(gReadyBad)p->peer.uid=0;
        return c;
    }
    case SYS_FORK:
        assert(!a && !b && !c && gControlClosed && gInputClosed &&
               gReceives==1 && !gSpawns && !gScopeForks);
        gScopeForks++;gScopeAlive=gScopeForkResult>0;return gScopeForkResult;
    case SYS_SPAWN_FLAGS:
        assert(gControlClosed && gInputClosed && gReceives==1 && gSpawns<9 &&
               gScopeForks==1 && gScopeReaped && !gScopeAlive && !gAlive);
        {
            const char *pPaths[]={"/pipe-runner","/cow-runner","/demand-runner","/ipc-runner",
                                  "/fault-runner","/supervisor-runner","/migration-runner","/oom-runner","/adoption-runner"};
            assert((gSpawns==0 || gReaped) && b==(long)strlen(pPaths[gSpawns]) &&
                   !memcmp((const char *)a,pPaths[gSpawns],(size_t)b) && c==SPAWN_STDIO_ONLY);
        }
        gCurrentChild=5+(long)gSpawns;
        gSpawns++;gStageWaits=0;gReaped=0;gStageUntil=gTicks+(gSpawns==9?adoptionBudgetMs:gSpawns==8?oomBudgetMs:clientBudgetMs);
        if (gSpawns==1 && gSpawnResult<=0) return gSpawnResult;
        gAlive=1;return gCurrentChild;
    case SYS_WAIT_CHILD_UNTIL: {
        if (a==3) {
            assert(gScopeAlive && !gScopeReaped && !gSpawns && b==120+clientBudgetMs && !c);
            gScopeAlive=0;gScopeReaped=1;return gScopeWaitResult;
        }
        assert(a==gCurrentChild && !c && gAlive && !gReaped);
        long pStatus;
        ++gWaits;
        if(++gStageWaits==1) {
            assert(!gKills && b==gStageUntil);
            gTicks=b;pStatus=gSpawns==gFailStage?gWaitResult:0;
        } else {
            assert(gStageWaits==2 && gKills==1 && b==gTicks+cleanupBudgetMs);
            pStatus=gCleanupResult;
        }
        if(pStatus>=0){gAlive=0;gReaped=1;}
        return pStatus;
    }
    case SYS_KILL:
        assert(a==gCurrentChild && !b && !c && gAlive && gStageWaits==1);
        gKills++;return gKillResult;
    case SYS_TRY_WAIT:
        if (a==3) { assert(!b && !c && gScopeReaped && !gScopeAlive);return gScopeFailure?0:-10; }
        assert(a==gCurrentChild && !b && !c && gReaped && !gAlive);return gProbeResult;
    case SYS_WRITE: {
        assert(a==1 && c>0 && c<=outputChunk);
        gWrites++;
        if(gOutputBad && gWrites==2)return -5;
        unsigned pLength=(unsigned)c;
        if(gShort && pLength>gShort)pLength=gShort;
        assert(gUsed+pLength<sizeof(gOutput));
        memcpy(gOutput+gUsed,(const void *)b,pLength);gUsed+=pLength;
        return pLength;
    }
    default:assert(0);return -22;
    }
}

static void expectFail(const char *aFields) {
    assert(runTestService()!=0 && strstr(gOutput,aFields));
    assert(strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"RESULT=PASS"));
}

int main(int argc,char **argv) {
    assert(argc==2);
    FILE *pManifest=fopen(argv[1],"rb");assert(pManifest);
    char pBytes[serviceConfigMax+1];
    size_t pLength=fread(pBytes,1,sizeof(pBytes),pManifest);
    assert(!ferror(pManifest) && feof(pManifest) && fclose(pManifest)==0);
    struct serviceConfig pConfig;
    assert(parseServiceConfig(pBytes,(unsigned)pLength,&pConfig) &&
           !strcmp(pConfig.fName,"test") && !strcmp(pConfig.fExec,"/test-service") &&
           pConfig.fMode==serviceOneshot && pConfig.fReleaseAfterReady && pConfig.fRestartLimit==1);
    reset();gShort=7;
    assert(runTestService()==0 && gSpawns==9 && gWaits==9 && !gKills && !gAlive && gReaped && gWrites>1);
    assert(!strcmp(gOutput,
        "AGENTOS TEST SERVICE PIPE PID=0000000000000002 CHILD=0000000000000005 PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE COW PID=0000000000000002 CHILD=0000000000000006 PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE DEMAND PID=0000000000000002 CHILD=0000000000000007 PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE IPC PID=0000000000000002 CHILD=0000000000000008 PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE FAULT PID=0000000000000002 CHILD=0000000000000009 PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE SUP PID=0000000000000002 CHILD=000000000000000a PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE MIG PID=0000000000000002 CHILD=000000000000000b PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE OOM PID=0000000000000002 CHILD=000000000000000c PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
        "AGENTOS TEST SERVICE ADOPT PID=0000000000000002 CHILD=000000000000000d PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"));
    reset();gFailStage=2;gWaitResult=42;
    assert(runTestService()!=0 && gSpawns==2 && gWaits==2 && !gAlive && gReaped &&
           strstr(gOutput,"AGENTOS TEST SERVICE PIPE ") && strstr(gOutput,"RESULT=PASS\r\n") &&
           strstr(gOutput,"AGENTOS TEST SERVICE COW ") && strstr(gOutput,"PHASE=07 STATUS=000000000000002a") &&
           strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"AGENTOS TEST SERVICE DEMAND "));
    reset();gFailStage=3;gWaitResult=270;
    assert(runTestService()!=0 && gSpawns==3 && gWaits==3 &&
           strstr(gOutput,"AGENTOS TEST SERVICE DEMAND ") && strstr(gOutput,"PHASE=07 STATUS=000000000000010e") &&
           strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"AGENTOS TEST SERVICE IPC "));
    reset();gFailStage=4;gWaitResult=28;
    assert(runTestService()!=0 && gSpawns==4 && gWaits==4 &&
           strstr(gOutput,"AGENTOS TEST SERVICE IPC ") && strstr(gOutput,"PHASE=07 STATUS=000000000000001c") &&
           strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"AGENTOS TEST SERVICE FAULT "));
    reset();gFailStage=5;gWaitResult=63;
    assert(runTestService()!=0 && gSpawns==5 && gWaits==5 && !gAlive && gReaped &&
           strstr(gOutput,"AGENTOS TEST SERVICE FAULT ") && strstr(gOutput,"PHASE=07 STATUS=000000000000003f") &&
           strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"AGENTOS TEST SERVICE SUP "));
    reset();gFailStage=6;gWaitResult=64;
    assert(runTestService()!=0 && gSpawns==6 && gWaits==6 && !gAlive && gReaped &&
           strstr(gOutput,"AGENTOS TEST SERVICE SUP ") && strstr(gOutput,"PHASE=07 STATUS=0000000000000040") &&
           strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"AGENTOS TEST SERVICE MIG "));
    reset();gFailStage=7;gWaitResult=188;
    assert(runTestService()!=0 && gSpawns==7 && gWaits==7 && !gAlive && gReaped &&
           strstr(gOutput,"AGENTOS TEST SERVICE MIG ") && strstr(gOutput,"PHASE=07 STATUS=00000000000000bc") &&
           strstr(gOutput,"RESULT=FAIL\r\n"));
    reset();gFailStage=8;gWaitResult=64;
    assert(runTestService()!=0 && gSpawns==8 && gWaits==8 && !gAlive && gReaped &&
           strstr(gOutput,"AGENTOS TEST SERVICE OOM ") && strstr(gOutput,"PHASE=07 STATUS=0000000000000040") &&
           strstr(gOutput,"RESULT=FAIL\r\n") && !strstr(gOutput,"AGENTOS TEST SERVICE ADOPT "));
    reset();gFailStage=9;gWaitResult=194;
    assert(runTestService()!=0 && gSpawns==9 && gWaits==9 && !gAlive && gReaped &&
           strstr(gOutput,"AGENTOS TEST SERVICE ADOPT ") && strstr(gOutput,"PHASE=07 STATUS=00000000000000c2") &&
           strstr(gOutput,"RESULT=FAIL\r\n"));
    reset();gScopeForkResult=-12;expectFail("PHASE=09 STATUS=fffffffffffffff4");
    assert(!gSpawns && !gScopeAlive);
    reset();gScopeWaitResult=7;expectFail("PHASE=09 STATUS=0000000000000007 COLLECTED=1");
    assert(!gSpawns && gScopeReaped);
    reset();gScopeFailure=1;expectFail("PHASE=09 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=fffffffffffffffb");
    assert(!gSpawns && gScopeReaped);
    reset();gWaitResult=42;expectFail("PHASE=07 STATUS=000000000000002a COLLECTED=1 REAP=000000000000002a");
    assert(gWaits==1 && !gKills && !gAlive);
    reset();gWaitResult=270;expectFail("PHASE=07 STATUS=000000000000010e COLLECTED=1 REAP=000000000000010e");
    reset();gSpawnResult=-2;expectFail("PHASE=05 STATUS=fffffffffffffffe COLLECTED=0");assert(!gWaits && !gKills);
    reset();gSpawnResult=-12;expectFail("PHASE=05 STATUS=fffffffffffffff4 COLLECTED=0");
    reset();gParentBad=1;expectFail("PHASE=01 STATUS=ffffffffffffffea");assert(!gSends && !gSpawns);
    reset();gReadyBad=1;expectFail("PHASE=02 STATUS=000000000000007a");assert(!gSpawns);
    reset();gCloseBad=1;expectFail("PHASE=03 STATUS=fffffffffffffff7");assert(!gSpawns);
    reset();gClockBad=1;expectFail("PHASE=04 STATUS=ffffffffffffffea");assert(!gSpawns);
    reset();gWaitResult=-110;expectFail("PHASE=06 STATUS=ffffffffffffff92 COLLECTED=1 REAP=0000000000000089 DIRECT_EMPTY=1");
    assert(gWaits==2 && gKills==1 && !gAlive);
    reset();gWaitResult=-5;gKillResult=1;gCleanupResult=0;
    expectFail("PHASE=06 STATUS=fffffffffffffffb COLLECTED=1 REAP=0000000000000000 DIRECT_EMPTY=1");
    assert(gWaits==2 && gKills==1 && !gAlive);
    reset();gWaitResult=-110;gKillResult=-1;
    expectFail("COLLECTED=0 REAP=0000000000000000 DIRECT_EMPTY=0 CLEANUP=ffffffffffffffff");assert(gAlive && gWaits==1);
    reset();gWaitResult=-110;gCleanupResult=-110;
    expectFail("DIRECT_EMPTY=0 CLEANUP=ffffffffffffff92");assert(gAlive && gWaits==2);
    reset();gWaitResult=-110;gCleanupClockBad=1;
    expectFail("DIRECT_EMPTY=0 CLEANUP=fffffffffffffffb");assert(gAlive && gWaits==1);
    reset();gUnexpectedChild=1;expectFail("PHASE=08 STATUS=0000000000000006 COLLECTED=1");
    reset();gProbeResult=0;expectFail("PHASE=08 STATUS=fffffffffffffffb COLLECTED=1");
    reset();gOutputBad=1;gShort=7;
    assert(runTestService()==3 && gReaped && !gAlive && !strstr(gOutput,"RESULT=PASS"));
    puts("Managed test client: actual readiness, stdio-only spawn, wait, failure and bounded direct-child cleanup PASS");
    return 0;
}
