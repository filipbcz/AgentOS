/* Standalone managed regression service: bounded fork/wait lifecycle and
 * pipe transfer. Never linked into ordinary initramfs. */
#include "../../user/service_ready.h"
#include "../../user/write_all.h"

enum { clientBudgetMs=20000, adoptionBudgetMs=35000, oomBudgetMs=30000, cleanupBudgetMs=5000, scopeHoldMs=2500, scopeProbeMs=50 };
enum { testComplete=0, testPrecheck=1, testReady=2, testClose=3,
       testClock=4, testSpawn=5, testWait=6, testClient=7, testCleanup=8, testScope=9 };
struct testResult {
    long fPid, fChild, fStatus, fReap, fCleanup;
    unsigned fPhase, fCollected, fDirectEmpty;
};

static long testDeadline(unsigned aBudget) {
    long pNow=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (pNow<0) return pNow;
    if ((unsigned long)pNow>MAX_MS-aBudget) return -22;
    return pNow+(long)aBudget;
}

/* Only actual successful waits establish a collected status. A stop request
 * is not collection, and a failed wait never counts as a test success. */
static void testCollect(struct testResult *aResult,long aStatus) {
    aResult->fCollected=1;
    aResult->fReap=aStatus;
}

static void testCancel(struct testResult *aResult) {
    long pStatus=os_call(SYS_KILL,aResult->fChild,0,0);
    if (pStatus!=0 && pStatus!=1) {
        aResult->fCleanup=pStatus;
        return;
    }
    long pUntil=testDeadline(cleanupBudgetMs);
    if (pUntil<0) { aResult->fCleanup=pUntil;return; }
    pStatus=os_call(SYS_WAIT_CHILD_UNTIL,aResult->fChild,pUntil,0);
    if (pStatus<0) { aResult->fCleanup=pStatus;return; }
    testCollect(aResult,pStatus);
}

/* This checks direct ownership only. A forcibly killed runner may have
 * descendants adopted by PID1; that is not evidence of subtree cleanup. */
static void testCheckChildren(struct testResult *aResult) {
    if (aResult->fCollected) {
        long pProbe=os_call(SYS_TRY_WAIT,aResult->fChild,0,0);
        if (pProbe!=-10 && !aResult->fCleanup) aResult->fCleanup=pProbe?pProbe:-5;
    }
    long pChild=os_call(SYS_CHILD_AFTER,0,0,0);
    aResult->fDirectEmpty=pChild==-10;
    if (!aResult->fDirectEmpty && !aResult->fCleanup)
        aResult->fCleanup=pChild?pChild:-5;
    if (aResult->fPhase==testComplete &&
        (!aResult->fCollected || !aResult->fDirectEmpty || aResult->fCleanup)) {
        aResult->fPhase=testCleanup;
        aResult->fStatus=aResult->fCleanup?aResult->fCleanup:-5;
    }
}

static int clientSummary(const struct testResult *aResult,const char *aKind) {
    char pLine[]="AGENTOS TEST SERVICE DEMAND PID=0000000000000000 CHILD=0000000000000000 PHASE=00 STATUS=0000000000000000 COLLECTED=0 REAP=0000000000000000 DIRECT_EMPTY=0 CLEANUP=0000000000000000 RESULT=FAIL\r\n";
    const unsigned pStart=sizeof("AGENTOS TEST SERVICE ")-1;
    unsigned pKindLength=0;
    while (pKindLength<6 && aKind[pKindLength]) ++pKindLength;
    if (!pKindLength || aKind[pKindLength]) return 3;
    for (unsigned j=0;j<pKindLength;j++) pLine[pStart+j]=aKind[j];
    for (unsigned j=pStart+6;j<sizeof(pLine);j++)
        pLine[j-(6-pKindLength)]=pLine[j];
    const unsigned pLength=sizeof(pLine)-1-(6-pKindLength);
    const unsigned long pValues[]={ (unsigned long)aResult->fPid,(unsigned long)aResult->fChild,
        aResult->fPhase,(unsigned long)aResult->fStatus,aResult->fCollected,
        (unsigned long)aResult->fReap,aResult->fDirectEmpty,(unsigned long)aResult->fCleanup };
    const unsigned pWidths[]={16,16,2,16,1,16,1,16};
    unsigned pField=0;
    for (unsigned pIndex=0;pIndex<pLength && pField<8;pIndex++) {
        if (pLine[pIndex]!='=') continue;
        unsigned pWidth=pWidths[pField];
        format_hex(pLine+pIndex+1,pValues[pField++],pWidth);
        pIndex+=pWidth;
    }
    int pPass=aResult->fPhase==testComplete && aResult->fStatus==0 &&
        aResult->fCollected && aResult->fReap==0 && aResult->fDirectEmpty && !aResult->fCleanup;
    if (pPass) {
        char *pEnd=pLine+pLength-6;
        pEnd[0]='P';pEnd[1]='A';pEnd[2]='S';pEnd[3]='S';
    }
    if (pField!=8 || !writeAll(pLine,pLength)) return 3;
    return pPass?0:1;
}

static int testSummary(const struct testResult *aResult) {
    return clientSummary(aResult,"PIPE");
}

static int runClient(long aPid,const char *aKind,const char *aPath,
                     unsigned aLength,long aUntil) {
    struct testResult pResult={.fPid=aPid,.fDirectEmpty=1,.fPhase=testClock};
    if (aUntil<0) {
        pResult.fStatus=aUntil;
        return clientSummary(&pResult,aKind);
    }
    pResult.fPhase=testSpawn;
    long pStatus=os_call(SYS_SPAWN_FLAGS,(long)aPath,aLength,SPAWN_STDIO_ONLY);
    if (pStatus<=0) {
        pResult.fStatus=pStatus?pStatus:-5;
        testCheckChildren(&pResult);
        return clientSummary(&pResult,aKind);
    }
    pResult.fChild=pStatus;
    pResult.fDirectEmpty=0;
    pResult.fPhase=testWait;
    pStatus=os_call(SYS_WAIT_CHILD_UNTIL,pResult.fChild,aUntil,0);
    pResult.fStatus=pStatus;
    if (pStatus<0) testCancel(&pResult);
    else {
        testCollect(&pResult,pStatus);
        pResult.fPhase=pStatus?testClient:testComplete;
    }
    testCheckChildren(&pResult);
    return clientSummary(&pResult,aKind);
}

/* Test-only native workload. The grandchild sleeps until a real shared-clock
 * deadline; its parent first proves a timed wait does not consume a live
 * child, then collects it normally. No terminal input or manager protocol
 * is involved. A user can interrupt the service during this finite test. */
static int scopeLine(char *aLine,unsigned aLength,const unsigned long *aValues,unsigned aCount) {
    unsigned pField=0;
    for (unsigned i=0;i<aLength && pField<aCount;i++) {
        if (aLine[i]=='=') { format_hex(aLine+i+1,aValues[pField++],16);i+=16; }
    }
    return pField==aCount && writeAll(aLine,aLength);
}

static int scopeStats(long aParent,unsigned long *aStats) {
    long pPid=os_call(SYS_GETPID,0,0,0);
    return pPid>aParent && os_call(SYS_SCHED_STATS,(long)aStats,64,0)==0 &&
           aStats[0]==1 && aStats[2]>0 && aStats[6]==(unsigned long)pPid &&
           aStats[7]==(unsigned long)aParent;
}

static int runScopeGrandchild(long aParent,long aUntil) {
    unsigned long pStats[8];
    if (!scopeStats(aParent,pStats) || os_call(SYS_CHILD_AFTER,0,0,0)!=-10) return 1;
    long pNow=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (pNow<0 || pNow>=aUntil || os_call(SYS_SLEEP_UNTIL,aUntil,0,0)!=0) return 2;
    pNow=os_call(SYS_MONOTONIC_MS,0,0,0);
    return pNow>=aUntil?0:3;
}

static int runScopeChild(long aService) {
    unsigned long pStats[8];
    if (!scopeStats(aService,pStats) || os_call(SYS_CHILD_AFTER,0,0,0)!=-10) return 1;
    long pPid=(long)pStats[6];
    long pLimit=testDeadline(scopeHoldMs+cleanupBudgetMs);
    if (pLimit<0) return 2;
    long pUntil=pLimit-cleanupBudgetMs;
    long pGrand=os_call(SYS_FORK,0,0,0);
    if (pGrand<0) return 3;
    if (pGrand==0) return runScopeGrandchild(pPid,pUntil);
    if (pGrand<=pPid) return 3;
    long pProbe=testDeadline(scopeProbeMs);
    if (pProbe<0 || pProbe>=pUntil ||
        os_call(SYS_WAIT_CHILD_UNTIL,pGrand,pProbe,0)!=-110 ||
        os_call(SYS_TRY_WAIT,pGrand,0,0)!=-11 ||
        os_call(SYS_CHILD_AFTER,0,0,0)!=pGrand ||
        !scopeStats(aService,pStats)) return 4;
    long pNow=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (pNow<pProbe || pNow>pUntil-1000) return 5;
    char pLive[]="AGENTOS TEST SCOPE LIVE SERVICE=0000000000000000 CHILD=0000000000000000 GRANDCHILD=0000000000000000 APIC=0000000000000000 CPUS=0000000000000000 MS=0000000000000000 UNTIL=0000000000000000\r\n";
    const unsigned long pLiveValues[]={(unsigned long)aService,(unsigned long)pPid,(unsigned long)pGrand,
        pStats[1],pStats[2],(unsigned long)pNow,(unsigned long)pUntil};
    if (!scopeLine(pLive,sizeof(pLive)-1,pLiveValues,7)) return 6;
    long pStatus=os_call(SYS_WAIT_CHILD_UNTIL,pGrand,pLimit,0);
    if (pStatus!=0) return 7;
    long pSecond=os_call(SYS_TRY_WAIT,pGrand,0,0);
    long pDirect=os_call(SYS_CHILD_AFTER,0,0,0);
    pNow=os_call(SYS_MONOTONIC_MS,0,0,0);
    if (pSecond!=-10 || pDirect!=-10 || pNow<pUntil || pNow>pLimit) return 8;
    char pReap[]="AGENTOS TEST SCOPE REAP CHILD=0000000000000000 GRANDCHILD=0000000000000000 STATUS=0000000000000000 SECOND=0000000000000000 DIRECT=0000000000000000 MS=0000000000000000\r\n";
    const unsigned long pReapValues[]={(unsigned long)pPid,(unsigned long)pGrand,(unsigned long)pStatus,
        (unsigned long)pSecond,(unsigned long)pDirect,(unsigned long)pNow};
    return scopeLine(pReap,sizeof(pReap)-1,pReapValues,6)?0:9;
}

int runTestService(void) {
    struct testResult pResult={.fPhase=testPrecheck};
    pResult.fPid=os_call(SYS_GETPID,0,0,0);
    if (pResult.fPid<=1) return 2;
    unsigned long pStats[8];
    long pStatus=os_call(SYS_SCHED_STATS,(long)pStats,sizeof(pStats),0);
    if (pStatus!=0 || pStats[0]!=1 || pStats[6]!=(unsigned long)pResult.fPid || pStats[7]!=1) {
        pResult.fStatus=pStatus?pStatus:-22;
        return testSummary(&pResult);
    }
    pStatus=os_call(SYS_CHILD_AFTER,0,0,0);
    if (pStatus!=-10) { pResult.fStatus=pStatus?pStatus:-5;return testSummary(&pResult); }
    pResult.fDirectEmpty=1;
    pResult.fPhase=testReady;
    pStatus=serviceReady(SVC_OPTIONAL);
    if (pStatus) { pResult.fStatus=pStatus;return testSummary(&pResult); }
    pResult.fPhase=testClose;
    pStatus=os_call(SYS_CLOSE,SVC_CHANNEL_FD,0,0);
    if (pStatus!=0) { pResult.fStatus=pStatus;return testSummary(&pResult); }
    /* Never consume terminal input or pass service control authority down.
     * Preserve stdout/stderr for the native runner's independent evidence. */
    pStatus=os_call(SYS_CLOSE,0,0,0);
    if (pStatus!=0 && pStatus!=-9) { pResult.fStatus=pStatus;return testSummary(&pResult); }
    pResult.fPhase=testClock;
    long pUntil=testDeadline(clientBudgetMs);
    if (pUntil<0) { pResult.fStatus=pUntil;return testSummary(&pResult); }
    pResult.fPhase=testScope;
    pStatus=os_call(SYS_FORK,0,0,0);
    if (pStatus==0) return runScopeChild(pResult.fPid);
    if (pStatus<0) { pResult.fStatus=pStatus;return testSummary(&pResult); }
    pResult.fChild=pStatus;
    pResult.fDirectEmpty=0;
    pStatus=os_call(SYS_WAIT_CHILD_UNTIL,pResult.fChild,pUntil,0);
    pResult.fStatus=pStatus;
    if (pStatus<0) testCancel(&pResult);
    else testCollect(&pResult,pStatus);
    testCheckChildren(&pResult);
    if (pStatus!=0 || !pResult.fCollected || !pResult.fDirectEmpty || pResult.fCleanup)
        return testSummary(&pResult);
    /* Sequential native programs with independent bounded wait budgets.
     * A successful component does not mean the complete service succeeded.
     * No later component starts after failure or incomplete collection. */
    int pRc=runClient(pResult.fPid,"PIPE","/pipe-runner",sizeof("/pipe-runner")-1,pUntil);
    if (pRc) return pRc;
    pRc=runClient(pResult.fPid,"COW","/cow-runner",sizeof("/cow-runner")-1,
                  testDeadline(clientBudgetMs));
    if (pRc) return pRc;
    pRc=runClient(pResult.fPid,"DEMAND","/demand-runner",sizeof("/demand-runner")-1,
                  testDeadline(clientBudgetMs));
    if (pRc) return pRc;
    pRc=runClient(pResult.fPid,"IPC","/ipc-runner",sizeof("/ipc-runner")-1,
                  testDeadline(clientBudgetMs));
    if (pRc) return pRc;
    pRc=runClient(pResult.fPid,"FAULT","/fault-runner",sizeof("/fault-runner")-1,
                  testDeadline(clientBudgetMs));
    if (pRc) return pRc;
    pRc=runClient(pResult.fPid,"SUP","/supervisor-runner",sizeof("/supervisor-runner")-1,
                  testDeadline(clientBudgetMs));
    if (pRc) return pRc;
    pRc=runClient(pResult.fPid,"MIG","/migration-runner",sizeof("/migration-runner")-1,
                  testDeadline(clientBudgetMs));
    if (pRc) return pRc;
    // The signed acceptance fixture exercises a bounded 320 MiB lazy
    // reservation in an isolated 256 MiB guest. A genuine OOM and recovery
    // are required; merely reaching the bound without OOM is failure.
    pRc=runClient(pResult.fPid,"OOM","/oom-runner",sizeof("/oom-runner")-1,
                  testDeadline(oomBudgetMs));
    if (pRc) return pRc;
    return runClient(pResult.fPid,"ADOPT","/adoption-runner",sizeof("/adoption-runner")-1,
                     testDeadline(adoptionBudgetMs));
}
