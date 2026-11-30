/* Standalone managed regression service. The first scope is pipe-runner,
 * not the complete regression suite. Never linked into ordinary initramfs. */
#include "../../user/service_ready.h"
#include "../../user/write_all.h"

enum { clientBudgetMs=20000, cleanupBudgetMs=5000 };
enum { testComplete=0, testPrecheck=1, testReady=2, testClose=3,
       testClock=4, testSpawn=5, testWait=6, testClient=7, testCleanup=8 };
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

static int testSummary(const struct testResult *aResult) {
    char pLine[]="AGENTOS TEST SERVICE PIPE PID=0000000000000000 CHILD=0000000000000000 PHASE=00 STATUS=0000000000000000 COLLECTED=0 REAP=0000000000000000 DIRECT_EMPTY=0 CLEANUP=0000000000000000 RESULT=FAIL\r\n";
    const unsigned long pValues[]={ (unsigned long)aResult->fPid,(unsigned long)aResult->fChild,
        aResult->fPhase,(unsigned long)aResult->fStatus,aResult->fCollected,
        (unsigned long)aResult->fReap,aResult->fDirectEmpty,(unsigned long)aResult->fCleanup };
    const unsigned pWidths[]={16,16,2,16,1,16,1,16};
    unsigned pField=0;
    for (unsigned pIndex=0;pIndex<sizeof(pLine)-1 && pField<8;pIndex++) {
        if (pLine[pIndex]!='=') continue;
        unsigned pWidth=pWidths[pField];
        format_hex(pLine+pIndex+1,pValues[pField++],pWidth);
        pIndex+=pWidth;
    }
    int pPass=aResult->fPhase==testComplete && aResult->fStatus==0 &&
        aResult->fCollected && aResult->fReap==0 && aResult->fDirectEmpty && !aResult->fCleanup;
    if (pPass) {
        char *pEnd=pLine+sizeof(pLine)-1-6;
        pEnd[0]='P';pEnd[1]='A';pEnd[2]='S';pEnd[3]='S';
    }
    if (pField!=8 || !writeAll(pLine,sizeof(pLine)-1)) return 3;
    return pPass?0:1;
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
    pResult.fPhase=testSpawn;
    static const char pPath[]="/pipe-runner";
    pStatus=os_call(SYS_SPAWN_FLAGS,(long)pPath,sizeof(pPath)-1,SPAWN_STDIO_ONLY);
    if (pStatus<=0) {
        pResult.fStatus=pStatus?pStatus:-5;
        testCheckChildren(&pResult);
        return testSummary(&pResult);
    }
    pResult.fChild=pStatus;
    pResult.fDirectEmpty=0;
    pResult.fPhase=testWait;
    pStatus=os_call(SYS_WAIT_CHILD_UNTIL,pResult.fChild,pUntil,0);
    pResult.fStatus=pStatus;
    if (pStatus<0) testCancel(&pResult);
    else {
        testCollect(&pResult,pStatus);
        pResult.fPhase=pStatus?testClient:testComplete;
    }
    testCheckChildren(&pResult);
    return testSummary(&pResult);
}
