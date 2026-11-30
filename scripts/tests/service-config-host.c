/* Test the actual optional service configuration reader through the native
 * regular-file syscalls. No process start or guest readiness is simulated. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../../user/abi.h"
static long mockCall(long,long,long,long);
#define os_call mockCall
#include "../../user/service_config.h"
#undef os_call

static const char gValid[]="AGENTOS-SERVICE 1\nname=telemetry\nexec=/services/telemetry.elf\n"
    "mode=resident\nchannel=retain\nrestart-limit=3\n";
static const char gOneShot[]="AGENTOS-SERVICE 1\nname=maintenance\nexec=/maintenance\n"
    "mode=oneshot\nchannel=release\nrestart-limit=1\n";
static const char *gData,*gExec;
static unsigned gLength,gOffset,gChunk,gReads,gOpens,gCloses,gFailRead;
static long gOpenError,gExecError,gReadError,gCloseError,gExecCloseError;
static int gManifestOpen,gExecutableOpen;

static void reset(const char *aData,unsigned aLength,const char *aExec) {
    gData=aData;gLength=aLength;gExec=aExec;
    gOffset=gChunk=gReads=gOpens=gCloses=gFailRead=0;
    gOpenError=gExecError=gReadError=gCloseError=gExecCloseError=0;
    gManifestOpen=gExecutableOpen=0;
}

static long mockCall(long aOp,long a,long b,long c) {
    if (aOp==SYS_OPEN) {
        assert(c==0 && b>0 && !gManifestOpen && !gExecutableOpen);
        if (++gOpens==1) {
            assert(b==(long)strlen(SERVICE_CONFIG_PATH) &&
                   !memcmp((const char *)a,SERVICE_CONFIG_PATH,(unsigned)b));
            if (gOpenError) return gOpenError;
            gManifestOpen=1;return 3;
        }
        assert(gOpens==2 && gExec && b==(long)strlen(gExec) &&
               !memcmp((const char *)a,gExec,(unsigned)b));
        if (gExecError) return gExecError;
        gExecutableOpen=1;return 4;
    }
    if (aOp==SYS_READ) {
        assert(a==3 && gManifestOpen && !gExecutableOpen && c>0 &&
               c<=serviceConfigMax+1 && gReads<=serviceConfigMax+1);
        if (++gReads==gFailRead) return gReadError;
        unsigned pCount=gLength-gOffset;
        if (pCount>(unsigned)c) pCount=(unsigned)c;
        if (gChunk && pCount>gChunk) pCount=gChunk;
        memcpy((char *)b,gData+gOffset,pCount);gOffset+=pCount;
        return pCount;
    }
    assert(aOp==SYS_CLOSE && b==0 && c==0);
    gCloses++;
    if (a==3) { assert(gManifestOpen);gManifestOpen=0;return gCloseError; }
    assert(a==4 && gExecutableOpen);gExecutableOpen=0;return gExecCloseError;
}

static void reject(const char *aData,unsigned aLength) {
    struct serviceConfig pOut;
    unsigned char pBefore[sizeof(pOut)];
    memset(&pOut,0xa5,sizeof(pOut));memcpy(pBefore,&pOut,sizeof(pOut));
    assert(!parseServiceConfig(aData,aLength,&pOut));
    assert(!memcmp(&pOut,pBefore,sizeof(pOut)));
}

static void expectLoadFailure(long aExpected,unsigned aOpens,unsigned aCloses) {
    struct serviceConfig pOut;
    unsigned char pBefore[sizeof(pOut)];
    memset(&pOut,0xa5,sizeof(pOut));memcpy(pBefore,&pOut,sizeof(pOut));
    assert(loadServiceConfig(&pOut)==aExpected);
    assert(!memcmp(&pOut,pBefore,sizeof(pOut)));
    assert(gOpens==aOpens && gCloses==aCloses && !gManifestOpen && !gExecutableOpen);
}

static unsigned makeConfig(char *aData,const char *aName,const char *aExec,
                           const char *aMode,const char *aChannel,const char *aLimit) {
    int pLength=snprintf(aData,512,"AGENTOS-SERVICE 1\nname=%s\nexec=%s\nmode=%s\nchannel=%s\nrestart-limit=%s\n",
                         aName,aExec,aMode,aChannel,aLimit);
    assert(pLength>0 && pLength<512);
    return (unsigned)pLength;
}

static void parserCases(void) {
    struct serviceConfig pOut;
    assert(parseServiceConfig(gValid,sizeof(gValid)-1,&pOut));
    assert(!strcmp(pOut.fName,"telemetry") && pOut.fNameLength==9);
    assert(!strcmp(pOut.fExec,"/services/telemetry.elf") && pOut.fExecLength==23);
    assert(pOut.fMode==serviceResident && !pOut.fReleaseAfterReady && pOut.fRestartLimit==3);
    assert(parseServiceConfig(gOneShot,sizeof(gOneShot)-1,&pOut));
    assert(!strcmp(pOut.fName,"maintenance") && pOut.fMode==serviceOneshot &&
           pOut.fReleaseAfterReady && pOut.fRestartLimit==1);
    for (unsigned pLength=0;pLength<sizeof(gValid)-1;pLength++) reject(gValid,pLength);
    reject(gValid,sizeof(gValid)); // trailing NUL is not EOF
    reject(NULL,0);
    assert(!parseServiceConfig(gValid,sizeof(gValid)-1,NULL));
    char pBuffer[512];
    memcpy(pBuffer,gValid,sizeof(gValid));pBuffer[16]='2';
    reject(pBuffer,sizeof(gValid)-1); // unsupported version
    memcpy(pBuffer,gValid,sizeof(gValid));pBuffer[23]=0;
    reject(pBuffer,sizeof(gValid)-1); // embedded NUL
    memcpy(pBuffer,gValid,sizeof(gValid));pBuffer[17]='\r';
    reject(pBuffer,sizeof(gValid)-1); // CR is not LF
    unsigned pLength=makeConfig(pBuffer,"x","/x","resident","release","2");
    assert(parseServiceConfig(pBuffer,pLength,&pOut) && pOut.fNameLength==1 && pOut.fExecLength==2);
    pBuffer[pLength++]='\n';reject(pBuffer,pLength);
    char pName[66],pExec[66];
    memset(pName,'a',64);pName[64]=0;
    memset(pExec,'b',64);pExec[0]='/';pExec[64]=0;
    pLength=makeConfig(pBuffer,pName,pExec,"resident","retain","1");
    assert(parseServiceConfig(pBuffer,pLength,&pOut));
    assert(pOut.fNameLength==64 && pOut.fExecLength==64 &&
           !strcmp(pOut.fName,pName) && !strcmp(pOut.fExec,pExec));
    pName[64]='a';pName[65]=0;
    reject(pBuffer,makeConfig(pBuffer,pName,pExec,"resident","retain","1"));
    pName[64]=0;pExec[64]='b';pExec[65]=0;
    reject(pBuffer,makeConfig(pBuffer,pName,pExec,"resident","retain","1"));
    const char *pBadNames[]={"","core","shell","Core","9name","bad name","bad/name","bad\tname","bad\nname","bad.name"};
    for (unsigned pIndex=0;pIndex<sizeof(pBadNames)/sizeof(pBadNames[0]);pIndex++)
        reject(pBuffer,makeConfig(pBuffer,pBadNames[pIndex],"/x","resident","retain","3"));
    const char *pBadPaths[]={"","/","x","//x","/x/","/x//y","/./x","/x/..","/x/../y","/x/./y","/x y","/x\ty","/x\\y","/x\ny"};
    for (unsigned pIndex=0;pIndex<sizeof(pBadPaths)/sizeof(pBadPaths[0]);pIndex++)
        reject(pBuffer,makeConfig(pBuffer,"x",pBadPaths[pIndex],"resident","retain","3"));
    reject(pBuffer,makeConfig(pBuffer,"x","/x","unknown","retain","3"));
    reject(pBuffer,makeConfig(pBuffer,"x","/x","resident","other","3"));
    const char *pBadLimits[]={"","0","4","-1","01","10","1 ","2\nrestart-limit=3"};
    for (unsigned pIndex=0;pIndex<sizeof(pBadLimits)/sizeof(pBadLimits[0]);pIndex++)
        reject(pBuffer,makeConfig(pBuffer,"x","/x","resident","retain",pBadLimits[pIndex]));
    reject(pBuffer,makeConfig(pBuffer,"x","/x","oneshot","release","2"));
    reject(pBuffer,makeConfig(pBuffer,"x","/x","oneshot","release","3"));
}

static void loaderCases(void) {
    struct serviceConfig pOut;
    const unsigned pChunks[]={0,1,2,7,256};
    for (unsigned pIndex=0;pIndex<sizeof(pChunks)/sizeof(pChunks[0]);pIndex++) {
        reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gChunk=pChunks[pIndex];
        assert(loadServiceConfig(&pOut)==1 && !strcmp(pOut.fName,"telemetry"));
        assert(gOpens==2 && gCloses==2 && gOffset==sizeof(gValid)-1 &&
               !gManifestOpen && !gExecutableOpen);
    }
    reset(gOneShot,sizeof(gOneShot)-1,"/maintenance");
    assert(loadServiceConfig(&pOut)==1 && pOut.fMode==serviceOneshot);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gOpenError=-2;
    expectLoadFailure(0,1,0);assert(gReads==0);
    gOpens=0;gOpenError=-5;expectLoadFailure(-5,1,0);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gChunk=7;gFailRead=2;gReadError=-12;
    expectLoadFailure(-12,1,1);assert(gOffset==7);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gFailRead=1;gReadError=258;
    expectLoadFailure(-5,1,1);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gCloseError=-9;
    expectLoadFailure(-9,1,1);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gCloseError=1;
    expectLoadFailure(-5,1,1);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gExecError=-2;
    expectLoadFailure(-2,2,1);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gExecError=-21;
    expectLoadFailure(-21,2,1);
    reset(gValid,sizeof(gValid)-1,"/services/telemetry.elf");gExecCloseError=-9;
    expectLoadFailure(-9,2,2);
    reset(gValid,sizeof(gValid)-2,NULL);expectLoadFailure(-22,1,1);
    reset(gValid,0,NULL);expectLoadFailure(-22,1,1);
    char pOversize[serviceConfigMax+2];memset(pOversize,'x',sizeof(pOversize));
    reset(pOversize,serviceConfigMax,NULL);gChunk=1;expectLoadFailure(-22,1,1);
    assert(gReads==serviceConfigMax+1);
    reset(pOversize,sizeof(pOversize),NULL);gChunk=1;expectLoadFailure(-7,1,1);
    assert(gReads==serviceConfigMax+1 && gOffset==serviceConfigMax+1);
    reset(gValid,sizeof(gValid)-1,NULL);assert(loadServiceConfig(NULL)==-22 && gOpens==0);
}

int main(void) {
    parserCases();loaderCases();
    puts("Service config: bounded parser, fragmented read, absent/error distinction and descriptor cleanup passed");
    return 0;
}
