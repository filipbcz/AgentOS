#ifndef AGENTOS_SERVICE_CONFIG_H
#define AGENTOS_SERVICE_CONFIG_H

#include "abi.h"

/* Version 1 declares one manually activated optional service in the
 * authenticated read-only initramfs. The core dependency and requirement
 * for an established shell are manager policy, not mutable configuration.
 * Exact ASCII/LF format (ordered fields, no trailing bytes):
 * AGENTOS-SERVICE 1
 * name=<lowercase service name>
 * exec=<canonical absolute VFS path>
 * mode=resident|oneshot
 * channel=retain|release
 * restart-limit=1|2|3
 * One-shot services have restart-limit=1 (no automatic re-execution).
 * Names core and shell are reserved. No arguments or environment expansion.
 */
#define SERVICE_CONFIG_PATH "/service.conf"
enum { serviceConfigMax=256, configNameMax=64, configExecMax=64 };
enum { serviceResident=0, serviceOneshot=1 };
struct serviceConfig {
    char fName[configNameMax+1], fExec[configExecMax+1];
    unsigned fNameLength, fExecLength;
    unsigned char fMode, fReleaseAfterReady, fRestartLimit;
};

struct configSlice { const char *fData; unsigned fLength; };

static inline int configEqual(struct configSlice aSlice, const char *aText) {
    unsigned pIndex=0;
    while (pIndex<aSlice.fLength && aText[pIndex] &&
           aSlice.fData[pIndex]==aText[pIndex]) pIndex++;
    return pIndex==aSlice.fLength && aText[pIndex]==0;
}

/* Consume a whole line only when its prefix and LF are present. The input
 * is an explicit byte span; it need not be terminated or free of NULs. */
static inline int configField(struct configSlice *aRemaining, const char *aPrefix,
                              struct configSlice *aValue) {
    unsigned pPrefix=0;
    while (aPrefix[pPrefix]) {
        if (pPrefix>=aRemaining->fLength ||
            aRemaining->fData[pPrefix]!=aPrefix[pPrefix]) return 0;
        pPrefix++;
    }
    unsigned pEnd=pPrefix;
    while (pEnd<aRemaining->fLength && aRemaining->fData[pEnd]!='\n') pEnd++;
    if (pEnd==aRemaining->fLength) return 0;
    *aValue=(struct configSlice){aRemaining->fData+pPrefix,pEnd-pPrefix};
    aRemaining->fData+=pEnd+1;
    aRemaining->fLength-=pEnd+1;
    return 1;
}

static inline int configLower(char aByte) { return aByte>='a' && aByte<='z'; }
static inline int configDigit(char aByte) { return aByte>='0' && aByte<='9'; }

static inline int configNameValid(struct configSlice aName) {
    if (!aName.fLength || aName.fLength>configNameMax ||
        !configLower(aName.fData[0]) || configEqual(aName,"core") ||
        configEqual(aName,"shell")) return 0;
    for (unsigned pIndex=1;pIndex<aName.fLength;pIndex++) {
        char pByte=aName.fData[pIndex];
        if (!configLower(pByte) && !configDigit(pByte) &&
            pByte!='-' && pByte!='_') return 0;
    }
    return 1;
}

static inline int configExecValid(struct configSlice aExec) {
    if (aExec.fLength<2 || aExec.fLength>configExecMax || aExec.fData[0]!='/') return 0;
    unsigned pStart=1;
    for (unsigned pIndex=1;pIndex<=aExec.fLength;pIndex++) {
        if (pIndex==aExec.fLength || aExec.fData[pIndex]=='/') {
            struct configSlice pPart={aExec.fData+pStart,pIndex-pStart};
            if (!pPart.fLength || configEqual(pPart,".") || configEqual(pPart,"..")) return 0;
            pStart=pIndex+1;
        } else {
            char pByte=aExec.fData[pIndex];
            if (!configLower(pByte) && !(pByte>='A' && pByte<='Z') &&
                !configDigit(pByte) && pByte!='-' && pByte!='_' && pByte!='.') return 0;
        }
    }
    return 1;
}

static inline void configCopy(char *aTarget, struct configSlice aValue) {
    for (unsigned pIndex=0;pIndex<aValue.fLength;pIndex++) aTarget[pIndex]=aValue.fData[pIndex];
    aTarget[aValue.fLength]=0;
}

/* Publish only a completely validated declaration. No partial state on
 * malformed input, and no alias to a stack buffer or the source archive. */
static inline int parseServiceConfig(const char *aData, unsigned aLength,
                                     struct serviceConfig *aOutput) {
    if (!aData || !aOutput || !aLength || aLength>serviceConfigMax) return 0;
    struct configSlice pRemaining={aData,aLength},pValue;
    struct serviceConfig pConfig={0};
    if (!configField(&pRemaining,"AGENTOS-SERVICE ",&pValue) || !configEqual(pValue,"1")) return 0;
    if (!configField(&pRemaining,"name=",&pValue) || !configNameValid(pValue)) return 0;
    configCopy(pConfig.fName,pValue);pConfig.fNameLength=pValue.fLength;
    if (!configField(&pRemaining,"exec=",&pValue) || !configExecValid(pValue)) return 0;
    configCopy(pConfig.fExec,pValue);pConfig.fExecLength=pValue.fLength;
    if (!configField(&pRemaining,"mode=",&pValue)) return 0;
    if (configEqual(pValue,"resident")) pConfig.fMode=serviceResident;
    else if (configEqual(pValue,"oneshot")) pConfig.fMode=serviceOneshot;
    else return 0;
    if (!configField(&pRemaining,"channel=",&pValue)) return 0;
    if (configEqual(pValue,"retain")) pConfig.fReleaseAfterReady=0;
    else if (configEqual(pValue,"release")) pConfig.fReleaseAfterReady=1;
    else return 0;
    if (!configField(&pRemaining,"restart-limit=",&pValue) || pRemaining.fLength ||
        pValue.fLength!=1 || pValue.fData[0]<'1' || pValue.fData[0]>'3') return 0;
    pConfig.fRestartLimit=(unsigned char)(pValue.fData[0]-'0');
    if (pConfig.fMode==serviceOneshot && pConfig.fRestartLimit!=1) return 0;
    *aOutput=pConfig;
    return 1;
}

/* Read from the existing authenticated root, never from an external or
 * writable source. 0 means only manifest ENOENT; 1 means a valid complete
 * declaration naming an existing regular file. A negative result is a
 * configuration or kernel error. The kernel SPAWN loader must still check
 * the executable format; OPEN only establishes file existence/type.
 * In every failure/absence case the caller's output remains unchanged.
 */
static inline long loadServiceConfig(struct serviceConfig *aOutput) {
    if (!aOutput) return -22;
    long pFd=os_call(SYS_OPEN,(long)SERVICE_CONFIG_PATH,sizeof(SERVICE_CONFIG_PATH)-1,0);
    if (pFd==-2) return 0;
    if (pFd<0) return pFd;
    char pData[serviceConfigMax+1];
    unsigned pUsed=0;
    long pResult=0;
    for (;;) {
        unsigned pCapacity=(unsigned)sizeof(pData)-pUsed;
        long pRead=os_call(SYS_READ,pFd,(long)(pData+pUsed),pCapacity);
        if (pRead<0) { pResult=pRead;break; }
        if ((unsigned long)pRead>pCapacity) { pResult=-5;break; }
        if (!pRead) break;
        pUsed+=(unsigned)pRead;
        if (pUsed>serviceConfigMax) { pResult=-7;break; }
    }
    long pClosed=os_call(SYS_CLOSE,pFd,0,0);
    if (pResult<0) return pResult;
    if (pClosed!=0) return pClosed<0?pClosed:-5;
    struct serviceConfig pConfig;
    if (!parseServiceConfig(pData,pUsed,&pConfig)) return -22;
    pFd=os_call(SYS_OPEN,(long)pConfig.fExec,pConfig.fExecLength,0);
    if (pFd<0) return pFd; /* missing executable is NOT absent manifest */
    pClosed=os_call(SYS_CLOSE,pFd,0,0);
    if (pClosed!=0) return pClosed<0?pClosed:-5;
    *aOutput=pConfig;
    return 1;
}
#endif
