/* Unprivileged host-only perf tracepoint collector for a specific live vCPU
 * thread. Uses the Linux UAPI rather than private perf or tracefs formats.
 * The caller supplies runtime-verified TID and event IDs from tracefs.
 * No tracefs writes, global tracing, privileged operation, or guest change. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { eventCount=4, ringPages=64, maxRecord=65535 };
struct Ring {
    int fd;
    struct perf_event_mmap_page *meta;
    size_t length, dataSize;
    unsigned char *data;
    uint64_t tail, records;
    unsigned int id;
};
static volatile sig_atomic_t gStop;
static void stop(int aSignal) { (void)aSignal; gStop=1; }
static uint64_t monotonicNs(void) {
    struct timespec pTime;
    if (clock_gettime(CLOCK_MONOTONIC,&pTime)) { perror("clock"); exit(1); }
    return (uint64_t)pTime.tv_sec*UINT64_C(1000000000)+(uint64_t)pTime.tv_nsec;
}
static unsigned int number(const char *aText) {
    char *pEnd;
    errno=0;
    unsigned long pValue=strtoul(aText,&pEnd,10);
    if (errno || !*aText || *pEnd || pValue==0 || pValue>0x7fffffffUL) exit(2);
    return (unsigned int)pValue;
}
static void copyRecord(const struct Ring *aRing,uint64_t aOffset,void *aDest,size_t aSize) {
    size_t pStart=(size_t)(aOffset&(aRing->dataSize-1));
    size_t pFirst=aRing->dataSize-pStart;
    if (pFirst>aSize) pFirst=aSize;
    memcpy(aDest,aRing->data+pStart,pFirst);
    memcpy((unsigned char *)aDest+pFirst,aRing->data,aSize-pFirst);
}
static int drain(struct Ring *aRing,FILE *aOut,unsigned int aTid) {
    uint64_t pHead=__atomic_load_n(&aRing->meta->data_head,__ATOMIC_ACQUIRE);
    if (pHead<aRing->tail || pHead-aRing->tail>aRing->dataSize) {
        fprintf(stderr,"perf ring overrun: tid=%u event=%u\n",aTid,aRing->id);
        return 0;
    }
    while (aRing->tail<pHead) {
        struct perf_event_header pHeader;
        if (pHead-aRing->tail<sizeof(pHeader)) return 0;
        copyRecord(aRing,aRing->tail,&pHeader,sizeof(pHeader));
        if (pHeader.size<sizeof(pHeader) || pHeader.size>pHead-aRing->tail) return 0;
        /* Preserve every record, including LOST, THROTTLE and unexpected
         * record kinds. The offline decoder must not silently ignore them. */
        unsigned char pRaw[maxRecord];
        copyRecord(aRing,aRing->tail,pRaw,pHeader.size);
        if (fprintf(aOut,"%u %" PRIu64 " ",aRing->id,++aRing->records)<0) return 0;
        for (unsigned int pI=0;pI<pHeader.size;++pI)
            if (fprintf(aOut,"%02x",pRaw[pI])<0) return 0;
        if (fputc('\n',aOut)==EOF) return 0;
        aRing->tail+=pHeader.size;
        __atomic_store_n(&aRing->meta->data_tail,aRing->tail,__ATOMIC_RELEASE);
    }
    return 1;
}
int main(int aArgc,char **aArgv) {
    if (aArgc!=7) {
        fprintf(stderr,"usage: kvm-idle-perf output tid exit-id entry-id injection-id wake-id\n");
        return 2;
    }
    unsigned int pTid=number(aArgv[2]);
    long pPage=sysconf(_SC_PAGESIZE);
    if (pPage<=0 || (pPage&(pPage-1))) return 2;
    struct Ring pRings[eventCount]={0};
    for (unsigned int pI=0;pI<eventCount;++pI) pRings[pI].fd=-1;
    FILE *pOut=fopen(aArgv[1],"wx");
    if (!pOut) { perror("output"); return 2; }
    int pStatus=1;
    struct sigaction pAction={.sa_handler=stop};
    sigemptyset(&pAction.sa_mask);
    if (sigaction(SIGTERM,&pAction,NULL) || sigaction(SIGINT,&pAction,NULL)) goto done;
    for (unsigned int pI=0;pI<eventCount;++pI) {
        struct Ring *pRing=&pRings[pI];
        pRing->id=number(aArgv[pI+3]);
        for (unsigned int pJ=0;pJ<pI;++pJ) if (pRings[pJ].id==pRing->id) goto done;
        struct perf_event_attr pAttr={
            .type=PERF_TYPE_TRACEPOINT,.size=sizeof(pAttr),.config=pRing->id,
            .sample_period=1,.sample_type=PERF_SAMPLE_TID|PERF_SAMPLE_TIME|PERF_SAMPLE_RAW,
            .read_format=PERF_FORMAT_TOTAL_TIME_ENABLED|PERF_FORMAT_TOTAL_TIME_RUNNING|PERF_FORMAT_LOST,
            .disabled=1,.use_clockid=1,.clockid=CLOCK_MONOTONIC,.wakeup_events=1
        };
        long pFd=syscall(SYS_perf_event_open,&pAttr,(pid_t)pTid,-1,-1,PERF_FLAG_FD_CLOEXEC);
        if (pFd<0) {
            int pError=errno;
            fprintf(pOut,"UNAVAILABLE %u %d\n",pRing->id,pError);
            pStatus=(pError==EACCES || pError==EPERM || pError==ENOSYS ||
                     pError==EOPNOTSUPP || pError==ENOENT || pError==ENODEV) ? 3 : 1;
            goto done;
        }
        pRing->fd=(int)pFd;
        pRing->length=(size_t)pPage*(ringPages+1);
        void *pMap=mmap(NULL,pRing->length,PROT_READ|PROT_WRITE,MAP_SHARED,pRing->fd,0);
        if (pMap==MAP_FAILED) { perror("perf mmap"); goto done; }
        pRing->meta=pMap;
        uint64_t pOffset=pRing->meta->data_offset,pSize=pRing->meta->data_size;
        if (pOffset!=(uint64_t)pPage || pSize!=(uint64_t)pPage*ringPages ||
            pOffset+pSize!=pRing->length || (pSize&(pSize-1))) goto done;
        pRing->data=(unsigned char *)pMap+pOffset;
        pRing->dataSize=(size_t)pSize;
        pRing->tail=__atomic_load_n(&pRing->meta->data_tail,__ATOMIC_RELAXED);
        if (pRing->tail!=0 || __atomic_load_n(&pRing->meta->data_head,__ATOMIC_ACQUIRE)!=0) goto done;
    }
    for (unsigned int pI=0;pI<eventCount;++pI)
        if (ioctl(pRings[pI].fd,PERF_EVENT_IOC_ENABLE,0)) { perror("perf enable"); goto done; }
    if (fprintf(pOut,"READY %u %" PRIu64 "\n",pTid,monotonicNs())<0 || fflush(pOut)) goto done;
    while (!gStop) {
        for (unsigned int pI=0;pI<eventCount;++pI)
            if (!drain(&pRings[pI],pOut,pTid)) goto done;
        const struct timespec pSleep={.tv_nsec=10000000};
        nanosleep(&pSleep,NULL);
    }
    for (unsigned int pI=0;pI<eventCount;++pI)
        if (ioctl(pRings[pI].fd,PERF_EVENT_IOC_DISABLE,0)) { perror("perf disable"); goto done; }
    for (unsigned int pI=0;pI<eventCount;++pI)
        if (!drain(&pRings[pI],pOut,pTid)) goto done;
    for (unsigned int pI=0;pI<eventCount;++pI) {
        struct Ring *pRing=&pRings[pI];
        uint64_t pCounts[4]; /* value, time_enabled, time_running, lost */
        ssize_t pRead;
        do { pRead=read(pRing->fd,pCounts,sizeof(pCounts)); } while (pRead<0 && errno==EINTR);
        if (pRead!=(ssize_t)sizeof(pCounts)) goto done;
        if (fprintf(pOut,"COUNT %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                    pRing->id,pCounts[0],pCounts[1],pCounts[2],pCounts[3])<0) goto done;
    }
    if (fprintf(pOut,"STOP %u %" PRIu64 "\n",pTid,monotonicNs())<0 || fflush(pOut)) goto done;
    pStatus=0;
done:
    for (unsigned int pI=0;pI<eventCount;++pI) {
        if (pRings[pI].meta) munmap(pRings[pI].meta,pRings[pI].length);
        if (pRings[pI].fd>=0) close(pRings[pI].fd);
    }
    if (fclose(pOut)) pStatus=1;
    return pStatus;
}
