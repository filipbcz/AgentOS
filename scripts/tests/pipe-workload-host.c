/* Execute the actual pipe client against a small host descriptor model.
 * This isolates fd allocation and restoration, not native pipe/scope proof.
 * Real receiver contents, EOF and locality remain checked by QEMU. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../../user/abi.h"
static long mockCall(long,long,long,long);
#define os_call mockCall
#include "pipe-workload.c"
#undef os_call

enum { empty, input, output, reader, writer, regular };
static int gFds[32],gPairs,gChild,gReads,gWritten,gBroken,gSpawned,gOutput;
static int gBadProbe,gBadBroken;
static long gInput;
static int allocFd(int aKind) {
    for(int i=0;i<32;i++)if(gFds[i]==empty){gFds[i]=aKind;return i;}
    assert(0);return -1;
}
static int hasFd(long aFd) {return aFd>=0 && aFd<32 && gFds[aFd]!=empty;}
static long mockCall(long op,long a,long b,long c) {
    switch(op) {
    case SYS_DUP2:
        assert(b>=0 && b<32 && !c);
        if(a==0 && b==0 && gBadProbe)return -5;
        if(!hasFd(a))return -9;
        if(a!=b)gFds[b]=gFds[a];
        return b;
    case SYS_OPEN:
        assert(!c);
        if(b==8 && !memcmp((char *)a,"/missing",8))return -2;
        if(b==5 && !memcmp((char *)a,"/data",5))return -21;
        if(b==21 && !memcmp((char *)a,"/data/transfer.bin/..",21))return -20;
        assert(b==sizeof(source)-1 && !memcmp((char *)a,source,b));
        assert(gChild && gFds[0]==gInput);
        {int fd=allocFd(regular);assert(fd==(gInput==empty?0:3));return fd;}
    case SYS_PIPE:
        assert(!b && !c);
        if(a==(long)source)return -14;
        assert(gPairs<2);
        {int *p=(int *)a;p[0]=allocFd(reader);p[1]=allocFd(writer);
         assert(p[0]==(gInput==empty?0:3) && p[1]==(gInput==empty?3:4));}
        gPairs++;return 0;
    case SYS_CLOSE:
        assert(!b && !c);
        if(!hasFd(a))return -9;
        assert(gFds[a]!=input && gFds[a]!=output);
        gFds[a]=empty;return 0;
    case SYS_WRITE:
        assert(c>0 && hasFd(a));
        if(gFds[a]==output) {
            assert(a==1 && !gChild && gWritten==8193);
            assert(c>0 && c<512 && !memcmp((char *)b,"AGENTOS PIPE TEST SENT ",23));
            gOutput++;return c;
        }
        assert(gFds[a]==writer);
        if(gPairs==1) {
            assert(c==1 && gFds[0]==gInput && !gFds[pipeReadFd]);
            gBroken++;return gBadBroken?1:-32;
        }
        assert(a==pipeWriteFd && gChild);
        {long n=(gWritten==0 && c>100)?100:c;
         for(long i=0;i<n;i++)assert(((unsigned char *)b)[i]==
             (unsigned char)((gWritten+i)*73+(gWritten+i)/251*19));
         gWritten+=(int)n;return n;}
    case SYS_READ:
        if(!hasFd(a))return -9;
        assert(gFds[a]==regular);
        if(b==(long)source)return -14;
        assert(c>0);
        {long n=8193-gReads;if(n>c)n=c;
         for(long i=0;i<n;i++)((unsigned char *)b)[i]=
             (unsigned char)((gReads+i)*73+(gReads+i)/251*19);
         gReads+=(int)n;return n;}
    case SYS_SPAWN:
        assert(b==13 && !memcmp((char *)a,"pipe-receiver",13) && !c);
        assert(gFds[0]==gInput && gFds[1]==output && gFds[2]==output &&
               gFds[pipeReadFd]==reader && gFds[pipeWriteFd]==writer &&
               !gFds[3] && !gFds[4] && !gSpawned);
        gSpawned++;gChild=1;return 10;
    case SYS_YIELD:return 0;
    case SYS_MONOTONIC_MS:return 100;
    case SYS_WAIT_CHILD_UNTIL:
        assert(a==10 && b==1000 && !c && gChild && gWritten==8193 &&
               gFds[pipeReadFd]==empty && gFds[pipeWriteFd]==empty);
        gChild=0;return 0;
    case SYS_TRY_WAIT:assert(a==10 && !gChild);return -10;
    case SYS_CHILD_AFTER:assert(!a && !gChild);return -10;
    case SYS_GETPID:return 9;
    default:assert(0);return -22;
    }
}
static void reset(int aInput) {
    memset(gFds,0,sizeof(gFds));gInput=aInput;
    gFds[0]=aInput;gFds[1]=gFds[2]=output;
    gPairs=gChild=gReads=gWritten=gBroken=gSpawned=gOutput=gBadProbe=gBadBroken=0;
}
static void restored(void) {
    assert(gFds[0]==gInput && gFds[1]==output && gFds[2]==output && !gChild);
    for(int i=3;i<32;i++)assert(gFds[i]==empty);
}
int main(void) {
    for(int fd0=empty;fd0<=input;fd0++) {
        reset(fd0);
        assert(run_pipe_transfer(1000)==0 && gPairs==2 && gBroken==1 &&
               gSpawned==1 && gReads==8193 && gWritten==8193 && gOutput==1);
        restored();
        reset(fd0);gBadProbe=1;
        assert(run_pipe_transfer(1000)==1 && !gPairs && !gSpawned && !gOutput);
        restored();
        reset(fd0);gBadBroken=1;
        assert(run_pipe_transfer(1000)==2 && gPairs==1 && !gSpawned && !gOutput);
        restored();
    }
    puts("Pipe client: occupied/closed stdin, actual client paths and descriptor restoration PASS");
    return 0;
}
