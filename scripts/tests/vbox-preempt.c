#include "../../user/abi.h"

/* RDTSC samples strictly inside another process's syscall-free interval on
 * the same CPU prove preemption. Scheduler stats bracket every interval to
 * discard migrants instead of comparing TSC values across CPUs. */
typedef unsigned long U;
enum { pages = 4096, pageSize = 4096, rounds = 24, groupSize = 4 };
static volatile unsigned char memory[pages * pageSize] __attribute__((aligned(pageSize)));
static int ready_pipe[2], launch_pipe[2];
struct Sched { U version, cpu, cpus, moves, system_moves, wakeups, pid, parent; };
struct Vm { U version, reserved, resident, tables, regions, demand, cow, promote; };
struct Sample { struct Sched before, after; U begin, end; };
static struct Sample samples[rounds];

static U tsc(void) {
    unsigned hi, lo;
    __asm__ volatile ("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((U)hi << 32) | lo;
}

static int stats(struct Sched *out) {
    return os_call(SYS_SCHED_STATS,(long)out,sizeof(*out),0) == 0 && out->version == 1;
}

static int report(const char *kind, const U *fields, unsigned count) {
    char line[256];
    unsigned length = 0;
    const char *prefix = "VBOX PREEMPT ";
    while (*prefix) line[length++] = *prefix++;
    while (*kind) line[length++] = *kind++;
    for (unsigned i=0; i<count; ++i) {
        line[length++] = ' ';
        format_hex(line+length, fields[i], 16);
        length += 16;
    }
    line[length++] = '\r';
    line[length++] = '\n';
    return os_call(SYS_WRITE,1,(long)line,length) == (long)length;
}

static int worker(long pid, long parent) {
    if (os_call(SYS_CLOSE,ready_pipe[0],0,0) != 0 ||
        os_call(SYS_CLOSE,launch_pipe[1],0,0) != 0) return 118;
    struct Vm before, after;
    if (os_call(SYS_VM_STATS,(long)&before,sizeof(before),0) != 0 || before.version != 1) return 101;
    for (unsigned page=0; page<pages; ++page) memory[page*pageSize] = (unsigned char)(page ^ pid);
    for (unsigned page=0; page<pages; ++page)
        if (memory[page*pageSize] != (unsigned char)(page ^ pid)) return 102;
    if (os_call(SYS_VM_STATS,(long)&after,sizeof(after),0) != 0 || after.version != 1 ||
        after.demand-before.demand < pages || after.resident-before.resident < pages) return 103;
    for (unsigned round=0; round<rounds; ++round) {
        if (round%groupSize==0) {
            const unsigned char ready = 1;
            long start_ms;
            if (os_call(SYS_WRITE,ready_pipe[1],(long)&ready,sizeof(ready)) != sizeof(ready) ||
                os_call(SYS_READ,launch_pipe[0],(long)&start_ms,sizeof(start_ms)) != sizeof(start_ms) ||
                os_call(SYS_SLEEP_UNTIL,start_ms,0,0) != 0) return 104;
        }
        struct Sample *sample = &samples[round];
        if (!stats(&sample->before)) return 105;
        const U begin = tsc();
        U end;
        do {
            __asm__ volatile ("pause" ::: "memory");
            end = tsc();
        } while (end-begin < 175000000UL);
        sample->begin = begin;
        sample->end = end;
        if (!stats(&sample->after)) return 106;
    }
    if (os_call(SYS_CLOSE,ready_pipe[1],0,0) != 0 ||
        os_call(SYS_CLOSE,launch_pipe[0],0,0) != 0) return 123;
    const U frame_record[] = {pid,parent,before.demand,after.demand,before.resident,after.resident};
    if (!report("PAGES",frame_record,6)) return 107;
    for (unsigned round=0; round<rounds; ++round) {
        const struct Sample *s = &samples[round];
        if (s->before.pid != (U)pid || s->after.pid != (U)pid ||
            s->before.parent != (U)parent || s->after.parent != (U)parent) return 108;
        const U row[] = {pid,round,s->before.cpu,s->after.cpu,s->before.moves,
                         s->after.moves,s->begin,s->end};
        if (!report("WINDOW",row,8)) return 109;
    }
    return 0;
}

int runMigration(void) {
    const long root = os_call(SYS_GETPID,0,0,0);
    long children[4];
    struct Sched scheduler;
    if (!stats(&scheduler) || scheduler.cpus < 1 || scheduler.cpus > 2 || root <= 1) return 110;
    if (os_call(SYS_PIPE,(long)ready_pipe,0,0) != 0 ||
        os_call(SYS_PIPE,(long)launch_pipe,0,0) != 0) return 111;
    for (U index=0; index<2*scheduler.cpus; ++index) {
        const long pid = os_call(SYS_FORK,0,0,0);
        if (pid < 0) return 112;
        if (pid == 0) return worker(os_call(SYS_GETPID,0,0,0),root);
        children[index] = pid;
        const U row[] = {root,pid,index};
        if (!report("FORK",row,3)) return 113;
        if (os_call(SYS_YIELD,0,0,0) != 0) return 114;
    }
    if (os_call(SYS_CLOSE,ready_pipe[1],0,0) != 0 ||
        os_call(SYS_CLOSE,launch_pipe[0],0,0) != 0) return 119;
    for (unsigned round=0; round<rounds; round+=groupSize) {
        for (U index=0; index<2*scheduler.cpus; ++index) {
            unsigned char ready;
            if (os_call(SYS_READ,ready_pipe[0],(long)&ready,sizeof(ready)) != sizeof(ready) ||
                ready != 1) return 120;
        }
        const long now = os_call(SYS_MONOTONIC_MS,0,0,0);
        if (now < 0 || now > 0x7fffffffffffffffL-1000) return 121;
        const long start_ms = now+1000;
        const long start_messages[4] = {start_ms,start_ms,start_ms,start_ms};
        const long size = 2*scheduler.cpus*sizeof(*start_messages);
        if (os_call(SYS_WRITE,launch_pipe[1],(long)start_messages,size) != size) return 122;
    }
    const long now = os_call(SYS_MONOTONIC_MS,0,0,0);
    if (now < 0 || now > 0x7fffffffffffffffL-30000) return 121;
    const long deadline = now+30000;
    if (os_call(SYS_CLOSE,ready_pipe[0],0,0) != 0 ||
        os_call(SYS_CLOSE,launch_pipe[1],0,0) != 0) return 122;
    for (U index=0; index<2*scheduler.cpus; ++index) {
        const long pid = children[index];
        if (os_call(SYS_WAIT_CHILD_UNTIL,pid,deadline,0) != 0) return 115;
        if (os_call(SYS_TRY_WAIT,pid,0,0) != -10) return 116;
        const U row[] = {root,pid,index};
        if (!report("REAP",row,3)) return 117;
    }
    return 0;
}
