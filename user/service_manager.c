#include "abi.h"
#include "service_protocol.h"
#include "service_config.h"
#include "write_all.h"

/* The original BSP PID 1 starts here with its initialized terminal.
 * It owns the three-entry service registry for its entire terminal session:
 * dependency-aware readiness, authenticated IPC control, monitored exits,
 * capped exponential restart with timer-backed waits and ordered shutdown.
 * The kernel remains the ultimate authority on PID ownership and memory.
 *
 * Optional services are declared by the authenticated image and activated
 * explicitly by the authenticated shell, never by bootstrap probation.
 */
#define MAX_MS 0x7fffffffffffffffUL
enum { QUIET_WAKE_MS=60000, READY_TIMEOUT_MS=5000, RESTART_BASE_MS=40, RESTART_WINDOW_MS=5000, MAX_ATTEMPTS=SVC_RESTART_MAX };
enum { stopWaitMs=5000, serviceNameMax=SVC_NAME_MAX, legacySpawnPathMax=64 };
struct record {
    const char *name, *elf;
    unsigned name_length, elf_length, dependency;
    unsigned char desired, state, attempts, limit, ready_once;
    long pid, fd, ready_deadline, retry_at, last_status, ready_since;
    /* The readiness channel may be released after the authenticated ACK,
     * or kept for lifetime/control. This is service policy, not identity. */
    unsigned char releaseAfterReady, statusKnown, mode;
};

static struct record registry[SVC_COUNT] = {
    { "core", "svc_alive", 4, 9, SVC_COUNT, 1, SVC_DOWN, 0, MAX_ATTEMPTS, 0, 0, -1, 0, 0, 0, -1, 0, 0, serviceResident },
    { .dependency=SVC_COUNT, .state=SVC_UNAVAILABLE, .fd=-1, .ready_since=-1 },
    { "shell", "shell", 5, 5, SVC_CORE, 1, SVC_DOWN, 0, MAX_ATTEMPTS, 0, 0, -1, 0, 0, 0, -1, 0, 0, serviceResident }
};
static struct serviceConfig optionalConfig;
static long owner_pid;
static int shell_active, shutdown_requested, fatal_error, online_announced;
/* Read the complete bounded kernel message before checking its protocol.
 * A malformed oversized request must not stay queued behind EMSGSIZE and
 * repeatedly wake PID 1 without making progress. */
struct request_packet {
    struct ipc_peer peer;
    union { struct svc_request request; unsigned char bytes[IPC_MAX_MESSAGE]; } data;
};

static unsigned text_length(const char *text) {
    unsigned n=0;
    while (text[n]) n++;
    return n;
}

/* Registry strings are owned, terminated strings. Do not search beyond
 * their declared bounded length; the legacy spawn ABI accepts 1..64 bytes. */
static int validRegistryText(const char *aText, unsigned aLength, unsigned aMax) {
    if (!aText || !aLength || aLength>aMax) return 0;
    for (unsigned pIndex=0;pIndex<aLength;pIndex++)
        if (!aText[pIndex]) return 0;
    return aText[aLength]==0;
}

static int validServiceName(const struct record *aService) {
    return validRegistryText(aService->name,aService->name_length,serviceNameMax) &&
           svcNameValid(aService->name,aService->name_length);
}

static int put(const char *value, unsigned count) {
    return writeAll(value,count);
}
static int manager_phase(const char *action) {
    char line[]="AGENTOS MANAGER BEGIN ROOT=0000000000000000 COUNT=00000003\r\n";
    unsigned len=text_length(action);
    if (len!=5) return 0;
    for (unsigned i=0;i<5;i++) line[sizeof("AGENTOS MANAGER ")-1+i]=action[i];
    format_hex(line+sizeof("AGENTOS MANAGER BEGIN ROOT=")-1,(unsigned long)owner_pid,16);
    return put(line,sizeof(line)-1);
}

static int manager_event(const char *action, unsigned id) {
    /* Do not write asynchronous logs in the middle of interactive shell
     * command echo. While the shell is active, status remains inspectable
     * via the authenticated registry IPC protocol. */
    if (shell_active) return 1;
    if (id>=SVC_COUNT || !validServiceName(&registry[id])) return 0;
    const struct record *pService=&registry[id];
    char pPrefix[]="AGENTOS MANAGER READY ROOT=0000000000000000 SERVICE=";
    char pSuffix[]=" PID=0000000000000000 ATTEMPT=00000000\r\n";
    char pLine[sizeof(pPrefix)-1+serviceNameMax+sizeof(pSuffix)-1];
    if (text_length(action)!=5) return 0;
    for (unsigned pIndex=0;pIndex<5;pIndex++)
        pPrefix[sizeof("AGENTOS MANAGER ")-1+pIndex]=action[pIndex];
    format_hex(pPrefix+sizeof("AGENTOS MANAGER READY ROOT=")-1,(unsigned long)owner_pid,16);
    format_hex(pSuffix+sizeof(" PID=")-1,(unsigned long)pService->pid,16);
    format_hex(pSuffix+sizeof(" PID=0000000000000000 ATTEMPT=")-1,pService->attempts,8);
    unsigned pPos=0;
    for (unsigned pIndex=0;pIndex<sizeof(pPrefix)-1;pIndex++)
        pLine[pPos++]=pPrefix[pIndex];
    for (unsigned pIndex=0;pIndex<pService->name_length;pIndex++)
        pLine[pPos++]=pService->name[pIndex];
    /* Preserve the existing minimum-width five-byte diagnostic field. */
    for (unsigned pIndex=pService->name_length;pIndex<5;pIndex++) pLine[pPos++]=' ';
    for (unsigned pIndex=0;pIndex<sizeof(pSuffix)-1;pIndex++)
        pLine[pPos++]=pSuffix[pIndex];
    return put(pLine,pPos);
}

/* Best-effort operational diagnosis of the failed operation. RESULT is
 * its original return value in two's-complement hexadecimal. Logging
 * does not retry the operation or alter its error handling. */
static void manager_error(const char *operation,long result) {
    const char prefix[]="AGENTOS MANAGER ERROR ROOT=";
    const char middle[]=" OP=";
    const char suffix[]=" RESULT=";
    char line[128];
    unsigned pos=0;
    unsigned length=text_length(operation);
    if (sizeof(prefix)-1+16+sizeof(middle)-1+length+sizeof(suffix)-1+16+2>sizeof(line)) return;
    for (unsigned i=0;i<sizeof(prefix)-1;i++) line[pos++]=prefix[i];
    format_hex(line+pos,(unsigned long)owner_pid,16);pos+=16;
    for (unsigned i=0;i<sizeof(middle)-1;i++) line[pos++]=middle[i];
    for (unsigned i=0;i<length;i++) line[pos++]=operation[i];
    for (unsigned i=0;i<sizeof(suffix)-1;i++) line[pos++]=suffix[i];
    format_hex(line+pos,(unsigned long)result,16);pos+=16;
    line[pos++]='\r';line[pos++]='\n';
    (void)put(line,pos);
}

static long clock_ms(void) { return os_call(SYS_MONOTONIC_MS,0,0,0); }
static long deadline(long now, unsigned delay) {
    if (now<0 || (unsigned long)now>MAX_MS-delay) return -1;
    return now+(long)delay;
}
static void close_fd(long fd) {
    if (fd>=0) (void)os_call(SYS_CLOSE,fd,0,0);
}
/* A cycle or out-of-range dependency fails closed. The registry comes from
 * the signed image, but it must still be structurally sound before PID 1
 * starts any services. Future compiled manifests use the same contract.
 */
static int reaches(unsigned id, unsigned ancestor) {
    unsigned dep=registry[id].dependency;
    for (unsigned hops=0;hops<SVC_COUNT;hops++) {
        if (dep==SVC_COUNT) return 0;
        if (dep>=SVC_COUNT) return -1;
        if (dep==ancestor) return 1;
        dep=registry[dep].dependency;
    }
    return -1;
}
/* Registration owns the strings until manager shutdown. A signed optional
 * declaration never grants authority to replace a fixed system executable. */
static long configureOptional(void) {
    struct record *pService=&registry[SVC_OPTIONAL];
    *pService=(struct record){.dependency=SVC_COUNT,.state=SVC_UNAVAILABLE,
                              .fd=-1,.ready_since=-1};
    long pLoaded=loadServiceConfig(&optionalConfig);
    if (pLoaded!=1) return pLoaded;
    const char *pExec=optionalConfig.fExec;
    unsigned pLength=optionalConfig.fExecLength;
    if (svcNameEqual(pExec,pLength,"/svc_alive",10) ||
        svcNameEqual(pExec,pLength,"/shell",6) ||
        svcNameEqual(pExec,pLength,"/init",5) ||
        svcNameEqual(pExec,pLength,"/manager",8)) return -22;
    *pService=(struct record){
        .name=optionalConfig.fName,.elf=optionalConfig.fExec,
        .name_length=optionalConfig.fNameLength,.elf_length=pLength,
        .dependency=SVC_CORE,.state=SVC_STOPPED,.limit=optionalConfig.fRestartLimit,
        .fd=-1,.ready_since=-1,.releaseAfterReady=optionalConfig.fReleaseAfterReady,
        .mode=optionalConfig.fMode
    };
    return 1;
}

static int registry_valid(void) {
    for (unsigned id=0;id<SVC_COUNT;id++) {
        const struct record *s=&registry[id];
        if (s->state==SVC_UNAVAILABLE) {
            if (id!=SVC_OPTIONAL || s->name || s->elf || s->name_length || s->elf_length ||
                s->desired || s->attempts || s->limit || s->pid || s->fd!=-1 ||
                s->statusKnown || s->dependency!=SVC_COUNT) return 0;
            continue;
        }
        if (s->dependency>SVC_COUNT || reaches(id,id)!=0 || !s->limit ||
            s->limit>MAX_ATTEMPTS || !validServiceName(s) ||
            !validRegistryText(s->elf,s->elf_length,legacySpawnPathMax) ||
            s->releaseAfterReady>1 || (id==SVC_SHELL && s->releaseAfterReady) ||
            s->mode>serviceOneshot ||
            (s->mode==serviceOneshot && (id!=SVC_OPTIONAL || s->limit!=1)) ||
            (s->dependency<SVC_COUNT && (registry[s->dependency].mode==serviceOneshot ||
                registry[s->dependency].state==SVC_UNAVAILABLE))) return 0;
        for (unsigned prev=0;prev<id;prev++)
            if (s->name_length==registry[prev].name_length) {
                unsigned i=0;
                for (;i<s->name_length && s->name[i]==registry[prev].name[i];i++) {}
                if (i==s->name_length) return 0;
            }
    }
    return 1;
}
static int has_dependency(unsigned id) {
    const unsigned dep=registry[id].dependency;
    return dep==SVC_COUNT || (dep<SVC_COUNT &&
        registry[dep].state==SVC_RUNNING);
}
static int valid_peer(const struct ipc_peer *peer, long pid) {
    return peer->pid==(unsigned long)pid && peer->uid==1000 && peer->gid==1000;
}

static void finish_endpoint(struct record *service) {
    if (service->fd>=0) { close_fd(service->fd); service->fd=-1; }
}

/* The owner CPU acknowledges an accepted kill asynchronously. A fresh
 * monotonic deadline bounds that acknowledgement and, for a scoped leader,
 * reclamation of all its members. The old READY/control deadline may already
 * have expired. Only the completed wait consumes the actual exit status.
 */
static long waitForChildExit(long aPid) {
    long pDeadline=deadline(clock_ms(),stopWaitMs);
    if (pDeadline<0) return -5;
    return os_call(SYS_WAIT_CHILD_UNTIL,aPid,pDeadline,0);
}

/* A remote stop may consume time. Subsequent readiness and restart delays
 * begin after collection, with the same checked clock range as the loop. */
static int refreshClock(long *aNow) {
    long pNow=clock_ms();
    if (pNow<*aNow || (unsigned long)pNow>MAX_MS-READY_TIMEOUT_MS-200) {
        manager_error("clock-refresh",pNow);
        return 0;
    }
    *aNow=pNow;
    return 1;
}

/* Reap a child after an authorized direct-child kill. Preserve its PID and
 * endpoint until collection succeeds, including on timeout/clock failure.
 */
static int kill_and_reap(struct record *service) {
    if (service->pid<=0) return 1;
    long stopped=os_call(SYS_KILL,service->pid,0,0);
    if (stopped!=0 && stopped!=1) return 0;
    long status=waitForChildExit(service->pid);
    if (status<0) return 0;
    service->last_status=status;
    service->statusKnown=1;
    service->pid=0;
    finish_endpoint(service);
    return 1;
}

static int failed(unsigned id,long now,long status);

static int start_entry(unsigned id,long now) {
    struct record *service=&registry[id];
    if (service->pid || !service->desired || !has_dependency(id)) return 0;
    /* Attempts are scoped to a shared-epoch monotonic restart window. A worker
     * which survived that window starts a fresh budget after its next exit;
     * a tight crash loop still gets exactly MAX_ATTEMPTS starts. Once FAILED,
     * the operator must explicitly rearm the service; no silent retries.
     */
    service->ready_since=-1; // stable uptime begins at authenticated READY
    if (service->attempts >= service->limit) {
        service->state=SVC_FAILED;
        return 0;
    }
    service->attempts++;
    if (service->mode==serviceOneshot) {
        /* Results belong to this invocation, not a previous execution.
         * A stop followed by an explicit restart collects the old child
         * before reaching this point. No new success exists yet. */
        service->statusKnown=0;
        service->last_status=0;
        service->ready_once=0;
    }
    unsigned long pair=0;
    long result=os_call(SYS_IPC_PAIR,(long)&pair,0,0);
    if (result!=0) return failed(id,now,result);
    long manager_fd=(long)(unsigned)(pair & 0xffffffffUL);
    long child_fd=(long)(unsigned)(pair >> 32);
    // Exactly one designated handle is inherited by the worker/shell. It
    // immediately closes all other inherited service-manager descriptors.
    if (os_call(SYS_DUP2,child_fd,SVC_CHANNEL_FD,0)!=SVC_CHANNEL_FD) {
        close_fd(manager_fd);close_fd(child_fd);return failed(id,now,-9);
    }
    /* Managed workers own a lifetime scope, independent of reparenting.
     * The interactive shell is a process launcher, not a daemon scope:
     * its ordinary jobs retain the existing PID1 adoption policy. Do not
     * use STDIO_ONLY here; the authenticated READY channel must survive. */
    long child=id==SVC_SHELL?
        os_call(SYS_SPAWN,(long)service->elf,service->elf_length,0):
        os_call(SYS_SPAWN_FLAGS,(long)service->elf,service->elf_length,SPAWN_LIFETIME_SCOPE);
    close_fd(SVC_CHANNEL_FD);
    close_fd(child_fd);
    if (child<=0 || child==owner_pid) {
        close_fd(manager_fd);
        return failed(id,now,child<0?child:-5);
    }
    service->pid=child;
    service->fd=manager_fd;
    service->state=SVC_STARTING;
    if (!manager_event("START",id) || !refreshClock(&now)) return -1;
    service->ready_deadline=deadline(now,READY_TIMEOUT_MS);
    if (service->ready_deadline<0) return -1;
    return 1;
}

static int send_response(long fd,unsigned result,unsigned aReadySlot) {
    struct svc_response answer={0};
    answer.magic=SVC_MAGIC;answer.version=SVC_VERSION;
    answer.result=(unsigned short)result;answer.ready_slot=(unsigned short)aReadySlot;
    for (unsigned i=0;i<SVC_COUNT;i++) {
        const struct record *pService=&registry[i];
        answer.states[i]=pService->state;
        if (pService->state==SVC_UNAVAILABLE) continue;
        if (!validServiceName(pService)) return 0;
        answer.attempts[i]=pService->attempts;
        answer.name_lengths[i]=(unsigned char)pService->name_length;
        for (unsigned j=0;j<pService->name_length;j++) answer.names[i][j]=pService->name[j];
        answer.last_result_valid[i]=pService->statusKnown;
        if (pService->statusKnown) answer.last_results[i]=pService->last_status;
    }
    if (!svcResponseValid(&answer)) return 0;
    // A stalled peer must not block the entire supervisor inside SEND.
    // One unanswered reply violates this synchronous control protocol; the
    // caller isolates that session using the normal bounded restart policy.
    return os_call(SYS_IPC_TRY_SEND,fd,(long)&answer,sizeof(answer))==(long)sizeof(answer);
}

static int finish_start(unsigned id, long now) {
    struct record *service=&registry[id];
    struct request_packet received;
    long n=os_call(SYS_IPC_TRY_RECV,service->fd,(long)&received,sizeof(received.data.bytes));
    if (n==-11) return 0;
    if (n!=sizeof(received.data.request) || !valid_peer(&received.peer,service->pid) ||
        !svcRequestValid(&received.data.request) ||
        received.data.request.operation!=SVC_OP_READY) return -1;
    service->state=SVC_RUNNING;
    service->ready_since=now;
    service->ready_once=1;
    service->retry_at=0;
    if (id==SVC_SHELL) {
        // The shell waits for ACK before printing its prompt. This marker
        // therefore always precedes the real SHELL READY banner.
        char line[]="AGENTOS SHELL START PID=0000000000000000\r\n";
        format_hex(line+sizeof("AGENTOS SHELL START PID=")-1,(unsigned long)service->pid,16);
        if (!put(line,sizeof(line)-1)) return -1;
        shell_active=1;
    } else if (!manager_event("READY",id)) return -1;
    if (!send_response(service->fd,SVC_OK,id)) return -1;
    // Some services retain a lifetime/control channel after READY; others
    // need only the authenticated handshake. The per-entry policy decides.
    if (service->releaseAfterReady) finish_endpoint(service);
    return 1;
}

/* Traverse the validated DAG in postorder, not array order. Descendants
 * must stop before their own prerequisites, even if service IDs were later
 * reordered. A failed optional service stays failed until operator rearm.
 */
static int suspend_dependents(unsigned dependency) {
    for (unsigned id=0;id<SVC_COUNT;id++) {
        struct record *service=&registry[id];
        if (service->dependency!=dependency) continue;
        if (!suspend_dependents(id)) return 0;
        if (service->pid<=0) continue;
        if (!kill_and_reap(service)) return 0;
        if (service->mode==serviceOneshot) {
            /* Losing a prerequisite interrupts an explicit invocation.
             * Even if the child exits with zero during cancellation, do not
             * claim an uninterrupted completion or rerun it on recovery. */
            service->state=SVC_FAILED;
            service->desired=0;
        } else {
            service->state=service->desired?SVC_DOWN:SVC_STOPPED;
            service->attempts=0;
        }
        service->ready_since=-1;
        service->retry_at=0;
        service->ready_once=0;
        if (id==SVC_SHELL) shell_active=0;
    }
    return 1;
}

/* The same finite restart budget applies to pre-readiness crashes and
 * ordinary runtime exits. An explicit admin START/RESTART resets the budget.
 * A stable worker replenishes its budget after RESTART_WINDOW_MS; a crash
 * storm stays capped. No failure loops without a timer wait between attempts.
 */
static int failed(unsigned id,long now,long status) {
    struct record *service=&registry[id];
    service->pid=0;
    finish_endpoint(service);
    service->last_status=status;
    service->statusKnown=1;
    if (id==SVC_SHELL) shell_active=0;
    if (service->mode==serviceOneshot) {
        /* Includes startup failures and invalid or missing READY. A zero
         * collected during failed readiness is not a successful run. */
        service->state=service->desired?SVC_FAILED:SVC_STOPPED;
        service->desired=0;
        service->retry_at=0;
        service->ready_since=-1;
        service->ready_once=0;
        return 0;
    }
    if (service->state==SVC_RUNNING && service->ready_since>=0 &&
        now-service->ready_since>=RESTART_WINDOW_MS) {
        service->ready_since=now;
        service->attempts=0;
    }
    if (!service->desired) {
        service->state=SVC_STOPPED;
        return 0;
    }
    if (service->attempts>=service->limit) {
        service->state=SVC_FAILED;
        if (!manager_event("LIMIT",id)) return -1;
        if (id==SVC_CORE && !shell_active) return -1; // critical bootstrap
        if (id==SVC_SHELL) return -1;
    } else {
        unsigned delay=RESTART_BASE_MS << (service->attempts?service->attempts-1:0);
        service->retry_at=deadline(now,delay);
        if (service->retry_at<0) return -1;
        service->state=SVC_BACKOFF;
        if (!manager_event("RETRY",id)) return -1;
    }
    return 0;
}

/* Called only with no outstanding child. Keep the actual last result,
 * whether a natural exit or cancellation won. */
static void markStopped(struct record *aService) {
    aService->desired=0;
    aService->state=SVC_STOPPED;
    aService->attempts=0;
    aService->ready_once=0;
    aService->ready_since=-1;
    aService->retry_at=0;
}

static int apply_command(const struct svc_request *req,long now) {
    if (!svcRequestValid(req)) return SVC_BAD_REQUEST;
    if (req->operation==SVC_OP_STATUS) return SVC_OK;
    if (req->operation<SVC_OP_START || req->operation>SVC_OP_RESTART)
        return SVC_BAD_REQUEST;
    unsigned pSlot=SVC_COUNT;
    for (unsigned i=0;i<SVC_COUNT;i++) {
        if (registry[i].state!=SVC_UNAVAILABLE &&
            svcNameEqual(req->name,req->name_length,registry[i].name,registry[i].name_length)) {
            pSlot=i;break;
        }
    }
    if (pSlot==SVC_COUNT) return SVC_NOT_AVAILABLE;
    if (pSlot==SVC_SHELL) return SVC_BAD_REQUEST;
    struct record *service=&registry[pSlot];
    if (req->operation==SVC_OP_START) {
        /* A failed or timed-out STOP/RESTART retains the old PID until
         * actual collection. START must not change its cancellation policy. */
        if (service->pid>0 || (service->desired && service->state!=SVC_FAILED &&
            service->state!=SVC_STOPPED)) return SVC_ALREADY_RUNNING;
        if (!has_dependency(pSlot)) return SVC_BAD_DEPENDENCY;
        service->desired=1;service->attempts=0;service->ready_since=-1;service->retry_at=now;
        service->state=SVC_DOWN;
    } else {
        // Never kill the authenticated caller's prerequisite before it
        // receives a reply; enforce this rule transitively for any DAG.
        for (unsigned id=0;id<SVC_COUNT;id++)
            if (id!=pSlot && reaches(id,pSlot)>0 &&
                (registry[id].desired || registry[id].pid>0))
                return SVC_BAD_DEPENDENCY;
        if (req->operation==SVC_OP_RESTART && !has_dependency(pSlot))
            return SVC_BAD_DEPENDENCY;
        long pStoppedPid=service->pid;
        /* Withdraw the previous invocation's restart intent before the
         * stop. If collection times out, no automatic retry may overtake
         * the draining group. A later explicit RESTART can retry the stop. */
        service->desired=0;
        if (!kill_and_reap(service)) return SVC_INTERNAL_ERROR;
        markStopped(service);
        if (pStoppedPid>0 && !refreshClock(&now)) return SVC_INTERNAL_ERROR;
        if (req->operation==SVC_OP_RESTART) {
            service->desired=1;
            service->retry_at=now;
            service->state=SVC_DOWN;
        }
    }
    // An acknowledged START/RESTART means a real child has been created.
    // READY is deliberately separate and is reported by subsequent STATUS.
    if (service->desired && start_entry(pSlot,now)!=1)
        return SVC_INTERNAL_ERROR;
    return SVC_OK;
}

static void finishShellExit(void) {
    struct record *pShell=&registry[SVC_SHELL];
    pShell->pid=0;
    finish_endpoint(pShell);
    pShell->last_status=0;
    pShell->statusKnown=1;
    pShell->state=SVC_STOPPED;
    shell_active=0;
    shutdown_requested=1;
}

static int recover_shell(long now) {
    struct record *pShell=&registry[SVC_SHELL];
    if (!kill_and_reap(pShell)) return -1;
    // An EOF can follow an ordinary exit after advance_registry observed
    // the shell alive. The collected status, including an exit racing with
    // the kill request, determines shutdown versus bounded recovery.
    if (pShell->last_status==0) { finishShellExit(); return 0; }
    if (!refreshClock(&now)) return -1;
    return failed(SVC_SHELL,now,pShell->last_status);
}

static int check_control(long now) {
    struct record *shell=&registry[SVC_SHELL];
    if (shell->state!=SVC_RUNNING || shell->fd<0) return 0;
    struct request_packet packet;
    long n=os_call(SYS_IPC_TRY_RECV,shell->fd,(long)&packet,sizeof(packet.data.bytes));
    if (n==-11) return 0;
    if (n<0) return -1; // unexpected kernel I/O failure
    if (n==0) {
        // A running shell closed its control endpoint without exiting:
        // an EOF socket stays forever readable. Stop/reap it and apply the
        // bounded restart policy; never spin endlessly on the same EOF.
        return recover_shell(now);
    }
    // An inherited or leaked endpoint is not authority to manage services.
    // Reject unauthorized sender PID or malformed payload without killing
    // the entire local supervisor (a trivial denial-of-service otherwise).
    if (!valid_peer(&packet.peer,shell->pid)) return 0;
    unsigned code=n==sizeof(packet.data.request)?
        apply_command(&packet.data.request,now):SVC_BAD_REQUEST;
    return send_response(shell->fd,code,SVC_NO_SLOT)?0:recover_shell(now);
}

static int can_start(unsigned id,long now) {
    (void)now;
    /* A one-shot is started only by an explicit authenticated command.
     * Resident optional retries wait for an established shell, but shell
     * readiness itself depends only on its actual prerequisite. */
    if (registry[id].state==SVC_UNAVAILABLE ||
        registry[id].mode==serviceOneshot || !has_dependency(id)) return 0;
    return id!=SVC_OPTIONAL || shell_active;
}

/* Called only after the kernel has actually collected a normal exit.
 * READY/ACK alone, spawn success and a zero during forced stop do not
 * reach this path. The wire result is explicitly valid, not a default 0. */
static void completeOneshot(struct record *aService) {
    aService->pid=0;
    finish_endpoint(aService);
    aService->last_status=0;
    aService->statusKnown=1;
    aService->state=SVC_COMPLETED;
    aService->desired=0;
    aService->retry_at=0;
    aService->ready_since=-1;
    aService->ready_once=0;
}

static int advance_registry(long now) {
    for (unsigned id=0;id<SVC_COUNT;id++) {
        struct record *service=&registry[id];
        if (service->pid>0) {
            /* Scoped leaders become collectable only once every member's
             * resources have been reclaimed. A published leader exit alone
             * is not completion and must not trigger a replacement. */
            long status=os_call(SYS_TRY_WAIT,service->pid,0,0);
            if (status>=0) {
                if (id==SVC_CORE) {
                    /* Its status was consumed already. A dependent scope
                     * may take time to drain or fail its bounded wait; do
                     * not retain a stale leader PID in that error path. */
                    service->pid=0;
                    finish_endpoint(service);
                    service->last_status=status;
                    service->statusKnown=1;
                    if (!suspend_dependents(SVC_CORE) || !refreshClock(&now)) {
                        service->desired=0;
                        service->state=SVC_FAILED;
                        return -1;
                    }
                }
                if (id==SVC_SHELL && status==0) {
                    finishShellExit();
                    return 0;
                }
                if (!service->desired) {
                    service->pid=0;
                    finish_endpoint(service);
                    service->last_status=status;
                    service->statusKnown=1;
                    markStopped(service);
                } else if (service->mode==serviceOneshot &&
                    service->state==SVC_RUNNING && service->ready_once && status==0)
                    completeOneshot(service);
                else if (failed(id,now,status)!=0) return -1;
                continue;
            }
            if (status!=-11) return -1;
            if (service->desired && service->state==SVC_STARTING) {
                int ready=finish_start(id,now);
                if (ready<0 || (!ready && now>=service->ready_deadline)) {
                    // Missing/invalid READY is a policy failure even if the
                    // child exits naturally while its stop is acknowledged.
                    // Keep that actual exit status for diagnostics.
                    if (!kill_and_reap(service) || !refreshClock(&now) ||
                        failed(id,now,service->last_status)!=0) return -1;
                }
            }
        } else if (service->desired &&
                   (service->state==SVC_DOWN ||
                    (service->state==SVC_BACKOFF && now>=service->retry_at)) &&
                   can_start(id,now)) {
            if (id==SVC_SHELL && !online_announced) {
                if (!manager_phase("ONLIN")) return -1;
                online_announced=1;
            }
            if (start_entry(id,now)<0) return -1;
        }
    }
    return 0;
}

/* Compute the earliest real state transition, not an arbitrary 20 ms
 * polling quantum. The kernel multiplexes service IPC and child exits with
 * this deadline in one atomic wait. A long quiet deadline retains detection
 * of a stopped clock without busy checking a stable system.
 */
static long event_deadline(long now) {
    long next=deadline(now,QUIET_WAKE_MS);
    if (next<0) return -1;
    for (unsigned id=0;id<SVC_COUNT;id++) {
        const struct record *service=&registry[id];
        // State changes earlier in this iteration can make a dependency
        // runnable after its array position has already been visited.
        if (!service->pid && service->desired && service->state==SVC_DOWN &&
            can_start(id,now)) return now;
        if (service->pid>0 && service->desired && service->state==SVC_STARTING &&
            service->ready_deadline<next) next=service->ready_deadline;
        if (!service->pid && service->desired && service->state==SVC_BACKOFF &&
            can_start(id,now) && service->retry_at<next) next=service->retry_at;
    }
    return next;
}
static long event_mask(void) {
    unsigned long mask=0;
    for (unsigned id=0;id<SVC_COUNT;id++) {
        const struct record *service=&registry[id];
        if (service->fd<0 || !service->desired || (service->state!=SVC_STARTING &&
            !(id==SVC_SHELL && service->state==SVC_RUNNING))) continue;
        if (service->fd>=32) return -1;
        mask|=1UL<<(unsigned)service->fd;
    }
    return (long)mask;
}

/* Adopted descendants belong to PID 1, but do not become registered
 * services. An adoption is not a request to terminate a process.
 */
static int registered_child(long child) {
    for (unsigned id=0;id<SVC_COUNT;id++)
        if (registry[id].pid==child) return 1;
    return 0;
}

/* A scoped member can cease to be a direct child after enumeration:
 * its leader may close the scope on another CPU. Recheck ownership before
 * accepting a failed operation as disappearance, never as a collected exit.
 * PIDs are positive and never reused, so cursor=child-1 is an exact probe.
 */
static int noLongerOwned(long aChild) {
    long pNext=os_call(SYS_CHILD_AFTER,aChild-1,0,0);
    return pNext==-10 || pNext>aChild;
}

/* Record the actual consumed exit status, not a kill request or a guessed
 * result. Unmanaged children have no registry entry to retain diagnostics.
 * Emit one complete record for each successful collection, even if the
 * shell is active. This is ordinary process-lifecycle accounting.
 */
static int unmanaged_exit(long child,long status) {
    char line[]="AGENTOS MANAGER REAP ROOT=0000000000000000 PID=0000000000000000 STATUS=0000000000000000\r\n";
    format_hex(line+sizeof("AGENTOS MANAGER REAP ROOT=")-1,(unsigned long)owner_pid,16);
    format_hex(line+sizeof("AGENTOS MANAGER REAP ROOT=0000000000000000 PID=")-1,(unsigned long)child,16);
    format_hex(line+sizeof("AGENTOS MANAGER REAP ROOT=0000000000000000 PID=0000000000000000 STATUS=")-1,
               (unsigned long)status,16);
    return put(line,sizeof(line)-1);
}

/* Normal event-driven pass: never kill or block on a living child. The
 * existing WAIT_EVENTS_UNTIL child-exit notification wakes the manager
 * when that child actually exits; adoption of an existing zombie also
 * makes it visible to that wait. Registered services keep their policy.
 */
static int reap_unmanaged(void) {
    long cursor=0;
    for (;;) {
        long child=os_call(SYS_CHILD_AFTER,cursor,0,0);
        if (child==-10) return 1;
        if (child<=cursor) return 0;
        cursor=child;
        if (registered_child(child)) continue;
        long status=os_call(SYS_TRY_WAIT,child,0,0);
        if (status==-11 || (status==-10 && noLongerOwned(child))) continue;
        if (status<0 || !unmanaged_exit(child,status)) return 0;
    }
}

/* Explicit shutdown only, after registered services have been stopped in
 * dependency order. Preserve the original finite per-child owner wait and
 * any natural status that wins the race with KILL. A descendant adopted
 * during this traversal has a newer PID than its terminating parent.
 */
static int stop_unmanaged(void) {
    long cursor=0;
    for (;;) {
        long child=os_call(SYS_CHILD_AFTER,cursor,0,0);
        if (child==-10) return 1;
        if (child<=cursor || registered_child(child)) return 0;
        cursor=child;
        long status=os_call(SYS_TRY_WAIT,child,0,0);
        if (status==-11) {
            long stopped=os_call(SYS_KILL,child,0,0);
            if (stopped!=0 && stopped!=1) {
                if ((stopped==-3 || stopped==-1) && noLongerOwned(child)) continue;
                return 0;
            }
            status=waitForChildExit(child);
        }
        if (status==-10 && noLongerOwned(child)) continue;
        if (status<0 || !unmanaged_exit(child,status)) return 0;
    }
}

static int stop_subtree(unsigned id, unsigned char seen[SVC_COUNT]) {
    if (seen[id]) return 1;
    seen[id]=1;
    for (unsigned child=0;child<SVC_COUNT;child++)
        if (registry[child].dependency==id &&
            !stop_subtree(child,seen)) return 0;
    struct record *service=&registry[id];
    if (!kill_and_reap(service)) return 0;
    finish_endpoint(service);
    if (service->state!=SVC_UNAVAILABLE) service->state=SVC_STOPPED;
    return 1;
}
static int stop_all(void) {
    // Reject all new work, then use a deterministic reverse topological order.
    unsigned char seen[SVC_COUNT]={0};
    for (unsigned id=0;id<SVC_COUNT;id++) registry[id].desired=0;
    for (unsigned id=0;id<SVC_COUNT;id++)
        if (!stop_subtree(id,seen)) return 0;
    return stop_unmanaged();
}

int runServiceManager(void) {
    owner_pid=os_call(SYS_GETPID,0,0,0);
    if (owner_pid<=0) return 80;
    long pConfig=configureOptional();
    if (pConfig<0) {
        /* Refuse the invalid optional declaration, not local management.
         * No optional process or name is installed on a partial load. */
        char pLine[]="AGENTOS MANAGER CONFIG ERROR STATUS=0000000000000000\r\n";
        format_hex(pLine+sizeof("AGENTOS MANAGER CONFIG ERROR STATUS=")-1,(unsigned long)pConfig,16);
        if (!put(pLine,sizeof(pLine)-1)) return 80;
    }
    if (!registry_valid() || !manager_phase("BEGIN")) return 80;
    for (;;) {
        long now=clock_ms();
        if (now<0 || (unsigned long)now>MAX_MS-READY_TIMEOUT_MS-200)
            { manager_error("clock",now);fatal_error=1;break; }
        long result=advance_registry(now);
        if (result!=0) { manager_error("registry",result);fatal_error=1;break; }
        if (!reap_unmanaged()) { manager_error("reap",0);fatal_error=1;break; }
        if (shutdown_requested) break;
        if (!refreshClock(&now)) { fatal_error=1;break; }
        result=check_control(now);
        if (result!=0) { manager_error("control",result);fatal_error=1;break; }
        if (shutdown_requested) break;
        if (!refreshClock(&now)) { fatal_error=1;break; }
        long next=event_deadline(now);
        long mask=event_mask();
        if (next<0) { manager_error("deadline",next);fatal_error=1;break; }
        if (mask<0) { manager_error("event-mask",mask);fatal_error=1;break; }
        result=os_call(SYS_WAIT_EVENTS_UNTIL,mask,next,0);
        if (result<0) { manager_error("wait-events",result);fatal_error=1;break; }
    }
    shell_active=0;
    if (!manager_phase("SHUTD")) fatal_error=1;
    if (!stop_all()) { manager_error("shutdown",0);fatal_error=1; }
    if (!manager_phase("ENDED")) fatal_error=1;
    return fatal_error ? 81 : 0;
}
