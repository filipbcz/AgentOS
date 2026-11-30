#ifndef AGENTOS_ABI_H
#define AGENTOS_ABI_H

#define SYS_GETPID   0x10001
#define SYS_WRITE    0x10002
#define SYS_EXIT     0x10003
#define SYS_SPAWN    0x10004
#define SYS_TRY_WAIT 0x10005
#define SYS_YIELD    0x10006
#define SYS_OPEN     0x10007
#define SYS_READ     0x10008
#define SYS_CLOSE    0x10009
#define SYS_PIPE     0x1000a
#define SYS_DUP2     0x1000b
#define SYS_IPC_PAIR 0x1000c
#define SYS_IPC_SEND 0x1000d
#define SYS_IPC_RECV 0x1000e
#define SYS_KILL     0x1000f
#define SYS_MONOTONIC_MS 0x10010
#define SYS_WAIT_CHILD_UNTIL 0x10011
#define SYS_SLEEP_UNTIL      0x10012
#define SYS_CHILD_AFTER      0x10013
#define SYS_FORK             0x10014
#define SYS_IPC_TRY_RECV     0x10015
#define SYS_BOOT_PAUSE       0x10016
#define SYS_WAIT_EVENTS_UNTIL 0x10017
#define SYS_TIMER_STATS       0x10018
#define SYS_IPC_TRY_SEND      0x10019
#define SYS_VM_STATS          0x1001a
#define SYS_SCHED_STATS       0x1001b
#define SYS_WAIT_CHILD        0x1001c
#define SYS_SPAWN_FLAGS       0x1001d
#define SPAWN_STDIO_ONLY      1
#define SPAWN_LIFETIME_SCOPE  2

/* SYS_SPAWN(path, length): legacy ABI v2, 1..64 bytes, inherits all fd.
 * RDX is unspecified and ignored, including nonzero values. Invalid lengths
 * return -22. Existing binaries must keep exactly these semantics.
 * SYS_SPAWN_FLAGS(path, length, flags): start a native executable from the VFS.
 * A non-NUL-terminated path of 1..128 bytes is accepted. Flags=0 preserves
 * inherited descriptors; SPAWN_STDIO_ONLY inherits exactly fd 0, 1, 2
 * (including closed descriptors), never unrelated private handles.
 * SPAWN_LIFETIME_SCOPE (may be combined with SPAWN_STDIO_ONLY) creates a
 * child whose fork/spawn descendants belong to its lifetime scope even
 * after ordinary adoption. Only a live unscoped parent can create one;
 * nested scopes are rejected with -22. Ordinary spawn/fork inherits scope,
 * cannot escape it, and retains the normal parent and reaper relationships.
 * Killing the scoped leader requests termination of every remaining member;
 * natural/fault exit of the leader also ends the scope. New registrations
 * cannot escape a closing scope. Remaining nonleader members are detached
 * and reclaimed by their owning CPUs, including uncollected exits. Other
 * scopes and ordinary processes are unaffected. KILL still only accepts
 * an owned child and its return acknowledges a request, not completion.
 * TRY_WAIT/WAIT_CHILD(_UNTIL) on the scoped leader return its actual exit
 * status only after all other scope members' resources have been reclaimed
 * by their owner CPUs. The leader's own stack remains subject to ordinary
 * deferred reclamation. A timeout does not consume its status. Killing an
 * individual nonleader child retains ordinary adoption semantics.
 * Credentials are always inherited. Unknown flags return -22; too long a
 * path returns -36. Both calls return the new PID or a negative kernel error.
 * SYS_WAIT_CHILD(pid, 0, 0) waits and collects an owned child's actual
 * exit status without a clock or deadline. Already exited children are
 * collected immediately. An absent/unowned/already collected child is -10;
 * nonzero reserved arguments are -22. No polling and no artificial timeout.
 */

/* Native ELF ABI v2 replaces the former CPU-local time contract. The loader
 * rejects v1 ELF notes with -8 (ENOEXEC) before allocating a process; rebuild
 * older native programs against this header. All process timestamps and
 * absolute wait deadlines now use one shared boot-epoch HPET clock. A
 * successful SYS_KILL acknowledges a stop request; collect the completed
 * exit with SYS_WAIT_CHILD_UNTIL before releasing userspace ownership.
 */
/* SYS_SCHED_STATS(buffer, 64, 0): eight little-endian u64 fields:
 * version=1, current APIC ID, online scheduler CPU count, this process's
 * completed migrations, system completed migrations, cross-CPU wakeups,
 * current PID and parent PID. Counts never reset on read. A migration moves
 * an existing process without changing its identity, descriptors or memory.
 * Returns 0, -14 for an invalid buffer, -12 on allocation failure, -22 for
 * invalid size/flags. This diagnostic does not request or force a migration.
 */

/* SYS_VM_STATS(buffer, 64, 0): eight little-endian u64 fields:
 * version=1, reserved virtual pages, resident user data pages, private user
 * page-table pages (including the root), region metadata pages, cumulative
 * demand-page allocations, COW copies and last-owner COW promotions.
 * Counters start at zero for each newly created address space, including fork;
 * resident mappings and reservations are inherited by fork. Shared data is
 * counted once per mapping, so this is not a system-wide physical-RAM total.
 * The destination is made writable before taking the snapshot and is included
 * in the result. Reading the counters never resets them. Returns 0, -14 for an
 * invalid destination, -12 for allocation failure, -22 for size/flags.
 */
/* User-buffer operations may materialize valid reserved pages, including
 * kernel copy-in as well as copy-out. An invalid range returns -14; allocation
 * failure while materializing demand/COW pages returns -12. No bytes or I/O
 * state are committed by a failed preflight; pages materialized earlier in
 * that preflight may remain resident. A fatal user page fault (including OOM)
 * terminates only that process with status 270 (256 + vector 14).
 */

/* SYS_TIMER_STATS(buffer, 32, 0): copy version 2, shared boot-epoch monotonic
 * milliseconds, system-wide cumulative scheduler timer IRQs and idle
 * scheduler IRQs as four little-endian u64 values. Counts aggregate coherent
 * pairs from all online CPUs and exclude boot/idle calibration probes; they
 * never reset on read. Migration cannot change the meaning of a sample. Returns
 * 0, -14 for an invalid buffer, -12 on allocation failure, -22 for invalid
 * size/flags, -5 without a clock.
 * An idle IRQ interrupts an active scheduler with no runnable process.
 */
/* SYS_IPC_TRY_SEND(fd, address, length): same authenticated, atomic message
 * operation as IPC_SEND; a full peer inbox returns -11 instead of sleeping.
 * Peer closure returns -32. No message is consumed/committed on failure.
 */

/* SYS_BOOT_PAUSE(): only the original BSP PID 1, with no children,
 * may park for the trusted-terminal handoff.
 * Resumption returns to the SAME process, with no PID reuse. */
/* SYS_WAIT_EVENTS_UNTIL(fd_mask, boot_epoch_deadline_ms, 0): atomically
 * validates watched IPC descriptors, sleeps without userspace polling and
 * wakes on queued messages, endpoint EOF, any direct child exit or deadline.
 * Returns bits 0..31 for readable descriptors, bit 32 for child exit, zero
 * at deadline; -9/-88 bad descriptor/type, -5 stalled clock, -22 arguments.
 * IPC and child events can originate on another CPU and wake this process
 * wherever it is scheduled; migration preserves the original deadline.
 */
/* SYS_MONOTONIC_MS: nonnegative milliseconds since the shared boot epoch.
 * All CPUs read the same 64-bit HPET counter. Timestamps can be compared
 * across migrated processes; they are not UTC. Returns -5 without a clock.
 */
/* SYS_WAIT_CHILD_UNTIL(child_pid, absolute_boot_epoch_deadline_ms):
 * Return and reap child's nonnegative exit status (0..255 for normal exit,
 * 256+fault_vector for a trapped fault) if it has exited;
 * otherwise block until child exits or monotonic deadline is reached.
 * Returns -110 on deadline, -10 if child absent/not owned, -5 if clock stalls,
 * -22 if deadline exceeds signed syscall range. Does not reap on timeout.
 * SYS_SLEEP_UNTIL(absolute_boot_epoch_deadline_ms): blocks until the deadline,
 * returns 0 on success, -5 on clock stall, -22 on invalid deadline.
 * Migration preserves every absolute deadline. With no runnable work,
 * LAPIC is armed once for the earliest deadline, with at most a one-second
 * watchdog interval. Five seconds of calibrated LAPIC countdown without
 * HPET progress reports a clock failure, never a fabricated timeout.
 * Neither syscall busy-polls or sleeps while holding allocator locks.
 */
/* SYS_CHILD_AFTER(last_pid): return the lowest direct child's PID
 * greater than last_pid, or -10 if no such child exists. Includes adopted
 * orphaned children and zombies, but never exposes another process's children.
 * In each process session, the first root userspace process owns
 * the reaper role. Descendants are adopted at their parent's exit or kill.
 * If that reaper itself dies, unattended children are stopped and their
 * resources are reclaimed during kernel shutdown. -22 for invalid cursor.
 */
/* SYS_FORK(): create a child at the instruction following the
 * syscall. Parent receives a new nonzero PID; child receives zero. Physical
 * resident user pages are shared read-only with explicit COW until the first
 * write; unmaterialized reservations remain lazy in both address spaces.
 * Kernel->user writes from read()/IPC also resolve COW; immutable text
 * stays read-only and executable, and both inherit open descriptors.
 * -11 if no process/scheduler slot is available, -12 on frame allocation failure.
 * The parent remains unchanged on clone allocation failure.
 */
/* SYS_IPC_TRY_RECV(fd, address, capacity): identical to SYS_IPC_RECV
 * except that an empty, still-open inbox returns -11 (EAGAIN) immediately.
 * A closed and drained peer returns 0. This enables one PID-root supervisor
 * to check independent service readiness, commands and timed exits without
 * becoming blocked on any one endpoint. Caller buffer includes 16-byte
 * authenticated peer prefix; no data or message is consumed on -11.
 */
/* SYS_KILL(pid): request termination of a direct child. Returns 0 after
 * accepting the request and 1 if an exit status was already published;
 * unknown/collected PID -3, unrelated PID -1, zero/self -22.
 * The child may still be running on another CPU after returning 0. Its owner
 * stops execution, closes its descriptors and publishes status 137. A natural
 * exit that wins the race keeps its original status. SYS_KILL never reaps:
 * use SYS_WAIT_CHILD_UNTIL with a finite checked boot-epoch deadline to
 * confirm completion and collect the final status. SYS_TRY_WAIT may still
 * return -11 after an accepted request. This is not a general signal ABI.
 */
#define IPC_MAX_MESSAGE 1024

#ifdef __ASSEMBLER__
/* Exactly one entry object per native ELF supplies this ABI discriminator.
 * PT_NOTE name="AgentOS\0", type=1, descriptor={u32 version=2,u32 flags=0}.
 * Every field and record is little-endian with four-byte ELF note alignment.
 * Unmarked ELF is reserved for the future Linux ABI and is not native code.
 */
.pushsection .note.agentos,"a",@note
.balign 4
.long 8, 8, 1
.asciz "AgentOS"
.long 2, 0
.popsection
#endif

#ifndef __ASSEMBLER__
/* IPC_PAIR stores two 32-bit descriptors. Each endpoint can send and receive.
 * IPC_SEND accepts 1..IPC_MAX_MESSAGE payload bytes and returns their count.
 * IPC_RECV's capacity and return value count only payload bytes. Its destination
 * must reserve sizeof(struct ipc_peer) + capacity bytes: kernel-derived identity
 * first, then one complete payload. A short capacity (-90) or invalid destination
 * (-14), or allocation failure (-12), leaves the message queued. A drained,
 * closed peer returns 0; send returns
 * -32 after the peer's last descriptor closes. dup2/spawn retain endpoint refs.
 */
struct ipc_peer { unsigned long pid; unsigned uid, gid; };
_Static_assert(sizeof(struct ipc_peer) == 16, "IPC peer layout");
static inline long os_call(long op, long a, long b, long c) {
    __asm__ volatile ("syscall" : "+a"(op) : "D"(a), "S"(b), "d"(c) : "rcx","r11","cc","memory");
    return op;
}
static inline void format_hex(char *out, unsigned long value, unsigned digits) {
    while (digits) {
        out[--digits] = "0123456789abcdef"[value & 15];
        value >>= 4;
    }
}
#endif
#endif
