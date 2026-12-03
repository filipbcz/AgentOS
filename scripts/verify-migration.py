"""Validate actual resumed-process migration, shared I/O and deadline evidence.

The signed guest uses ordinary fork/IPC/pipe/file/wait syscalls and the normal
balancer. This verifier accepts interleaving between four distinct workers,
but validates each worker's complete state machine and the parent's reaping.
It does not turn an initial CPU assignment or a synthetic log into a VM run.
"""
import argparse
from pathlib import Path
import re
import sys


class VerificationError(ValueError):
    pass


gHex = r"[0-9a-f]{16}"
gBoundary = re.compile(
    rf"AGENTOS MIGRATION (BEGIN|ENDED) ROOT=({gHex}) CPUS=({gHex}) "
    rf"WORKERS=({gHex}) OBSERVED=({gHex}) MIGRATIONS=({gHex}) WAKEUPS=({gHex}) NOW=({gHex})")
gEvent = re.compile(
    rf"AGENTOS MIGRATION (START|MOVED|IO|SLEEP|DONE|ARMED) ROOT=({gHex}) CHILD=({gHex}) "
    rf"SLOT=({gHex}) CPU=({gHex}) MOVES=({gHex}) WORK=({gHex}) NOW=({gHex}) UNTIL=({gHex})"
    rf"(?: OFFSET=({gHex}) FNV=({gHex}))?(?: TOTAL=({gHex}))?")
gAuth = re.compile(
    rf"AGENTOS MIGRATION AUTH ROOT=({gHex}) CHILD=({gHex}) SLOT=({gHex}) "
    rf"UID=({gHex}) GID=({gHex}) SENDER=({gHex}) READER=({gHex}) FNV=({gHex})")
gReap = re.compile(
    rf"AGENTOS MIGRATION REAP ROOT=({gHex}) CHILD=({gHex}) SLOT=({gHex}) STATUS=({gHex})")
gReapForeground = re.compile(gReap.pattern + rf" AGAIN=({gHex})")
gOwner = re.compile(rf"AGENTOS MIGRATION (OWNER|CLEAN) ROOT=({gHex}) PARENT=({gHex}) "
                    rf"CPU=({gHex}) FDS=({gHex}) CHILD_AFTER=({gHex})")
gKillProof = re.compile(
    rf"AGENTOS MIGRATION (KILL|COLLECT) ROOT=({gHex}) CHILD=({gHex}) SLOT=({gHex}) "
    rf"CPU=({gHex}) OWNER=({gHex}) TOTAL=({gHex}) NOW=({gHex}) UNTIL=({gHex})(?: STATUS=({gHex}))?")
gKill = re.compile(rf"AGENTOS USER KILL PID=({gHex}) PARENT=({gHex}) STATUS=0000000000000089")
gExit = re.compile(rf"AGENTOS USER EXIT PID=({gHex}) CR3=({gHex}) STATUS=({gHex})")
gSession = re.compile(rf"AGENTOS MANAGER SESSION START PID=({gHex})")
gPark = re.compile(rf"AGENTOS USER PARK PID=({gHex}) CR3=({gHex}) STATUS=0000000000000000")
gManager = re.compile(rf"AGENTOS MANAGER BEGIN ROOT=({gHex}) COUNT=00000003")
gCpu = re.compile(rf"AGENTOS TASK (?:BSP|AP) APIC=({gHex}) TIMER-WAKES=0000000000000003")


def require(aCondition, aMessage):
    if not aCondition:
        raise VerificationError(aMessage)


def expectedDigest(aOffset):
    pDigest = 2166136261
    for pPosition in range(aOffset, aOffset + 16):
        pDigest = ((pDigest ^ ((pPosition * 73 + pPosition // 251 * 19) & 255)) * 16777619) & 0xffffffff
    return pDigest


def verify(aText, aCpus=None, *, foreground=None, vbox=False):
    workload_ms, timeout_ms = (10000, 24000) if vbox else (5000, 15000)
    require(not vbox or foreground is not None, "VirtualBox deadline needs authenticated foreground execution")
    pLines = aText.splitlines()
    pMarkers = [(pIndex, gBoundary.fullmatch(pLine)) for pIndex, pLine in enumerate(pLines)
                if pLine.startswith(("AGENTOS MIGRATION BEGIN", "AGENTOS MIGRATION ENDED"))]
    require(len(pMarkers) == 2 and all(pMatch for _, pMatch in pMarkers) and
            pMarkers[0][1][1] == "BEGIN" and pMarkers[1][1][1] == "ENDED",
            "Expected exactly one complete migration interval")
    (pBeginAt, pBegin), (pEndAt, pEnd) = pMarkers
    pRoot, pCount, pWorkers, pObserved, pMoves, pWakeups, pStartTime = (
        int(pValue, 16) for pValue in pBegin.groups()[1:])
    if aCpus is None:
        aCpus = pCount
    require(aCpus in (1, 2) and pCount == aCpus and pRoot == (1 if foreground is None else foreground[0]) and
            pWorkers == 4 and pObserved == 0 and pBeginAt < pEndAt and pStartTime <= 0x7fffffffffffffff,
            "Invalid migration root, CPU count, worker count or baseline")
    if foreground is None:
        pSessions = [(pIndex, gSession.fullmatch(pLine)) for pIndex, pLine in enumerate(pLines)
                     if pLine.startswith("AGENTOS MANAGER SESSION START")]
        require(len(pSessions) == 1 and pSessions[0][1] is not None and
                int(pSessions[0][1][1], 16) == pRoot and pSessions[0][0] < pBeginAt,
                "Migration must follow resumption of the original manager root")
        pParks = [(pIndex, gPark.fullmatch(pLine)) for pIndex, pLine in enumerate(pLines[:pBeginAt])
                  if pLine.startswith("AGENTOS USER PARK")]
        require(len(pParks) == 1 and pParks[0][1] is not None and
                int(pParks[0][1][1], 16) == pRoot and int(pParks[0][1][2], 16) > 0 and
                int(pParks[0][1][2], 16) % 4096 == 0 and pParks[0][0] < pSessions[0][0],
                "Migration root was not retained from the boot acceptance session")
        pManagers = [(pIndex, gManager.fullmatch(pLine)) for pIndex, pLine in enumerate(pLines)
                     if pLine.startswith("AGENTOS MANAGER BEGIN")]
        require(len(pManagers) == 1 and pManagers[0][1] is not None and
                int(pManagers[0][1][1], 16) == pRoot and pManagers[0][0] > pEndAt,
                "Service manager must begin only after migration acceptance")
        pKnownCpus = {int(pMatch[1], 16) for pLine in pLines
                      if (pMatch := gCpu.fullmatch(pLine))}
        require(not pKnownCpus or len(pKnownCpus) == aCpus, "Boot CPU evidence disagrees with migration")
        pPriorPids = {int(pMatch[1], 16) for pLine in pLines[:pBeginAt]
                      if (pMatch := re.match(rf"AGENTOS USER (?:EXIT|FAULT|KILL) PID=({gHex})", pLine))}
    else:
        _, pKnownCpus, pPriorPids = foreground
        require(pBeginAt == 0 and pEndAt == len(pLines)-1 and
                len(pKnownCpus) == aCpus and pRoot not in pPriorPids,
                "Invalid foreground migration interval, identity or CPU roster")
    pWorkerCpus, pWorkerCr3 = set(), {}
    pStates, pPids = {}, set()
    pMoveEvents, pWorkMoveEvents, pMaxArmTotal = 0, 0, pMoves
    pKill = None
    pIoOrder, pAuthOrder, pReapOrder = [], [], []
    for pIndex, pLine in enumerate(pLines):
        if not pBeginAt < pIndex < pEndAt:
            require(not pLine.startswith("AGENTOS MIGRATION") or pIndex in (pBeginAt, pEndAt),
                    f"Migration record outside its complete interval at line {pIndex + 1}")
            continue
        pMatch = gEvent.fullmatch(pLine)
        if pMatch:
            pKind = pMatch[1]
            pOwner, pChild, pSlot, pCpuId, pTaskMoves, pWork, pNow, pUntil = (
                int(pValue, 16) for pValue in pMatch.groups()[1:9])
            require(pOwner == pRoot and 0 <= pSlot < pWorkers and pChild > pRoot and
                    0 <= pCpuId < 255 and (not pKnownCpus or pCpuId in pKnownCpus) and
                    pWork > 0 and pStartTime <= pNow <= 0x7fffffffffffffff and
                    pStartTime < pUntil <= 0x7fffffffffffffff,
                    f"Invalid worker identity, CPU, work or time at line {pIndex + 1}")
            require((pKind == "IO") == (pMatch[10] is not None and pMatch[11] is not None),
                    "Only I/O records carry offset and digest fields")
            require((pKind == "ARMED") == (pMatch[12] is not None),
                    "Only a fresh owner report carries the migration counter")
            pWorkerCpus.add(pCpuId)
            if pKind == "START":
                require(pSlot not in pStates and pChild not in pPids and pChild not in pPriorPids and
                        pUntil - pNow == workload_ms + (750*pSlot if vbox else 0) and pWork == 1,
                        "Duplicate/reused worker or missing pre-migration absolute deadline")
                pStates[pSlot] = {"pid": pChild, "cpu": pCpuId, "moves": pTaskMoves,
                    "startMoves": pTaskMoves, "work": pWork, "now": pNow, "until": pUntil,
                    "phase": "running", "observed": 0, "auth": False}
                pPids.add(pChild)
                continue
            require(pSlot in pStates, "Worker event precedes its START")
            pState = pStates[pSlot]
            require(pState["pid"] == pChild and pUntil == pState["until"] and
                    pTaskMoves >= pState["moves"] and pWork >= pState["work"] and pNow >= pState["now"] and
                    pState["phase"] not in ("kill_requested", "collected", "exited", "reaped") and
                    pKill is None,
                    "Migration changed identity/deadline, lost work/time, or continued after completion")
            if pKind == "MOVED":
                require(aCpus == 2 and pCpuId != pState["cpu"] and
                        pTaskMoves > pState["moves"] and pWork > pState["work"] and pNow > pState["now"],
                        "A migration must change CPU after prior execution and advance work/time/counter")
                pState["observed"] += 1
                pMoveEvents += 1
                if pState["phase"] in ("done", "armed"):
                    require(len(pStates) == pWorkers and
                            all(pValue["phase"] in ("done", "armed") for pValue in pStates.values()),
                            "Final owner handshake began before every original deadline completed")
                else:
                    pWorkMoveEvents += 1
            else:
                require(pCpuId == pState["cpu"], "CPU changed without a MOVED continuation record")
                if pKind == "IO":
                    pOffset, pDigest = int(pMatch[10], 16), int(pMatch[11], 16)
                    require(pState["phase"] == "running" and pOffset == 16 * (pSlot + 1) and
                            pDigest == expectedDigest(pOffset) and pNow < pUntil,
                            "Shared file offset, lazy/COW I/O content or phase is wrong")
                    pState["phase"] = "io"
                    pState["digest"] = pDigest
                    pIoOrder.append(pSlot)
                elif pKind == "SLEEP":
                    require(pState["phase"] == "io" and pState["auth"] and 0 < pUntil - pNow <= 250,
                            "Original pre-migration deadline was already expired or not used for blocking")
                    pState["phase"] = "sleep"
                elif pKind == "DONE":
                    require(pState["phase"] == "sleep" and pNow >= pUntil,
                            "Worker completed before authenticated I/O or its original deadline")
                    pState["phase"] = "done"
                    pState["armWork"] = pWork
                elif pKind == "ARMED":
                    pArmTotal = int(pMatch[12], 16)
                    require(pState["phase"] in ("done", "armed") and len(pStates) == pWorkers and
                            all(pValue["phase"] in ("done", "armed") for pValue in pStates.values()) and
                            pWork > pState["armWork"] and
                            pArmTotal >= max(pMoves, pTaskMoves, pState.get("armTotal", 0)),
                            "Owner report is stale, repeated, or precedes completed workload")
                    pState.update(phase="armed", armWork=pWork, armTotal=pArmTotal)
                    pMaxArmTotal = max(pMaxArmTotal, pArmTotal)
            pState.update(cpu=pCpuId, moves=pTaskMoves, work=pWork, now=pNow)
            continue
        pMatch = gAuth.fullmatch(pLine)
        if pMatch:
            pOwner, pChild, pSlot, pUid, pGid, pSender, pReader, pDigest = (
                int(pValue, 16) for pValue in pMatch.groups())
            require(pSlot in pStates and pOwner == pRoot, "Foreign authenticated reply")
            pState = pStates[pSlot]
            require(pChild == pState["pid"] and pState["phase"] == "io" and not pState["auth"] and
                    pUid == pGid == 1000 and pSender == pState["cpu"] and
                    0 <= pReader < 255 and (not pKnownCpus or pReader in pKnownCpus) and
                    pDigest == pState["digest"], "IPC identity, CPU or payload contradicts the worker I/O")
            pState["auth"] = True
            pAuthOrder.append(pSlot)
            continue
        pMatch = gKillProof.fullmatch(pLine)
        if pMatch:
            pKind = pMatch[1]
            pOwner, pChild, pSlot, pCallerCpu, pOwnerCpu, pTotal, pNow, pUntil = (
                int(pValue, 16) for pValue in pMatch.groups()[1:9])
            require(pOwner == pRoot and pSlot in pStates and pStates[pSlot]["pid"] == pChild and
                    pStartTime <= pNow <= pUntil <= 0x7fffffffffffffff and
                    0 <= pCallerCpu < 255 and 0 <= pOwnerCpu < 255 and
                    (not pKnownCpus or pCallerCpu in pKnownCpus and pOwnerCpu in pKnownCpus),
                    "Invalid kill/collect identity, CPU or bounded deadline")
            pState = pStates[pSlot]
            if pKind == "KILL":
                require(pKill is None and pMatch[10] is None and pState["phase"] == "armed" and
                        len(pStates) == pWorkers and
                        all(pValue["phase"] in ("done", "armed") for pValue in pStates.values()) and
                        pOwnerCpu == pState["cpu"] and pTotal == pState["armTotal"] and
                        pTotal >= pMaxArmTotal and pNow >= pState["now"] and pUntil - pNow == 5000 and
                        ((aCpus == 2 and pCallerCpu != pOwnerCpu) or
                         (aCpus == 1 and pCallerCpu == pOwnerCpu)),
                        "Kill lacks a fresh owner snapshot and a real configured local/remote branch")
                pKill = {"pid": pChild, "slot": pSlot, "caller": pCallerCpu, "owner": pOwnerCpu,
                         "total": pTotal, "now": pNow, "until": pUntil, "collected": False}
            else:
                require(pKill is not None and pMatch[10] is not None and int(pMatch[10], 16) == 137 and
                        pState["phase"] == "kill_requested" and not pKill["collected"] and
                        (pChild, pSlot, pCallerCpu, pOwnerCpu, pTotal, pUntil) ==
                        (pKill["pid"], pKill["slot"], pKill["caller"], pKill["owner"],
                         pKill["total"], pKill["until"]) and pNow >= pKill["now"],
                        "Kill did not complete with status 137 before its original deadline and without migration")
                pState["phase"] = "collected"
                pKill.update(collected=True, collectNow=pNow)
            continue
        pMatch = gKill.fullmatch(pLine)
        if pMatch:
            pChild, pParent = (int(pValue, 16) for pValue in pMatch.groups())
            require(pKill is not None and pChild == pKill["pid"] and pParent == pRoot and
                    pStates[pKill["slot"]]["phase"] == "armed",
                    "Kernel kill request differs from the selected live child or is duplicated")
            pStates[pKill["slot"]]["phase"] = "kill_requested"
            continue
        pMatch = gExit.fullmatch(pLine)
        if pMatch:
            pChild, pRootPage, pStatus = (int(pValue, 16) for pValue in pMatch.groups())
            pSlots = [pSlot for pSlot, pState in pStates.items() if pState["pid"] == pChild]
            require(len(pSlots) == 1 and pRootPage > 0 and pRootPage % 4096 == 0 and pStatus == 0,
                    "Unknown worker, invalid CR3 or failed process exit")
            pState = pStates[pSlots[0]]
            require(pKill is not None and pKill["collected"] and
                    pState["phase"] in ("done", "armed") and len(pStates) == pWorkers and
                    all(pValue["phase"] in ("done", "armed", "collected", "exited", "reaped")
                        for pValue in pStates.values()),
                    "Worker exited before successful completion or twice")
            pState["phase"] = "exited"
            pWorkerCr3[pChild] = pRootPage
            continue
        pMatch = (gReap if foreground is None else gReapForeground).fullmatch(pLine)
        if pMatch:
            pOwner, pChild, pSlot, pStatus = (int(pValue, 16) for pValue in pMatch.groups()[:4])
            if foreground is not None:
                require(pMatch[5] == "fffffffffffffff6", "Worker was not collected exactly once")
            require(pKill is not None and pOwner == pRoot and pSlot in pStates and
                    pStates[pSlot]["pid"] == pChild and
                    ((pSlot == pKill["slot"] and pStatus == 137 and pStates[pSlot]["phase"] == "collected") or
                     (pSlot != pKill["slot"] and pStatus == 0 and pStates[pSlot]["phase"] == "exited")),
                    "Parent did not reap exactly the actually exited worker")
            pStates[pSlot]["phase"] = "reaped"
            pReapOrder.append(pSlot)
            continue
        require(not pLine.startswith("AGENTOS "),
                f"Unexpected or malformed kernel/guest event in migration interval at line {pIndex + 1}")
    pEndRoot, pEndCpus, pEndWorkers, pEndObserved, pEndMoves, pEndWakes, pEndTime = (
        int(pValue, 16) for pValue in pEnd.groups()[1:])
    require(pKill is not None and pKill["collected"] and
            pEndRoot == pRoot and pEndCpus == aCpus and pEndWorkers == pWorkers and
            pEndObserved == pMoveEvents and set(pStates) == set(range(pWorkers)) and
            all(pState["phase"] == "reaped" for pState in pStates.values()) and
            pIoOrder == pAuthOrder == pReapOrder == list(range(pWorkers)) and
            pEndTime >= max(pState["now"] for pState in pStates.values()) and
            pEndTime >= pKill["collectNow"] and pEndMoves >= pKill["total"] and
            pEndTime - pStartTime < timeout_ms and pEndMoves - pMoves >=
            sum(pState["moves"] for pState in pStates.values()) and pEndWakes >= pWakeups,
            "Migration interval did not finish all workers, I/O, deadlines and reaping consistently")
    if aCpus == 1:
        require(pMoveEvents == pEndMoves == pMoves == pEndWakes == pWakeups == 0 and
                all(pState["moves"] == pState["startMoves"] == 0 for pState in pStates.values()),
                "Single-CPU run claims impossible migrations")
    else:
        require(pWorkMoveEvents >= 2 and pEndMoves - pMoves >= pMoveEvents and pEndWakes > pWakeups,
                "Two-CPU run lacks repeated actual migration and cross-CPU wakeups")
    result = {"root": pRoot, "cpus": aCpus, "workers": pWorkers, "observed_moves": pMoveEvents,
            "work_observed_moves": pWorkMoveEvents, "killed_pid": pKill["pid"],
            "kill_parent_cpu": pKill["caller"], "kill_owner_cpu": pKill["owner"],
            "kill_migration_counter": pKill["total"], "remote_kill": aCpus == 2,
            "migrations": pEndMoves - pMoves, "cross_cpu_wakeups": pEndWakes - pWakeups,
            "begin_line": pBeginAt, "end_line": pEndAt}
    if foreground is not None:
        require(pWorkerCpus == pKnownCpus and len(pWorkerCr3) == 3,
                "Actual worker execution did not cover the boot CPU roster")
        result.update(worker_pids=sorted(pPids), worker_apics=sorted(pWorkerCpus),
                      worker_exits=[{"pid": pid, "cr3": cr3} for pid,cr3 in sorted(pWorkerCr3.items())],
                      worker_moves=[{"pid": state["pid"], "observed": state["observed"],
                                     "moves": state["moves"]} for state in pStates.values()])
    return result


def verify_boot(text, *, allow_foreground=False):
    """Current image contract; absence never selects the historical mode."""
    if not allow_foreground:
        require("AGENTOS MIGRATION" not in text, "Migration workload in ordinary distribution")
        return
    ready = list(re.finditer(r"(?m)^AGENTOS SHELL READY\r?$", text))
    require(len(ready) == 1 and "AGENTOS MIGRATION" not in text[:ready[0].end()],
            "Migration workload before the authenticated foreground phase")


def verify_foreground(data, shell, shell_cr3, prior_pids, apics, *,
                      managed=False, additional_live_cr3=(), vbox=False):
    """Consume actual foreground bytes immediately after the command echo.

    Legacy verify() remains bound to the original parked PID1. The current
    interval uses the actual parent, process exits and boot CPU roster.
    Managed callers explicitly supply the service parent, closed stdin and
    live PID1/shell roots; collection follows in the real service summary.
    """
    require(managed or not additional_live_cr3,
            "Additional live roots require explicit managed migration")
    live_roots={shell_cr3,*additional_live_cr3}
    require(all(r>0 and r%4096==0 for r in live_roots) and
            len(live_roots)==1+len(additional_live_cr3),"Invalid live migration roots")
    initial_mask=6 if managed else 7
    def line(offset):
        end = data.find(b"\r\n", offset)
        require(end >= 0, "Incomplete migration foreground line")
        return data[offset:end].decode("ascii", errors="replace"), end + 2

    owner, pos = line(0)
    m = gOwner.fullmatch(owner)
    require(m is not None and m[1] == "OWNER", "Missing foreground migration owner")
    root, parent, cpu, fds, empty = (int(v, 16) for v in m.groups()[1:])
    require(root > shell and root not in prior_pids and parent == shell and cpu in apics
            and fds == initial_mask and empty == 0xfffffffffffffff6, "Invalid migration owner, APIC or inherited FDs")
    require(not managed or root>max(set(prior_pids)|{shell}),"Replayed managed migration runner PID")
    begin = pos
    while True:
        record, pos = line(pos)
        if record.startswith("AGENTOS MIGRATION ENDED"):
            break
        require(record.startswith(("AGENTOS MIGRATION ", "AGENTOS USER ")),
                "Unexpected foreground migration record")
    result = verify(data[begin:pos].decode("ascii", errors="replace"), len(apics),
                    foreground=(root, set(apics), set(prior_pids)), vbox=vbox)
    clean, pos = line(pos)
    m = gOwner.fullmatch(clean)
    require(m is not None and m[1] == "CLEAN", "Missing foreground descriptor/child cleanup")
    r, p, c, f, n = (int(v, 16) for v in m.groups()[1:])
    require((r,p,f,n) == (root,shell,initial_mask,0xfffffffffffffff6) and c in apics,
            "Incorrect foreground cleanup identity, FDs or remaining children")
    exited, pos = line(pos)
    m = gExit.fullmatch(exited)
    require(m is not None, "Missing actual migration runner exit")
    pid, cr3, status = (int(v, 16) for v in m.groups())
    worker_roots={x["cr3"] for x in result["worker_exits"]}
    require(pid == root and status == 0 and cr3 > 0 and cr3 % 4096 == 0
            and cr3 not in live_roots and cr3 not in worker_roots
            and not (worker_roots & live_roots),
            "Invalid migration runner exit, status or address space")
    if managed:
        # All four workers fork before any exit. The three observed natural
        # exit roots must be distinct; no root is invented for the killed one.
        require(len(worker_roots)==3,"Aliased concurrent migration worker roots")
        result.update(service_pid=parent,runner_pid=root,covered_apics=result["worker_apics"])
    else:
        prompt = b"exit status 0\r\nagentos> "
        require(data[pos:pos+len(prompt)] == prompt, "Shell did not collect the actual runner status")
        pos+=len(prompt)
    result.update(parent=parent, cr3=cr3, start_apic=cpu, end_apic=c, stdio_mask=fds)
    return pos, result, set(result["worker_pids"]) | {root}


def main():
    pParser = argparse.ArgumentParser(description=__doc__)
    pParser.add_argument("--log", type=Path, required=True)
    pParser.add_argument("--cpus", type=int, choices=(1, 2), required=True)
    pArgs = pParser.parse_args()
    try:
        pResult = verify(pArgs.log.read_text(encoding="ascii", errors="replace"), pArgs.cpus)
    except (VerificationError, OSError) as pError:
        print(f"Migration acceptance failed: {pError}", file=sys.stderr)
        return 1
    print(f"Verified {pResult['workers']} workers, {pResult['observed_moves']} actual CPU continuations, "
          "shared I/O, authenticated IPC, original deadlines, live kill/collect and reaping")
    return 0


if __name__ == "__main__":
    sys.exit(main())
