"""Read-only TCG observation of real runtime HLT and interrupt entry.

Host monotonic residency is not guest TSC accounting. This qualification
does not replace the old idle acceptance until the independent clock and
per-CPU wake evidence (including KVM) have been validated.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess

CONTRACT = "passive-tcg-idle-v1"
GATES = ("timer_gate", "serial_gate", "keyboard_gate", "reschedule_gate",
         "msi_gate", "msix_gate", "spurious_gate")
HEADER = re.compile(rb"AGENTOS-IDLE-TCG 1 ([1-9][0-9]*) ([1-9][0-9]*)")
EVENT = re.compile(rb"([1-9][0-9]*) (0|[1-9][0-9]*) ([1-9][0-9]*) ([1-9][0-9]*) ([HIER]) ([0-9a-f]{16})")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(root, frame_config):
    """The existing session observer already authenticates the actual
    signed staged ESP and its canonical executable kernel."""
    build = Path(root)/"build"
    receipt = json.loads((build/"build-provenance.json").read_text())
    data = (build/"kernel.elf").read_bytes()
    rx = frame_config["rx"]
    require(receipt["source_commit"] == frame_config["commit"] and
            receipt["source_tree"] == frame_config["tree"] and receipt["source_clean"] is True and
            digest(data) == frame_config["kernel_sha256"] and
            digest(data[rx["offset"]:rx["offset"]+rx["filesz"]]) == rx["sha256"],
            "Wrong canonical signed kernel for idle observation")
    names = ("wait_for_irq", "after_hlt", *GATES)
    found = {name: [] for name in names}
    for line in subprocess.check_output(["nm", "-n", "-C", str(build/"kernel.elf")], text=True).splitlines():
        row = line.split(maxsplit=2)
        if len(row) == 3 and row[2] in found:
            found[row[2]].append(int(row[0], 16))
    require(all(len(v) == 1 for v in found.values()), "Missing/ambiguous idle or interrupt symbol")
    offsets = {k: v[0] for k, v in found.items()}
    require(len(set(offsets.values())) == len(names), "Aliased idle or IRQ site")
    def at(pc, size):
        off = pc-rx["va"]
        require(0 <= off <= rx["filesz"]-size, "Idle/IRQ site outside signed executable")
        return data[rx["offset"]+off:rx["offset"]+off+size]
    wait = offsets["wait_for_irq"]
    require(offsets["after_hlt"] == wait+2 and at(wait, 4) == bytes.fromhex("fbf4fac3"),
            "Actual STI/HLT/CLI/RET changed")
    gates = {name: offsets[name] for name in GATES}
    for value in gates.values():
        at(value, 1)
    return dict(contract=CONTRACT, source_commit=frame_config["commit"], source_tree=frame_config["tree"],
                kernel_sha256=frame_config["kernel_sha256"], signed_sha256=frame_config["signed_sha256"],
                hlt=wait+1, gates=gates)


def roster(qmp):
    require(qmp["accelerator"] == "tcg" and qmp["kvm"]["enabled"] is False, "Not actual TCG")
    rows = qmp["cpus"]
    require(rows and all(type(c["cpu-index"]) is int and c["cpu-index"] >= 0 and
                type(c["thread-id"]) is int and c["thread-id"] > 0 and c["target"] == "x86_64" and
                isinstance(c["qom-path"], str) and c["qom-path"] and
                type(c["apic-id"]) is int and 0 <= c["apic-id"] <= 0xffffffff for c in rows),
            "Invalid actual QMP CPU identities")
    for key in ("cpu-index", "thread-id", "qom-path", "apic-id"):
        require(len({c[key] for c in rows}) == len(rows), "Repeated QMP identity: "+key)
    require({c["cpu-index"] for c in rows} == set(range(len(rows))), "Plugin capacity/actual CPU mismatch")
    return {c["cpu-index"]: (c["thread-id"], c["apic-id"]) for c in rows}


def parse(raw, qmp, pid):
    require(raw.endswith(b"\n"), "Truncated raw trace")
    lines = raw.split(b"\n")[:-1]
    header = HEADER.fullmatch(lines[0]) if lines else None
    cpus = roster(qmp)
    require(header and int(header[1]) == pid and int(header[2]) == len(cpus), "Wrong live QEMU trace identity")
    result = {index: [] for index in cpus}
    for line in lines[1:]:
        m = EVENT.fullmatch(line)
        require(m is not None, "Malformed passive trace event")
        seq, index, tid, ns = map(int, m.groups()[:4])
        kind, pc = m[5].decode("ascii"), int(m[6], 16)
        require(index in cpus and tid == cpus[index][0], "Trace not from the actual QMP vCPU thread")
        events = result[index]
        require(seq == len(events)+1 and (not events or ns >= events[-1][0]) and
                (kind in ("H", "E") or pc == 0), "Lost, reordered or malformed per-CPU event")
        events.append((ns, kind, pc))
    require(all(result.values()), "Missing raw vCPU trace")
    return cpus, result


def pairs(events, enter, leave):
    pending = None
    intervals = []
    for ns, kind, pc in events:
        if kind == enter:
            require(pending is None, "Repeated "+enter+" before "+leave)
            pending = (ns, pc)
        elif kind == leave:
            require(pending is not None, "Unpaired "+leave)
            intervals.append((pending[0], ns, pending[1], pc))
            pending = None
    return intervals, pending


def overlap(lo, hi, start, end):
    return max(0, min(hi, end)-max(lo, start))


def measure(raw, qmp, pid, sites, base, window, guest):
    """Return observed, not a substitute acceptance PASS."""
    start, end, post = (window[k] for k in ("begin_ns","end_ns","post_ns"))
    require(sites["contract"] == CONTRACT and type(base) is int and 4096 <= base < 1 << 39 and base % 4096 == 0,
            "Invalid canonical kernel relocation")
    require(all(type(v) is int for v in (start, end, post)) and 0 < start < end < post and
            29_690_000_000 <= end-start <= 40_000_000_000, "Invalid independent 30-second host window")
    begin, finish, deadline = (guest[k] for k in ("begin_ms","end_ms","deadline_ms"))
    require(type(guest["pid"]) is int and guest["pid"] > 1 and
            all(type(x) is int for x in (begin,finish,deadline)) and 0 <= begin < deadline <= finish and
            deadline == begin+30000 and 30000 <= finish-begin <= 40000 and
            abs((finish-begin)*1000000-(end-start)) <= 5000000000,
            "Guest sleep duration disagrees with independent host interval")
    require(set(sites["gates"]) == set(GATES), "Incomplete actual IRQ sites")
    gates = {base+v: k for k, v in sites["gates"].items()}
    require(len(gates) == len(GATES) and base+sites["hlt"] not in gates, "Aliased IRQ/HLT site")
    cpus, records = parse(raw, qmp, pid)
    results = []
    for index, events in records.items():
        require(events[0][0] <= start and events[-1][0] >= end, "Trace does not bracket the quiet interval")
        hlt, pending_hlt = pairs(events, "H", "E")
        idle, pending_idle = pairs(events, "I", "R")
        require((pending_hlt is None or pending_hlt[0] >= end) and
                (pending_idle is None or pending_idle[0] >= end), "Unfinished HLT or idle span in measured interval")
        actual = [v for v in hlt if overlap(v[0], v[1], start, end)]
        require(actual and all(v[2] == base+sites["hlt"] and v[3] in gates for v in actual),
                "Quiet-window HLT did not resume through a known signed runtime IRQ gate")
        confirmed = 0
        for lo, hi, _, _ in idle:
            elapsed = overlap(lo, hi, start, end)
            if not elapsed:
                continue
            matches = [v for v in actual if v[0] <= lo <= hi <= v[1]]
            require(len(matches) == 1, "Emulator wait/stop is not a confirmed runtime HLT")
            confirmed += elapsed
        hlt_ns = sum(overlap(v[0], v[1], start, end) for v in actual)
        require(0 < confirmed <= hlt_ns <= end-start, "Missing or inconsistent real idle residency")
        def counts(lo, hi):
            wakes = [gates[v[3]] for v in hlt if lo < v[1] <= hi and
                     v[2] == base+sites["hlt"] and v[3] in gates]
            return {gate: wakes.count(gate) for gate in GATES}
        quiet, later = counts(start,end), counts(end,post)
        # Do not impose an artificial periodic timer on a truly tickless AP.
        # Preserve the real cause and explicitly report missing E0 coverage.
        results.append(dict(cpu_index=index, apic=cpus[index][1], thread_id=cpus[index][0],
                            host_elapsed_ns=end-start, hlt_to_irq_ns=hlt_ns,
                            confirmed_halted_ns=confirmed, active_upper_bound_ns=end-start-confirmed,
                            window_wakes=quiet, post_wakes=later,
                            timer_wake_observed=quiet["timer_gate"]+later["timer_gate"]>0))
    return dict(contract=CONTRACT, result="observed", clock="host-monotonic", guest_sleep_ms=finish-begin,
                guest_clock_verified=True, guest_tsc_residency_verified=False,
                all_timer_wakes=all(c["timer_wake_observed"] for c in results),
                source_commit=sites.get("source_commit"),source_tree=sites.get("source_tree"),
                kernel_sha256=sites["kernel_sha256"], signed_sha256=sites["signed_sha256"],
                trace_sha256=digest(raw), window=window,guest=guest,cpus=sorted(results, key=lambda r: r["apic"]))
