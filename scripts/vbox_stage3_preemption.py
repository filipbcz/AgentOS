"""Verify syscall-free native scheduling intervals and actual worker lifecycle."""
from collections import defaultdict
import re


INPUT = b"run /vbox-preempt\r"
COMMAND = INPUT[:-1] + b"\r\n"
REPLY = b"exit status 0\r\nagentos> "
PREFIX = b"VBOX PREEMPT "
WIDTHS = {b"FORK": 3, b"REAP": 3, b"PAGES": 6, b"WINDOW": 8}
EXIT = re.compile(rb"(?m)^AGENTOS USER EXIT PID=([a-f0-9]{16}) CR3=([a-f0-9]{16}) STATUS=([a-f0-9]{16})\r$")


def verify_prefix(data, apics, prior, reserved_roots):
    end = data.find(REPLY)
    if not data.startswith(COMMAND) or end < 0:
        raise ValueError("Missing complete native preemption invocation")
    consumed = end + len(REPLY)
    record = data[:consumed]
    rows = defaultdict(list)
    for offset, line in enumerate(record.splitlines()):
        if not line.startswith(PREFIX):
            continue
        kind, *fields = line[len(PREFIX):].split(b" ")
        if kind not in WIDTHS or len(fields) != WIDTHS[kind] or not all(
                re.fullmatch(rb"[a-f0-9]{16}", field) for field in fields):
            raise ValueError("Malformed native scheduling record")
        rows[kind].append((offset, tuple(int(field, 16) for field in fields)))
    forks, reaps = rows[b"FORK"], rows[b"REAP"]
    workers = {fields[1] for _, fields in forks}
    if len(workers) != 2 * len(apics) or len(forks) != len(workers) or len(reaps) != len(forks):
        raise ValueError("Missing real two-workers-per-CPU process lifecycle")
    root = forks[0][1][0]
    if (root in prior or root in workers or workers & prior or any(pid <= root for pid in workers)
            or [fields[2] for _, fields in forks] != list(range(len(forks)))
            or [row for _, row in reaps] != [row for _, row in forks]
            or any(owner != root for _, (owner, _, _) in forks)):
        raise ValueError("Aliased worker identity or inconsistent reap order")

    exits = {}
    for match in EXIT.finditer(record):
        pid, cr3, code = (int(field, 16) for field in match.groups())
        if pid in exits or code or cr3 in reserved_roots or cr3 < 4096 or cr3 % 4096:
            raise ValueError("Failed or aliased scheduling process")
        exits[pid] = (cr3, record.count(b"\n", 0, match.start()))
    if set(exits) != workers | {root} or len({cr3 for cr3, _ in exits.values()}) != len(exits):
        raise ValueError("Missing independent successful kernel exits")
    for (fork_at, (_, pid, _)), (reap_at, _) in zip(forks, reaps):
        if not fork_at < exits[pid][1] < reap_at < exits[root][1]:
            raise ValueError("Worker exit/reap order differs from process lifecycle")
    pages = set()
    for offset, (pid, parent, demand_before, demand_after, resident_before, resident_after) in rows[b"PAGES"]:
        if (pid not in workers or pid in pages or parent != root or offset >= exits[pid][1]
                or demand_after-demand_before < 4096 or resident_after-resident_before < 4096):
            raise ValueError("Each worker must allocate and verify 4096 private data pages")
        pages.add(pid)
    intervals = defaultdict(list)
    last = {}
    for offset, (pid, round_id, cpu0, cpu1, moves0, moves1, start, end) in rows[b"WINDOW"]:
        previous_round, previous_cpu, previous_moves, previous_end = last.get(pid, (-1,cpu0,0,0))
        if (pid not in pages or offset >= exits[pid][1] or round_id != previous_round+1
                or {cpu0,cpu1} - apics or moves0 > moves1 or not 0 < start < end
                or end-start < 175000000 or (moves0 == moves1 and cpu0 != cpu1)
                or moves0 < previous_moves
                or (moves0 == previous_moves and (previous_cpu != cpu0 or previous_end >= start))):
            raise ValueError("Invalid process scheduling interval")
        last[pid] = (round_id,cpu1,moves1,end)
        if cpu0 == cpu1 and moves0 == moves1:
            intervals[cpu0].append((pid,start,end))
    if pages != workers or set(last) != workers or any(sample[0] != 23 for sample in last.values()):
        raise ValueError("Incomplete scheduling or allocation samples")
    confirmed = {}
    for cpu in sorted(apics):
        counts = defaultdict(int)
        for pid, start, end in intervals[cpu]:
            if any(other != pid and (start < lo < end or start < hi < end)
                   for other, lo, hi in intervals[cpu]):
                counts[pid] += 1
        confirmed[cpu] = dict(counts)
        if sum(count >= 2 for count in counts.values()) < 2:
            raise ValueError(f"APIC {cpu} lacks two independently preempted workers with two distinct windows each: {dict(counts)}")
    if sum(count >= 2 for cpu in confirmed.values() for count in cpu.values()) < len(workers) or any(
            not any(cpu.get(pid,0) >= 2 for cpu in confirmed.values()) for pid in workers):
        raise ValueError("At least one real worker lacks two observed preemptions")
    return consumed, {"root":root,"workers":sorted(workers),"preemptions":confirmed}, set(exits)
