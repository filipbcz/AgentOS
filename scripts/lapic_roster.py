"""Read CPU identities from actual IA32_APIC_BASE diagnostics."""
import re


HEX = rb"[0-9a-f]{16}"
BOOT = re.compile(rb"AGENTOS LAPIC APIC=(" + HEX + rb") BASE=(" + HEX + rb")")
TASK = re.compile(rb"AGENTOS TASK (BSP|AP) APIC=(" + HEX + rb") TIMER-WAKES=0000000000000003")


def cpu_roster(log, *, allow_legacy=False):
    rows = log.splitlines()
    current = [line for line in rows if line.startswith(b"AGENTOS LAPIC APIC=")]
    legacy = [line for line in rows if line.startswith(b"AGENTOS TASK ")]
    cpus = []
    if current:
        # Archived builds printed both an APIC readback and a boot test.
        # Check that both identify the same CPUs when reading such a log.
        for line in current:
            row = BOOT.fullmatch(line)
            if not row:
                raise ValueError("Malformed local APIC readback")
            cpu, base = (int(value, 16) for value in row.groups())
            if base & 0xc00 not in (0x800, 0xc00):
                raise ValueError("Local APIC is not enabled")
            cpus.append(("BSP" if base & 0x100 else "AP", cpu))
    if legacy:
        if not allow_legacy:
            raise ValueError("Retired LAPIC startup test appeared in an ordinary boot")
        previous = []
        for line in legacy:
            row = TASK.fullmatch(line)
            if not row:
                raise ValueError("Malformed historical CPU record")
            previous.append((row[1].decode("ascii"), int(row[2], 16)))
        if current and cpus != previous:
            raise ValueError("Historical CPU record disagrees with APIC readback")
        cpus = previous
    if not cpus or len({cpu for _, cpu in cpus}) != len(cpus) or sum(role == "BSP" for role, _ in cpus) != 1:
        raise ValueError("Missing or repeated local APIC identity")
    return cpus

if __name__ == "__main__":
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("cpus", type=int)
    args = parser.parse_args()
    roster = cpu_roster(args.log.read_bytes())
    if len(roster) != args.cpus:
        parser.exit(1, "Unexpected local APIC roster size\n")
    for _, cpu in roster:
        print(f"{cpu:016x}")
