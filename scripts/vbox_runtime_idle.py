"""Observe a running VirtualBox guest for 30 seconds from the Windows host."""
import argparse
import csv
import os
from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET


def statistics(vm):
    vbox = Path(os.environ["ProgramFiles"]) / "Oracle/VirtualBox/VBoxManage.exe"
    return subprocess.check_output([vbox, "debugvm", vm, "statistics", "--pattern=/TM/CPU*"],
                                   text=True, timeout=10)


def idle_counters(snapshot, cpus):
    fields = {"cNsExecuting", "cNsHalted", "cNsTotal", "cPeriodsHalted"}
    rows = {}
    for node in ET.fromstring(snapshot):
        match = re.fullmatch(r"/TM/CPU/(\d+)/(\w+)", node.get("name", ""))
        if match and match[2] in fields:
            row = rows.setdefault(int(match[1]), {})
            if match[2] in row:
                raise ValueError("Repeated VirtualBox idle statistic")
            row[match[2]] = int(node.attrib["val"])
    if set(rows) != set(range(cpus)) or any(set(row) != fields for row in rows.values()):
        raise ValueError("Incomplete VirtualBox runtime CPU statistics")
    return rows


SECONDS_MIN = 30
SECONDS_MAX = 40
TOLERANCE = 5
NANOSECONDS = 10**9
CSV_FIELDS = ["VBoxCPU", "HostSeconds", "HostMinSeconds", "HostMaxSeconds",
              "TotalNs", "HaltedNs", "ExecutingNs", "HaltPeriods"]


def measure_window(initial, final, host_min, host_max):
    if not SECONDS_MIN <= host_min <= host_max <= SECONDS_MAX:
        raise ValueError(f"Unqualified host clock interval: [{host_min:.6f}, {host_max:.6f}] s")
    deltas = {}
    for cpu, row in final.items():
        delta = {key: value - initial[cpu][key] for key, value in row.items()}
        duration = delta["cNsTotal"] / NANOSECONDS
        if not (SECONDS_MIN <= duration <= SECONDS_MAX and
                max(abs(duration - host_min), abs(duration - host_max)) <= TOLERANCE and
                0 < delta["cNsHalted"] <= delta["cNsTotal"] and
                0 <= delta["cNsExecuting"] < delta["cNsTotal"] and delta["cPeriodsHalted"] >= 0):
            raise ValueError(f"Invalid runtime idle interval on CPU {cpu}; "
                             f"host [{host_min:.6f}, {host_max:.6f}] s: {delta}")
        deltas[cpu] = delta
    return deltas


def csv_rows(counters, host_min, host_max):
    for cpu, delta in sorted(counters.items()):
        yield [cpu, (host_min + host_max) / 2, float(host_min), float(host_max), delta["cNsTotal"],
               delta["cNsHalted"], delta["cNsExecuting"], delta["cPeriodsHalted"]]


def observe(vm, cpus, directory):
    candidates = []
    limit = time.monotonic() + 90
    while time.monotonic() < limit:
        begin = time.monotonic()
        xml = statistics(vm)
        end = time.monotonic()
        counters = idle_counters(xml, cpus)
        # Each read occurred at an unknown instant during the CLI call.
        # Only accept a pair whose entire possible interval passes the checks.
        candidates = [item for item in candidates if end - item[0] <= SECONDS_MAX]
        for start, finish, initial_xml, initial in candidates:
            host_min, host_max = begin - finish, end - start
            if (host_min < SECONDS_MIN or any(counters[cpu]["cNsTotal"] - row["cNsTotal"]
                                              < SECONDS_MIN*NANOSECONDS for cpu,row in initial.items())):
                continue
            (directory / "idle-before.txt").write_text(initial_xml)
            (directory / "idle-after.txt").write_text(xml)
            deltas = measure_window(initial, counters, host_min, host_max)
            with (directory / "idle.csv").open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(CSV_FIELDS)
                writer.writerows(csv_rows(deltas, host_min, host_max))
            return {"quiet_host_seconds": (host_min + host_max) / 2, "vbox_cpu_deltas": deltas}
        if not candidates or begin - candidates[-1][0] >= 5:
            candidates.append((begin, end, xml, counters))
        time.sleep(2)
    raise ValueError("No complete 30â€“40 second clock window for all vCPUs within the 90-second capture")


def replay(directory, cpus):
    initial = idle_counters((directory / "idle-before.txt").read_text(), cpus)
    final = idle_counters((directory / "idle-after.txt").read_text(), cpus)
    with (directory / "idle.csv").open(newline="") as stream:
        header, *rows = csv.reader(stream)
    if header != CSV_FIELDS or len(rows) != cpus or any(len(row) != len(header) for row in rows):
        raise ValueError("Incomplete host idle CSV")
    host_min, host_max = map(float, rows[0][2:4])
    deltas = measure_window(initial, final, host_min, host_max)
    if rows != [[str(value) for value in row] for row in csv_rows(deltas, host_min, host_max)]:
        raise ValueError("Idle CSV disagrees with raw VirtualBox statistics")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", required=True)
    parser.add_argument("--cpus", required=True, type=int)
    parser.add_argument("--directory", required=True, type=Path)
    args = parser.parse_args()
    observe(args.vm, args.cpus, args.directory)
