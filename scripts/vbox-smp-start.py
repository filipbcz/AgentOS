"""Cold boots of the signed distribution. Run on the Windows VirtualBox host."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import uuid
from lapic_roster import cpu_roster
from vbox_runtime_idle import observe


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
VBOX = Path(os.environ["ProgramFiles"]) / "Oracle/VirtualBox/VBoxManage.exe"
WSL = ["wsl", "-d", "Ubuntu-24.04", "--"]
PROMPT = b"agentos> "


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, errors="replace", timeout=90)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Console:
    def __init__(self, stream, log):
        self.stream, self.log = stream, log
        self.data = bytearray()

    def until(self, token, offset=0, seconds=30):
        end = time.monotonic() + seconds
        while token not in self.data[offset:]:
            self.stream.settimeout(max(0.01, end - time.monotonic()))
            part = self.stream.recv(65536)
            if not part or time.monotonic() >= end:
                raise TimeoutError(f"Missing {token!r}")
            self.data.extend(part)
            self.log.write(part)
            self.log.flush()
            if len(self.data) > 1024 * 1024:
                raise ValueError("Unexpected volume of COM1 output")

    def send(self, line):
        offset = len(self.data)
        for i, byte in enumerate(line):
            self.stream.sendall(bytes([byte]))
            self.until(line[:i + 1], offset)
            time.sleep(0.03)
        self.stream.sendall(b"\r")
        return offset


def healthy(console, cpus, directory, vm):
    console.until(PROMPT)
    if b"[INFO] PROCESSORS ONLINE\r\n" not in console.data or b"AGENTOS SHELL READY\r\n" not in console.data:
        raise ValueError("Missing runtime CPU publication or shell")
    measurement = observe(vm, cpus, directory)
    start = time.monotonic()
    offset = console.send(b"idle")
    console.until(PROMPT, offset)
    spec = importlib.util.spec_from_file_location("session", ROOT / "scripts/verify-stage3-session.py")
    session = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(session)
    idle_seconds = time.monotonic() - start
    idle = session.verify_idle(bytes(console.data[offset:]), cpus)
    if not 4.9 <= idle_seconds <= 15 or abs(idle_seconds - idle["milliseconds"] / 1000) > 2:
        raise ValueError(f"Shell timer sleep disagrees with host time: {idle_seconds:.3f}s")
    offset = console.send(b"exit")
    console.until(b"[INFO] INTERACTIVE SHELL STOPPED\r\n", offset)
    roster = cpu_roster(bytes(console.data[:console.data.index(b"AGENTOS SHELL READY")]))
    if len(roster) != cpus:
        raise ValueError("Unexpected local APIC roster")
    spec = importlib.util.spec_from_file_location("lapic", ROOT / "scripts/verify-local-apic.py")
    lapic = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lapic)
    timer_stats = lapic.verify(bytes(console.data), [cpu for _, cpu in roster],
                               session=True, external_frames=True, runtime_timers=True)
    hardware = command(VBOX, "debugvm", vm, "info", "apic")
    (directory / "vbox-apic.txt").write_text(hardware)
    hardware_roster = re.findall(r"(?m)^  APIC ID\s+= (\d+) \(0x[0-9a-f]+\)$", hardware)
    if len(hardware_roster) != cpus or {int(cpu) for cpu in hardware_roster} != {cpu for _, cpu in roster}:
        raise ValueError("Guest APIC IDs disagree with VirtualBox")
    if any(x in console.data for x in (b"AGENTOS IDLE BEGIN", b"AGENTOS IDLE APIC=", b"SMP FAILED", b"FATAL VECTOR")):
        raise ValueError("Unexpected boot workload or guest failure")
    return {**measurement, "runtime_idle": idle, "shell_idle_host_seconds": idle_seconds, "lapic": timer_stats}


def fail_ap(console, directory, port):
    symbols = command(*WSL, "nm", "-nC", "build/kernel.elf")
    worker = int(re.search(r"(?m)^([a-f0-9]+) t main::smp::Cpu::runtimeWorker$", symbols)[1], 16)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as dbg, (directory / "debugger.log").open("xb") as transcript:
        debug = Console(dbg, transcript)
        debug.until(b"VBoxDbg> ")
        # Obtain the actual load address from this cold boot.
        console.until(b"KERNEL IMAGE BASE=", seconds=180)
        start = console.data.index(b"KERNEL IMAGE BASE=")
        console.until(b"\r\n", start)
        base = int(re.search(rb"KERNEL IMAGE BASE=([a-f0-9]{16})", console.data)[1], 16)
        site = base + worker
        pos = len(debug.data)
        dbg.sendall(f"bp {site:x}\n".encode())
        debug.until(b"VBoxDbg> ", pos)
        if not re.search(rb"Set breakpoint \d+ at 0*" + f"{site:x}".encode() + rb"\b", debug.data[pos:]):
            raise ValueError("Debugger did not confirm AP entry breakpoint")
        console.until(b"[INFO] PROCESSORS ONLINE\r\n", seconds=45)
        online = time.monotonic()
        console.until(b"SMP FAILED: runtime CPU startup timeout\r\n", seconds=8)
        elapsed = time.monotonic() - online
        # VirtualBox/NEM delivers #BP to the AP. Its saved RIP is the byte
        # following INT3. Reject an unrelated exception or a host-only pause.
        trap = f"FATAL VECTOR={3:016x} ERROR={0:016x} RIP={site + 1:016x} ".encode()
        online_at = console.data.index(b"[INFO] PROCESSORS ONLINE")
        fatal_at = console.data.find(trap, online_at)
        if (fatal_at < 0 or console.data.count(b"FATAL VECTOR=") != 1 or
                not 1.5 <= elapsed <= 8 or PROMPT in console.data or b"AGENTOS USER START" in console.data):
            raise ValueError("Missing address-matched AP failure and bounded stop before PID1")
        return {"fault": "AP runtime entry #BP", "runtime_entry": hex(site),
                "saved_rip": hex(site + 1), "online_to_failure_host_seconds": elapsed}



def run(cpus, fault, observer=None):
    vm = "AgentOS-start-" + uuid.uuid4().hex[:12]
    directory = BUILD / "runs" / vm
    directory.mkdir(parents=True)
    print(directory, flush=True)
    relative = directory.relative_to(ROOT).as_posix()
    image = BUILD / "agentos.efi"
    provenance = json.loads((BUILD / "build-provenance.json").read_text())
    link = BUILD / "debug/kernel-link.json"
    if (provenance["profile"] != "default" or digest(image) != provenance["artifacts"]["agentos.efi"] or
            digest(link) != provenance["kernel_link_sha256"] or
            digest(BUILD / "kernel.elf") != json.loads(link.read_text())["distribution_sha256"]):
        raise ValueError("Default signed build required")
    command(*WSL, "bash", "scripts/disk.sh", relative, "build/agentos.efi", "info serial")
    vdi = directory / "esp.vdi"
    registered = started = False
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(45)
        try:
            command(VBOX, "convertfromraw", directory / "esp.raw", vdi, "--format", "VDI")
            command(VBOX, "createvm", "--name", vm, "--basefolder", directory, "--ostype", "Other_64", "--register")
            registered = True
            if fault or observer is not None:
                with socket.socket() as reserve:
                    reserve.bind(("127.0.0.1", 0))
                    port = reserve.getsockname()[1]
                command(VBOX, "modifyvm", vm, "--guest-debug-provider", "native", "--guest-debug-io-provider",
                        "tcp", "--guest-debug-address", "127.0.0.1", "--guest-debug-port", str(port))
            command(VBOX, "modifyvm", vm, "--memory", "256", "--cpus", str(cpus), "--firmware", "efi64",
                    "--paravirt-provider", "minimal", "--x86-hpet", "on", "--graphicscontroller", "vmsvga",
                    "--ioapic", "on", "--nic1", "none", "--audio-enabled", "off", "--boot1", "disk",
                    "--uart1", "0x3f8", "4", "--uart-mode1", "tcpclient", f"127.0.0.1:{listener.getsockname()[1]}")
            command(VBOX, "storagectl", vm, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci")
            command(VBOX, "storageattach", vm, "--storagectl", "SATA", "--port", "0", "--device", "0",
                    "--type", "hdd", "--medium", vdi)
            for args in (["inituefivarstore"], ["enrollmssignatures"], ["changevar", "--name=db",
                         "--filename=" + str(BUILD / "db.esl")], ["enrollorclpk"], ["secureboot", "--enable"]):
                command(VBOX, "modifynvram", vm, *args)
            command(VBOX, "startvm", vm, "--type", "headless")
            started = True
            stream, _ = listener.accept()
            with stream, (directory / "com1.log").open("xb") as log:
                console = Console(stream, log)
                if observer is not None:
                    result = observer(console, directory, vm, port)
                elif fault:
                    result = fail_ap(console, directory, port)
                else:
                    console.until(b"[INFO] KERNEL ENTRY\r\n", seconds=180)
                    entry = time.monotonic()
                    console.until(PROMPT)
                    boot_seconds = time.monotonic() - entry
                    if boot_seconds >= 25:
                        raise ValueError("Regression in kernel-to-shell startup duration")
                    result = healthy(console, cpus, directory, vm)
                    result["kernel_entry_to_shell_host_seconds"] = boot_seconds
            result.update(cpus=cpus, efi_sha256=digest(image), kernel_sha256=digest(BUILD / "kernel.elf"),
                          source_commit=provenance["source_commit"], source_clean=provenance["source_clean"],
                          virtualbox=command(VBOX, "--version").strip())
            (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            print(json.dumps(result), flush=True)
        finally:
            if started:
                if not (directory / "result.json").exists():
                    try:
                        command(VBOX, "controlvm", vm, "screenshotpng", directory / "failure.png")
                    except subprocess.SubprocessError:
                        pass
                command(VBOX, "controlvm", vm, "poweroff")
            if registered:
                command(VBOX, "unregistervm", vm, "--delete")
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpus", type=int, choices=(1, 2), required=True)
    parser.add_argument("--stall-ap", action="store_true")
    args = parser.parse_args()
    if args.stall_ap and args.cpus != 2:
        parser.error("--stall-ap requires an actual second CPU")
    run(args.cpus, args.stall_ap)
