"""External supervisor exception and PID 1 frame checks on a signed VirtualBox guest."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import time


def load(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


frames = load("session-frames-evidence")
require = frames.require
ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
LOOP = bytes.fromhex("eb fe")
REGISTERS = ("rip", "rsp", "rsi", "gs_base", "cs", "rflags", "cr0", "cr3", "cr4", "efer")
FAULTS = ("breakpoint", "null", "boot-guard", "write-protect", "no-execute", "lower-guard", "upper-guard")
FATAL = re.compile(rb"FATAL VECTOR=([a-f0-9]{16}) ERROR=([a-f0-9]{16}) RIP=([a-f0-9]{16}) "
                   rb"CR2=([a-f0-9]{16})\r\nCS=([a-f0-9]{16}) RFLAGS=([a-f0-9]{16})\r\n")


def prepare(cpus):
    provenance = json.loads((BUILD / "build-provenance.json").read_text())
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip()
    require(provenance["profile"] == "default", "Expected ordinary distribution")
    config = frames.prepare(BUILD, commit, tree, provenance["artifacts"]["agentos.efi"], cpus)
    config["capture_backend"] = "virtualbox-core-v1"
    return config


class Core:
    """Physical addresses in the PT_LOAD records of a VirtualBox core."""
    def __init__(self, path):
        self.path = path
        self.segments = []
        with path.open("rb") as core:
            header = core.read(64)
            # VirtualBox 7.1.12 writes zero to EI_VERSION but sets e_version.
            require(len(header) == 64 and header[:6] == b"\x7fELF\x02\x01" and header[6] in (0, 1),
                    "Invalid little-endian ELF64 core")
            kind, machine, version = struct.unpack_from("<HHI", header, 16)
            offset = struct.unpack_from("<Q", header, 32)[0]
            size, count = struct.unpack_from("<HH", header, 54)
            file_size = path.stat().st_size
            require(kind == 4 and machine == 62 and version == 1 and size == 56 and 0 < count <= 4096 and
                    64 <= offset <= file_size - count * size, "Invalid VirtualBox core program headers")
            core.seek(offset)
            for _ in range(count):
                kind, _, start, _, physical, length, memory, _ = struct.unpack("<II6Q", core.read(size))
                if kind != 1 or length == 0:
                    continue
                require(length == memory and start <= file_size - length and physical + length < 1 << 64,
                        "Truncated physical RAM segment")
                self.segments.append((physical, physical + length, start))
        self.segments.sort()
        require(self.segments and all(left[1] <= right[0] for left, right in
                                     zip(self.segments, self.segments[1:])), "Overlapping physical RAM segments")

    def read(self, address, length):
        for start, end, offset in self.segments:
            if start <= address <= end - length:
                with self.path.open("rb") as core:
                    core.seek(offset + address - start)
                    value = core.read(length)
                require(len(value) == length, "Truncated physical memory")
                return value
        raise ValueError(f"Absent physical core range {address:#x}+{length:#x}")


def registers(text):
    rows = re.findall(r"(?m)^([a-z0-9_]+)\s*=\s*0x([0-9a-f]+)\s*$", text)
    result = {name: int(value, 16) for name, value in rows}
    require(len(rows) == len(result) and set(result) == set(REGISTERS), "Incomplete native vCPU registers")
    return result


def snapshot(config, directory, point, bsp, host_ns, boot_info=None):
    core = Core(directory / f"{point}.core")
    read = core.read
    cpu_regs = [registers((directory / f"{point}-cpu{i}.txt").read_text())
                for i in range(config["cpus"])]
    selected = cpu_regs[bsp]
    base, sites, layout, rx = (config[key] for key in ("base", "sites", "layout", "rx"))
    c = layout["Cpu"]
    pc, sp, gs = (selected[key] for key in ("rip", "rsp", "gs_base"))
    require(pc == base + sites[point], "Wrong VirtualBox session PC")
    roster = read(base + sites["roster"][0], sites["roster"][1])
    pointers = [p for p, in struct.iter_unpack("<Q", roster) if p]
    require(len(pointers) == len(set(pointers)) == config["cpus"] and gs in pointers and
            all(0 < p < config["ram"] and p % frames.PAGE == 0 for p in pointers), "Invalid live CPU roster")
    cpus = {str(p): read(p, c["size"]).hex() for p in pointers}
    allocator = frames.field(bytes.fromhex(cpus[str(gs)]), c, "shared_frames")
    shared = read(allocator, layout["SharedFrames"]["size"])
    g = frames.geometry(shared, config)
    raw = dict(pc=pc, sp=sp, gs=gs, cs=selected["cs"], flags=selected["rflags"], cr3=selected["cr3"],
               host_ns=host_ns, threads=[[i] for i in range(config["cpus"])], thread=[bsp], roster=roster.hex(),
               cpus=cpus, allocator=allocator, shared=shared.hex(),
               online=int.from_bytes(read(base + sites["count"][0], 8), "little"),
               runtime=read(base + sites["runtime"][0], 1)[0],
               rx_sha256=frames.sha(read(base + rx["va"], rx["filesz"])),
               bitmap=read(g["free"][0], g["free"][1]*8).hex(), refs=read(g["refs"][0], g["refs"][1]*2).hex(),
               regions=read(g["regions"][0], g["regions"][1]*8).hex())
    if point == "entry":
        raw["return_pc"] = int.from_bytes(read(sp, 8), "little")
        boot_info = selected["rsi"]
    controls = [dict(thread=[i], gs=r["gs_base"], rsp=r["rsp"], cs=r["cs"], cr0=r["cr0"],
                     cr3=r["cr3"], cr4=r["cr4"], efer=r["efer"]) for i, r in enumerate(cpu_regs)]
    require(0 < boot_info <= config["ram"] - layout["BootInfo"]["size"], "Invalid actual BootInfo argument")
    protection = dict(contract=frames.PROTECTION_CONTRACT, physical_mode=["elf-physical-load-segments"],
                      boot_info_address=boot_info, boot_info=read(boot_info, layout["BootInfo"]["size"]).hex(),
                      controls=controls, tss={})
    raw["protection"] = protection
    for pointer, image in cpus.items():
        tss = frames.field(bytes.fromhex(image), c, "rsp0") - 4
        require(0 < tss <= config["ram"] - 104, "Invalid actual TSS address")
        protection["tss"][pointer] = read(tss, 104).hex()
    _, protection["tables"] = frames.inspect_protection(raw, config, read)
    frames.decode(raw, config)
    return raw


class Debugger:
    def __init__(self, console, wire, cpus):
        self.console, self.wire, self.cpus = console, wire, cpus
        console.until(b"VBoxDbg> ")

    def send(self, command):
        offset = len(self.console.data)
        self.console.log.write(b"\n> " + command.encode() + b"\n")
        self.wire.sendall(command.encode() + b"\n")
        return offset

    def command(self, command, seconds=15):
        offset = self.send(command)
        self.console.until(b"VBoxDbg> ", offset, seconds)
        result = bytes(self.console.data[offset:]).decode("ascii", errors="replace")
        require(re.search(r"(?im)^(?:error:|syntax error|unknown command|.*\bVERR_\w+)", result) is None,
                f"Native debugger rejected {command}: {result[:300]}")
        return result

    def stop(self):
        offset = self.send("stop")
        events = [f"dbgf event/{i}: CPU {i} has halted!".encode() for i in range(self.cpus)]
        for event in events:
            self.console.until(event, offset, seconds=15)
        last = max(self.console.data.index(event, offset) for event in events)
        # DBGC reports a separate event and prompt for each vCPU. Its automatic
        # disassembly can fail on a CPU that has not installed paging yet.
        self.console.until(b"VBoxDbg> ", last, seconds=15)
        require(all(self.console.data.count(event, offset) == 1 for event in events),
                "Repeated native halt event")
        require(re.search(r"Changed CPU from \d+ to 0\.", self.command("cpu 0")) is not None,
                "Unable to select the VirtualBox BSP after all-stop")

    def reg(self, name):
        reply = self.command(f"r {name}")
        row = re.search(rf"(?m)^{name}=0x([a-f0-9]+)\r?$", reply)
        require(row is not None, f"No native value for {name}")
        return int(row[1], 16)

    def read(self, address, length):
        reply = self.command(f"db %{address:x} L {length:x}")
        row = re.search(rf"(?m)^%0*{address:x}: ((?:[0-9a-f]{{2}}[ -]){{{length}}})", reply)
        require(row is not None, "Missing native memory bytes")
        return bytes.fromhex(row[1].replace("-", " "))

    def replace(self, address, previous, data):
        require(len(previous) == len(data) and self.read(address, len(previous)) == previous,
                "Unexpected instruction bytes at debugger boundary")
        for offset, byte in enumerate(data):
            self.command(f"eb %{address + offset:x} {byte:x}")
        require(self.read(address, len(data)) == data, "Debugger write did not take effect")

    def boundary(self, address, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.reg("rip") == address:
                self.stop()
                require(self.reg("rip") == address, "CPU left expected host-controlled stop")
                return
            time.sleep(0.1)
        raise TimeoutError(f"Missing actual execution at boundary {address:#x}")


def capture(start, debug, vm, directory, config, point, boot_info=None):
    for i in range(config["cpus"]):
        output = start.command(start.VBOX, "debugvm", vm, "getregisters", f"--cpu={i}", *REGISTERS)
        (directory / f"{point}-cpu{i}.txt").write_text(output)
    core = (directory / f"{point}.core").as_posix()
    debug.command(f'writecore "{core}"', 60)
    raw = snapshot(config, directory, point, 0, time.monotonic_ns(), boot_info)
    frames.save(directory / f"frames-{point}.json", raw)
    return raw


def fault_spec(case, config, captured):
    base = config["base"]
    site = base + config["sites"]["entry"]
    ro = base + config["kernel_segments"][1]["va"]
    summary = captured["protection"]
    upper = next(owner["ist1"] for owner in summary["owners"] if owner["apic"] == captured["bsp"])
    lower = upper - (frames.DATA_PAGES + 1) * frames.PAGE
    addresses = {"null": 0, "boot-guard": summary["boot_stack"], "lower-guard": lower, "upper-guard": upper}
    if case == "breakpoint":
        return site, b"\xcc\x0f\x0b", None, (3, 0, site + 1, None)
    if case == "no-execute":
        return ro, b"", None, (14, 17, ro, ro)
    if case == "write-protect":
        return site, bytes.fromhex("c6 00 c3 0f 0b"), ro, (14, 3, site, ro)
    address = addresses[case]
    return site, bytes.fromhex("48 8b 00 0f 0b"), address, (14, 0, site, address)


def verify_fault(log, expected):
    require(all(token not in log for token in (b"AGENTOS USER START PID=", b"AGENTOS SHELL READY",
                                                b"AGENTOS IDT OK: BP", b"AGENTOS KERNEL STACK GUARD OK")),
            "Unexpected boot fixture or PID 1 in destructive fault trial")
    matches = FATAL.findall(log)
    require(len(matches) == 1 and log.count(b"FATAL VECTOR=") == 1, "Missing or repeated actual hardware exception")
    vector, error, rip, cr2, cs, flags = (int(value, 16) for value in matches[0])
    require((vector, error, rip) == expected[:3] and (expected[3] is None or cr2 == expected[3]) and
            cs == 8 and flags & 0x200 == 0, "Wrong actual CPU exception context")
    return dict(vector=vector, error=error, rip=rip, cr2=cr2, cs=cs, rflags=flags)


def trial(start, template, case, console, directory, vm, port):
    signed = (BUILD / "kernel.elf").read_bytes()
    rx = template["rx"]
    code = signed[rx["offset"]:rx["offset"] + rx["filesz"]]
    config = dict(template)
    with socket.create_connection(("127.0.0.1", port), timeout=15) as wire, \
            (directory / "debugger.log").open("xb") as transcript:
        debug = Debugger(start.Console(wire, transcript), wire, config["cpus"])
        console.until(b"KERNEL IMAGE BASE=", seconds=240)
        offset = console.data.index(b"KERNEL IMAGE BASE=")
        console.until(b"\r\n", offset)
        config["base"] = frames.pre_session_base(bytes(console.data))
        base, sites = config["base"], config["sites"]
        require(base is not None and sites["entry"] != sites["returned"], "Missing actual relocation")
        frames.save(directory / "frames-request.json", config)
        debug.stop()
        entry = sites["entry"]
        debug.replace(base + entry, code[entry:entry + len(LOOP)], LOOP)
        debug.command("g")
        debug.boundary(base + entry, 35)
        # Restore and hash the complete original RX segment before inspection.
        debug.replace(base + entry, LOOP, code[entry:entry + len(LOOP)])
        before = capture(start, debug, vm, directory, config, "entry")
        current = frames.decode(before, config)
        if case:
            pc, stimulus, address, expected = fault_spec(case, config, current)
            if stimulus:
                relative = pc - base
                debug.replace(pc, code[relative:relative + len(stimulus)], stimulus)
            if address is not None:
                debug.command(f"r rax = {address:x}")
                require(debug.reg("rax") == address, "Fault address register was not set")
            debug.command(f"r rip = {pc:x}")
            require(debug.reg("rip") == pc, "Fault instruction pointer was not set")
            debug.command("g")
            console.until(b"FATAL VECTOR=", seconds=10)
            console.until(b"RFLAGS=", console.data.index(b"FATAL VECTOR="))
            console.until(b"\r\n", console.data.index(b"RFLAGS="))
            return {"fault": case, "exception": verify_fault(bytes(console.data), expected)}

        # Arm return only after capturing the original signed image at entry.
        returned = sites["returned"]
        debug.replace(base + returned, code[returned:returned + len(LOOP)], LOOP)
        debug.command("g")
        console.until(b"agentos> ", seconds=45)
        offset = console.send(b"exit")
        console.until(b"AGENTOS MANAGER SESSION STOP", offset, seconds=45)
        debug.boundary(base + returned, 35)
        debug.replace(base + returned, LOOP, code[returned:returned + len(LOOP)])
        after = capture(start, debug, vm, directory, config, "returned", before["protection"]["boot_info_address"])
        debug.command("g")
        console.until(b"[INFO] INTERACTIVE SHELL STOPPED\r\n", offset, seconds=20)
        roster = frames.cpu_roster(bytes(console.data[:console.data.index(b"AGENTOS SHELL READY")]))
        apics = [apic for _, apic in roster]
        bsp = frames.session_bsp(bytes(console.data))
        hardware = start.command(start.VBOX, "debugvm", vm, "info", "apic")
        (directory / "vbox-apic.txt").write_text(hardware)
        check_apics(hardware, apics)
        proof = frames.verify_pair(config, before, after, base, apics, bsp)
        verify_session(bytes(console.data))
        return {"frames": proof}


def check_apics(text, apics):
    ids = [int(i) for i in re.findall(r"(?m)^\s*APIC ID\s+= (\d+) \(0x[0-9a-f]+\)$", text)]
    require(len(ids) == len(set(ids)) and sorted(ids) == sorted(apics), "Guest APIC IDs disagree with VirtualBox")


def verify_session(log):
    lines = (b"AGENTOS MANAGER SESSION START PID=0000000000000001\r\n",
             b"AGENTOS SHELL READY\r\n", b"agentos> exit\r\n",
             b"AGENTOS MANAGER SESSION STOP PID=0000000000000001 STATUS=0000000000000000\r\n",
             b"[INFO] INTERACTIVE SHELL STOPPED\r\n")
    require(all(log.count(line) == 1 for line in lines) and
            [log.index(line) for line in lines] == sorted(log.index(line) for line in lines) and
            not any(token in log for token in (b"FATAL VECTOR=", b"AGENTOS IDT OK: BP", b"AGENTOS KERNEL STACK GUARD OK")),
            "Missing real PID 1 lifecycle or unexpected boot probe")


def replay(template, directory, case):
    log = (directory / "com1.log").read_bytes()
    result = json.loads((directory / "result.json").read_text())
    config = dict(template, base=frames.pre_session_base(log.split(b"AGENTOS USER START PID=",1)[0]))
    require(json.loads((directory / "frames-request.json").read_text()) == config and
            (result["source_commit"], result["efi_sha256"], result["kernel_sha256"], result["cpus"]) ==
            (config["commit"], config["signed_sha256"], config["kernel_sha256"], config["cpus"]), "Wrong capture provenance")
    before = json.loads((directory / "frames-entry.json").read_text())
    require(snapshot(config, directory, "entry", 0, before["host_ns"]) == before, "Entry core disagrees with snapshot")
    if case:
        _, _, _, expected = fault_spec(case, config, frames.decode(before, config))
        require(result["fault"] == case and result["exception"] == verify_fault(log, expected), "Wrong fault result")
    else:
        after = json.loads((directory / "frames-returned.json").read_text())
        require(snapshot(config, directory, "returned", 0, after["host_ns"], before["protection"]["boot_info_address"]) == after,
                "Return core disagrees with snapshot")
        verify_session(log)
        apics = [apic for _, apic in frames.cpu_roster(log[:log.index(b"AGENTOS SHELL READY")])]
        check_apics((directory / "vbox-apic.txt").read_text(), apics)
        require(result["frames"] == frames.verify_pair(config, before, after, config["base"], apics, frames.session_bsp(log)),
                "Wrong full allocator result")
    return result


def host_config(start, cpus):
    return json.loads(start.command(*start.WSL, "python3", "scripts/vbox-kernel-check.py", "--prepare",
                                    "--cpus", str(cpus)))


def run_case(start, config, case):
    def observe(console, directory, vm, port):
        return trial(start, config, case, console, directory, vm, port)
    return start.run(config["cpus"], False, observer=observe)


def verify_suite(start, entries):
    expected = {(cpus, case) for cpus in (1, 2) for case in (None, *FAULTS)}
    require(len(entries) == len(expected) and {(item["cpus"], item["fault"]) for item in entries} == expected and
            len({item["run"] for item in entries}) == len(expected), "Incomplete or repeated VirtualBox kernel profiles")
    configs = {cpus: host_config(start, cpus) for cpus in (1, 2)}
    for item in entries:
        require(re.fullmatch(r"AgentOS-start-[0-9a-f]{12}", item["run"]) is not None, "Invalid VM receipt location")
        directory = BUILD / "runs" / item["run"]
        replay(configs[item["cpus"]], directory, item["fault"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cpus", type=int, choices=(1, 2))
    mode.add_argument("--suite", action="store_true")
    mode.add_argument("--verify-suite", type=Path)
    parser.add_argument("--fault", choices=FAULTS)
    parser.add_argument("--prepare", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if not args.cpus and (args.fault or args.prepare or args.replay):
        parser.error("--fault, --prepare and --replay require --cpus")
    if args.prepare:
        print(json.dumps(prepare(args.cpus)))
        return
    start = load("vbox-smp-start")
    if args.verify_suite:
        verify_suite(start, json.loads(args.verify_suite.read_text()))
        print("Verified all 16 VirtualBox kernel profiles", flush=True)
        return
    if args.suite:
        manifest = BUILD / "runs" / "vbox-kernel-acceptance.json"
        manifest.unlink(missing_ok=True)
        entries = []
        errors = []
        for cpus in (2, 1):
            config = host_config(start, cpus)
            for case in (None, *FAULTS):
                print(f"Running {cpus} vCPU: {case or 'PID 1 allocator'}", flush=True)
                try:
                    run = run_case(start, config, case)
                    replay(config, run, case)
                    entries.append(dict(cpus=cpus, fault=case, run=run.name))
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    message = f"{cpus} vCPU {case or 'allocator'}: {error}"
                    print(message, flush=True)
                    errors.append(message)
        require(not errors, f"Accepted {len(entries)}/16 profiles: {'; '.join(errors)}")
        verify_suite(start, entries)
        frames.save(manifest, entries)
        print(f"Verified all 16 VirtualBox kernel profiles: {manifest}", flush=True)
        return
    config = host_config(start, args.cpus)
    if args.replay is not None:
        print(json.dumps(replay(config, args.replay, args.fault)))
        return
    run_case(start, config, args.fault)


if __name__ == "__main__":
    main()
