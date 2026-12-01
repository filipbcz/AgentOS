"""Supplementary *real guest boot* in QEMU TCG with UEFI Secure Boot.

This is NOT the mandatory VirtualBox 7.1.12 acceptance. It boots the same
signed EFI on an independent emulator, checks process, IPC and PID1 evidence
on real COM1. --session additionally drives the emulated 16550 UART and PS/2
keyboard, verifies actual GOP glyphs, START/STOP/RESTART, runtime idle timer
counts and clean manager shutdown. It does not claim VirtualBox acceptance.
Every failure is recorded, never converted into a success by a timeout.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import socket
import time
import threading


# Loading sibling evidence modules must not leave untracked bytecode in the
# source checkout; a later VirtualBox acceptance requires a clean tree.
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


evidence = load("qemu_build_evidence", "verify-vm-evidence.py")
processes = load("qemu_process_evidence", "verify-processes.py")
supervisor = load("qemu_supervisor_evidence", "verify-supervisor.py")
orphans = load("qemu_orphan_evidence", "verify-orphans.py")
cow = load("qemu_cow_evidence", "verify-cow.py")
demand = load("qemu_demand_evidence", "verify-demand-paging.py")
migration = load("qemu_migration_evidence", "verify-migration.py")
service_manager = load("qemu_service_manager_evidence", "verify-service-manager.py")
boot_log = load("qemu_boot_log_evidence", "verify-boot-log.py")
physical_oom = load("physical_oom_evidence", "physical_oom_evidence.py")
session = load("qemu_stage3_session", "verify-stage3-session.py")
console = load("qemu_console_image", "verify-console-image.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cpu_profile=parser.add_mutually_exclusive_group(required=True)
    cpu_profile.add_argument("--cpus", type=int, choices=(1, 2))
    cpu_profile.add_argument("--basic-smp-cpus", type=int, choices=(4, 8),
                             help="Explicit ordinary signed SMP session, not the staged 1/2 CPU gate")
    parser.add_argument("--memory-mib", type=int, choices=(256, 512), default=256)
    parser.add_argument("--no-hpet", action="store_true", help="Disable HPET in actual QEMU hardware")
    parser.add_argument("--accel", choices=("tcg","kvm"), default="tcg",
                        help="Use real KVM for matching control runs; ordinary regression defaults to TCG")
    parser.add_argument("--x2apic",action="store_true",help="Require active low-ID x2APIC on two KVM CPUs")
    parser.add_argument("--session", action="store_true",
                        help="Drive UART/PS2 editing, service control, runtime idle and shutdown")
    parser.add_argument("--runtime-process-regression", action="store_true",
                        help="Separate foreground ELF/fault regression through the ordinary shell")
    parser.add_argument("--supervisor-image", choices=("control","test"),
                        help="Host-only paired signed image regression")
    parser.add_argument("--managed-test",choices=("control","test"),
                        help="Separate signed managed pipe service session (ordinary control or managed test)")
    parser.add_argument("--guest-oom",action="store_true",help="Explicit bounded 256 MiB HPET TCG signed pair only")
    parser.add_argument("--smp-soak",action="store_true",help="Explicit separate signed 60-second runtime test, only with --basic-smp-cpus")
    parser.add_argument("--session-frames",action="store_true",help="Read-only external allocator proof at real PID1 session boundaries")
    parser.add_argument("--observe-kvm-idle",action="store_true",help="Qualify unprivileged KVM runtime idle observation on the matched direct control")
    parser.add_argument("--timeout", type=int, default=720)
    parser.add_argument("--ovmf-code", type=Path, required=True)
    parser.add_argument("--ovmf-vars", type=Path, required=True)
    args = parser.parse_args()
    args.basic_smp=args.basic_smp_cpus is not None
    if args.basic_smp:
        args.cpus=args.basic_smp_cpus
    if args.runtime_process_regression and not args.session:
        parser.error("--runtime-process-regression requires --session")
    if args.supervisor_image and not args.runtime_process_regression:
        parser.error("--supervisor-image requires --session --runtime-process-regression")
    try:
        return boot(args)
    except Exception as error:
        print(f"QEMU Secure Boot smoke test failed: {error}", file=sys.stderr)
        return 1


def snapshot(monitor, dest):
    # Capture the guest's real GOP screen, even if UEFI refuses the EFI.
    # A screenshot is evidence, not proof of successful boot on its own.
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect(str(monitor))
            client.recv(4096)
            client.sendall(f"screendump {dest}\n".encode("ascii"))
            client.recv(4096)
        return dest.exists() and dest.stat().st_size > 64
    except (OSError, UnicodeError):
        return False


def connect_uart(path, process):
    """Attach to a real emulated 16550 COM1, not a fabricated transcript."""
    until = time.monotonic() + 20
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError("QEMU quit before its COM1 UART socket was ready")
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.connect(str(path))
        except OSError:
            client.close()
            time.sleep(0.05)
            continue
        client.settimeout(0.2)
        return client
    raise TimeoutError("QEMU 16550 UART was not ready for a real COM1 session")


class UartCapture:
    """Continuously drain a real 16550 guest COM1 UART while the CPU runs.

    Reading only every 250ms lost actual kernel output and could stall QEMU's
    socket back-end. A dedicated reader makes the capture backpressure-free.
    Writes go directly to an unbuffered file consumed by strict verifiers;
    no expected transcript bytes are ever synthesized.
    """
    def __init__(self, link, destination):
        self.link = link
        self.destination = destination
        self.stop = threading.Event()
        self.error = None
        self.worker = threading.Thread(target=self._read, daemon=True)
        self.worker.start()

    def _read(self):
        try:
            with self.destination.open("wb", buffering=0) as log:
                while not self.stop.is_set():
                    try:
                        packet = self.link.recv(65536)
                    except socket.timeout:
                        continue
                    if not packet:
                        raise RuntimeError("Emulated UART disconnected before session complete")
                    log.write(packet)
        except (OSError, RuntimeError) as error:
            if not self.stop.is_set():
                self.error = error

    def send(self, command):
        if self.error is not None:
            raise RuntimeError(f"UART reader stopped: {self.error}")
        # A paced, real UART stream exercises the canonical input path and
        # cannot overflow the emulated 16550 before its IRQ drains the FIFO.
        with self.destination.with_name("com1-input.bin").open("ab", buffering=0) as sent:
            for byte in command:
                packet = bytes([byte])
                self.link.sendall(packet)
                sent.write(packet)
                time.sleep(0.002)

    def close(self):
        self.stop.set()
        try:
            self.link.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.worker.join(timeout=3)
        self.link.close()
        if self.worker.is_alive():
            raise RuntimeError("UART capture thread did not stop")


class Qmp:
    """Small QMP client; input is delivered to QEMU's emulated keyboard."""
    def __init__(self, path):
        self.link = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.link.settimeout(5)
        self.link.connect(str(path))
        self.file = self.link.makefile("rwb", buffering=0)
        self.sequence = 0
        greeting = self._receive()
        if "QMP" not in greeting:
            raise RuntimeError("QEMU did not send its QMP greeting")
        self.execute("qmp_capabilities")

    def _receive(self):
        line = self.file.readline(1024 * 1024)
        if not line or not line.endswith(b"\n"):
            raise RuntimeError("Truncated or disconnected QMP response")
        return json.loads(line)

    def execute(self, name, arguments=None):
        self.sequence += 1
        command = {"execute": name, "id": self.sequence}
        if arguments is not None:
            command["arguments"] = arguments
        self.file.write(json.dumps(command).encode("ascii") + b"\r\n")
        until = time.monotonic() + 10
        while time.monotonic() < until:
            response = self._receive()
            if "event" in response:
                continue
            if response.get("id") != self.sequence:
                raise RuntimeError("QMP reply ID does not match the request")
            if "error" in response:
                raise RuntimeError(f"QMP {name}: {response['error']}")
            if "return" not in response:
                raise RuntimeError(f"Invalid QMP {name} response")
            return response["return"]
        raise TimeoutError(f"QMP {name} did not complete")

    def screenshot(self, path):
        path.unlink(missing_ok=True)
        self.execute("screendump", {"filename": str(path)})
        if not path.is_file():
            raise RuntimeError("QEMU did not capture its actual guest framebuffer")

    def keyboard(self, command):
        # QMP send-key accepts QKeyCode, including explicit Backspace/Return.
        # https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#command-send-key
        special = {" ": "spc", "-": "minus", "\b": "backspace", "\r": "ret"}
        for char in command + "\r":
            if char not in special and not re.fullmatch("[a-z0-9]", char):
                raise ValueError(f"Unsupported acceptance keyboard character: {char!r}")
            self.execute("send-key", {"keys": [{"type": "qcode", "data": special.get(char, char)}],
                                      "hold-time": 20})
            time.sleep(0.06)

    def close(self):
        self.file.close()
        self.link.close()


def wait_session(process, capture, serial, predicate, description, seconds=30):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if capture.error is not None:
            raise RuntimeError(f"UART capture stopped: {capture.error}")
        content = serial.read_bytes()
        if re.search(rb"SMP FAILED|FATAL VECTOR|SHELL FAILED", content):
            raise RuntimeError("Guest failed during the interactive session")
        if predicate(content):
            return content
        if process.poll() is not None:
            raise RuntimeError("QEMU exited during the interactive session")
        time.sleep(0.025)
    raise TimeoutError(f"Interactive guest did not complete {description}")


def wait_shell_screen(process,capture,serial,qmp,path,seconds=15):
    """COM1 and the GOP renderer are independent sinks of one live session.
    Wait for the complete existing screen contract, not a fixed delay or
    a serial-only substitute. No guest input until it is really visible.
    """
    until=time.monotonic()+seconds
    error="No screenshot captured"
    while time.monotonic()<until:
        if process.poll() is not None or (capture is not None and capture.error is not None):
            raise RuntimeError("QEMU/UART failed before live GOP prompt")
        if re.search(rb"SMP FAILED|FATAL VECTOR|SHELL FAILED|AGENTOS KERNEL PANIC",serial.read_bytes()):
            raise RuntimeError("Guest failed before live GOP prompt")
        qmp.screenshot(path)
        try:
            return console.verify(path,aLevel="info",aOutput="both")
        except console.VerificationError as failure:
            error=str(failure)
        time.sleep(0.1)
    raise TimeoutError(f"Guest GOP prompt not ready: {error}")


def drive_managed_test(process,capture,serial,variant):
    managed=load("managed_test_evidence","verify-managed-test.py")
    def exchange(command,replies):
        offset=serial.stat().st_size
        print(f"QEMU managed {variant}: {command!r}",flush=True)
        capture.send(command)
        observed=wait_session(process,capture,serial,
            lambda data:any(data[offset:].startswith(command+b"\n"+reply) for reply in replies),
            "managed service command "+command.decode("ascii").strip())
        return next(reply for reply in replies if observed[offset:].startswith(command+b"\n"+reply))
    if variant=="control":
        for command,reply in managed.absent_steps():
            exchange(command,(reply,))
        return
    def activate(action,initial):
        exchange(b"service status test\r",(initial,))
        offset=serial.stat().st_size
        exchange(("service "+action+" test\r").encode("ascii"),(managed.starting(),))
        return offset

    def natural(offset):
        wait_session(process,capture,serial,
            lambda data:managed.adoption_finished(data[offset:]),
            "actual managed native clients, physical pressure recovery, PID1 adoption collections and service exit",225)
        for _ in range(managed.MAX_STATUS_QUERIES):
            reply=exchange(b"service status test\r",(managed.RUNNING,managed.COMPLETE))
            if reply==managed.COMPLETE:
                return
        raise TimeoutError("Manager did not collect the managed service scope")

    for action,initial in (("start",managed.STOPPED),("restart",managed.COMPLETE)):
        natural(activate(action,initial))
    for action,initial in (("stop",managed.COMPLETE),("restart",managed.STOPPED_KILLED)):
        offset=activate("start",initial)
        observed=wait_session(process,capture,serial,
            lambda data:managed.SCOPE_LIVE.search(data[offset:]),
            "actual live bounded fork/wait scope",10)
        live=managed.SCOPE_LIVE.search(observed[offset:])
        service=int(live[1],16)
        exchange(b"service status test\r",(managed.RUNNING,))
        cancel_offset=serial.stat().st_size
        command=("service "+action+" test\r").encode()
        print(f"QEMU managed active {action}: PID={service}",flush=True)
        capture.send(command)
        def cancelled(data):
            try:
                managed.cancellation_reply(data[cancel_offset:],service,action)
                return True
            except managed.VerificationError:
                return False
        wait_session(process,capture,serial,cancelled,"actual active "+action+" and manager result",30)
        if action=="restart":
            natural(cancel_offset)


def run_session(process, capture, qmp, destination, runtime_process_regression=False,
                supervisor_image=None, guest_oom=False, smp_soak=False, managed_test=None, *, external_frames=False,
                idle_window=None,kvm_idle=None):
    serial = destination / "com1.log"
    children = list(session.SHELL_START.finditer(serial.read_bytes()))
    if len(children) != 1:
        raise RuntimeError("Cannot identify the real managed shell")
    shell = int(children[0][1], 16)
    if smp_soak:
        offset=serial.stat().st_size
        print("QEMU separate sustained SMP: run /smp-soak",flush=True)
        capture.send(session.SMP_SOAK_INPUT)
        if idle_window is None:
            raise RuntimeError("Missing separate passive idle observer")
        # No QMP commands, GDB stops or guest input between these two
        # actual received native records. The original soak timeout
        # starts only after the independent quiet phase.
        for kind,key in (("IDLE-BEGIN","begin_ns"),("IDLE-END","end_ns")):
            pattern=re.compile(rb"(?m)^AGENTOS TEST SMP SOAK "+kind.encode()+
                               rb" PID=[0-9a-f]{16} MS=[0-9a-f]{16} DEADLINE=[0-9a-f]{16}\r\n")
            observed=wait_session(process,capture,serial,lambda data:pattern.search(data[offset:]),
                                  "native passive idle "+kind,45)
            idle_window[key]=time.monotonic_ns()
            match=pattern.search(observed[offset:])
            idle_window[key+"_record"]=match[0].hex()
            idle_window[key+"_offset"]=offset+match.start()
            (destination/"idle-window.json").write_text(json.dumps(idle_window,sort_keys=True,indent=2)+"\n")
        reply=re.compile(rb"exit status ([0-9]+)\r\nagentos> ")
        wait_session(process,capture,serial,lambda data:reply.search(data[offset:]),
                     "bounded sustained SMP workload",150)
        status=reply.search(serial.read_bytes()[offset:])
        if status is None or status[1]!=b"0":
            raise RuntimeError("SMP soak runner did not exit normally")
        idle_window["post_ns"]=time.monotonic_ns()
        (destination/"idle-window.json").write_text(json.dumps(idle_window,sort_keys=True,indent=2)+"\n")
    if runtime_process_regression:
        for command, status in session.RUNTIME_PROGRAMS:
            offset = serial.stat().st_size
            print(f"QEMU separate runtime process regression: {command!r}", flush=True)
            capture.send((command+"\r").encode("ascii"))
            reply = (f"exit status {status}\r\nagentos> ".encode("ascii")
                     if supervisor_image=="test" else session.SUPERVISOR_MISSING)
            wait_session(process, capture, serial,
                         lambda data: reply in data[offset:], command, 30)
    if supervisor_image is not None:
        for command,request in ((session.MIGRATION_COMMAND,session.MIGRATION_INPUT),
                                (session.SUPERVISOR_COMMAND,session.SUPERVISOR_INPUT),
                                (session.PIPE_COMMAND,session.PIPE_INPUT),
                                *((command,(command+"\r").encode("ascii"))
                                  for command in session.MEMORY_COMMANDS),
                                (session.IPC_COMMAND,session.IPC_INPUT),
                                (session.FAULT_COMMAND,session.FAULT_INPUT)):
            offset = serial.stat().st_size
            print(f"QEMU {supervisor_image} signed image: {command!r}", flush=True)
            capture.send(request)
            reply = (session.SUPERVISOR_MISSING if supervisor_image=="control"
                     else b"exit status 0\r\nagentos> ")
            wait_session(process, capture, serial,
                         lambda data: reply in data[offset:], command, 30)
        if guest_oom:
            offset=serial.stat().st_size
            capture.send(session.OOM_INPUT)
            reply=(session.SUPERVISOR_MISSING if supervisor_image=="control"
                   else b"exit status 0\r\nagentos> ")
            wait_session(process,capture,serial,lambda data: reply in data[offset:],session.OOM_COMMAND,30)
    if supervisor_image is not None or smp_soak:
        variant="test" if smp_soak else supervisor_image
        offset=serial.stat().st_size
        print(f"QEMU {variant} signed image: {session.ADOPTION_COMMAND!r}",flush=True)
        capture.send(session.ADOPTION_INPUT)
        if variant=="test":
            for step,status in ((1,57),(2,58),(3,59)):
                wait=re.compile(rb"AGENTOS ADOPTION TEST WAIT STEP="+f"{step:016x}".encode()+
                                rb" PID=([0-9a-f]{16})\r\n")
                def collected(data):
                    view=data[offset:]
                    match=wait.search(view)
                    if not match:
                        return False
                    record=(b"AGENTOS MANAGER REAP ROOT=0000000000000001 PID="+match[1]+
                            b" STATUS="+f"{status:016x}".encode()+b"\r\n")
                    return record in view
                wait_session(process,capture,serial,collected,f"actual PID1 collection at adoption gate {step}",30)
                capture.send(session.ADOPTION_BYTES[2*(step-1):2*step])
            cpu_count=len(re.findall(rb"(?m)^AGENTOS TASK (?:BSP|AP) APIC=[0-9a-f]{16} TIMER-WAKES=0000000000000003\r?$",serial.read_bytes()))
            if cpu_count>1:
                def coverage_collected(data):
                    view=data[offset:]
                    begin=re.search(rb"AGENTOS ADOPTION TEST COVER_BEGIN STEP=([0-9a-f]{16}) PID=([0-9a-f]{16})\r\n",view)
                    if not begin or int(begin[1],16)!=cpu_count+2:
                        return False
                    if b"AGENTOS ADOPTION TEST WAIT STEP=0000000000000004 PID="+begin[2]+b"\r\n" not in view:
                        return False
                    children=re.findall(rb"AGENTOS ADOPTION TEST SNAP ROLE=([0-9a-f]{16}) STEP=0000000000000000 PID=([0-9a-f]{16}) PARENT="+begin[2]+rb" ",view)
                    if sorted(int(role,16) for role,_ in children)!=list(range(5,5+cpu_count+2)) or len({pid for _,pid in children})!=cpu_count+2:
                        return False
                    return all(b"AGENTOS MANAGER REAP ROOT=0000000000000001 PID="+pid+
                               b" STATUS="+f"{60+int(role,16)-5:016x}".encode()+b"\r\n" in view for role,pid in children)
                wait_session(process,capture,serial,coverage_collected,"actual PID1 SMP adoption collections",45)
                capture.send(b"D\r")
        reply=(session.SUPERVISOR_MISSING if variant=="control"
               else b"exit status 0\r\nagentos> ")
        wait_session(process,capture,serial,lambda data: reply in data[offset:],
                     session.ADOPTION_COMMAND,30)
    cli=session.current_service_cli(supervisor_image)
    if managed_test is not None:
        drive_managed_test(process,capture,serial,managed_test)
        cli=session.managed_cli(managed_test)
    for step in session.steps(shell, True, aServiceCli=cli,aSystemIdentity=True):
        if step["screenshot"]:
            qmp.screenshot(destination / "keyboard-before.ppm")
        offset = serial.stat().st_size
        if kvm_idle is not None and step["command"]=="idle":
            kvm_idle.snapshot("native_idle_before")
        print(f"QEMU session: {step['transport']} {step['command']!r}", flush=True)
        if step["transport"] == "keyboard":
            qmp.keyboard(step["command"])
        else:
            capture.send((step["command"] + "\r").encode("ascii"))
        pattern = re.compile(step["pattern"].encode("ascii"))
        wait_session(process, capture, serial,
                     lambda data: pattern.search(session.without_kernel_events(data[offset:])),
                     step["command"], 45 if step["command"] == "idle" else 30)
        if kvm_idle is not None and step["command"]=="idle":
            observed=serial.read_bytes()[offset:]
            kvm_idle.record["native_idle_record"]=dict(offset=offset,length=len(observed),sha256=hashlib.sha256(observed).hexdigest())
            kvm_idle.snapshot("native_idle_after")
        if step["wait_exits"]:
            wait_session(process, capture, serial,
                         lambda data: len(list(session.EXIT.finditer(data[offset:]))) >= step["wait_exits"],
                         "autonomous bounded service restart")
        if step["screenshot"]:
            qmp.screenshot(destination / "keyboard-after.ppm")
            console.verify(destination / "keyboard-after.ppm", destination / "keyboard-before.ppm",
                           "ps2-ok", "info", "both")
    stop=session.SESSION_STOP_EXTERNAL if external_frames else session.SESSION_STOP
    wait_session(process, capture, serial, lambda data: stop.search(data),
                 "orderly manager shutdown")
    # BOOT.LOG is enabled for QEMU. Wait for the final real write rather than
    # closing the UART immediately after the preceding native stop record.
    wait_session(process, capture, serial, lambda data: data.endswith(b"[INFO] INTERACTIVE SHELL STOPPED\r\n"),
                 "final structured completion log")


def boot(args):
    basic_smp=getattr(args,"basic_smp",False)
    smp_soak=getattr(args,"smp_soak",False)
    qualify_kvm_idle=getattr(args,"observe_kvm_idle",False)
    if qualify_kvm_idle and (args.accel!="kvm" or not args.no_hpet or not args.session or basic_smp or smp_soak or
                             getattr(args,"x2apic",False) or getattr(args,"supervisor_image",None) is not None or
                             getattr(args,"runtime_process_regression",False) or getattr(args,"managed_test",None) is not None):
        raise ValueError("KVM idle qualification needs the existing ordinary direct no-HPET signed control")
    # Every real interactive session must now have independent allocator proof.
    # Retain the old option for the existing invocation scripts.
    if getattr(args,"session_frames",False) and not args.session:
        raise ValueError("External frame proof requires an interactive session")
    observe_frames=args.session
    extended=getattr(args,"x2apic",False)
    managed_test=getattr(args,"managed_test",None)
    if managed_test not in (None,"control","test"):
        raise ValueError("Invalid managed test variant")
    if managed_test is not None and (
            args.cpus not in (1,2) or not args.session or args.memory_mib!=256 or
            args.no_hpet or args.accel!="tcg" or extended or basic_smp or smp_soak or
            getattr(args,"supervisor_image",None) is not None or
            getattr(args,"runtime_process_regression",False) or getattr(args,"guest_oom",False)):
        raise ValueError("Managed test requires its separate 1/2 CPU HPET TCG signed session")
    if extended and (args.accel!="kvm" or args.cpus!=2 or not args.session or args.no_hpet or
                     basic_smp or getattr(args,"supervisor_image",None) is not None):
        raise ValueError("x2APIC proof requires the ordinary two-CPU KVM HPET session")
    if smp_soak and not basic_smp:
        raise ValueError("SMP soak requires the explicit 4/8 CPU session profile")
    if basic_smp:
        if (args.cpus not in (4,8) or not args.session or args.memory_mib!=256 or args.no_hpet or
            args.accel!="tcg" or getattr(args,"runtime_process_regression",False) or
            getattr(args,"supervisor_image",None) is not None or getattr(args,"guest_oom",False)):
            raise ValueError("Basic SMP requires an ordinary 4/8 CPU, 256 MiB HPET TCG session; no staged workload")
        basic=load("basic_smp_evidence","verify-basic-smp.py")
        basic_archive=basic.load("verify-supervisor-image.py").CURRENT_ARCHIVE
    elif args.cpus not in (1,2):
        raise ValueError("The existing smoke contract requires 1/2 CPUs")
    root = ROOT
    commit = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"],
                                     cwd=root, text=True).strip()
    image = evidence.verify_build(root, commit)
    if (image.get("boot_process_contract")!="pid1-direct-v3" or
            image.get("session_frame_contract")!="external-session-frames-v1" or
            image.get("boot_stress_contract")!="external-runtime-stress-v1"):
        raise RuntimeError("Missing direct PID1/external frame build contract")
    image_path = "build/agentos.efi"
    image_sha = image["artifacts"]["agentos.efi"]
    supervisor_image = getattr(args, "supervisor_image", None)
    guest_oom=getattr(args,"guest_oom",False)
    oom_layout=None
    managed_oom_layout=None
    if guest_oom and (supervisor_image not in ("control","test") or args.memory_mib!=256 or args.no_hpet or args.accel!="tcg"):
        raise ValueError("Guest OOM requires the explicit 256 MiB HPET TCG signed pair")
    if supervisor_image is not None:
        if not args.session or not getattr(args, "runtime_process_regression", False):
            raise ValueError("Supervisor pair requires the full foreground and shell regressions")
        paired = load("supervisor_image_evidence", "verify-supervisor-image.py")
        identity = paired.verify_identity(root,contract=paired.CURRENT_ARCHIVE)
        if guest_oom:
            oom_layout=identity["oom_layout"]
        if supervisor_image=="test":
            image_path = "build/supervisor-staging/test.efi"
            image_sha = identity["test"]["signed_sha256"]
    if managed_test is not None:
        paired=load("managed_test_image_evidence","verify-supervisor-image.py")
        managed_identity=paired.verify_identity(root,contract=paired.CURRENT_ARCHIVE,include_managed_test=True)
        if managed_identity["source_commit"]!=commit or managed_identity["control"]["signed_sha256"]!=image_sha:
            raise RuntimeError("Managed test identity is not bound to the actual ordinary build")
        if managed_test=="test":
            managed_oom_layout=managed_identity["oom_layout"]
            image_path="build/supervisor-staging/managed-test.efi"
            image_sha=managed_identity["managed_test"]["signed_sha256"]
    if smp_soak:
        soak_image=load("smp_soak_image","smp-soak-image.py")
        image_path="build/smp-soak-staging/test.efi"
        identity=soak_image.verify_image(root,root/image_path,commit,contract=soak_image.images.CURRENT_ARCHIVE,adoption=True,passive_idle=True,timed_wake=True)
        image_sha=identity["signed_sha256"]
    profile = f"qemu-cpu{args.cpus}"
    if args.memory_mib != 256:
        profile += f"-ram{args.memory_mib}"
    if args.no_hpet:
        profile += "-no-hpet"
    if args.accel != "tcg":
        profile += "-"+args.accel
    if extended:
        profile += "-x2apic"
    if args.session:
        profile += "-session"
    if supervisor_image is not None:
        profile += "-sv-"+supervisor_image
    elif getattr(args, "runtime_process_regression", False):
        profile += "-runtime-process-regression"
    if managed_test is not None:
        profile += "-managed-"+managed_test
    if extended:
        # Keep AF_UNIX paths within sockaddr_un.sun_path on CI. This profile
        # has a fixed ordinary 2-CPU KVM configuration, with optional
        # foreground process regression, and needs no repeated suffixes.
        profile = "qemu-cpu2-x2apic" + ("-fg" if getattr(args,"runtime_process_regression",False) else "")
    if basic_smp:
        profile += "-basic-smp"
    if smp_soak:
        profile += "-soak"
    destination = root / "build/check" / profile
    destination.mkdir(parents=True, exist_ok=True)
    for name in ("smoke.json", "failure.json"):
        (destination/name).unlink(missing_ok=True)
    oom_proof = physical_oom.run(root, destination, commit)
    if basic_smp:
        for name in ("smoke.json","failure.json","basic-smp.json","qmp-basic-smp.json"):
            (destination/name).unlink(missing_ok=True)
        host=basic.host_capacity()
        (destination/"host-capacity.json").write_text(json.dumps(host,indent=2,sort_keys=True)+"\n")
        if image.get("profile")!="default":
            raise ValueError("Basic SMP must use the ordinary distribution build")
    if supervisor_image is not None:
        for name in ("smoke.json", "failure.json"):
            (destination/name).unlink(missing_ok=True)
    raw = destination / "esp.raw"
    if raw.exists():
        raw.unlink()
    subprocess.run(["bash", "scripts/disk.sh", str(destination),
                    image_path, "info both"], cwd=root, check=True)
    # Independently re-read the exact signed EFI from the ESP. A GPT image
    # that merely exists is not evidence its fallback boot file was copied.
    copied = destination / "esp-bootx64.efi"
    if copied.exists():
        copied.unlink()
    subprocess.run(["mcopy", "-i", f"{raw}@@1048576",
                    "::EFI/BOOT/BOOTX64.EFI", str(copied)], check=True)
    if evidence.sha256(copied) != image_sha:
        raise RuntimeError("EFI on QEMU ESP differs from the signed build output")
    if basic_smp:
        identity=(soak_image.verify_image(root,copied,commit,contract=soak_image.images.CURRENT_ARCHIVE,adoption=True,passive_idle=True,timed_wake=True) if smp_soak
                  else basic.verify_image(root,copied,commit,contract=basic_archive))
    frame_observer=frame_proof=None
    kvm_idle=kvm_observation=None
    if observe_frames:
        frames=load("session_frames_evidence","session-frames-evidence.py")
        frame_observer=frames.SessionObserver(root,destination,commit,image_sha,args.cpus,args.accel,
            copied,(root/image_path).with_suffix(".unsigned.efi"),ram=args.memory_mib*1024*1024)
    idle_sites=idle_window=idle_plugin=idle_trace=None
    if smp_soak:
        idle=load("passive_tcg_idle","idle-trace.py")
        idle_sites=idle.prepare(root,frame_observer.config)
        idle_plugin=destination/"idle-trace.so"
        idle_source=root/"scripts/tests/qemu-idle-trace.c"
        subprocess.run(["gcc-13","-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC","-shared",
                        "-fvisibility=hidden","-o",str(idle_plugin),str(idle_source)],check=True,cwd=root)
        idle_trace=destination/"idle-trace.log"
        idle_trace.unlink(missing_ok=True)
        (destination/"idle-window.json").unlink(missing_ok=True)
        (destination/"idle-sites.json").write_text(json.dumps(idle_sites,sort_keys=True,indent=2)+"\n")
        idle_window={"plugin_sha256":evidence.sha256(idle_plugin),"plugin_source_sha256":evidence.sha256(idle_source)}
    vm_vars = destination / "OVMF_VARS.secboot.fd"
    if vm_vars.exists():
        vm_vars.unlink()
    cert = Path.home() / ".local/share/agentos/stage1-test-keys/db.crt"
    # Avoid convenience enrollment shortcuts: define the exact authority
    # chain explicitly. The same isolated test certificate signs the EFI and
    # is inserted as PK, KEK and db with the db.esl owner GUID from build.sh.
    # Firmware rejecting BOOTX64.EFI before kernel entry must be debuggable.
    owner = "d7663630-f07a-4739-bc6f-b9f6d6444865"
    subprocess.run(["virt-fw-vars",
                    "--input", str(args.ovmf_vars),
                    "--output", str(vm_vars),
                    "--set-pk", owner, str(cert),
                    "--add-kek", owner, str(cert),
                    "--add-db", owner, str(cert),
                    "--secure-boot"], check=True)
    assert vm_vars.is_file() and vm_vars.stat().st_size > 0
    # Ensure the exact X.509 DER bytes are really inside the generated flash.
    der = subprocess.check_output(["openssl", "x509", "-in", str(cert),
                                   "-outform", "der"])
    if der not in vm_vars.read_bytes():
        raise RuntimeError("QEMU OVMF Secure Boot NVRAM is missing our signed EFI certificate")
    # Record exactly what firmware was provisioned with, before OVMF alters
    # its NVRAM. The image is known signed; Access Denied may instead mean its
    # signer was never enrolled in db or SecureBoot/SetupMode is inconsistent.
    variables = subprocess.run(["virt-fw-vars", "--input", str(vm_vars),
                                "--print", "--verbose"],
                               check=True, capture_output=True, text=True)
    (destination / "secureboot-vars.txt").write_text(
        variables.stdout + variables.stderr, encoding="utf-8")
    monitor_socket = destination / "qemu-monitor.sock"
    monitor_socket.unlink(missing_ok=True)
    qmp_socket = destination / "qemu-qmp.sock"
    qmp_socket.unlink(missing_ok=True)
    (destination / "com1-input.bin").unlink(missing_ok=True)
    serial = destination / "com1.log"
    serial_socket = destination / "real-com1.sock"
    if args.session:
        serial_socket.unlink(missing_ok=True)
        # wait=on prevents losing early signed-firmware messages before the
        # capture client is connected. Data and input pass through the guest's
        # real emulated 16550 controller, including UART interrupts.
        serial_options = ["-chardev",
                          f"socket,id=uart,path={serial_socket},server=on,wait=on",
                          "-serial", "chardev:uart"]
    else:
        serial_options = ["-serial", f"file:{serial}"]
    qemu = [
        "qemu-system-x86_64",
        "-machine", f"q35,accel={args.accel},smm=on,hpet=" + ("off" if args.no_hpet else "on") + (",kernel-irqchip=on" if extended else ""),
        "-cpu", ("host,x2apic="+("on" if extended else "off")+",invtsc=on,enforce=on") if args.accel=="kvm" else "max",
        "-smp", str(args.cpus), "-m", str(args.memory_mib),
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.ovmf_code}",
        "-drive", f"if=pflash,format=raw,unit=1,file={vm_vars}",
        "-drive", f"if=none,format=raw,id=esp,file={raw}",
        "-device", "ich9-ahci,id=sata",
        "-device", "ide-hd,drive=esp,bus=sata.0",
        "-monitor", f"unix:{monitor_socket},server=on,wait=off",
        "-qmp", f"unix:{qmp_socket},server=on,wait=off",
        "-vga", "std", "-display", "none", *serial_options,
        "-nic", "none", "-boot", "order=c", "-no-reboot", "-no-shutdown",
    ]
    if observe_frames:
        qemu.extend(frame_observer.qemu_options())
    if smp_soak:
        qemu.extend(["-plugin",f"{idle_plugin},path={idle_trace},cpus={args.cpus}"])
    stdout = destination / "qemu-stderr.log"
    if serial.exists():
        serial.unlink()
    start = time.monotonic()
    last_progress = start
    last_size = -1
    run_succeeded = False
    actual_kvm = None
    qmp_roster = None
    qmp = None
    (destination / "qemu-command.json").write_text(json.dumps(qemu,indent=2)+"\n")
    serial_capture = None
    with stdout.open("wb") as diagnostic:
        process = subprocess.Popen(qemu, cwd=root, stdin=subprocess.DEVNULL,
                                   stdout=diagnostic, stderr=subprocess.STDOUT)
        try:
            if args.session:
                serial_capture = UartCapture(connect_uart(serial_socket, process), serial)
            while time.monotonic() - start < args.timeout:
                if serial_capture is not None and serial_capture.error is not None:
                    raise RuntimeError(f"Real UART capture stopped: {serial_capture.error}")
                content = serial.read_bytes() if serial.exists() else b""
                if len(content) != last_size:
                    last_size = len(content)
                    last_progress = time.monotonic()
                if b"SMP FAILED:" in content or b"FATAL VECTOR" in content or b"SHELL FAILED" in content:
                    raise RuntimeError("Guest reported critical kernel failure; see COM1")
                if observe_frames:
                    frame_observer.poll(content)
                if b"AGENTOS SHELL READY\r\nagentos> " in content:
                    qmp = Qmp(qmp_socket)
                    actual_kvm=qmp.execute("query-kvm")
                    if bool(actual_kvm["enabled"]) != (args.accel=="kvm"):
                        raise RuntimeError("Unexpected actual accelerator")
                    if basic_smp:
                        qmp_roster=basic.capture_cpus(qmp,args.cpus,actual_kvm)
                        (destination/"qmp-basic-smp.json").write_text(json.dumps(qmp_roster,indent=2,sort_keys=True)+"\n")
                    if observe_frames:
                        frame_observer.ready(qmp)
                    wait_shell_screen(process,serial_capture,serial,qmp,destination / "shell-screen.ppm")
                    if qualify_kvm_idle:
                        backend=load("passive_kvm_idle","kvm-idle-trace.py")
                        idle_sites=load("passive_idle_sites","idle-trace.py").prepare(root,frame_observer.config)
                        if qmp.execute("query-status")["running"] is not True:
                            raise RuntimeError("KVM not running before passive observation")
                        kvm_idle=backend.Observer(root,destination,qmp,process.pid,frame_observer.roster,idle_sites,
                                                  frame_observer.config["base"])
                        kvm_idle.quiet(process,serial_capture,serial)
                    if smp_soak:
                        if qmp.execute("query-status")["running"] is not True:
                            raise RuntimeError("QEMU not running before passive idle")
                        idle_window["qemu_pid"]=process.pid
                    if args.session:
                        run_session(process, serial_capture, qmp, destination,
                                    getattr(args, "runtime_process_regression", False), supervisor_image,guest_oom,smp_soak,managed_test,external_frames=True,idle_window=idle_window,kvm_idle=kvm_idle)
                    if kvm_idle is not None:
                        kvm_observation=kvm_idle.finish()
                    if observe_frames:
                        frame_proof=frame_observer.finish(serial.read_bytes())
                    run_succeeded = True
                    break
                if process.poll() is not None:
                    snapshot(destination / "qemu-monitor.sock", destination / "failed-screen.ppm")
                    raise RuntimeError(f"QEMU exited before shell became ready: {process.returncode}")
                if time.monotonic() - last_progress > 180:
                    raise TimeoutError(
                        "Guest COM1 stopped making progress for 180 seconds "
                        f"(last {len(content)} bytes); inspect firmware/guest screenshot")
                time.sleep(0.025 if observe_frames and frame_observer.process is None else 0.25)
            if not run_succeeded:
                raise TimeoutError(f"Guest did not reach shell in {args.timeout} host seconds")
        except Exception as error:
            snapshot(destination / "qemu-monitor.sock", destination / "failed-screen.ppm")
            tail = (serial.read_bytes()[-4096:].decode("ascii", errors="replace")
                    if serial.exists() else "")
            failure = {
                "schema": 1, "result": "fail", "source_commit": commit,
                "cpu_count": args.cpus, "memory_mib": args.memory_mib,
                "hpet_enabled": not args.no_hpet, "accelerator":args.accel,
                "failure": str(error),
                "last_com1_bytes": tail,
                "host_elapsed_seconds": round(time.monotonic() - start, 3),
                "signed_efi_sha256": image_sha,
            }
            (destination / "failure.json").write_text(
                json.dumps(failure, indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
            # CI must expose fatal guest details without requiring privileged
            # artifact access. Bound the output to the captured final 4KiB.
            print("QEMU COM1 failure tail:\n" + tail, file=sys.stderr, flush=True)
            fatal = re.search(r"FATAL VECTOR=[0-9a-f]{16} ERROR=[0-9a-f]{16} "
                              r"RIP=([0-9a-f]{16})", tail)
            kernel_elf = root / "build/kernel.elf"
            base_match = None
            if serial.exists():
                with serial.open("rb") as captured:
                    base_match = re.search(rb"\[INFO\] KERNEL IMAGE BASE=([0-9a-f]{16})\r?\n",
                                           captured.read(65536))
            if fatal and kernel_elf.is_file() and base_match:
                rip, base = int(fatal[1], 16), int(base_match[1], 16)
                if base <= rip < base + 16*1024*1024:
                    disasm = subprocess.run(
                        ["objdump", "-drwC", f"--adjust-vma={base}",
                         f"--start-address={max(base,rip-128)}",
                         f"--stop-address={rip+192}", str(kernel_elf)],
                        capture_output=True, text=True, check=False)
                    print("Relocated kernel ELF instructions near fatal RIP:\n" + disasm.stdout,
                          file=sys.stderr, flush=True)
            raise
        finally:
            if kvm_idle is not None:
                kvm_idle.close()
            if frame_observer is not None:
                frame_observer.close()
            if qmp is not None:
                qmp.close()
            if serial_capture is not None:
                serial_capture.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
    text = serial.read_text(encoding="ascii", errors="replace")
    if not guest_oom and managed_oom_layout is None and ("AGENTOS PAGE OOM" in text or "AGENTOS TEST OOM " in text):
        raise RuntimeError("Unexpected runtime OOM outside explicit pressure scenario")
    boot_log.verify(text.encode("ascii", errors="replace"), "info", "both",
                    physical_oom_dir=destination, source_commit=commit, external_stress=True)
    if text.splitlines().count("AGENTOS KERNEL STACK GUARD OK") != 1:
        raise RuntimeError("Missing actual guarded kernel stack fault-probe evidence")
    marker = re.compile(r"(?m)^AGENTOS TASK (?:BSP|AP) APIC=([0-9a-f]{16}) "
                        r"TIMER-WAKES=0000000000000003$")
    apics = [int(x, 16) for x in marker.findall(text)]
    if len(apics) != args.cpus or len(set(apics)) != args.cpus:
        raise RuntimeError(f"Missing per-CPU APIC timer evidence: {apics}")
    boot_roots=processes.verify(text, apics, ipc_staged=True, allow_ipc_workload=supervisor_image=="test" or managed_test=="test",
                                pid1_direct_v3=True, require_shutdown=args.session,external_frames=True)
    if supervisor_image!="test" and not smp_soak and managed_test!="test":
        supervisor.verify_absent(text)
    # The test image must pass the full authenticated runtime session below.
    orphans.verify_absent(text)
    # Staged memory evidence belongs exclusively to the strict foreground
    # verifier below. Every other profile must lack it entirely.
    if supervisor_image!="test" and managed_test!="test":
        cow.verify_absent(text)
        demand.verify_absent(text)
    allow_migration=supervisor_image=="test" or managed_test=="test"
    migration.verify_boot(text, allow_foreground=allow_migration)
    service_manager.verify(text, migration_staged=True, allow_migration_workload=allow_migration, optional_manual=True,
                           direct_pid1=True)
    migration_result = {"absent":True}
    session_result = None
    soak_interval=None
    if args.session:
        session_result = session.verify(serial.read_bytes(), (destination / "com1-input.bin").read_bytes(),
                                        True, args.cpus,
                                        aRuntimeProcess=getattr(args,"runtime_process_regression",False),
                                        aSupervisorImage=supervisor_image,aMigrationStaged=True,aFaultStaged=True,aOomLayout=oom_layout,
                                        aBasicSmp=basic_smp,aSmpSoak=smp_soak,aAdoptionContract=session.ADOPTION_COVERAGE,
                                        aServiceCli=(session.managed_cli(managed_test) if managed_test is not None
                                                     else session.current_service_cli(supervisor_image)),
                                        aManagedTest=managed_test,aManagedAdoption=managed_test=="test",
                                        aManagedOomLayout=managed_oom_layout,
                                        aStagedRuntimeFixtures=getattr(args,"runtime_process_regression",False),aSystemIdentity=True,aDirectPid1=True,aExternalFrames=True,aPassiveIdle=smp_soak,aTimedWake=smp_soak)
        if supervisor_image is not None:
            migration_result = session_result["runtime_migration"]
        elif managed_test=="test":
            migration_result={"managed_invocations":[i["workloads"]["mig"]
                              for i in session_result["managed_test"]["invocations"]]}
        if smp_soak:
            # Only the exact authenticated foreground interval may contain the
            # new test markers. All original absence checks remain mandatory.
            lo,hi=session_result["runtime_smp_soak"]["interval_bytes"]
            raw_log=serial.read_bytes()
            supervisor.verify_absent((raw_log[:lo]+raw_log[hi:]).decode("ascii"))
            soak_interval=raw_log[lo:hi].decode("ascii").replace("\r\n","\n")
    lapic=load("local_apic_evidence","verify-local-apic.py")
    lapic_result=lapic.verify(serial.read_bytes(),apics,session=args.session,extended=extended,external_frames=True)
    bases = re.findall(r"(?m)^\[INFO\] KERNEL IMAGE BASE=([0-9a-f]{16})\r?$", text)
    if len(bases) != 1:
        raise RuntimeError(f"Expected one actual runtime kernel image address: {bases}")
    image_base = int(bases[0], 16)
    if image_base < 4096 or image_base % 4096 or image_base >= 1 << 39:
        raise RuntimeError(f"Invalid runtime kernel image address: {image_base:#x}")
    clocks = re.findall(r"(?m)^\[INFO\] SYSTEM CLOCK: (HPET64|HPET32|ACPI PM24|ACPI PM32)\r?$", text)
    if len(clocks) != 1:
        raise RuntimeError(f"Missing unique system clock selection: {clocks}")
    if args.no_hpet and not clocks[0].startswith("ACPI PM"):
        raise RuntimeError("Actual no-HPET guest did not use the ACPI PM timer")
    receipt = {
        "schema": 1,
        "result": "pass",
        "emulator": f"QEMU {args.accel.upper()} with OVMF Secure Boot",
        "accelerator":args.accel,"qmp_kvm":actual_kvm,
        "qemu_version":subprocess.check_output(["qemu-system-x86_64","--version"],text=True).splitlines()[0],
        "source_commit": commit,
        "local_apic": lapic_result,
        "physical_oom": oom_proof,
        "cpus": args.cpus,
        "memory_mib": args.memory_mib,
        "kernel_image_base": image_base,
        "hpet_enabled": not args.no_hpet,
        "system_clock": clocks[0],
        "interactive_com1_manager_session": args.session,
        "ps2_keyboard_session": args.session,
        "runtime_session": session_result,
        "boot_process_contract": "pid1-direct-v3",
        "session_frame_contract": "external-session-frames-v1",
        "boot_stress_contract": "external-runtime-stress-v1",
        "boot_roots": boot_roots,
        "migration_contract": "managed-v1" if managed_test=="test" else "foreground-v1",
        "migration": migration_result,
        "fault_contract": "staged-v1",
        "fault": session_result["runtime_fault"] if supervisor_image is not None else {"absent":True},
        "gop_sha256": evidence.sha256(destination / "shell-screen.ppm"),
        "host_elapsed_seconds": round(time.monotonic()-start, 3),
        "signed_efi_sha256": image_sha,
        "ovmf_code_sha256": evidence.sha256(args.ovmf_code),
        "esp_sha256": evidence.sha256(raw),
        "esp_boot_efi_sha256": evidence.sha256(copied),
        "com1_sha256": evidence.sha256(serial),
        "firmware_vars_sha256_after_boot": evidence.sha256(vm_vars),
    }
    if qualify_kvm_idle:
        if kvm_observation is None or kvm_observation["result"] not in ("observed","blocked"):
            raise RuntimeError("Missing actual KVM observation result")
        if (kvm_observation["sites"]["signed_sha256"]!=image_sha or
                kvm_observation["sites"]["source_commit"]!=commit or
                kvm_observation["sites"]["kernel_sha256"]!=frame_observer.config["kernel_sha256"] or
                set(c["apic-id"] for c in kvm_observation["roster"]["cpus"])!=set(apics)):
            raise RuntimeError("Wrong actual KVM observation identity")
        native=kvm_observation["native_idle_record"]
        raw=serial.read_bytes()[native["offset"]:native["offset"]+native["length"]]
        if hashlib.sha256(raw).hexdigest()!=native["sha256"] or not session.IDLE.search(raw):
            raise RuntimeError("Missing actual native idle command interval")
        if session.verify_idle(raw,args.cpus)!=session_result["idle"]:
            raise RuntimeError("KVM native idle replay differs")
        kvm_observation["native_idle"]=session_result["idle"]
        (destination/"kvm-idle-observation.json").write_text(json.dumps(kvm_observation,sort_keys=True,indent=2)+"\n")
        receipt["kvm_idle_observation"]=kvm_observation
        print("Actual KVM idle qualification:",json.dumps(kvm_observation,sort_keys=True),flush=True)
    if observe_frames:
        if frame_proof is None:
            raise RuntimeError("Missing external full-session frame proof")
        receipt["session_frames"]=frame_proof
    if basic_smp:
        # Re-read the actual on-disk EFI after the completed guest, not merely
        # the copy made before boot. The same public certificate verifies it.
        after=destination/"esp-after.efi"
        after.unlink(missing_ok=True)
        subprocess.run(["mcopy","-i",f"{raw}@@1048576","::EFI/BOOT/BOOTX64.EFI",str(after)],check=True)
        after_identity=(soak_image.verify_image(root,after,commit,contract=soak_image.images.CURRENT_ARCHIVE,adoption=True,passive_idle=True,timed_wake=True) if smp_soak
                        else basic.verify_image(root,after,commit,contract=basic_archive))
        if after_identity!=identity:
            raise RuntimeError("Distribution EFI identity changed during basic SMP session")
        progress=basic.verify_progress(text,args.cpus,qmp_roster,soak_interval=soak_interval,boot_contract="pid1-direct-v3",
                                       physical_oom_dir=destination,source_commit=commit,external_frames=True,external_stress=True)
        if progress["boot_roots"]!=boot_roots:
            raise RuntimeError("Basic SMP boot root replay differs")
        receipt["basic_smp"]={"contract":"staged-smp-soak-adoption-v2" if smp_soak else "ordinary-smp-v1","host":host,"qmp":qmp_roster,
                              "identity":identity,"progress":progress,
                              "oversubscribed":args.cpus>host["effective_cpu_capacity"]}
        (destination/"basic-smp.json").write_text(json.dumps(receipt["basic_smp"],indent=2,sort_keys=True)+"\n")
    if smp_soak:
        guest=session_result["runtime_smp_soak"]["guest_idle"]
        proof=idle.measure(idle_trace.read_bytes(),qmp_roster,idle_window["qemu_pid"],idle_sites,image_base,idle_window,guest)
        if proof["kernel_sha256"]!=frame_observer.config["kernel_sha256"] or proof["source_tree"]!=frame_observer.config["tree"]:
            raise RuntimeError("Idle observation is not the actual signed kernel")
        if proof["signed_sha256"]!=frame_proof["signed_sha256"] or proof["source_commit"]!=commit:
            raise RuntimeError("Idle observation is not the actual signed session")
        raw_log=serial.read_bytes()
        for key,ms in (("begin_ns",guest["begin_ms"]),("end_ns",guest["end_ms"])):
            record=bytes.fromhex(idle_window[key+"_record"])
            offset=idle_window[key+"_offset"]
            if raw_log[offset:offset+len(record)]!=record or f" MS={ms:016x} ".encode() not in record:
                raise RuntimeError("Idle host interval is not bound to actual native record")
        receipt["passive_idle_observation"]=proof
        (destination/"idle-observation.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
        print("Actual passive runtime idle observation:",json.dumps(proof,sort_keys=True),flush=True)
        receipt["smp_soak_contract"]="sustained-smp-v1"
        receipt["smp_soak"]=session_result["runtime_smp_soak"]
        (destination/"smp-soak.json").write_text(json.dumps(receipt["smp_soak"],indent=2,sort_keys=True)+"\n")
    if guest_oom:
        receipt["guest_oom_contract"]="bounded-demand-oom-v1"
        receipt["guest_oom"]=session_result["runtime_oom"]
    if supervisor_image is not None:
        receipt["supervisor_image"] = supervisor_image
    if managed_test is not None:
        after=destination/"esp-after.efi"
        after.unlink(missing_ok=True)
        subprocess.run(["mcopy","-i",f"{raw}@@1048576","::EFI/BOOT/BOOTX64.EFI",str(after)],check=True)
        if evidence.sha256(after)!=image_sha:
            raise RuntimeError("Signed EFI changed during managed service session")
        lo,hi=session_result["managed_test"]["interval_bytes"]
        log=serial.read_bytes()
        # Exclude only the already strictly verified interval for the
        # independent distribution absence check. The raw log is preserved.
        outside=(log[:lo]+log[hi:]).decode("ascii")
        supervisor.verify_absent(outside)
        cow.verify_absent(outside)
        demand.verify_absent(outside)
        migration.verify_boot(outside)
        if any(marker in outside for marker in ("AGENTOS IPC TEST ","AGENTOS ADOPTION TEST ",
                                                 "AGENTOS TEST OOM ","AGENTOS PAGE OOM")):
            raise RuntimeError("IPC, OOM or adoption workload outside verified managed interval")
        receipt["managed_test_image"]=managed_test
        receipt["managed_test_identity_sha256"]=evidence.sha256(root/"build/supervisor-staging/managed-test-identity.json")
        receipt["esp_after_efi_sha256"]=evidence.sha256(after)
    if args.session:
        receipt["com1_input_sha256"] = evidence.sha256(destination / "com1-input.bin")
        receipt["ps2_before_sha256"] = evidence.sha256(destination / "keyboard-before.ppm")
        receipt["ps2_after_sha256"] = evidence.sha256(destination / "keyboard-after.ppm")
    (destination / "smoke.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"QEMU Secure Boot smoke OK: {args.cpus} CPUs, "
          f"COM1 session={args.session}, "
          f"{receipt['host_elapsed_seconds']} s, commit {commit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
