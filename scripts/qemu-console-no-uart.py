"""Boot the unchanged signed default image on a PC without a legacy UART.

Use QMP only as an external keyboard/screen and hardware inventory. No
guest serial connection, test build flag, or guest-side fixture is needed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("qemu_smoke", ROOT/"scripts/qemu-smoke.py")
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)
console = smoke.console
DESCRIPTORS_SPEC = importlib.util.spec_from_file_location("live_exception_descriptors",ROOT/"scripts/live-exception-descriptors.py")
descriptors = importlib.util.module_from_spec(DESCRIPTORS_SPEC)
DESCRIPTORS_SPEC.loader.exec_module(descriptors)


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True)+"\n", encoding="utf-8")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify_hardware(tree):
    devices = re.findall(r"(?m)^\s*dev:\s*([^,\s]+)", tree)
    require("i8042" in devices, "No actual PC keyboard controller in QEMU inventory")
    require(not any(re.search(r"(^|[-_])serial(?:$|[-_])", device) for device in devices),
            "UART hardware still present in supposedly serial-free guest")


def connect_qmp(path, process):
    deadline = time.monotonic()+30
    while time.monotonic()<deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited during monitor startup: {process.returncode}")
        if path.exists():
            try:
                return smoke.Qmp(path)
            except ConnectionRefusedError:
                pass
        time.sleep(0.05)
    raise TimeoutError("QEMU monitor unavailable")


def wait_screen(qmp, process, path, verify, timeout):
    deadline = time.monotonic()+timeout
    error = "No screenshot captured"
    while time.monotonic()<deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited before screen response: {process.returncode}")
        qmp.screenshot(path)
        try:
            return verify(path)
        except console.VerificationError as e:
            error = str(e)
        time.sleep(0.25)
    raise TimeoutError(f"Guest console did not respond: {error}")


def verify_prompt(path):
    image = console.read_image(path)
    console.require(console.text_rows(image, "agentos> ", True), "No live complete shell prompt")
    return image.fWidth, image.fHeight


def verify_response(after, before, response):
    size = console.verify(after, before, response)
    image = console.read_image(after)
    row, = console.text_rows(image, response, True)
    console.require(any(prompt > row for prompt in console.text_rows(image, "agentos> ", True)),
                    "No new complete prompt following command response")
    return size


def fatal_scales(image):
    # The emergency painter starts at the framebuffer origin, not at the
    # normal terminal origin. Check the real glyphs at both supported scales.
    return [scale for scale in (1,2)
            if console.match_text(image,"FATAL VECTOR=",0,0,scale)]


def decode_nmi(image):
    """Decode actual pixels, including all six hardware register fields."""
    scales=fatal_scales(image)
    console.require(len(scales)==1,"Missing or ambiguous emergency report")
    scale=scales[0]
    columns=min(80,image.fWidth//(6*scale))
    position=0

    def matches(char):
        x=(position%columns)*6*scale
        y=(position//columns)*9*scale
        return console.match_text(image,char,x,y,scale)

    def literal(text):
        nonlocal position
        for char in text:
            console.require(matches(char),"Incomplete or corrupt fatal register label")
            position+=1

    def hexword():
        nonlocal position
        value=""
        for _ in range(16):
            candidates=[char for char in "0123456789abcdef" if matches(char)]
            console.require(len(candidates)==1,"Incomplete or ambiguous fatal register value")
            value+=candidates[0]
            position+=1
        return int(value,16)

    fields={}
    for name,label in (("vector","FATAL VECTOR="),("error"," ERROR="),
                       ("rip"," RIP="),("cr2"," CR2=")):
        literal(label)
        fields[name]=hexword()
    position=((position+columns-1)//columns)*columns
    literal("CS=")
    fields["cs"]=hexword()
    literal(" RFLAGS=")
    fields["rflags"]=hexword()
    # Vector 2 has no architectural error code; the common entry supplies
    # zero. Do not prescribe the interrupted instruction, CR2 or CPU.
    console.require(fields["vector"]==2 and fields["error"]==0 and
                    fields["rip"]!=0 and fields["cs"] in (8,0x33) and
                    fields["rflags"]&2!=0,"Not an actual NMI exception record")
    return fields


def verify_cache_controls(state,cpus):
    # Reuse the existing actual HMP register captures, not a guest marker.
    # The reference firmware has normal caching on BSP; every AP must
    # have adopted that mode without losing PG, PE or supervisor WP.
    require(len(state)==cpus and {row["cpu_index"] for row in state}==set(range(cpus)),
            "Incomplete or duplicate CPU cache state")
    result=[]
    for row in sorted(state,key=lambda row:row["cpu_index"]):
        dump=row["registers"]
        identity=re.findall(r"(?m)^CPU#(\d+)\r?$",dump)
        cr0=re.findall(r"\bCR0=([0-9a-fA-F]{8,16})\b",dump)
        require(identity==[str(row["cpu_index"])] and len(cr0)==1,
                "Missing or foreign actual CR0")
        value=int(cr0[0],16)
        require(value&0x60000000==0 and value&0x80010001==0x80010001,
                f"CPU {row['cpu_index']} cache or supervisor protection mode differs")
        result.append({"cpu_index":row["cpu_index"],"cr0":value})
    return result


def verify_cpu_protections(state,features,cpus):
    # Independent live QOM CPU capability enumeration and HMP CR4 snapshot.
    # Compare each CPU, not a guest marker, CPU model name or BSP alone.
    require(len(state)==len(features)==cpus and
            {row["cpu_index"] for row in state}==set(range(cpus)) and
            {row["cpu_index"] for row in features}==set(range(cpus)) and
            len({row["qom_path"] for row in features})==cpus,
            "Incomplete or duplicate protection CPU roster")
    by_cpu={row["cpu_index"]:row for row in features}
    result=[]
    for row in sorted(state,key=lambda row:row["cpu_index"]):
        index=row["cpu_index"]
        f=by_cpu[index]
        require(isinstance(f["qom_path"],str) and f["qom_path"] and
                type(f["smep"]) is bool and type(f["smap"]) is bool,
                "Invalid actual CPU feature data")
        dump=row["registers"]
        identity=re.findall(r"(?m)^CPU#(\d+)\r?$",dump)
        cr4=re.findall(r"\bCR4=([0-9a-fA-F]{8,16})\b",dump)
        require(identity==[str(index)] and len(cr4)==1,
                "Missing or foreign actual CR4")
        value=int(cr4[0],16)
        expected=(int(f["smep"])<<20)|(int(f["smap"])<<21)
        require(value&((1<<20)|(1<<21))==expected and value&(1<<5)!=0 and
                value&((1<<7)|(1<<8)|(1<<12)|(1<<16)|(1<<17)|(1<<18))==0,
                f"CPU {index} paging protections or context policy differ")
        result.append(dict(cpu_index=index,cr4=value,smep=f["smep"],smap=f["smap"]))
    return result


def run(args):
    sha = smoke.evidence.sha256
    commit = subprocess.check_output(["git","rev-parse","--verify","HEAD"],cwd=ROOT,text=True).strip()
    build = smoke.evidence.verify_build(ROOT,commit)
    require(build.get("profile","default")=="default", "Console test requires unchanged default image")
    root = ROOT/"build/check"/f"qemu-no-uart-cpu{args.cpus}"
    root.mkdir(parents=True,exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="run-",dir=root))
    print(f"QEMU_NO_UART_DIR={out}",flush=True)
    try:
        oom_proof=smoke.physical_oom.run(ROOT,out,commit)
        # Request only serial boot logs. With no UART present, operational
        # diagnostics must still be visible on the actual GOP framebuffer.
        subprocess.run(["bash","scripts/disk.sh",str(out),"build/agentos.efi","info serial"],cwd=ROOT,check=True)
        esp=out/"esp.raw"
        copied=out/"esp-bootx64.efi"
        subprocess.run(["mcopy","-i",f"{esp}@@1048576","::EFI/BOOT/BOOTX64.EFI",str(copied)],check=True)
        require(sha(copied)==build["artifacts"]["agentos.efi"],"ESP differs from signed EFI")
        # This profile deliberately has no UART. Do not claim a COM1 observation.
        signed_bytes=copied.read_bytes()
        require(smoke.physical_oom.MARKER not in signed_bytes and
                smoke.physical_oom.BOOT_FRAME_PROBE not in signed_bytes,
                "Historic boot allocator exercises in the verified signed EFI")
        vars_file=out/"OVMF_VARS.secboot.fd"
        cert=Path.home()/".local/share/agentos/stage1-test-keys/db.crt"
        owner="d7663630-f07a-4739-bc6f-b9f6d6444865"
        subprocess.run(["virt-fw-vars","--input",str(args.ovmf_vars),"--output",str(vars_file),
                        "--set-pk",owner,str(cert),"--add-kek",owner,str(cert),
                        "--add-db",owner,str(cert),"--secure-boot"],check=True)
        der=subprocess.check_output(["openssl","x509","-in",str(cert),"-outform","der"])
        require(der in vars_file.read_bytes(),"Missing enrolled signer")
        process=qmp=None
        with tempfile.TemporaryDirectory(prefix="agentos-console-") as directory:
            monitor=Path(directory)/"qmp"
            hmp=Path(directory)/"hmp"
            cmd=["qemu-system-x86_64","-machine","q35,accel=tcg,smm=on,hpet=on",
                 "-cpu","max","-smp",str(args.cpus),"-m","256",
                 "-global","driver=cfi.pflash01,property=secure,value=on",
                 "-drive",f"if=pflash,format=raw,unit=0,readonly=on,file={args.ovmf_code}",
                 "-drive",f"if=pflash,format=raw,unit=1,file={vars_file}",
                 "-drive",f"if=none,format=raw,id=esp,file={esp}",
                 "-device","ich9-ahci,id=sata","-device","ide-hd,drive=esp,bus=sata.0,bootindex=1",
                 "-serial","none","-qmp",f"unix:{monitor},server=on,wait=off",
                 "-monitor",f"unix:{hmp},server=on,wait=off",
                 "-display","none","-vga","std","-nic","none","-boot","order=c","-no-reboot","-no-shutdown"]
            write_json(out/"command.json",cmd)
            started=time.monotonic()
            with (out/"qemu-stderr.log").open("wb") as diagnostic:
                try:
                    process=subprocess.Popen(cmd,cwd=ROOT,stdin=subprocess.DEVNULL,
                                             stdout=diagnostic,stderr=subprocess.STDOUT)
                    qmp=connect_qmp(monitor,process)
                    tree=qmp.execute("human-monitor-command",{"command-line":"info qtree"})
                    (out/"qtree.txt").write_text(tree,encoding="utf-8")
                    verify_hardware(tree)
                    first=out/"shell-before.ppm"
                    def initial(path):
                        size=verify_prompt(path)
                        image=console.read_image(path)
                        scale=max(1,min(2,(image.fWidth-16)//240))
                        console.require(console.match_text(image,"[INFO] KERNEL ENTRY",8,52,scale),
                                        "Serial-only boot logging did not fall back to GOP")
                        return size
                    geometry=wait_screen(qmp,process,first,initial,args.timeout)
                    records=[]
                    before=first
                    for number in (1,2):
                        # Challenge generated only after the actual shell is
                        # running. Check real line editing as well as echo.
                        response="nouart-"+secrets.token_hex(4)
                        command="echo "+response[:-1]+"x\b"+response[-1]
                        require(not console.text_rows(console.read_image(before),response,True),
                                "Stale response before keyboard input")
                        records.append({"round":number,"command":command,"expected":response})
                        write_json(out/"keyboard.json",records)
                        qmp.keyboard(command)
                        after=out/f"shell-after-{number}.ppm"
                        require(wait_screen(qmp,process,after,
                                            lambda path:verify_response(path,before,response),30)==geometry,
                                "Guest screen geometry changed")
                        before=after
                        print(f"Verified actual GOP response to PS/2 command {number}: {response}",flush=True)
                    # The ordinary session is complete. Inject a real NMI
                    # into this isolated VM via the standard QMP command.
                    # No new boot, modified guest image or debug memory write.
                    require(not fatal_scales(console.read_image(before)),
                            "Fatal report already visible before NMI")
                    def capture_cpu_state(label):
                        state=[]
                        for index in range(args.cpus):
                            state.append({"cpu_index":index,
                                "lapic":qmp.execute("human-monitor-command",{
                                    "command-line":"info lapic","cpu-index":index}),
                                "registers":qmp.execute("human-monitor-command",{
                                    "command-line":"info registers","cpu-index":index})})
                        write_json(out/f"fatal-nmi-{label}.json",state)
                        return state
                    # Freeze only after both ordinary keyboard challenges.
                    # Read the actual active descriptors, with no guest writes,
                    # then resume before the unchanged NMI delivery test.
                    debug_spec=importlib.util.spec_from_file_location("kernel_debug_descriptors",ROOT/"scripts/kernel-debug.py")
                    debug=importlib.util.module_from_spec(debug_spec)
                    debug_spec.loader.exec_module(debug)
                    debug.verify_signed(ROOT/"build")
                    offsets,rx=descriptors.signed_layout(debug,(ROOT/"build/kernel.elf").read_bytes())
                    require(qmp.execute("stop")=={},"Could not pause descriptor snapshot")
                    try:
                        status=qmp.execute("query-status")
                        require(status["running"] is False and status["status"]=="paused",
                                "Descriptor snapshot is not stopped")
                        before_state=capture_cpu_state("before")
                        cache_controls=verify_cache_controls(before_state,args.cpus)
                        features=[]
                        for cpu in qmp.execute("query-cpus-fast"):
                            path=cpu["qom-path"]
                            features.append(dict(cpu_index=cpu["cpu-index"],qom_path=path,
                                smep=qmp.execute("qom-get",{"path":path,"property":"smep"}),
                                smap=qmp.execute("qom-get",{"path":path,"property":"smap"})))
                        write_json(out/"cpu-protection-features.json",features)
                        cpu_protection=verify_cpu_protections(before_state,features,args.cpus)
                        # The existing TCG max profile must actually exercise
                        # both features, not just a supported absence path.
                        require(all(row["smep"] and row["smap"] for row in cpu_protection),
                                "Reference QEMU max lacks SMEP/SMAP coverage")
                        print("QEMU_CPU_PROTECTION="+json.dumps(cpu_protection,sort_keys=True),flush=True)
                        def read_descriptor(index,address,size,name):
                            path=out/f"descriptor-cpu{index}-{name}.bin"
                            reply=qmp.execute("memsave",{"val":address,"size":size,
                                "filename":str(path),"cpu-index":index})
                            require(reply=={},"Actual descriptor memory read failed")
                            return path.read_bytes()
                        descriptor_proof=descriptors.verify_tables(offsets,rx,before_state,read_descriptor)
                        write_json(out/"descriptors.json",descriptor_proof)
                        print("QEMU_LIVE_DESCRIPTORS="+json.dumps(descriptor_proof,sort_keys=True),flush=True)
                    finally:
                        require(qmp.execute("cont")=={},"Could not resume descriptor snapshot")
                    injected=qmp.execute("inject-nmi")
                    require(injected=={},"Unexpected NMI injection acknowledgement")
                    write_json(out/"fatal-nmi-request.json",{"command":"inject-nmi",
                               "reply":injected,"before_sha256":sha(before)})
                    fatal=out/"fatal-nmi.ppm"
                    try:
                        registers=wait_screen(qmp,process,fatal,
                                              lambda path:decode_nmi(console.read_image(path)),30)
                    finally:
                        # Keep evidence of delivery/masking and actual CPU
                        # position even when the screen check rejects.
                        capture_cpu_state("after")
                    fatal_image=console.read_image(fatal)
                    require((fatal_image.fWidth,fatal_image.fHeight)==geometry,
                            "Guest geometry changed during fatal reporting")
                    nmi={"command":"inject-nmi","reply":injected,"registers":registers,
                         "before_sha256":sha(before),"after_sha256":sha(fatal)}
                    write_json(out/"fatal-nmi.json",nmi)
                    print("QEMU_NO_UART_NMI="+json.dumps(nmi,sort_keys=True),flush=True)
                    # Intentionally fatal test is complete. Quit through the
                    # host monitor, not an orderly guest shutdown.
                    qmp.execute("quit")
                    require(process.wait(timeout=15)==0,"QEMU did not exit")
                    files=("physical-oom.log","physical-oom.json","command.json","qtree.txt","keyboard.json","shell-before.ppm",
                           "shell-after-1.ppm","shell-after-2.ppm","esp-bootx64.efi","OVMF_VARS.secboot.fd",
                           "fatal-nmi.ppm","fatal-nmi.json","fatal-nmi-request.json",
                           "fatal-nmi-before.json","fatal-nmi-after.json","descriptors.json",
                           "cpu-protection-features.json")
                    files+=tuple(f"descriptor-cpu{i}-{name}.bin" for i in range(args.cpus)
                                 for name in ("idt","gdt","tss","rx"))
                    receipt={"schema":1,"result":"pass","source_commit":commit,"cpus":args.cpus,
                             "physical_oom":oom_proof,"signed_efi_sha256":build["artifacts"]["agentos.efi"],
                             "ovmf_code_sha256":sha(args.ovmf_code),"uart_present":False,
                             "ps2_keyboard":True,"boot_log":"info serial","gop_fallback":True,
                             "width":geometry[0],"height":geometry[1],"responses":len(records),
                             "fatal_nmi":nmi,"cache_controls":cache_controls,
                             "live_descriptors":descriptor_proof,"cpu_protection":cpu_protection,
                             "seconds":round(time.monotonic()-started,3),
                             "artifacts":{name:sha(out/name) for name in files}}
                    write_json(out/"no-uart.json",receipt)
                    print("QEMU_NO_UART_PASS="+json.dumps(receipt,sort_keys=True),flush=True)
                except Exception:
                    smoke.snapshot(hmp,out/"failure.ppm")
                    raise
                finally:
                    if qmp is not None:qmp.close()
                    if process is not None and process.poll() is None:
                        process.terminate()
                        try:process.wait(timeout=10)
                        except subprocess.TimeoutExpired:process.kill();process.wait(timeout=10)
    except Exception as error:
        write_json(out/"failure.json",{"result":"fail","source_commit":commit,"cpus":args.cpus,
                                     "failure":str(error)})
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpus",type=int,choices=(1,2),required=True)
    parser.add_argument("--ovmf-code",type=Path,required=True)
    parser.add_argument("--ovmf-vars",type=Path,required=True)
    parser.add_argument("--timeout",type=int,default=300)
    try:run(parser.parse_args())
    except Exception as error:
        print(f"QEMU serial-free console failed: {error}",file=sys.stderr,flush=True)
        return 1
    return 0


if __name__=="__main__":sys.exit(main())
