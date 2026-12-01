"""Fresh separate signed register/preemption proof on 1, 2, 4 and 8 vCPUs.

Uses the existing ordinary kernel, certificate, stage loader, real COM1 input,
and one GDB process which also checks full session allocator restoration.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess as sp
import sys
import time
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent.parent
BUILD=ROOT/"build"
ARM=b"run /preempt-runner\r"
CLIENT="preempt-runner"
RAM=256*1024*1024


def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/name)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


observer=load("preemption-observer.py")
frames=load("session-frames-evidence.py")
smoke=load("qemu-smoke.py")
images=load("verify-supervisor-image.py")
basic=load("verify-basic-smp.py")
require=observer.require
save=observer.save


def cmd(*args,cwd=ROOT,**kw):
    return sp.run([str(x) for x in args],cwd=cwd,check=True,**kw)


def capture(*args,cwd=ROOT):
    return cmd(*args,cwd=cwd,stdout=sp.PIPE,text=True).stdout.strip()


def digest(path):
    return observer.sha(Path(path).read_bytes())


def entries(archive,elf):
    original=images.verify_distribution(archive,contract=images.CURRENT_ARCHIVE)
    require(CLIENT not in original,"Preemption client in distribution")
    def encode(name,fields,data):
        name=name.encode("ascii")+b"\0"; fields=list(fields)
        fields[6]=len(data); fields[11]=len(name)
        record=b"070701"+b"".join(f"{v:08x}".encode() for v in fields)+name
        record+=bytes((-len(record))%4)+data
        return record+bytes((-len(record))%4)
    ino=max(f[0] for f,_ in original.values())+1
    result=b"".join(encode(n,f,d) for n,(f,d) in original.items())
    result+=encode(CLIENT,(ino,0o100755,0,0,1,0,0,0,0,0,0,0,0),elf)
    result+=encode("TRAILER!!!",(0,0,0,0,1,0,0,0,0,0,0,0,0),b"")
    added=images.cpio_entries(result)
    require(set(added)==set(original)|{CLIENT} and all(added[k]==v for k,v in original.items()) and
            added[CLIENT][1]==elf and added[CLIENT][0][1]==0o100755,"Changed ordinary archive or client")
    return result


def load_segments(data):
    load("verify-user-abi.py").verify(data)
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",data)
    result=[]
    for i in range(h[10]):
        kind,flags,off,va,pa,filesz,memsz,align=struct.unpack_from("<II6Q",data,h[5]+i*56)
        if kind==1:
            require(0<=off<=len(data)-filesz and filesz<=memsz,"Invalid actual user ELF load segment")
            result.append((va,pa,flags,memsz,align,data[off:off+filesz]))
    require(result,"No actual user load segments")
    return h[4],result


def client_windows(symbol_file,client,cpus):
    symbols={}
    failed=[]
    for line in capture("nm","-n",symbol_file).splitlines():
        fields=line.split()
        if len(fields)==3 and fields[2]=="failed":
            failed.append(int(fields[0],16))
        if len(fields)==3 and fields[2].startswith("window_"):
            require(fields[2] not in symbols,"Duplicate user window symbol")
            symbols[fields[2]]=int(fields[0],16)
    elf=client.read_bytes()
    entry,segments=load_segments(elf)
    require((entry,segments)==load_segments(symbol_file.read_bytes()),"Stripping changed executable client load bytes")
    def at(va,count):
        values=[data[va-start:va-start+count] for start,_,flags,_,_,data in segments
                if flags&1 and start<=va and va+count<=start+len(data)]
        require(len(values)==1,"Worker window outside actual executable segment")
        return values[0]
    tags,iterations=observer.profile(cpus)
    require(len(failed)==1,"Missing actual worker failure target")
    def failure_branch(address):
        op=at(address,2)
        if op[0]==0x74:
            return address+2+int.from_bytes(op[1:],"little",signed=True)
        require(op==bytes.fromhex("0f84"),"Missing actual AC failure branch")
        return address+6+int.from_bytes(at(address+2,4),"little",signed=True)
    require(set(symbols)=={"window_"+label+"_"+end for label in tags for end in ("begin","end")},
            "Missing actual compiled worker window")
    windows={}
    for label,(a,b) in tags.items():
        lo,hi=(symbols["window_"+label+"_"+end] for end in ("begin","end"))
        require(hi-lo==7 and lo//4096==(hi-1)//4096 and at(lo,7).hex()=="f39048ffc975f9","Wrong syscall-free loop bytes")
        setup=(bytes.fromhex("49ba")+struct.pack("<Q",a)+bytes.fromhex("49be")+struct.pack("<Q",b)+
               bytes.fromhex("66490f6ec266490f6ece660f6cc1664d0f6efe66490f6eca66440f6cf9"+
                             "9c48810c24000004009db9")+struct.pack("<I",iterations))
        require(at(lo-len(setup),len(setup))==setup,"Wrong actual GPR/XMM/AC/RCX setup: "+label)
        require(at(hi,7)==bytes.fromhex("9c58a900000400") and failure_branch(hi+7)==failed[0],
                "Wrong actual post-window AC verification: "+label)
        windows[label]=[lo,lo+2,lo+5]
    require(len({pc for pcs in windows.values() for pc in pcs})==3*len(tags),"Worker windows overlap")
    return windows


def stage(dest,cpus,preflight):
    source=ROOT/"tests/preemption-proof/client.S"
    flags=[] if cpus==1 else [f"-DPREEMPT_CPUS={cpus}"]
    flags.append(f"-DPREEMPT_RUNTIME_ITERATIONS={observer.profile(cpus)[1]}")
    cmd("gcc-13",*flags,"-c",source,"-o",dest/"entry.o")
    cmd("ld","--no-undefined","--build-id=none","-z","noexecstack","-T",ROOT/"user/user.ld",
        "-o",dest/"client.symbols.elf",dest/"entry.o")
    cmd("objcopy","--strip-all",dest/"client.symbols.elf",dest/CLIENT)
    windows=client_windows(dest/"client.symbols.elf",dest/CLIENT,cpus)
    (dest/"client-disassembly.txt").write_text(capture("objdump","-d","-Mintel",dest/"client.symbols.elf")+"\n")
    archive=(BUILD/"initramfs.cpio").read_bytes()
    test_archive=entries(archive,(dest/CLIENT).read_bytes())
    (dest/"test.cpio").write_bytes(test_archive)
    soak=BUILD/"smp-soak-staging"
    require((soak/"control.relinked.efi").read_bytes()==(BUILD/"agentos.unsigned.efi").read_bytes(),"Missing verified ordinary loader reproduction")
    for name in ("loader.o","layout.ld"):
        shutil.copyfile(soak/name,dest/name)
    shutil.copyfile(BUILD/"kernel.elf",dest/"kernel.elf")
    # Reproduce the actual ordinary unsigned EFI with these exact inputs
    # before relinking the sole changed payload (the separate archive).
    for name,cpio in (("control.relinked",archive),("test.unsigned",test_archive)):
        (dest/"initramfs.cpio").write_bytes(cpio)
        cmd("gcc-13","-c",ROOT/"boot/payload.S","-o","payload.o",cwd=dest)
        cmd("ld","-nostdlib","--build-id=none","-znocombreloc","-T","layout.ld","-shared","-Bsymbolic",
            "/usr/lib/crt0-efi-x86_64.o","loader.o","payload.o","-L/usr/lib","-lefi","-lgnuefi","-o","loader.so",cwd=dest)
        options=[arg for section in images.SECTIONS for arg in ("-j",section)]
        cmd("objcopy","--strip-all",*options,"--target=efi-app-x86_64","loader.so",name+".efi",cwd=dest)
    require((dest/"control.relinked.efi").read_bytes()==(BUILD/"agentos.unsigned.efi").read_bytes(),"Changed actual loader")
    keys=Path(os.environ.get("XDG_DATA_HOME",str(Path.home()/".local/share")))/"agentos/stage1-test-keys"
    cmd("sbsign","--key",keys/"db.key","--cert",keys/"db.crt","--output",dest/"test.efi",dest/"test.unsigned.efi")
    cmd("openssl","x509","-inform","DER","-in",BUILD/"db.cer","-out",dest/"verified-db.pem")
    cmd("sbverify","--cert",dest/"verified-db.pem",dest/"test.efi")
    sections=images.signed_payload((dest/"test.unsigned.efi").read_bytes(),(dest/"test.efi").read_bytes())
    require(sections[".kernel"][1]==(BUILD/"kernel.elf").read_bytes() and sections[".initrd"][1]==test_archive and
            observer.sha(sections[".kernel"][1])==preflight["kernel_sha256"],"Wrong actual signed kernel/archive")
    return dict(contract=observer.CONTRACT,cpus=cpus,ram=RAM,preflight=preflight,windows=windows,
                client_sha256=digest(dest/CLIENT),client_symbols_sha256=digest(dest/"client.symbols.elf"),
                client_source_sha256=digest(source),signed_sha256=digest(dest/"test.efi"),
                archive_sha256=observer.sha(test_archive))


def lifecycle(log,sent,offset,cpus,root_info):
    require(sent==ARM+b"exit\r" and log.endswith(b"[INFO] INTERACTIVE SHELL STOPPED\r\n"),"Incomplete actual input or shutdown")
    require(type(offset) is int and 0<offset<len(log),"Invalid foreground offset")
    before,raw=log[:offset],log[offset:]
    require(before.endswith(b"AGENTOS SHELL READY\r\nagentos> ") and raw.startswith(ARM+b"\n") and
            raw.count(b"exit status 0\r\nagentos> ")==1 and b"REG " not in before and
            not any(x in raw for x in (b"REG FAIL",b"AGENTOS USER FAULT",b"AGENTOS PAGE OOM")),"Invalid foreground lifecycle")
    def pid(mark):
        matches=list(re.finditer(rb"(?m)^"+mark+rb" PID=([0-9a-f]{16})\r$",raw))
        require(len(matches)==1,"Missing or duplicate actual worker record: "+str(mark))
        return int(matches[0][1],16),matches[0].start()
    root,root_at=pid(b"REG ROOT"); complete,complete_at=pid(b"REG COMPLETE")
    require(root==complete and root>root_info["shell_pid"] and root_at<complete_at,"Wrong test process identity")
    exits=list(smoke.session.EXIT.finditer(raw))
    prior={int(m[1],16) for m in smoke.session.EXIT.finditer(before)}
    def exited(worker):
        rows=[m for m in exits if int(m[1],16)==worker]
        require(len(rows)==1 and int(rows[0][3],16)==0 and int(rows[0][2],16)>0 and
                int(rows[0][2],16)%4096==0,"Missing real successful exit")
        return rows[0]
    root_exit=exited(root)
    require(root not in prior and complete_at<root_exit.start(),"Root failed to complete")
    identities={}
    for label in observer.profile(cpus)[0]:
        mark=b"REG "+label.encode()
        worker,created=pid(mark); begin,begin_at=pid(mark+b" BEGIN"); done,done_at=pid(mark+b" OK"); reap,reap_at=pid(mark+b" REAP")
        m=exited(worker)
        # The child may run before its parent's report of fork return on SMP.
        require(worker==begin==done==reap and worker>root and worker not in prior and
                root_at<created<reap_at<complete_at and root_at<begin_at<done_at<m.start()<reap_at,
                "Wrong native worker lifecycle")
        identities[label]=(worker,root,int(m[2],16))
    roots={root_info["bsp_cr3"],int(root_exit[2],16)}
    require(len({v[0] for v in identities.values()})==2*cpus and
            len({v[2] for v in identities.values()})==2*cpus and not roots&{v[2] for v in identities.values()} and
            not any(int(m[1],16) in {v[0] for v in identities.values()}|{root} for m in smoke.session.KILL.finditer(raw)),
            "Aliased, reused or killed worker")
    return identities


def run(cpus,preflight,code,variables):
    dest=BUILD/"check"/f"preemption-{cpus}cpu"
    require(not dest.exists(),"Stale proof directory; no repeated guest")
    dest.mkdir(parents=True)
    result=dict(result="fail",cpus=cpus,source_commit=preflight["source_commit"],source_tree=preflight["source_tree"],boot_stress_contract=preflight["boot_stress_contract"],guests=0)
    process=uart=qmp=frame=None
    try:
        bootstrap=stage(dest,cpus,preflight)
        save(dest/"preemption-bootstrap.json",bootstrap)
        cmd("bash","scripts/disk.sh",dest,dest/"test.efi","info both")
        esp=dest/"esp.raw"; copied=dest/"esp-bootx64.efi"
        cmd("mcopy","-i",str(esp)+"@@1048576","::EFI/BOOT/BOOTX64.EFI",copied)
        require(copied.read_bytes()==(dest/"test.efi").read_bytes(),"Actual ESP differs from checked signed stage")
        cmd("sbverify","--cert",dest/"verified-db.pem",copied)
        owner="d7663630-f07a-4739-bc6f-b9f6d6444865"
        vm_vars=dest/"OVMF_VARS.secboot.fd"; cert=dest/"verified-db.pem"
        cmd("virt-fw-vars","--input",variables,"--output",vm_vars,"--set-pk",owner,cert,
            "--add-kek",owner,cert,"--add-db",owner,cert,"--secure-boot")
        require((BUILD/"db.cer").read_bytes() in vm_vars.read_bytes(),"Missing actual enrolled signing certificate")
        (dest/"secureboot-vars.txt").write_text(capture("virt-fw-vars","--input",vm_vars,"--print","--verbose")+"\n")
        smoke.physical_oom.run(ROOT,dest,preflight["source_commit"])
        frame=frames.SessionObserver(ROOT,dest,preflight["source_commit"],bootstrap["signed_sha256"],cpus,"tcg",
            copied,dest/"test.unsigned.efi",ram=RAM,preemption=True)
        serial=dest/"com1.log"; uart_socket=dest/"uart.sock"; qmp_socket=dest/"qmp.sock"
        qemu=["qemu-system-x86_64","-machine","q35,accel=tcg,smm=on,hpet=on","-cpu","max","-smp",str(cpus),"-m","256",
              "-global","driver=cfi.pflash01,property=secure,value=on",
              "-drive",f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
              "-drive",f"if=pflash,format=raw,unit=1,file={vm_vars}",
              "-drive",f"if=none,format=raw,id=esp,file={esp}","-device","ich9-ahci,id=sata","-device","ide-hd,drive=esp,bus=sata.0",
              "-qmp",f"unix:{qmp_socket},server=on,wait=off","-vga","std","-display","none",
              "-chardev",f"socket,id=uart,path={uart_socket},server=on,wait=on","-serial","chardev:uart",
              "-nic","none","-boot","order=c","-no-reboot","-no-shutdown",*frame.qemu_options()]
        save(dest/"guest-start.json",dict(cpus=cpus,command=qemu,host_ns=time.monotonic_ns()))
        result["guests"]=1
        with (dest/"qemu-stderr.log").open("wb") as stderr:
            process=sp.Popen(qemu,cwd=ROOT,stdin=sp.DEVNULL,stdout=stderr,stderr=sp.STDOUT)
            uart=smoke.UartCapture(smoke.connect_uart(uart_socket,process),serial)
            # Negotiate before frame.poll can attach the all-stop GDB
            # observer. The monitor must be ready before the debugger
            # begins stopping/resuming the running CPUs. Do not reconnect
            # or accept an out-of-order greeting at shell readiness.
            qmp=smoke.Qmp(qmp_socket)
            save(dest/"qmp-handshake.json",dict(greeting=qmp.greeting,negotiated=True,
                                                host_ns=time.monotonic_ns()))
            deadline=time.monotonic()+240
            while time.monotonic()<deadline:
                require(process.poll() is None and uart.error is None,"QEMU/UART failed before shell")
                log=serial.read_bytes() if serial.exists() else b""
                require(not re.search(rb"SMP FAILED|FATAL VECTOR|SHELL FAILED",log),"Boot failed")
                frame.poll(log)
                if log.endswith(b"AGENTOS SHELL READY\r\nagentos> "):
                    break
                time.sleep(.025)
            else:
                raise TimeoutError("Ordinary shell readiness timeout")
            frame.ready(qmp)
            smoke.wait_shell_screen(process,uart,serial,qmp,dest/"shell-screen.ppm")
            require(re.search(rb"SYSTEM CLOCK: HPET(?:64|32)",log),"Wrong actual system clock")
            request=dict(bootstrap,base=frame.config["base"],qmp=frame.roster)
            save(dest/"preemption-request.json",request)
            ready_file=dest/"preemption-ready.json"; deadline=time.monotonic()+30
            while not ready_file.is_file():
                require(frame.process.poll() is None and process.poll() is None and uart.error is None,
                        "Observer failed before foreground readiness")
                if time.monotonic()>=deadline:
                    raise TimeoutError("Actual GDB timer observer readiness timeout")
                time.sleep(.025)
            ready=json.loads(ready_file.read_text()); observer.bind(request,ready)
            offset=serial.stat().st_size; arm_ns=time.monotonic_ns()
            require(ready["armed_ns"]<=arm_ns,"Invalid actual arming time")
            uart.send(ARM)
            save(dest/"arm.json",dict(offset=offset,arm_ns=arm_ns,sent_ns=time.monotonic_ns(),command=ARM.hex()))
            log=smoke.wait_session(process,uart,serial,lambda data:re.search(rb"exit status [0-9]+\r\nagentos> ",data[offset:]),
                                   "native preemption foreground",120)
            finish_ns=time.monotonic_ns()
            (dest/"preemption-stop").touch()
            trace_file=dest/"preemption-result.json"; deadline=time.monotonic()+20
            while not trace_file.is_file():
                require(frame.process.poll() is None and process.poll() is None and uart.error is None,"Observer failed before trace completion")
                if time.monotonic()>=deadline:
                    raise TimeoutError("Timer observation did not return")
                time.sleep(.025)
            trace=json.loads(trace_file.read_text())
            uart.send(b"exit\r")
            log=smoke.wait_session(process,uart,serial,lambda data:smoke.session.SESSION_STOP_EXTERNAL.search(data) and
                        data.endswith(b"[INFO] INTERACTIVE SHELL STOPPED\r\n"),"actual PID1 shutdown",45)
            frame_proof=frame.finish(log)
            apics=set(observer.qmp_map(frame.roster,cpus).values())
            require(apics==set(frame_proof["apics"]),"Changed actual CPU roster")
            smoke.boot_log.verify(log,"info","both",physical_oom_dir=dest,source_commit=preflight["source_commit"],external_stress=True)
            roots=smoke.processes.verify(log.decode("ascii"),sorted(apics),ipc_staged=True,pid1_direct_v3=True,
                                         require_shutdown=True,external_frames=True)
            require(roots["shutdown_verified"],"Missing real PID1 cleanup")
            smoke.load("preemption_lapic","verify-local-apic.py").verify(log,sorted(apics),session=True,external_frames=True)
            identities=lifecycle(log,(dest/"com1-input.bin").read_bytes(),offset,cpus,roots)
            rows=[json.loads(line) for line in (dest/"preemption-trace.jsonl").read_text().splitlines()]
            require(trace["complete"] is True and trace["stops"]==len(rows) and trace["armed_ns"]==ready["armed_ns"] and
                    trace["end_ns"]>=rows[-1]["host_ns"],"Incomplete actual GDB observation")
            chains=observer.verify(request,ready,rows,identities,(arm_ns,finish_ns))
            result.update(shutdown=True,frames=frame_proof,identities=identities,chains=chains,
                          bounds=[arm_ns,finish_ns],trace=trace)
        # Tear down QEMU before rereading the persistent ESP. A preboot copy
        # alone cannot prove that the actual signed boot payload remained intact.
        qmp.close(); qmp=None
        uart.close(); uart=None
        process.terminate(); process.wait(timeout=10); process=None
        after=dest/"esp-after.efi"
        cmd("mcopy","-i",str(esp)+"@@1048576","::EFI/BOOT/BOOTX64.EFI",after)
        require(after.read_bytes()==copied.read_bytes(),"Actual signed ESP changed during runtime")
        cmd("sbverify","--cert",dest/"verified-db.pem",after)
        evidence=("preemption-bootstrap.json","preemption-request.json","preemption-ready.json","preemption-result.json",
                  "preemption-trace.jsonl","arm.json","qmp-handshake.json","com1.log","com1-input.bin","frames-request.json","frames-entry.json",
                  "frames-returned.json","frames-qmp.json","guest-start.json","test.efi","test.unsigned.efi","test.cpio",
                  CLIENT,"client.symbols.elf","esp-bootx64.efi","esp-after.efi","frames-gdb.log")
        result.update(result="pass",signed_sha256=bootstrap["signed_sha256"],kernel_sha256=preflight["kernel_sha256"],
                      evidence={name:digest(dest/name) for name in evidence})
    except Exception as exc:
        result.update(error=repr(exc),traceback=traceback.format_exc())
        raise
    finally:
        if frame is not None:
            frame.close()
        if qmp is not None:
            qmp.close()
        if uart is not None:
            uart.close()
        if process is not None and process.poll() is None:
            process.terminate()
            try: process.wait(timeout=10)
            except sp.TimeoutExpired: process.kill(); process.wait(timeout=10)
        save(dest/"result.json",result)
        print("FRESH RUNTIME PREEMPTION",cpus,result["result"],result.get("error",""),flush=True)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ovmf-code",type=Path,required=True)
    parser.add_argument("--ovmf-vars",type=Path,required=True)
    args=parser.parse_args()
    require(args.ovmf_code.is_file() and args.ovmf_vars.is_file(),"Missing actual OVMF files")
    preflight=observer.layout.prepare(BUILD)
    require(preflight["boot_stress_contract"]=="external-runtime-stress-v1","Missing stress-free signed build")
    require(preflight==json.loads((BUILD/"check/preemption-layout.json").read_text()) and
            preflight["source_commit"]==capture("git","rev-parse","HEAD") and
            preflight["source_tree"]==capture("git","rev-parse","HEAD^{tree}") and
            not capture("git","status","--porcelain","--untracked-files=normal"),"Wrong current signed clean build")
    control=basic.verify_image(ROOT,BUILD/"agentos.efi",preflight["source_commit"],contract=images.CURRENT_ARCHIVE)
    require(control["kernel_sha256"]==preflight["kernel_sha256"] and control["signed_sha256"]==preflight["signed_sha256"],
            "Wrong canonical ordinary build")
    results=[]
    for cpus in (1,2,4,8):
        results.append(run(cpus,preflight,args.ovmf_code.resolve(),args.ovmf_vars.resolve()))
    require([r["cpus"] for r in results]==[1,2,4,8] and all(r["result"]=="pass" and r["guests"]==1 and
            r["kernel_sha256"]==preflight["kernel_sha256"] for r in results),"Missing full ordered CPU sequence")
    save(BUILD/"check/preemption-sequence.json",dict(contract=observer.CONTRACT,result="pass",control=control,
         profiles={str(r["cpus"]):digest(BUILD/"check"/f"preemption-{r['cpus']}cpu"/"result.json") for r in results}))


if __name__=="__main__":
    main()
