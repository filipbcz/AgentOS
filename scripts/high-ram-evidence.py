"""Read-only high physical RAM proof, armed only at the live ordinary shell.

The native echo command exercises user writes and kernel copy-in. GDB reads
the actual SYS_WRITE context, walks both mappings in physical memory, and
compares the guest bytes. No test code is linked into the guest.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time

PAGE=4096
ADDR=0x000ffffffffff000
HIGH_START=1<<32
HIGH_END=96<<40
HIGH_BASE=0xffffa00000000000
USER_START=1<<39
USER_END=2<<39
MARKER=b"highram-proof"
CONTRACT="runtime-high-ram-v1"


def require(ok,message):
    if not ok:
        raise RuntimeError(message)


def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def walk(read,root,va,user):
    table=root
    entries=[]
    for shift in (39,30,21,12):
        require(table and table%PAGE==0,"Invalid table physical address")
        entry=struct.unpack("<Q",read(table+8*((va>>shift)&511),8))[0]
        entries.append(entry)
        require(entry&1 and entry&2 and bool(entry&4)==user,
                "Wrong RAM mapping permissions")
        require(not (entry&128),"Unexpected huge page")
        table=entry&ADDR
    require(entries[-1]&(1<<63),"RAM is executable")
    return table+(va&4095),entries


def validate(raw):
    require(raw["contract"]==CONTRACT,"Wrong high RAM evidence contract")
    require(raw["syscall"]==0x10002 and raw["fd"]==1 and raw["cs"]&3==3,
            "Not a real user SYS_WRITE")
    va=raw["user_va"]
    pa=raw["physical"]
    alias=raw["kernel_va"]
    require(USER_START<=va<USER_END and (va&4095)+len(MARKER)<=PAGE,
            "Invalid user buffer")
    require(HIGH_START<=pa<HIGH_END and alias==HIGH_BASE+pa,
            "Physical page is not in the high RAM window")
    require((va&4095)==(pa&4095),"Wrong page offset")
    for key,user in (("user_entries",True),("kernel_entries",False)):
        entries=raw[key]
        require(len(entries)==4 and all(e&3==3 and bool(e&4)==user and not e&128
                                       for e in entries),"Invalid PTE permissions")
        require(entries[-1]&ADDR==pa&ADDR and entries[-1]&(1<<63),
                "Wrong physical RAM leaf")
    require(all(bytes.fromhex(raw[k])==MARKER
                for k in ("user_bytes","physical_bytes","kernel_bytes")),
            "RAM contents differ")
    require(raw["physical_mode"]==["0","OK","1","OK","0"],
            "Physical-mode handshake failed")
    return raw


def capture(config):
    import gdb
    def read(addr,length):
        return bytes(gdb.selected_inferior().read_memory(addr,length))
    def reg(name):
        return int(gdb.parse_and_eval("$"+name))&((1<<64)-1)
    def word(data,offset):
        return struct.unpack_from("<Q",data,offset)[0]
    site=config["site"]
    require(read(site,len(bytes.fromhex(config["site_bytes"]))).hex()==config["site_bytes"],
            "Actual syscall entry differs from signed kernel")
    bp=gdb.Breakpoint(f"*{site:#x}",type=gdb.BP_HARDWARE_BREAKPOINT,internal=True)
    out=Path(config["destination"])
    (out/"high-ram-ready").write_text("armed\n")
    layout=config["context"]
    for _ in range(1024):
        gdb.execute("continue",to_string=True)
        require(reg("rip")==site and reg("cs")&3==0,"Unexpected debugger stop")
        context=read(reg("rdi"),layout["size"])
        registers=layout["registers"]
        syscall=word(context,registers+14*8)
        fd,va,n=[word(context,registers+i*8) for i in (10,11,12)]
        cs=word(context,layout["cs"])
        if (syscall,fd,n)!=(0x10002,1,len(MARKER)) or cs&3!=3:
            continue
        if not USER_START<=va<USER_END or (va&4095)+n>PAGE:
            continue
        user_bytes=read(va,n)
        if user_bytes!=MARKER:
            continue
        root=reg("cr3")&ADDR
        modes=[]
        def packet(command,expected):
            reply=gdb.execute("maintenance packet "+command,to_string=True)
            match=re.search(r'(?m)^received:\s*"([^"]+)"\s*$',reply)
            require(match is not None and match[1]==expected,
                    "Unexpected physical-memory mode response")
            modes.append(match[1])
        packet("qqemu.PhyMemMode","0")
        try:
            packet("Qqemu.PhyMemMode:1","OK")
            packet("qqemu.PhyMemMode","1")
            pa,user_entries=walk(read,root,va,True)
            require(HIGH_START<=pa<HIGH_END,"SYS_WRITE buffer is not physically high")
            alias=HIGH_BASE+pa
            other,kernel_entries=walk(read,root,alias,False)
            require(other==pa,"Supervisor and user mappings differ")
            physical_bytes=read(pa,n)
        finally:
            packet("Qqemu.PhyMemMode:0","OK")
            packet("qqemu.PhyMemMode","0")
        raw=dict(contract=CONTRACT,syscall=syscall,fd=fd,cs=cs,cr3=root,
                 user_va=va,physical=pa,kernel_va=alias,
                 user_entries=user_entries,kernel_entries=kernel_entries,
                 user_bytes=user_bytes.hex(),physical_bytes=physical_bytes.hex(),
                 kernel_bytes=read(alias,n).hex(),physical_mode=modes)
        validate(raw)
        bp.delete()
        (out/"high-ram-capture.json").write_text(json.dumps(raw,indent=2)+"\n")
        gdb.execute("detach",to_string=True)
        return
    raise RuntimeError("Did not observe native echo SYS_WRITE")


def run(root,destination,serial,qmp,process,socket_path):
    require(len(os.fsencode(socket_path))<108,"High RAM GDB socket path too long")
    build=root/"build"
    debug=load("kernel-debug")
    link=debug.verify_signed(build)
    preemption=load("preemption-layout")
    context=preemption.layout_from_dwarf(subprocess.check_output(
        ["readelf","--debug-dump=info",str(build/"debug/kernel.full.elf")],
        text=True,env=dict(os.environ,LC_ALL="C")))["context"]
    symbols=subprocess.check_output(["nm","-n",str(build/"kernel.elf")],text=True)
    offsets=re.findall(r"(?m)^([0-9a-fA-F]+)\s+[tT]\s+dispatch_syscall$",symbols)
    require(len(offsets)==1,"Missing unique signed syscall symbol")
    log=serial.read_bytes()
    bases=re.findall(rb"(?m)^\[INFO\] KERNEL IMAGE BASE=([0-9a-f]{16})\r?$",log)
    require(len(bases)==1,"Missing actual kernel relocation")
    base=int(bases[0],16)
    offset=int(offsets[0],16)
    rx=[p for p in link["segments"] if p["kind"]==1 and p["flags"]==5]
    require(len(rx)==1 and rx[0]["va"]<=offset<rx[0]["va"]+rx[0]["filesz"]-16,
            "Syscall entry outside signed executable segment")
    pos=rx[0]["offset"]+offset-rx[0]["va"]
    site_bytes=(build/"kernel.elf").read_bytes()[pos:pos+16].hex()
    config=dict(site=base+offset,site_bytes=site_bytes,context=context,
                destination=str(destination.resolve()))
    for name in ("high-ram-ready","high-ram-capture.json"):
        (destination/name).unlink(missing_ok=True)
    request=destination/"high-ram-request.json"
    request.write_text(json.dumps(config,indent=2)+"\n")
    command=["gdb","-nx","-nh","-batch","-ex","set pagination off",
             "-ex","set confirm off","-ex","set non-stop off",
             "-ex","set architecture i386:x86-64","-ex",f"target remote {socket_path}",
             "-ex","python import runpy; runpy.run_path("+repr(str(Path(__file__).resolve()))+
             ", run_name='__high_ram_gdb__')"]
    env=dict(os.environ,AGENTOS_HIGH_RAM_REQUEST=str(request.resolve()))
    with (destination/"high-ram-gdb.log").open("w") as debug_log:
        observer=subprocess.Popen(command,stdout=debug_log,stderr=subprocess.STDOUT,env=env)
        try:
            deadline=time.monotonic()+20
            while not (destination/"high-ram-ready").exists():
                require(observer.poll() is None and process.poll() is None,
                        "High RAM observer exited before arming")
                require(time.monotonic()<deadline,"High RAM observer did not arm")
                time.sleep(0.025)
            qmp.keyboard("echo "+MARKER.decode("ascii"))
            require(observer.wait(timeout=30)==0,"High RAM observer failed")
            raw=validate(json.loads((destination/"high-ram-capture.json").read_text()))
            deadline=time.monotonic()+20
            reply=b"\r\n"+MARKER+b"\r\nagentos> "
            while reply not in serial.read_bytes()[len(log):]:
                require(process.poll() is None and time.monotonic()<deadline,
                        "Guest did not complete native echo after high RAM copy-in")
                time.sleep(0.025)
            raw["guest_reply"]=reply.decode("ascii")
            raw["signed_site"]=config["site"]
            raw["signed_site_bytes"]=site_bytes
            return raw
        finally:
            if observer.poll() is None:
                observer.kill()
                observer.wait()


if __name__=="__high_ram_gdb__":
    capture(json.loads(Path(os.environ["AGENTOS_HIGH_RAM_REQUEST"]).read_text()))
