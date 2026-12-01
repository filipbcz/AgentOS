"""Host-only full allocator comparison at the actual PID1 session boundaries."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True
CONTRACT = "external-session-frames-v1"
ALLOCATOR_LAYOUT = "packed-physical-regions-v1"
FIELDS = {
    "Cpu": {"self_address": 8, "expected_id": 4, "shared_frames": 8, "fRuntimeReady": 1},
    "SharedFrames": {"locked": 1, "frames": 0},
    "SmpStorage": {"frames": 0},
    "Frames": {"free": 16, "refs": 16, "regions": 16, "available": 8, "next_word": 8, "kernel_root": 8},
    "UnsafeCell<main::frames::Frames>": {"value": 0},
    "AtomicBool": {"v": 1},
    "UnsafeCell<u8>": {"value": 1},
    "&mut [usize]": {"data_ptr": 8, "length": 8},
    "&mut [u16]": {"data_ptr": 8, "length": 8},
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pre_session_base(log):
    """Arm on the normal early relocation diagnostic, never on a test window."""
    require(not any(marker in log for marker in (b"AGENTOS USER START PID=",
                b"AGENTOS MANAGER SESSION START", b"AGENTOS SHELL READY")),
            "Missed real pre-session debugger boundary")
    prefix=b"[INFO] KERNEL IMAGE BASE="
    # An incomplete serial write is not a complete diagnostic yet.
    rows=[row for row in log.split(b"\n")[:-1] if row.startswith(prefix)]
    if not rows:
        return None
    require(len(rows)==1,"Repeated kernel image base diagnostic")
    match=re.fullmatch(rb"\[INFO\] KERNEL IMAGE BASE=([0-9a-f]{16})\r",rows[0])
    require(match is not None,"Malformed kernel image base diagnostic")
    base=int(match[1],16)
    require(4096<=base<1<<39 and base%4096==0,"Invalid kernel image base")
    return base


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    temporary = path.with_suffix(path.suffix+".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True)+"\n")
    temporary.replace(path)


def layout_from_dwarf(text):
    # readelf's C-locale DIE tree, not hardcoded offsets or declaration order.
    # Multiple compilation units must agree on every selected complete type.
    stack, candidates = [], {name: [] for name in FIELDS}
    def finish(node):
        if node["tag"] == "structure_type" and node.get("name") in FIELDS:
            name = node["name"]
            if "byte_size" not in node:
                return
            size = int(node["byte_size"])
            members = node["members"]
            require(set(FIELDS[name]) <= members.keys(), "Incomplete DWARF type: "+name)
            selected = {key: members[key] for key in FIELDS[name]}
            require(size > 0 and all(0 <= off < size and off+FIELDS[name][key] <= size
                                     for key, off in selected.items()), "Invalid DWARF member: "+name)
            candidates[name].append({"size": size, **selected})
        if node["tag"] == "member" and stack and stack[-1]["tag"] == "structure_type":
            if "name" in node and "data_member_location" in node:
                members = stack[-1]["members"]
                require(node["name"] not in members, "Duplicate DWARF member")
                members[node["name"]] = int(node["data_member_location"])
    for line in text.splitlines():
        die = re.match(r"\s*<(\d+)><[0-9a-f]+>: Abbrev Number: \d+(?: \(DW_TAG_(\w+)\))?", line)
        if die:
            level, tag = int(die[1]), die[2]
            while stack and stack[-1]["level"] >= level:
                finish(stack.pop())
            if tag:
                stack.append(dict(level=level, tag=tag, members={}))
            continue
        if stack:
            attr = re.match(r"\s*<[0-9a-f]+>\s+DW_AT_(name|byte_size|data_member_location)\s*:\s*(.*)", line)
            if attr:
                value = attr[2].split("): ")[-1] if attr[1] == "name" else attr[2]
                stack[-1][attr[1]] = value
    while stack:
        finish(stack.pop())
    result = {}
    for name, values in candidates.items():
        require(values and all(value == values[0] for value in values), "Missing/ambiguous DWARF type: "+name)
        result[name] = values[0]
    f, shared, cell = result["Frames"], result["SharedFrames"], result["UnsafeCell<main::frames::Frames>"]
    storage=result["SmpStorage"]
    require(storage["frames"]+shared["size"] <= storage["size"] <= 4096 and
            cell["value"]+f["size"] <= cell["size"] and shared["frames"]+cell["size"] <= shared["size"],
            "Allocator storage outside its owner")
    require(result["AtomicBool"] == {"size":1,"v":0} and result["UnsafeCell<u8>"] == {"size":1,"value":0},
            "Unsupported atomic representation")
    require(result["Cpu"]["size"] <= 4096 and shared["size"] <= 4096 and
            all(result[name]["size"] == 16 and set((result[name]["data_ptr"],result[name]["length"])) == {0,8}
                for name in ("&mut [usize]","&mut [u16]")), "Unsupported storage geometry")
    return result


def elf_sites(elf):
    names = ("main::smp::shell", "kernel_main", "main::smp::gCpus", "main::smp::gOnlineCount", "main::smp::gRuntimeEnabled")
    found = {name: [] for name in names}
    for line in subprocess.check_output(["nm","-S","-n","-C",str(elf)],text=True).splitlines():
        row = line.split(maxsplit=3)
        if len(row) == 4 and row[3] in found:
            found[row[3]].append((int(row[0],16),int(row[1],16)))
    require(all(len(v)==1 and v[0][1]>0 for v in found.values()), "Missing/ambiguous exact kernel symbol")
    symbols = {name: values[0] for name,values in found.items()}
    start,size = symbols["kernel_main"]
    shell = symbols["main::smp::shell"][0]
    disasm = subprocess.check_output(["objdump","-d","-C",f"--start-address={start}",f"--stop-address={start+size}",str(elf)],text=True)
    calls = re.findall(r"(?m)^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+){5})call\s+([0-9a-f]+)\s+<main::smp::shell>\s*$",disasm)
    require(len(calls)==1, "Expected one direct call of the real session")
    offset,raw,target = calls[0]
    offset=int(offset,16); raw=bytes.fromhex(raw)
    require(raw[0]==0xe8 and offset+5+int.from_bytes(raw[1:],"little",signed=True)==int(target,16)==shell,
            "Wrong session call encoding")
    roster, count, runtime = (symbols[n] for n in names[2:])
    require(roster[1]%8==0 and 0<roster[1]<=4096 and count[1]==8 and runtime[1]==1,"Invalid roster globals")
    return dict(entry=shell, call=offset, returned=offset+5, call_bytes=raw.hex(),
                roster=list(roster), count=list(count), runtime=list(runtime))


def prepare(build, commit, tree, signed_sha, cpus, *, signed_image=None, unsigned_image=None, ram=256*1024*1024):
    build = Path(build)
    spec = importlib.util.spec_from_file_location("kernel_debug", Path(__file__).with_name("kernel-debug.py"))
    debug = importlib.util.module_from_spec(spec); spec.loader.exec_module(debug)
    receipt = json.loads((build/"build-provenance.json").read_text())
    proof_path = build/"debug/kernel-link.json"
    require(receipt["source_commit"]==commit and receipt["source_tree"]==tree and receipt["source_clean"] is True and
            receipt["kernel_link"]=="canonical-dwarf-split-v1" and receipt["kernel_link_sha256"]==sha(proof_path.read_bytes()),
            "Stale or wrong canonical link")
    proof = debug.verify_signed(build)
    require(proof==json.loads(proof_path.read_text()),"Wrong canonical kernel/debug identity")
    elf=build/"kernel.elf"
    require((signed_image is None)==(unsigned_image is None),"Incomplete actual signed image pair")
    if signed_image is None:
        require(proof["signed_sha256"]==signed_sha,"Wrong ordinary signed image")
    else:
        # The staged archive may differ; the executable kernel may not.
        # Existing image verifiers independently check the certificate and
        # archive contract. Here bind the observed code to the actual ESP.
        signed=Path(signed_image).read_bytes()
        require(sha(signed)==signed_sha,"Wrong actual signed image hash")
        images=debug.load_script("verify-supervisor-image")
        sections=images.signed_payload(Path(unsigned_image).read_bytes(),signed)
        require(sections[".kernel"][1]==elf.read_bytes(),"Staged image uses a different kernel")
    require(cpus in (1,2,4,8) and ram in (256*1024*1024,512*1024*1024),"Unsupported observer configuration")
    full=build/"debug/kernel.full.elf"
    layout=layout_from_dwarf(subprocess.check_output(["readelf","--debug-dump=info",str(full)],text=True,env=dict(os.environ,LC_ALL="C")))
    sites=elf_sites(elf)
    rx=[p for p in proof["segments"] if p["kind"]==1 and p["flags"]==5]
    require(len(rx)==1 and all(rx[0]["va"] <= sites[key] < rx[0]["va"]+rx[0]["filesz"] for key in ("entry","call","returned")),"Invalid executable session range")
    return dict(contract=CONTRACT,allocator_layout=ALLOCATOR_LAYOUT,commit=commit,tree=tree,signed_sha256=signed_sha,cpus=cpus,
                kernel_sha256=proof["distribution_sha256"],layout=layout,sites=sites,rx=rx[0],ram=ram)


def field(raw, layout, name, width=8):
    start=layout[name]
    require(0<=start<=len(raw)-width,"Truncated raw field")
    return int.from_bytes(raw[start:start+width],"little")


def geometry(shared, config):
    l=config["layout"]; s=l["SharedFrames"]; f=l["Frames"]
    require(len(shared)==s["size"] and field(shared,s,"locked",1)==0,"Allocator lock is not quiescent")
    off=s["frames"]+l["UnsafeCell<main::frames::Frames>"]["value"]
    raw=shared[off:off+f["size"]]
    result={}
    require(config.get("allocator_layout")==ALLOCATOR_LAYOUT,"Wrong allocator address representation")
    for key,name,width in (("free","&mut [usize]",8),("refs","&mut [u16]",2),
                           ("regions","&mut [usize]",8)):
        d=l[name]; part=raw[f[key]:f[key]+d["size"]]
        addr=field(part,d,"data_ptr"); count=field(part,d,"length")
        maximum=config["ram"]//4096 * (3 if key=="regions" else 1)
        require(addr>0 and addr%width==0 and 0<count<=maximum and addr+count*width<=config["ram"],"Invalid allocator RAM slice")
        result[key]=[addr,count]
    a,n=result["free"]; b,m=result["refs"]; c,k=result["regions"]
    require(a%4096==0 and b==a+n*8 and n==(m+63)//64 and
            c==(b+m*2+7)&~7 and k%3==0,"Invalid complete bitmap/refcount/region geometry")
    result.update({key:field(raw,f,key) for key in ("available","next_word","kernel_root")})
    require(0<result["kernel_root"]<config["ram"] and result["kernel_root"]%4096==0,"Invalid kernel CR3")
    return result


def decode(raw, config):
    l=config["layout"]; sites=config["sites"]; cpu=l["Cpu"]
    roster=bytes.fromhex(raw["roster"]); shared=bytes.fromhex(raw["shared"])
    require(len(roster)==sites["roster"][1] and raw["online"]==config["cpus"] and raw["runtime"]==0,"Wrong runtime/roster state")
    pointers=[v[0] for v in struct.iter_unpack("<Q",roster) if v[0]]
    require(len(pointers)==len(set(pointers))==config["cpus"] and all(p%4096==0 and 0<p<config["ram"] for p in pointers),"Invalid CPU roster pointers")
    require(raw["gs"] in pointers and raw["cs"]==8 and raw["flags"]&0x200==0 and raw["rx_sha256"]==config["rx"]["sha256"],"Wrong stopped kernel context")
    require(set(raw["cpus"])=={str(p) for p in pointers},"Incomplete raw CPU images")
    apics={}
    for p in pointers:
        data=bytes.fromhex(raw["cpus"][str(p)])
        require(len(data)==cpu["size"] and field(data,cpu,"self_address")==p and
                field(data,cpu,"shared_frames")==raw["allocator"] and field(data,cpu,"fRuntimeReady",1)==int(p!=raw["gs"]),"Wrong CPU/allocator ownership")
        apics[p]=field(data,cpu,"expected_id",4)
    require(len(set(apics.values()))==config["cpus"] and (raw["allocator"]-l["SmpStorage"]["frames"])%4096==0 and 0<raw["allocator"]<config["ram"],"Invalid shared allocator identity")
    g=geometry(shared,config)
    require(raw["cr3"]==g["kernel_root"],"Wrong actual kernel address space")
    bitmap=bytes.fromhex(raw["bitmap"]); refs=bytes.fromhex(raw["refs"])
    regions=bytes.fromhex(raw["regions"])
    require(len(bitmap)==g["free"][1]*8 and len(refs)==g["refs"][1]*2 and
            len(regions)==g["regions"][1]*8,"Truncated physical allocator data")
    spans=list(struct.iter_unpack("<QQQ",regions))
    packed=0; previous=0
    for first,end,offset in spans:
        require(previous<first<end<=config["ram"]//4096 and offset==packed,
                "Invalid or aliased packed physical region")
        packed+=end-first
        previous=end
    require(packed==g["refs"][1],"Physical regions do not cover complete packed allocator")
    # The metadata itself must be in managed RAM and every page of it
    # unavailable to callers, including the region table and alignment pad.
    meta_first=g["free"][0]//4096
    meta_end=(g["regions"][0]+g["regions"][1]*8+4095)//4096
    owners=[(first,end,offset) for first,end,offset in spans if first<=meta_first<meta_end<=end]
    require(len(owners)==1,"Allocator metadata outside a single physical span")
    first,_,offset=owners[0]
    for page in range(meta_first,meta_end):
        index=offset+page-first
        require(not (bitmap[index//8] & (1<<(index%8))) and
                refs[index*2:index*2+2]==b"\0\0","Allocator metadata is free or referenced")
    bits=int.from_bytes(bitmap,"little"); m=g["refs"][1]
    require(bits>>m==0 and bits.bit_count()==g["available"]>0 and 0<=g["next_word"]<g["free"][1] and
            not any(bitmap[:g["next_word"]*8]),"Invalid allocator count/cursor/tail")
    for i,(n,) in enumerate(struct.iter_unpack("<H",refs)):
        require(not n or not (bitmap[i//8] & (1<<(i%8))),"A free frame has a live reference")
    return dict(apics=sorted(apics.values()),bsp=apics[raw["gs"]],allocator=raw["allocator"],geometry=g,
                bitmap_sha256=sha(bitmap),refs_sha256=sha(refs),regions_sha256=sha(regions))


def verify_pair(config, before, after, base, apics, bsp):
    s=config["sites"]
    require(before["pc"]==base+s["entry"] and before["return_pc"]==base+s["returned"] and
            after["pc"]==before["return_pc"] and after["sp"]==before["sp"]+8 and before["gs"]==after["gs"] and
            before["host_ns"]<after["host_ns"] and before["threads"]==after["threads"] and len(before["threads"])==config["cpus"] and
            len({tuple(t) for t in before["threads"]})==config["cpus"] and before["thread"]==after["thread"] and
            before["thread"] in before["threads"],"Wrong actual session boundary or thread set")
    a,b=decode(before,config),decode(after,config)
    require(a["apics"]==b["apics"]==sorted(apics) and a["bsp"]==b["bsp"]==bsp and a["allocator"]==b["allocator"],"Changed hardware/allocator identity")
    require({k:v for k,v in a["geometry"].items() if k!="next_word"}=={k:v for k,v in b["geometry"].items() if k!="next_word"} and
            before["bitmap"]==after["bitmap"] and before["refs"]==after["refs"] and
            before["regions"]==after["regions"],"Physical frame/reference leak, changed region map or unexpected free across session")
    return dict(contract=CONTRACT,result="pass",source_commit=config["commit"],source_tree=config["tree"],signed_sha256=config["signed_sha256"],
                allocator_layout=ALLOCATOR_LAYOUT,apics=a["apics"],bsp=bsp,available=a["geometry"]["available"],
                bitmap_sha256=a["bitmap_sha256"],refs_sha256=a["refs_sha256"],regions_sha256=a["regions_sha256"])


def read_proof(destination, config, roster, cpu_ids, bsp):
    destination=Path(destination)
    files={key:destination/name for key,name in (
        ("request_sha256","frames-request.json"),("before_sha256","frames-entry.json"),
        ("after_sha256","frames-returned.json"),("roster_sha256","frames-qmp.json"))}
    require(json.loads(files["request_sha256"].read_text())==config and
            json.loads(files["roster_sha256"].read_text())==roster,"Mismatched capture identity")
    proof=verify_pair(config,json.loads(files["before_sha256"].read_text()),
                      json.loads(files["after_sha256"].read_text()),config["base"],cpu_ids,bsp)
    proof.update({key:sha(path.read_bytes()) for key,path in files.items()})
    return proof


def session_bsp(log):
    values=re.findall(rb"(?m)^AGENTOS TASK BSP APIC=([0-9a-f]{16}) TIMER-WAKES=0000000000000003\r?$",log)
    require(len(values)==1,"Missing unique actual BSP")
    return int(values[0],16)


def replay(root, destination, commit, signed_sha, cpus, accel, signed_image, unsigned_image, *, ram=256*1024*1024):
    root=Path(root); destination=Path(destination)
    spec=importlib.util.spec_from_file_location("frame_cpu_evidence",Path(__file__).with_name("verify-basic-smp.py"))
    cpu=importlib.util.module_from_spec(spec); spec.loader.exec_module(cpu)
    tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=root,text=True).strip()
    config=prepare(root/"build",commit,tree,signed_sha,cpus,signed_image=signed_image,unsigned_image=unsigned_image,ram=ram)
    log=(destination/"com1.log").read_bytes()
    boundaries=log.split(b"AGENTOS USER START PID=")
    require(len(boundaries)==2,"Missing unique real PID1 boundary")
    config["base"]=pre_session_base(boundaries[0])
    require(config["base"] is not None,"Missing runtime relocation diagnostic")
    roster=json.loads((destination/"frames-qmp.json").read_text())
    return read_proof(destination,config,roster,cpu.qmp_session_ids(roster,cpus,accel),session_bsp(log))


class SessionObserver:
    """One read-only host observer, shared by all interactive QEMU drivers."""
    def __init__(self,root,destination,commit,signed_sha,cpus,accel,signed_image,unsigned_image,*,ram=256*1024*1024,socket_name="frames-gdb.sock",preemption=False):
        self.root=Path(root); self.destination=Path(destination); self.cpus=cpus; self.accel=accel
        self.preemption=preemption
        tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=self.root,text=True).strip()
        self.config=prepare(self.root/"build",commit,tree,signed_sha,cpus,signed_image=signed_image,unsigned_image=unsigned_image,ram=ram)
        self.socket=self.destination/socket_name
        require(len(os.fsencode(self.socket))<108,"External frame observer socket path too long")
        self.socket.unlink(missing_ok=True)
        for name in ("frames-entry.json","frames-returned.json","frames-request.json","frames-gdb.log","frames-qmp.json"):
            (self.destination/name).unlink(missing_ok=True)
        self.process=None
        spec=importlib.util.spec_from_file_location("frame_cpu_evidence",Path(__file__).with_name("verify-basic-smp.py"))
        self.cpu=importlib.util.module_from_spec(spec); spec.loader.exec_module(self.cpu)
        self.roster=None

    def qemu_options(self):
        return ["-chardev",f"socket,id=framesgdb,path={self.socket},server=on,wait=off","-gdb","chardev:framesgdb"]

    def poll(self,log):
        if self.process is not None:
            require(self.process.poll() is None,"External frame observer exited before session completion; see frames-gdb.log")
            return
        base=pre_session_base(log)
        if base is None:
            return
        self.config["base"]=base
        request=self.destination/"frames-request.json"
        save(request,self.config)
        script=self.root/"scripts/session-frames-evidence.py"
        expression="exec(compile(open("+repr(str(script))+").read(), 'session-frames-evidence.py', 'exec'), {'__name__':'__session_frames_gdb__'})"
        environment=dict(os.environ,AGENTOS_FRAME_REQUEST=str(request))
        environment.pop("AGENTOS_PREEMPTION_OBSERVER",None)
        if self.preemption:
            environment["AGENTOS_PREEMPTION_OBSERVER"]=str(self.root/"scripts/preemption-observer.py")
        with (self.destination/"frames-gdb.log").open("wb") as debug_log:
            self.process=subprocess.Popen(["gdb","-nx","-nh","-batch",
                "-ex","set pagination off","-ex","set confirm off","-ex","set non-stop off",
                "-ex","set architecture i386:x86-64","-ex",f"target remote {self.socket}",
                "-ex","python "+expression],cwd=self.root,stdout=debug_log,stderr=subprocess.STDOUT,
                env=environment)

    def ready(self,qmp):
        require(self.process is not None and self.process.poll() is None and
                (self.destination/"frames-entry.json").is_file(),"Missing pre-PID1 full allocator capture")
        self.roster=self.cpu.capture_session_cpus(qmp,self.cpus,qmp.execute("query-kvm"),self.accel)
        save(self.destination/"frames-qmp.json",self.roster)

    def finish(self,log):
        require(self.process is not None and self.process.wait(timeout=15)==0,"External frame observer failed; see frames-gdb.log")
        require(self.roster is not None,"Missing actual CPU roster")
        proof=read_proof(self.destination,self.config,self.roster,
                         self.cpu.qmp_session_ids(self.roster,self.cpus,self.accel),session_bsp(log))
        print("Actual external session frame evidence:",json.dumps(proof,sort_keys=True),flush=True)
        return proof

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)


def capture_gdb():
    import gdb
    request=Path(os.environ["AGENTOS_FRAME_REQUEST"])
    config=json.loads(request.read_text()); out=request.parent; base=config["base"]; sites=config["sites"]
    def read(addr,length):
        return bytes(gdb.selected_inferior().read_memory(addr,length))
    def reg(name):
        return int(gdb.parse_and_eval("$"+name)) & ((1<<64)-1)
    def snapshot(point):
        threads=gdb.selected_inferior().threads()
        require(len(threads)==config["cpus"] and all(t.is_stopped() for t in threads),"Not an all-stop guest capture")
        pc,sp,gs=reg("rip"),reg("rsp"),reg("gs_base")
        require(pc==base+sites[point],"Did not reach actual session boundary")
        roster=read(base+sites["roster"][0],sites["roster"][1]); l=config["layout"]; c=l["Cpu"]
        pointers=[v[0] for v in struct.iter_unpack("<Q",roster) if v[0]]
        require(len(pointers)==len(set(pointers))==config["cpus"] and gs in pointers and all(0<p<config["ram"] and p%4096==0 for p in pointers),"Invalid live CPU roster")
        cpus={str(p):read(p,c["size"]).hex() for p in pointers}
        allocator=field(bytes.fromhex(cpus[str(gs)]),c,"shared_frames")
        require(0<allocator<config["ram"] and (allocator-l["SmpStorage"]["frames"])%4096==0,"Invalid shared allocator address")
        shared=read(allocator,l["SharedFrames"]["size"]); g=geometry(shared,config)
        raw=dict(pc=pc,sp=sp,gs=gs,cs=reg("cs"),flags=reg("eflags"),cr3=reg("cr3"),host_ns=time.monotonic_ns(),threads=sorted(list(t.ptid) for t in threads),thread=list(gdb.selected_thread().ptid),
                 roster=roster.hex(),cpus=cpus,allocator=allocator,shared=shared.hex(),
                 online=int.from_bytes(read(base+sites["count"][0],8),"little"),runtime=read(base+sites["runtime"][0],1)[0],
                 rx_sha256=sha(read(base+config["rx"]["va"],config["rx"]["filesz"])),
                 bitmap=read(g["free"][0],g["free"][1]*8).hex(),refs=read(g["refs"][0],g["refs"][1]*2).hex(),
                 regions=read(g["regions"][0],g["regions"][1]*8).hex())
        if point=="entry": raw["return_pc"]=int.from_bytes(read(sp,8),"little")
        decode(raw,config)
        save(out/("frames-"+point+".json"),raw)
    for point in ("entry","returned"):
        bp=gdb.Breakpoint(f"*{base+sites[point]:#x}",type=gdb.BP_HARDWARE_BREAKPOINT,internal=True)
        gdb.execute("continue",to_string=True)
        snapshot(point); bp.delete()
        # The ordinary observer remains unchanged. Only the separately staged
        # preemption driver may request an additional read-only runtime proof.
        if point=="entry" and os.environ.get("AGENTOS_PREEMPTION_OBSERVER"):
            script=Path(os.environ["AGENTOS_PREEMPTION_OBSERVER"])
            spec=importlib.util.spec_from_file_location("runtime_preemption_observer",script)
            observer=importlib.util.module_from_spec(spec); spec.loader.exec_module(observer)
            observer.observe_gdb(config,out)
    gdb.execute("detach",to_string=True)


if __name__=="__session_frames_gdb__":
    capture_gdb()
