"""Host-only, current-layout GDB observation of actual local timer switches.

Use the same canonical signed kernel and session frame observer. No guest
writes, injected IRQs, affinity changes, or test-specific kernel interfaces.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import time

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("preemption_layout",HERE/"preemption-layout.py")
layout=importlib.util.module_from_spec(spec); spec.loader.exec_module(layout)
require=layout.require
word=layout.word
CONTRACT="external-runtime-preemption-v3-ac"
PREVIOUS_CONTRACT="external-runtime-preemption-v2"
HISTORICAL_CONTRACT="external-runtime-preemption-v1"
AC=1<<18
CHAIN=6


def profile(cpus,contract=CONTRACT):
    require(cpus in (1,2,4,8) and contract in (CONTRACT,PREVIOUS_CONTRACT,HISTORICAL_CONTRACT),"Unsupported evidence profile")
    tags={chr(65+i): ([0x76543210fedcba98,0x8877665544332211] if i==1 else
          [0x1122334455667788^(i*0x0101010101010101),0x89abcdef01234567^(i*0x0001000100010001)])
          for i in range(2*cpus)}
    # The older 67M-iteration low-CPU workload outlasted its guest
    # deadline after the required IRQ chains had already completed.
    # Preserve the exact old replay bound, not a historical PASS claim.
    iterations=(0x4000000 if contract==HISTORICAL_CONTRACT else 0x400000) if cpus in (1,2) else 0x100000
    return tags,iterations


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path,value):
    temporary=path.with_suffix(path.suffix+".tmp")
    temporary.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    temporary.replace(path)


def raw(value,size):
    data=bytes.fromhex(value)
    require(len(data)==size,"Truncated raw capture")
    return data


def qmp_map(record,cpus):
    require(record["accelerator"]=="tcg" and record["kvm"]["enabled"] is False,"Wrong actual accelerator")
    rows=record["cpus"]
    require(len(rows)==cpus and all(type(c["cpu-index"]) is int and c["cpu-index"]>=0 and
        type(c["thread-id"]) is int and c["thread-id"]>0 and c["target"]=="x86_64" and
        isinstance(c["qom-path"],str) and c["qom-path"] and
        type(c["apic-id"]) is int and 0<=c["apic-id"]<=0xffffffff for c in rows),"Invalid actual QMP roster")
    for key in ("cpu-index","thread-id","qom-path","apic-id"):
        require(len({c[key] for c in rows})==cpus,"Repeated actual QMP identity: "+key)
    return {c["cpu-index"]:c["apic-id"] for c in rows}


def thread_packet(ptid):
    require(len(ptid)==3 and all(type(v) is int for v in ptid) and ptid[0]>0 and ptid[1]>0 and ptid[2]==0,
            "Unsupported remote GDB thread")
    return "qThreadExtraInfo,p%x.%x"%(ptid[0],ptid[1])


def thread_index(response):
    m=re.search(r'(?m)^received:\s*"([0-9a-fA-F]+)"\s*$',response)
    require(m is not None,"Missing actual remote thread metadata")
    name=bytes.fromhex(m[1]).decode("ascii")
    m=re.fullmatch(r"CPU#([0-9]+) \[(?:halted *|running)\]",name)
    require(m is not None,"Unexpected remote thread metadata: "+name)
    return int(m[1])


def bind(config,ready):
    n=config["cpus"]; p=config["preflight"]; c=p["layout"]["cpu"]
    qmp=qmp_map(config["qmp"],n)
    require(config["contract"] in (CONTRACT,PREVIOUS_CONTRACT,HISTORICAL_CONTRACT) and p["contract"]=="preemption-layout-v1" and
            ready["site"]==config["base"]+p["sites"]["site"] and ready["hardware"] is True and
            ready["runtime"]==1 and ready["online"]==n and ready["rx_sha256"]==p["rx"]["sha256"] and
            ready["threads"]==n and type(ready["armed_ns"]) is int and ready["armed_ns"]>0,
            "Wrong runtime code/observer identity")
    size=p["sites"]["symbols"]["main::smp::gCpus"][1]
    table=raw(ready["kernel_roster"],size)
    pointers=[word(table,i) for i in range(0,size,8) if word(table,i)]
    require(len(pointers)==len(set(pointers))==n and all(0<a<=config["ram"]-4096 and a%4096==0 for a in pointers),
            "Invalid registered kernel CPU pointers")
    result={}
    for b in ready["bindings"]:
        ptid=tuple(b["thread"]); index=thread_index(b["response"]); cpu=b["cpu"]
        image=raw(b["identity"],c["size"])
        require(b["packet"]==thread_packet(ptid) and index==b["cpu_index"] and index in qmp and
                b["apic"]==qmp[index] and cpu in pointers and {b["gs_base"],b["kernel_gs_base"]}=={0,cpu} and
                word(image,c["self_address"])==cpu and word(image,c["apic"],4)==qmp[index] and
                word(image,c["ready"],1)==1 and ptid not in result,"GDB/QMP/GS/kernel roster mismatch")
        result[ptid]=(index,qmp[index],cpu)
    require(len(result)==n and {v[0] for v in result.values()}==set(qmp) and
            {v[2] for v in result.values()}==set(pointers),"Incomplete one-to-one CPU binding")
    return result


class Scan:
    def __init__(self,config,ready,identities=None,bounds=None):
        self.config=config; self.bound=bind(config,ready)
        self.layout=config["preflight"]["layout"]
        self.tags,self.iterations=profile(config["cpus"],config["contract"])
        self.windows=config["windows"]
        require(set(self.windows)==set(self.tags) and all(len(v)==3 and len(set(v))==3 for v in self.windows.values()) and
                len({pc for v in self.windows.values() for pc in v})==3*len(self.tags),"Missing/overlapping worker windows")
        self.identities=identities; self.bounds=bounds
        if identities is not None:
            require(set(identities)==set(self.tags) and len({v[0] for v in identities.values()})==len(self.tags) and
                    len({v[2] for v in identities.values()})==len(self.tags) and len({v[1] for v in identities.values()})==1,
                    "Wrong authenticated worker roster")
        self.local={v[1]:[] for v in self.bound.values()}
        self.candidates={a:{} for a in self.local}
        self.last_irq={}; self.last_ns=ready["armed_ns"]; self.seen=0
        self.last_stop=None

    def feed(self,row):
        p=self.config["preflight"]; c=self.layout["cpu"]
        ptid=tuple(row["thread"])
        require(ptid in self.bound,"Unbound stopped thread")
        index,apic,cpu=self.bound[ptid]
        image=raw(row["cpu_image"],c["size"])
        require(row["seq"]==self.seen+1 and row["host_ns"]>=self.last_ns and
                row["cpu_index"]==index and row["apic"]==apic and row["cpu"]==row["gs_base"]==cpu and
                row["kernel_gs_base"]==0 and row["cs"]==8 and row["pc"]==self.config["base"]+p["sites"]["site"] and
                row["online"]==self.config["cpus"] and row["runtime"]==1 and row["eflags"]&0x200==0 and
                word(image,c["self_address"])==cpu and word(image,c["apic"],4)==apic and
                word(image,c["ready"],1)==1 and row["irq"]==word(image,c["irq"])>0,
                "Wrong actual runtime IRQ stop, order or CPU identity")
        if self.config["contract"]==CONTRACT:
            # Applies to every real timer stop, not just the selected
            # worker chains. An AC violation cannot be filtered away.
            require(row["eflags"]&AC==0,"Actual supervisor timer return retains AC")
        self.seen+=1; self.last_ns=row["host_ns"]
        irq=row["irq"]; previous=self.last_irq.get(apic)
        stop={k:v for k,v in row.items() if k not in ("seq","host_ns")}
        if irq==previous:
            # QEMU/GDB can report the identical all-stop breakpoint twice.
            # Preserve both raw records, but only the immediately preceding,
            # entirely identical capture may be ignored. It is not a new IRQ
            # or evidence of progress and cannot extend a local chain.
            require(stop==self.last_stop,"Repeated/reversed local IRQ")
            return
        require(previous is None or irq>previous,"Repeated/reversed local IRQ")
        self.last_stop=stop
        self.last_irq[apic]=irq
        chain=self.local[apic]
        if previous is not None and irq!=previous+1:
            chain.clear()
        if self.bounds is not None and not self.bounds[0]<=row["host_ns"]<=self.bounds[1]:
            chain.clear(); return
        try:
            pages={int(a):raw(v,self.layout["page"]["size"]) for a,v in row["pages"].items()}
            require(len(pages)==len(row["pages"]),"Duplicate raw page identity")
            a,b=layout.switch_pair(self.layout,image,pages,row,self.windows,self.tags,self.iterations,self.config["ram"])
            if self.config["contract"]==CONTRACT:
                flags=self.layout["context"]["flags"]
                require(all(word(bytes.fromhex(v["context"]),flags)&AC for v in (a,b)),
                        "Interrupted user context lost AC")
            if self.identities is not None:
                require(all((v["pid"],v["parent"],v["cr3"])==tuple(self.identities[v["label"]]) for v in (a,b)),
                        "Foreign worker identity")
        except (ValueError,KeyError,TypeError,OverflowError):
            # An intervening nonqualifying timer cannot bridge a chain.
            chain.clear(); return
        if chain:
            prior=chain[-1]; pa,pb=prior["out"],prior["next"]
            identity=lambda v:tuple(v[k] for k in ("label","pid","parent","cr3","address","moves"))
            # The incoming complete context must be the prior saved outgoing
            # context, byte for byte. The resumed worker must actually advance
            # its syscall-free RCX loop, with its original GPR/XMM and identity.
            if irq!=prior["irq"]+1 or identity(a)!=identity(pb) or a["remaining"]>=pb["remaining"] or b!=pa:
                chain.clear()
        chain.append(dict(seq=row["seq"],irq=irq,apic=apic,out=a,next=b))
        if len(chain)>CHAIN:
            del chain[0]
        if len(chain)==CHAIN:
            key=tuple(sorted((v["label"],v["pid"],v["parent"],v["cr3"]) for v in (a,b)))
            self.candidates[apic].setdefault(key,list(chain))

    def selection(self):
        order=sorted(self.candidates,key=lambda a:len(self.candidates[a]))
        if any(not self.candidates[a] for a in order):
            return None
        def search(i,labels,pids,roots,cr3s,selected):
            if i==len(order):
                return selected if labels==set(self.tags) and len(roots)==1 else None
            apic=order[i]
            for key,chain in self.candidates[apic].items():
                ls={v[0] for v in key}; ps={v[1] for v in key}; rs={v[2] for v in key}; cs={v[3] for v in key}
                if labels&ls or pids&ps or cr3s&cs or len(roots|rs)!=1:
                    continue
                found=search(i+1,labels|ls,pids|ps,roots|rs,cr3s|cs,{**selected,str(apic):chain})
                if found is not None:
                    return found
            return None
        return search(0,set(),set(),set(),set(),{})


def verify(config,ready,rows,identities,bounds):
    require(ready["armed_ns"]<=bounds[0]<bounds[1],"Wrong actual foreground interval")
    scan=Scan(config,ready,identities,bounds)
    for row in rows:
        scan.feed(row)
    chains=scan.selection()
    require(chains is not None,"Missing six consecutive real local IRQ switches for every CPU and worker")
    return chains


def capture_pair(read,l,image,row,ram):
    """Capture only kernel-owned queue pages and known guarded stack contexts."""
    c,q,page,t,ctx=(l[k] for k in ("cpu","queue","page","task","context"))
    queue=image[c["queue"]:c["queue"]+q["size"]]
    row["pages"]={}
    if word(image,c["lock"],1)!=0 or word(queue,q["active"],1)!=1:
        return
    cur,ret=(layout.option(queue,q[k]) for k in ("current","fRetiring"))
    if cur is None or ret is None:
        return
    nxt,prev=word(cur,0),word(ret,0)
    if nxt==prev or row["rsp"]==row["rax"]:
        return
    owner=queue[q["slots"]:]; pages={}
    wanted=max(nxt,prev)-q["inline"]["count"]
    address=word(owner,q["head"])
    while wanted>=0:
        require(0<address<=ram-4096 and address%4096==0 and address not in pages,"Invalid live task-page pointer")
        data=read(address,page["size"])
        pages[address]=data
        wanted-=page["slots"]["count"]
        address=word(data,page["next"])
    row["pages"]={str(a):v.hex() for a,v in pages.items()}
    for index,reg,key in ((prev,"rsp","out_context"),(nxt,"rax","next_context")):
        task=layout.task_slot(l,image,pages,index,ram)
        if task is None or word(task,t["runnable"],1)!=1 or word(task,t["ran"],1)!=1:
            continue
        proc=layout.option(task,t["process"])
        if proc is None or layout.option(proc,t["process_layout"]["status"]) is not None:
            continue
        base=word(task,t["stack_base"]); n=t["stack_pages"]; address=row[reg]
        if (0xffff800000000000<base<0xffff800000000000+4096*(n+2)*4096 and
                (base-0xffff800000000000)%((n+2)*4096)==4096 and
                address==word(task,t["context"])==base+n*4096-ctx["size"]):
            row[key]=read(address,ctx["size"]).hex()


def observe_gdb(frame_config,dest):
    """Called by the session observer between actual entry and returned stops."""
    import gdb
    dest=Path(dest); bootstrap=json.loads((dest/"preemption-bootstrap.json").read_text())
    p=bootstrap["preflight"]; base=frame_config["base"]; n=frame_config["cpus"]
    require(bootstrap["contract"]==CONTRACT and bootstrap["cpus"]==n and bootstrap["ram"]==frame_config["ram"] and
            bootstrap["signed_sha256"]==frame_config["signed_sha256"] and p["source_commit"]==frame_config["commit"] and
            p["source_tree"]==frame_config["tree"] and p["kernel_sha256"]==frame_config["kernel_sha256"] and
            p["rx"]==frame_config["rx"],"Wrong actual signed session identity")
    symbols=p["sites"]["symbols"]; site=base+p["sites"]["site"]
    for name,key in (("main::smp::gCpus","roster"),("main::smp::gOnlineCount","count"),("main::smp::gRuntimeEnabled","runtime")):
        require(symbols[name]==frame_config["sites"][key],"Inconsistent signed kernel symbols")
    def read(addr,size):
        return bytes(gdb.selected_inferior().read_memory(addr,size))
    def reg(name):
        return int(gdb.parse_and_eval("$"+name))&((1<<64)-1)
    def global_raw(name):
        addr,size=symbols["main::smp::"+name]
        return read(base+addr,size)
    def advance():
        gdb.execute("continue",to_string=True)
        threads=gdb.selected_inferior().threads()
        require(len(threads)==n and all(t.is_stopped() for t in threads) and reg("rip")==site,
                "Not the actual all-stop timer return")
        return threads
    require(gdb.parameter("non-stop") is False,"All-stop GDB required")
    bp=gdb.Breakpoint(f"*{site:#x}",type=gdb.BP_HARDWARE_BREAKPOINT,internal=True)
    try:
        # Bootstrap from normal timer interrupts. Host publishes the real
        # QMP roster only after ordinary SHELL READY, not from a guest hook.
        request=dest/"preemption-request.json"
        for _ in range(1500*n):
            threads=advance()
            if request.is_file():
                break
        else:
            raise ValueError("Host never armed foreground observation")
        config=json.loads(request.read_text())
        require(config==dict(bootstrap,base=base,qmp=config["qmp"]),"Changed foreground request")
        c=p["layout"]["cpu"]; table=global_raw("gCpus")
        pointers={word(table,i) for i in range(0,len(table),8)}-{0}
        require(len(pointers)==n and all(0<a<=config["ram"]-4096 and a%4096==0 for a in pointers),"Invalid live CPU roster")
        qmp=qmp_map(config["qmp"],n); selected=gdb.selected_thread(); bindings=[]
        for thread in threads:
            thread.switch()
            ptid=thread.ptid; packet=thread_packet(ptid)
            response=gdb.execute("maintenance packet "+packet,to_string=True)
            index=thread_index(response)
            require(index in qmp,"Thread absent from QMP")
            gs,kgs=reg("gs_base"),reg("k_gs_base")
            found={gs,kgs}&pointers
            require(len(found)==1 and {gs,kgs}=={0,next(iter(found))},"Cannot bind kernel GS")
            cpu=next(iter(found))
            bindings.append(dict(thread=list(ptid),packet=packet,response=response,cpu_index=index,apic=qmp[index],
                                 cpu=cpu,gs_base=gs,kernel_gs_base=kgs,identity=read(cpu,c["size"]).hex()))
        selected.switch()
        ready=dict(site=site,hardware=True,threads=n,online=word(global_raw("gOnlineCount"),0),
                   runtime=word(global_raw("gRuntimeEnabled"),0,1),kernel_roster=table.hex(),bindings=bindings,
                   rx_sha256=sha(read(base+p["rx"]["va"],p["rx"]["filesz"])),armed_ns=time.monotonic_ns())
        scan=Scan(config,ready)
        save(dest/"preemption-ready.json",ready)
        found=None
        with (dest/"preemption-trace.jsonl").open("w",buffering=1) as stream:
            for seq in range(1,1500*n+1):
                if (dest/"preemption-stop").exists():
                    break
                advance()
                host_ns=time.monotonic_ns(); ptid=gdb.selected_thread().ptid
                require(ptid in scan.bound,"Unbound stopped GDB thread")
                index,apic,cpu=scan.bound[ptid]
                image=read(cpu,c["size"])
                row=dict(seq=seq,host_ns=host_ns,thread=list(ptid),cpu_index=index,apic=apic,cpu=cpu,
                         gs_base=reg("gs_base"),kernel_gs_base=reg("k_gs_base"),cs=reg("cs"),pc=reg("rip"),
                         rsp=reg("rsp"),rax=reg("rax"),cr3=reg("cr3"),eflags=reg("eflags"),
                         online=word(global_raw("gOnlineCount"),0),runtime=word(global_raw("gRuntimeEnabled"),0,1),
                         irq=word(image,c["irq"]),cpu_image=image.hex())
                capture_pair(read,p["layout"],image,row,config["ram"])
                stream.write(json.dumps(row,sort_keys=True)+"\n")
                scan.feed(row)
                found=scan.selection()
                if found is not None:
                    break
        save(dest/"preemption-result.json",dict(complete=found is not None,stops=scan.seen,
             armed_ns=ready["armed_ns"],end_ns=time.monotonic_ns(),last_irq=scan.last_irq))
    finally:
        bp.delete()
