"""Qualify KVM idle tracing on the existing signed runtime session.

The host observes only its own QEMU vCPU threads. Tracepoint access is
optional for this qualification, never a substitute for a missing acceptance
result. QMP counters alone cannot attribute open halt spans or IRQ vectors.
"""
import os
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import time

CONTRACT="passive-kvm-idle-observation-v1"
FIELDS={
    "kvm_exit":{"exit_reason":4,"guest_rip":8,"isa":4,"vcpu_id":4},
    "kvm_entry":{"vcpu_id":4,"rip":8},
    "kvm_inj_virq":{"vector":4,"soft":1,"reinjected":1},
    "kvm_vcpu_wakeup":{"ns":8,"waited":1,"valid":1},
}
COUNTERS=("halt_exits","halt_wakeup","halt_wait_ns","halt_poll_success_ns","halt_poll_fail_ns","irq_injections")
COMMON={"common_type":2,"common_pid":4}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def save(path,value):
    temporary=path.with_suffix(path.suffix+".tmp")
    temporary.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    temporary.replace(path)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parse_format(text,name,event_id):
    require(re.search(r"(?m)^name:\s*"+re.escape(name)+r"\s*$",text) is not None and
            re.search(r"(?m)^ID:\s*"+str(event_id)+r"\s*$",text) is not None,"Wrong actual tracepoint format identity")
    found={}
    for declaration,offset,size,signed in re.findall(
            r"field:([^;]+);\s*offset:(\d+);\s*size:(\d+);\s*signed:([01]);",text):
        match=re.search(r"\b([A-Za-z_]\w*)$",declaration.strip())
        if match is None:
            continue
        key=match[1]
        require(key not in found,"Duplicate tracepoint field")
        found[key]=[int(offset),int(size),int(signed)]
    fields={}
    for key,width in (COMMON|FIELDS[name]).items():
        require(key in found and found[key][1]==width and
                found[key][0]+width<=4096,"Unknown actual tracepoint field: "+name+"/"+key)
        fields[key]=found[key]
    spans=[(offset,offset+size) for offset,size,_ in fields.values()]
    require(all(a[1]<=b[0] for a,b in zip(sorted(spans),sorted(spans)[1:])),
            "Overlapping actual tracepoint fields")
    return dict(id=event_id,fields=fields,format=text)


def discover():
    errors=[]
    for path in (Path("/sys/kernel/tracing/events/kvm"),Path("/sys/kernel/debug/tracing/events/kvm")):
        try:
            result={}
            for name in FIELDS:
                event_id=int((path/name/"id").read_text().strip())
                require(0<event_id<65536,"Invalid tracepoint id")
                result[name]=parse_format((path/name/"format").read_text(),name,event_id)
            require(len({v["id"] for v in result.values()})==len(FIELDS),"Aliased tracepoints")
            return dict(result="available",path=str(path),events=result,errors=errors)
        except OSError as exc:
            errors.append(dict(path=str(path),errno=exc.errno,detail=str(exc)))
    return dict(result="unavailable",errors=errors)


def decode_sample(raw,name,fmt,pid,tid):
    require(len(raw)>=28,"Truncated raw perf sample")
    kind,misc,size,process,thread,ns,count=struct.unpack_from("<IHHIIQI",raw)
    require(kind==9 and size==len(raw) and process==pid and thread==tid and ns>0 and
            count<=len(raw)-28 and len(raw)-(28+count)<8,"Lost/throttled/malformed or foreign perf record")
    payload=raw[28:28+count]
    values={}
    for key,(off,width,signed) in fmt["fields"].items():
        require(off+width<=len(payload),"Truncated actual tracepoint payload")
        values[key]=int.from_bytes(payload[off:off+width],"little",signed=bool(signed))
    require(values.pop("common_type")==fmt["id"] and values.pop("common_pid")==tid,
            "Wrong actual kernel event identity")
    return dict(time_ns=ns,event=name,**values)


def replay(raw,formats,pid,tid):
    require(raw.endswith(b"\n"),"Incomplete collector output")
    lines=raw.decode("ascii").splitlines()
    require(len(lines)>=6,"Missing collector boundaries/counts")
    ready=re.fullmatch(r"READY (\d+) (\d+)",lines[0])
    stop=re.fullmatch(r"STOP (\d+) (\d+)",lines[-1])
    require(ready and stop and int(ready[1])==int(stop[1])==tid and
            0<int(ready[2])<int(stop[2]),"Wrong collector boundaries")
    by_id={v["id"]:(name,v) for name,v in formats.items()}
    seen={event_id:0 for event_id in by_id}; counts={}; events=[]
    for line in lines[1:-1]:
        count=re.fullmatch(r"COUNT (\d+) (\d+) (\d+) (\d+) (\d+)",line)
        if count:
            event_id,value,enabled,running,lost=map(int,count.groups())
            require(event_id in by_id and event_id not in counts and
                    value==seen[event_id] and lost==0 and 0<=running<=enabled,
                    "Incomplete/lost or unscheduled perf event")
            counts[event_id]=dict(value=value,enabled_ns=enabled,running_ns=running,lost=lost)
            continue
        sample=re.fullmatch(r"(\d+) (\d+) ([0-9a-f]+)",line)
        require(sample is not None,"Malformed collector record")
        event_id,seq=map(int,sample.groups()[:2])
        require(event_id in by_id and event_id not in counts and seq==seen[event_id]+1,
                "Missing/reordered perf sequence")
        name,fmt=by_id[event_id]
        event=decode_sample(bytes.fromhex(sample[3]),name,fmt,pid,tid)
        require(event["time_ns"]<=int(stop[2]),"Sample after collector stopped")
        events.append(event); seen[event_id]=seq
    require(set(counts)==set(by_id),"Missing independent event/loss totals")
    events.sort(key=lambda e:e["time_ns"])
    require(all(a["time_ns"]<b["time_ns"] for a,b in zip(events,events[1:])),
            "Ambiguous actual event ordering")
    identities={e["vcpu_id"] for e in events if "vcpu_id" in e}
    require(len(identities)<=1,"Ambiguous actual KVM vCPU identity")
    # A continuously parked AP may have no trace events after attachment.
    # Absence of a real identity is missing evidence, never proof of idleness.
    coverage=(len(identities)==1 and all(0<v["running_ns"]==v["enabled_ns"] for v in counts.values()))
    return dict(tid=tid,vcpu_id=next(iter(identities),None),coverage_complete=coverage,ready_ns=int(ready[2]),
                stop_ns=int(stop[2]),counts={by_id[k][0]:v for k,v in counts.items()},
                events=events,sha256=digest(raw))


def wake_candidates(trace,hlt,window):
    """Identify only observed HLT -> valid KVM wake -> IRQ injection -> entry.
    Injection is not independent proof of actual execution of the handler."""
    lo,hi=window
    require(trace["ready_ns"]<=lo<hi<=trace["stop_ns"],"Trace does not enclose interval")
    pending=None; result=[]; incomplete=0
    for e in trace["events"]:
        ns=e["time_ns"]; kind=e["event"]
        if kind=="kvm_exit":
            if pending is not None:
                incomplete+=1
            pending=None
            # VMX HLT=12; SVM HLT=0x78. Do not accept other exit reasons
            # or assume a next-RIP representation not demonstrated here.
            if (e["isa"],e["exit_reason"]) in ((1,12),(2,0x78)) and e["guest_rip"]==hlt:
                pending=dict(exit_ns=ns,isa=e["isa"],wake=None,irq=[])
        elif pending is not None and kind=="kvm_vcpu_wakeup":
            if pending["wake"] is not None:
                pending=None; incomplete+=1; continue
            if e["valid"]==1 and e["waited"] in (0,1) and 0<e["ns"]<=ns-pending["exit_ns"]:
                pending["wake"]=e
            else:
                pending=None; incomplete+=1
        elif pending is not None and kind=="kvm_inj_virq":
            pending["irq"].append(e)
        elif pending is not None and kind=="kvm_entry":
            wake=pending["wake"]; injections=pending["irq"]
            if (wake is not None and len(injections)==1 and
                    wake["time_ns"]<=injections[0]["time_ns"]<=ns and
                    injections[0]["soft"]==injections[0]["reinjected"]==0 and
                    0<=injections[0]["vector"]<=255 and e["rip"]==hlt+1):
                begin=pending["exit_ns"]; end=wake["time_ns"]
                overlap=max(0,min(hi,end)-max(lo,begin))
                result.append(dict(hlt_exit_ns=begin,wake_ns=end,entry_ns=ns,
                                   kvm_reported_halt_ns=wake["ns"],waited=bool(wake["waited"]),
                                   injected_vector=injections[0]["vector"],window_overlap_ns=overlap))
            else:
                incomplete+=1
            pending=None
    return dict(candidates=result,incomplete_sequences=incomplete+int(pending is not None),
                timer_injection_candidates=sum(c["injected_vector"]==0xe0 for c in result),
                quiet_timer_injection_candidates=sum(c["injected_vector"]==0xe0 and lo<c["wake_ns"]<=hi for c in result))


def qmp_rows(roster):
    require(roster["accelerator"]=="kvm" and roster["kvm"]["enabled"] is True,"Not actual KVM")
    rows=roster["cpus"]
    require(rows and all(type(c["cpu-index"]) is int and c["cpu-index"]>=0 and
            type(c["thread-id"]) is int and c["thread-id"]>0 and
            type(c["apic-id"]) is int and 0<=c["apic-id"]<=0xffffffff and
            c["target"]=="x86_64" and isinstance(c["qom-path"],str) and c["qom-path"] for c in rows),
            "Invalid actual QMP roster")
    for field in ("cpu-index","thread-id","apic-id","qom-path"):
        require(len({c[field] for c in rows})==len(rows),"Aliased actual QMP identity")
    return {c["qom-path"]:c for c in rows}


def stats_schema(schemas):
    rows=[s for s in schemas if s["provider"]=="kvm" and s["target"]=="vcpu"]
    require(len(rows)==1,"No unique actual KVM vCPU stats schema")
    result={}
    for s in rows[0]["stats"]:
        name=s["name"]
        if name not in COUNTERS:
            continue
        require(name not in result and s["type"]=="cumulative","Wrong KVM counter kind")
        if name.endswith("_ns"):
            require(s.get("unit")=="seconds" and s["exponent"]==-9 and s.get("base")==10,
                    "Unknown actual KVM time unit")
        else:
            require(s.get("unit") is None and s["exponent"]==0,"Unknown actual KVM count unit")
        result[name]=s
    require("halt_wait_ns" in result and "halt_exits" in result,"Missing actual KVM halt counters")
    return result


def stats_values(raw,roster,schema):
    paths=qmp_rows(roster); result={}
    for item in raw:
        path=item["qom-path"]
        require(item["provider"]=="kvm" and path in paths and path not in result,"Wrong KVM stats object")
        values={}
        for s in item["stats"]:
            if s["name"] in schema:
                n=s["name"]; v=s["value"]
                require(n not in values and type(v) is int and 0<=v<1<<64,"Invalid actual KVM statistic")
                values[n]=v
        require(set(values)==set(schema),"Incomplete actual KVM statistics")
        result[path]=values
    require(set(result)==set(paths),"Incomplete actual KVM statistic roster")
    return result


def deltas(before,after,roster,schema):
    a=stats_values(before,roster,schema); b=stats_values(after,roster,schema)
    result=[]
    for path,cpu in qmp_rows(roster).items():
        d={name:b[path][name]-a[path][name] for name in schema}
        require(all(v>=0 for v in d.values()),"KVM counters reset or decreased")
        # Counts are cumulative at completed events; open waits can straddle
        # both reads. Never call these differences interval HLT residency.
        result.append(dict(apic=cpu["apic-id"],thread_id=cpu["thread-id"],deltas=d))
    return result


class Observer:
    def __init__(self,root,dest,qmp,pid,roster,sites,base):
        self.root=Path(root); self.dest=Path(dest); self.qmp=qmp; self.pid=pid
        self.roster=roster; self.sites=sites; self.base=base; self.children=[]
        self.record=dict(contract=CONTRACT,result="incomplete",qemu_pid=pid,roster=roster,
                         sites=sites,base=base,host_kernel=os.uname().release,
                         guest_tsc_residency_verified=False,handler_execution_verified=False)
        self.schema=None; self.window=None
        self.formats=discover()
        self.record["tracepoint_access"]=self.formats
        self.persist()

    def persist(self):
        save(self.dest/"kvm-idle-observation.json",self.record)

    def snapshot(self,label):
        try:
            if self.schema is None:
                schemas=self.qmp.execute("query-stats-schemas",{"provider":"kvm"})
                self.record["qmp_schema_raw"]=schemas
                self.schema=stats_schema(schemas)
            before=time.monotonic_ns()
            raw=self.qmp.execute("query-stats",{"target":"vcpu","providers":[
                {"provider":"kvm","names":sorted(self.schema)}],"vcpus":list(qmp_rows(self.roster))})
            after=time.monotonic_ns()
            stats_values(raw,self.roster,self.schema)
            self.record[label]=dict(before_ns=before,after_ns=after,raw=raw)
        except (ValueError,RuntimeError,KeyError,OSError) as exc:
            self.record[label]=dict(unavailable=str(exc))
        self.persist()

    def start(self):
        if self.formats["result"]!="available":
            self.record["perf_access"]="unavailable"
            self.persist()
            return False
        formats=self.formats["events"]
        source=self.root/"scripts/tests/kvm-idle-perf.c"; exe=self.dest/"kvm-idle-perf"
        subprocess.run(["gcc-13","-std=c11","-O2","-Wall","-Wextra","-Werror",
                        "-o",str(exe),str(source)],check=True)
        self.record["collector_source_sha256"]=digest(source.read_bytes())
        self.record["collector_sha256"]=digest(exe.read_bytes())
        try:
            for cpu in qmp_rows(self.roster).values():
                tid=cpu["thread-id"]
                # Bind perf to this actual child VM, not arbitrary host tasks.
                status=Path(f"/proc/{self.pid}/task/{tid}/status").read_text()
                require(re.search(r"(?m)^Tgid:\s*"+str(self.pid)+r"$",status),"Foreign vCPU thread")
                path=self.dest/f"kvm-idle-{tid}.log"
                path.unlink(missing_ok=True)
                error=self.dest/f"kvm-idle-{tid}-stderr.log"
                with error.open("wb") as stream:
                    proc=subprocess.Popen([str(exe),str(path),str(tid),*[str(formats[n]["id"]) for n in FIELDS]],
                                          stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
                self.children.append((tid,path,proc))
            limit=time.monotonic()+5
            while time.monotonic()<limit:
                states=[]
                for tid,path,proc in self.children:
                    first=path.read_bytes().split(b"\n",1)[0] if path.exists() else b""
                    if proc.poll()==3:
                        self.record["perf_access"]="unavailable"
                        self.record["perf_denial"]=first.decode("ascii",errors="replace")
                        self.close(); self.persist(); return False
                    require(proc.poll() is None,"KVM perf collector failed")
                    states.append(first.startswith(f"READY {tid} ".encode()))
                if all(states):
                    self.record["perf_access"]="available"
                    self.persist()
                    return True
                time.sleep(.02)
            raise TimeoutError("KVM perf collector readiness timeout")
        except Exception:
            self.close()
            raise

    def quiet(self,process,capture,serial):
        # Only spend a new 30 seconds when actual tracepoint access succeeded.
        # No guest writes, QMP reads, input, or debugger stops inside this window.
        if not self.start():
            return
        self.snapshot("quiet_before")
        before=serial.read_bytes()
        start=time.monotonic_ns(); target=start+30_000_000_000
        while time.monotonic_ns()<target:
            require(process.poll() is None and capture.error is None and
                    all(p.poll() is None for _,_,p in self.children),"Guest/collector stopped during quiet interval")
            time.sleep(min(.05,max(0,(target-time.monotonic_ns())/1e9)))
        end=time.monotonic_ns()
        require(serial.read_bytes()==before and 30_000_000_000<=end-start<=40_000_000_000,
                "Not an independently quiet shell interval")
        self.window=(start,end)
        self.record["quiet_window"]=dict(begin_ns=start,end_ns=end,com1_sha256=digest(before),
                                         guest_clock_verified=False)
        self.snapshot("quiet_after")

    def finish(self):
        self.close()
        if self.schema is not None:
            for prefix in ("quiet","native_idle"):
                a=self.record.get(prefix+"_before",{}); b=self.record.get(prefix+"_after",{})
                if "raw" in a and "raw" in b:
                    self.record[prefix+"_counter_deltas"]=deltas(a["raw"],b["raw"],self.roster,self.schema)
        if self.window is not None:
            formats=self.formats["events"]; traces=[]
            for tid,path,proc in self.children:
                require(proc.returncode==0,"Incomplete KVM raw trace")
                trace=replay(path.read_bytes(),formats,self.pid,tid)
                cpu=next(c for c in qmp_rows(self.roster).values() if c["thread-id"]==tid)
                observed=wake_candidates(trace,self.base+self.sites["hlt"],self.window)
                traces.append(dict(apic=cpu["apic-id"],**{k:v for k,v in trace.items() if k!="events"},**observed))
            known=[t["vcpu_id"] for t in traces if t["vcpu_id"] is not None]
            require(len(set(known))==len(known),"Aliased KVM vCPU identity")
            self.record["trace_coverage_complete"]=all(t["coverage_complete"] for t in traces)
            self.record["all_timer_injection_candidates"]=all(t["timer_injection_candidates"]>0 for t in traces)
            self.record["traces"]=traces
            self.record["result"]="observed"
        else:
            self.record["result"]="blocked"
        self.persist()
        return self.record

    def close(self):
        for _,_,p in self.children:
            if p.poll() is None:
                p.terminate()
        for _,_,p in self.children:
            if p.poll() is None:
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill(); p.wait(timeout=5)
