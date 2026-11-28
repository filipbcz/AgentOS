"""Local APIC configuration and independent host IRQ evidence.

Counter transcripts are historical, never accepted as the current proof.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

MODE_CONTRACT="mode-v2"
HISTORICAL_CONTRACT="irq-counters-v1"
TRACE_CONTRACT="gdb-lapic-v2"

HEX = rb"[0-9a-f]{16}"
BOOT = re.compile(rb"(?m)^AGENTOS LAPIC APIC=("+HEX+rb") BASE=("+HEX+rb")\r\n")
IRQ = re.compile(rb"(?m)^AGENTOS LAPIC IRQ APIC=("+HEX+rb") SELF=("+HEX+rb") REMOTE=("+HEX+rb") HANDLED=("+HEX+rb") TIMERS=("+HEX+rb")\r\n")
TASK = re.compile(rb"(?m)^AGENTOS TASK (BSP|AP) APIC=("+HEX+rb") TIMER-WAKES=0000000000000003\r\n")
STOP = re.compile(rb"(?m)^AGENTOS MANAGER SESSION STOP PID="+HEX+rb" STATUS=0000000000000000 FRAMES=OK\r\n")
FINISH = b"[INFO] INTERACTIVE SHELL STOPPED\r\n"

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def verify(log, apics, session=False, extended=None, *, contract=MODE_CONTRACT, trace=None):
    require(contract in (MODE_CONTRACT,HISTORICAL_CONTRACT),"Unknown LAPIC evidence contract")
    require(trace is None or (contract==MODE_CONTRACT and extended is True and session),
            "Unexpected external LAPIC trace")
    apics=set(apics)
    tasks=list(TASK.finditer(log))
    roles={int(m[2],16):m[1] for m in tasks}
    require(len(tasks)==len(apics) and set(roles)==apics and sum(r==b"BSP" for r in roles.values())==1,
            "Missing actual BSP/AP timer roster")
    boots=list(BOOT.finditer(log))
    irqs=list(IRQ.finditer(log))
    require(log.count(b"AGENTOS LAPIC ")==len(boots)+len(irqs),"Malformed LAPIC diagnostic")
    require(len(boots)==len(apics),"Missing or duplicate active LAPIC readback")
    states={}
    for m in boots:
        id,base=map(lambda n:int(n,16),m.groups())
        require(id in apics and id not in states,"Unexpected or duplicate LAPIC ID")
        require(bool(base&0x100)==(roles[id]==b"BSP"),"LAPIC BSP/AP mismatch")
        mode=base&0xc00
        require(mode in (0x800,0xc00),"LAPIC not enabled in a valid mode")
        if extended is not None:
            require(mode==(0xc00 if extended else 0x800),"Wrong actual LAPIC transport")
        task=next(t for t in tasks if int(t[2],16)==id)
        require(m.end()<=task.start(),"LAPIC mode not established before actual timer wakes")
        states[id]={"apic_id":id,"base_msr":base,"mode":"x2apic" if mode==0xc00 else "xapic"}
    require(len({v["mode"] for v in states.values()})==1,"Mixed LAPIC transport")
    if contract==MODE_CONTRACT:
        require(not irqs,"Historical IRQ accounting requires the explicit historical contract")
        if session:
            stops=list(STOP.finditer(log))
            require(len(stops)==1 and log[stops[0].end():] in (FINISH,b""),
                    "Unexpected current LAPIC session tail")
        if extended:
            require(session and trace is not None,"Missing independent active x2APIC IRQ proof")
            require(set(trace["apics"])==apics,"External trace/guest LAPIC roster mismatch")
            replay(trace)
        return list(states.values())
    if not session:
        require(not irqs,"Unexpected IRQ shutdown accounting")
        return list(states.values())
    stops=list(STOP.finditer(log))
    require(len(stops)==1 and len(irqs)==len(apics),"Incomplete LAPIC shutdown accounting")
    end=stops[0].end()
    require(log[end:]==b"".join(m[0] for m in irqs)+FINISH or log[end:]==b"".join(m[0] for m in irqs),
            "Unexpected data after manager stop")
    for m in irqs:
        id,local,remote,handled,timers=map(lambda n:int(n,16),m.groups())
        require(id in states and "handled" not in states[id],"Unexpected or duplicate IRQ accounting ID")
        states[id].update(self_sent=local,remote_sent=remote,handled=handled,timers=timers,
                          remote_received_lower_bound=max(0,handled-local))
        if extended:
            require(timers>0 and remote>0 and handled>local,
                    "Missing actual runtime timer or remote reschedule delivery on CPU")
    if extended:
        require(len(states)==2,"Explicit low-ID two-CPU x2APIC contract")
        a,b=states.values()
        require(a["remote_received_lower_bound"]<=b["remote_sent"] and
                b["remote_received_lower_bound"]<=a["remote_sent"],
                "Inconsistent cross-CPU IPI accounting")
    return list(states.values())

# Discover the real privileged instruction sites from the signed kernel's ELF,
# without any hard-coded Rust layout, symbols added for tests or fixed offsets.
FUNCTIONS={"icr":"main::local_apic::LocalApic::dispatch",
           "timer":"timer_interrupt","reschedule":"reschedule_interrupt"}
MAX_EVENTS=256

def discover_sites(elf):
    sites={}
    for key,name in FUNCTIONS.items():
        text=subprocess.check_output(["objdump","-d","-w","-C","-Mintel",
                                      "--disassemble="+name,str(elf)],text=True)
        require(re.search(r"(?m)^[0-9a-f]+ <"+re.escape(name)+r">:$",text) is not None,
                "Missing actual ELF symbol "+name)
        ins=[]
        for line in text.splitlines():
            m=re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+[0-9a-f]{2}|[0-9a-f]{2})\s+(.+)$",line)
            if m:
                ins.append((int(m[1],16),bytes.fromhex(m[2]),m[3].strip()))
        matches=[i for i,x in enumerate(ins) if x[1]==b"\x0f\x30" and x[2]=="wrmsr"]
        require(len(matches)==1 and matches[0]+1<len(ins),"Ambiguous actual WRMSR site "+name)
        i=matches[0]
        offset,data,_=ins[i]
        next_offset,next_bytes,_=ins[i+1]
        require(next_offset==offset+2,"Noncontiguous WRMSR successor "+name)
        sites[key]={"offset":offset,"bytes":(data+next_bytes).hex()}
    require(len({v["offset"] for v in sites.values()})==3,"Aliased LAPIC instruction sites")
    return sites

def thread_index(response):
    m=re.search(r'(?m)^received:\s*"([0-9a-fA-F]+)"\s*$',response)
    require(m is not None,"Missing remote thread metadata")
    name=bytes.fromhex(m[1]).decode("ascii")
    m=re.fullmatch(r"CPU#([0-9]+) \[(?:halted *|running)\]",name)
    require(m is not None,"Unexpected QEMU thread name")
    return int(m[1])

def lapic_state(raw,index):
    h=re.findall(r"(?m)^dumping local APIC state for CPU\s+(\d+)\s*$",raw)
    require(h==[str(index)],"LAPIC state belongs to wrong CPU")
    def vectors(name):
        rows=re.findall(r"(?m)^"+name+r"[ \t]+([^\r\n]*)\r?$",raw)
        require(len(rows)==1,"Missing actual "+name)
        line=rows[0].strip()
        if line=="(none)": return set()
        parts=line.split()
        require(all(re.fullmatch(r"\d+(?:\(level\))?",p) for p in parts),"Malformed LAPIC vector list")
        result={int(p.split("(")[0]) for p in parts}
        require(len(result)==len(parts) and all(0<=v<=255 for v in result),"Invalid LAPIC vectors")
        return result
    timer=re.findall(r"(?m)^LVTT\s+0x([0-9a-fA-F]{8})\b",raw)
    require(len(timer)==1,"Missing actual LVT timer")
    return vectors("ISR"),vectors("IRR"),int(timer[0],16)

def roster(request):
    actual=request["qmp"]
    require(request["contract"]==TRACE_CONTRACT and request["kvm"]=={"enabled":True,"present":True},
            "Not the actual KVM trace contract")
    require(len(actual)==2 and len({c["cpu-index"] for c in actual})==2 and
            len({c["thread-id"] for c in actual})==2 and len({c["qom-path"] for c in actual})==2 and
            all(c["target"]=="x86_64" and type(c["cpu-index"]) is int and
                type(c["thread-id"]) is int and c["thread-id"]>0 and c["qom-path"] and
                type(c["apic-id"]) is int and 0<=c["apic-id"]<255 for c in actual),
            "Invalid actual low-ID QMP roster")
    ids={c["cpu-index"]:c["apic-id"] for c in actual}
    require(len(set(ids.values()))==2 and len(request["apics"])==2 and set(ids.values())==set(request["apics"]),
            "QMP and actual guest IDs disagree")
    return ids

class Observation:
    """Replay bounded, all-stop instruction observations. Establish a clean
    E3 interval only after a real EOI, not from an assumed initial state."""
    def __init__(self,request,bindings,code):
        self.request=request
        self.ids=roster(request)
        self.threads={}
        for b in bindings:
            ptid=tuple(b["thread"])
            require(len(ptid)==3 and ptid[0]>0 and ptid[1]>0 and ptid[2]==0 and
                    b["packet"]=="qThreadExtraInfo,p%x.%x"%(ptid[0],ptid[1]),
                    "Invalid remote thread binding")
            index=thread_index(b["response"])
            require(index in self.ids and ptid not in self.threads,"Repeated/unknown remote thread")
            self.threads[ptid]=index
        require(len(self.threads)==2 and set(self.threads.values())==set(self.ids),
                "Incomplete GDB/guest CPU binding")
        require(set(request["sites"])==set(FUNCTIONS) and
                code=={key:site["bytes"] for key,site in request["sites"].items()} and
                all(v.startswith("0f30") and len(v)>4 for v in code.values()),
                "Live text differs from verified signed ELF")
        self.pending={cpu:None for cpu in self.ids.values()}
        self.directions=set()
        self.timers=set()
        self.count=0

    def add(self,event):
        self.count+=1
        require(self.count<=MAX_EVENTS and event["seq"]==self.count,"Invalid observer sequence/bound")
        site=event["site"]
        require(site in FUNCTIONS and event["pc"]==self.request["base"]+self.request["sites"][site]["offset"],
                "Wrong actual instruction site")
        ptid=tuple(event["thread"])
        require(ptid in self.threads and tuple(event["after_thread"])==ptid and
                event["after_pc"]==event["pc"]+2 and event["peer_before"]==event["peer_after"] and
                event["cs"]&3==0 and event["flags"]&0x200==0,
                "Not a completed isolated kernel WRMSR")
        cpu=self.ids[self.threads[ptid]]
        if site=="icr":
            require(event["ecx"]==0x830 and event["eax"]==0xe3 and event["edx"] in self.pending,
                    "Unexpected actual runtime ICR command")
            target=event["edx"]
            if self.pending[target] is not None:
                self.pending[target].add(cpu)
        else:
            require(event["ecx"]==0x80b and event["eax"]==event["edx"]==0,
                    "Not the actual EOI MSR write")
            before,_,timer=lapic_state(event["before"],self.threads[ptid])
            after,irr,_=lapic_state(event["after"],self.threads[ptid])
            vector=0xe0 if site=="timer" else 0xe3
            require(bool(before) and max(before)==vector and after==before-{vector},
                    "Actual ISR/EOI transition not witnessed")
            if site=="timer":
                require(timer&0x7ff==0xe0,"Not the real local timer vector")
                self.timers.add(cpu)
            else:
                sources=self.pending[cpu]
                if sources is not None and len(sources)==1 and cpu not in sources:
                    self.directions.add((next(iter(sources)),cpu))
                # If an E3 is still pending, its source may be ambiguous.
                # Do not claim another interval until it drains.
                self.pending[cpu]=None if 0xe3 in irr else set()

    def complete(self):
        ids=set(self.ids.values())
        return self.timers==ids and self.directions=={(a,b) for a in ids for b in ids if a!=b}

def replay(trace):
    request=trace["request"]
    require(trace["apics"]==request["apics"],"Trace roster mismatch")
    observer=Observation(request,trace["bindings"],trace["live_code"])
    for event in trace["events"]:
        observer.add(event)
    require(observer.complete() and trace["detached"] is True,
            "Missing directed remote delivery, actual timer/EOI, or clean debugger detach")
    return {"contract":TRACE_CONTRACT,"directions":sorted(observer.directions),
            "timer_apics":sorted(observer.timers),"observed_wrmsr":observer.count}

def verify_step_packets(log,trace):
    # Record only the single-step portions of the remote protocol. Require
    # the actual vCont action to resume exactly one bound CPU, not all CPUs.
    packets=re.findall(r"Sending packet:\s*\$(vCont;[^#\r\n]+)#",log)
    expected=[tuple(e["thread"][:2]) for e in trace["events"]]
    actual=[]
    for packet in packets:
        m=re.fullmatch(r"vCont;s:p([0-9a-fA-F]+)\.([0-9a-fA-F]+)",packet)
        require(m is not None,"Non-isolated or unexpected single-step packet")
        actual.append(tuple(int(x,16) for x in m.groups()))
    require(actual==expected,"Actual single-step packets do not match observed CPUs")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log",type=Path,required=True)
    parser.add_argument("--apics",type=int,nargs="+",required=True)
    parser.add_argument("--contract",choices=(MODE_CONTRACT,HISTORICAL_CONTRACT),required=True)
    parser.add_argument("--session",action="store_true")
    parser.add_argument("--extended",action="store_true")
    parser.add_argument("--trace",type=Path)
    parser.add_argument("--gdb-log",type=Path)
    parser.add_argument("--kernel",type=Path)
    args=parser.parse_args()
    trace=json.loads(args.trace.read_text()) if args.trace else None
    if trace is not None:
        require(args.gdb_log is not None and args.kernel is not None,"Missing raw GDB log or actual kernel ELF")
        import hashlib
        require(hashlib.sha256(args.kernel.read_bytes()).hexdigest()==trace["request"]["kernel_sha256"] and
                discover_sites(args.kernel)==trace["request"]["sites"],"Trace ELF identity mismatch")
        verify_step_packets(args.gdb_log.read_text(),trace)
    result=verify(args.log.read_bytes(),args.apics,session=args.session,extended=args.extended,
                  contract=args.contract,trace=trace)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
