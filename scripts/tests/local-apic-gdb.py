"""Host GDB only: observe a finite prefix of an ordinary signed HPET session.

No guest writes, injected IRQs, software breakpoints or kernel layout offsets.
"""
import gdb
import importlib.util
import json
import os
from pathlib import Path
import time

directory=Path(os.environ["AGENTOS_LAPIC_DIRECTORY"])
request=json.loads((directory/"lapic-request.json").read_text())
spec=importlib.util.spec_from_file_location("lapic",Path.cwd()/"scripts/verify-local-apic.py")
lapic=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lapic)
require=lapic.require

def save(name,data):
    path=directory/name
    tmp=path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
    tmp.replace(path)

def reg(name):
    return int(gdb.parse_and_eval("$"+name))&((1<<64)-1)

def hmp(apic):
    return gdb.execute("monitor info lapic "+str(apic),to_string=True)

def run():
    require(gdb.parameter("non-stop") is False,"All-stop GDB required")
    threads=gdb.selected_inferior().threads()
    require(len(threads)==2,"Wrong actual remote thread count")
    bindings=[]
    for thread in threads:
        thread.switch()
        ptid=thread.ptid
        require(len(ptid)==3 and ptid[0]>0 and ptid[1]>0 and ptid[2]==0,"Unknown remote thread ID")
        packet="qThreadExtraInfo,p%x.%x"%(ptid[0],ptid[1])
        bindings.append({"thread":list(ptid),"packet":packet,
                         "response":gdb.execute("maintenance packet "+packet,to_string=True)})
    sites={request["base"]+v["offset"]:key for key,v in request["sites"].items()}
    code={key:bytes(gdb.selected_inferior().read_memory(request["base"]+v["offset"],
                  len(bytes.fromhex(v["bytes"])))).hex() for key,v in request["sites"].items()}
    observer=lapic.Observation(request,bindings,code)
    trace={"request":request,"apics":request["apics"],"bindings":bindings,
           "live_code":code,"events":[],"detached":False}
    points=[]
    deadline=time.monotonic()+20
    try:
        for pc in sites:
            points.append(gdb.Breakpoint(f"*{pc:#x}",type=gdb.BP_HARDWARE_BREAKPOINT))
        # GDB's scheduler-locking mode sends a single-CPU vCont step.
        # QEMU 8.2.2 gdb_continue_partial resumes only that CPU.
        gdb.execute("set scheduler-locking on")
        require(gdb.parameter("scheduler-locking")=="on","Cannot isolate instruction execution")
        gdb.execute("set scheduler-locking off")
        save("lapic-trace.json",trace)
        save("lapic-ready.json",{"hardware_breakpoints":len(points),"all_stop":True})
        while not observer.complete():
            require(time.monotonic()<deadline and observer.count<lapic.MAX_EVENTS,"LAPIC observation bound")
            # If two vCPUs reached an instruction before the all-stop, observe
            # both before resuming. No unobserved auto-step over a peer BP.
            selected=gdb.selected_thread()
            stopped=[]
            for thread in threads:
                thread.switch()
                if reg("pc") in sites:
                    stopped.append(thread)
            if not stopped:
                selected.switch()
                gdb.execute("continue")
                require(reg("pc") in sites,"Unexpected debugger stop")
                continue
            thread=stopped[0]
            peer=next(t for t in threads if t.ptid!=thread.ptid)
            peer.switch()
            peer_before=reg("pc")
            thread.switch()
            pc=reg("pc")
            site=sites[pc]
            cpu=observer.ids[observer.threads[thread.ptid]]
            event={"seq":observer.count+1,"site":site,"thread":list(thread.ptid),
                   "pc":pc,"cs":reg("cs"),"flags":reg("eflags"),
                   "ecx":reg("ecx")&0xffffffff,"eax":reg("eax")&0xffffffff,"edx":reg("edx")&0xffffffff,
                   "peer_before":peer_before}
            if site!="icr":
                event["before"]=hmp(cpu)
            gdb.execute("set scheduler-locking on")
            gdb.execute("set debug remote 1")
            try:
                gdb.execute("stepi")
            finally:
                gdb.execute("set debug remote 0")
                gdb.execute("set scheduler-locking off")
            event["after_pc"]=reg("pc")
            event["after_thread"]=list(gdb.selected_thread().ptid)
            if site!="icr":
                event["after"]=hmp(cpu)
            peer.switch()
            event["peer_after"]=reg("pc")
            thread.switch()
            trace["events"].append(event)
            save("lapic-trace.json",trace)
            observer.add(event)
    finally:
        for point in points:
            point.delete()
        gdb.execute("detach")
    trace["detached"]=True
    save("lapic-trace.json",trace)
    print("Independent local APIC proof",json.dumps(lapic.replay(trace),sort_keys=True))

run()
