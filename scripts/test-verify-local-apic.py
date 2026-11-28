import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location("lapic",Path(__file__).with_name("verify-local-apic.py"))
lapic=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lapic)

def row(tag,**kw):
    return ("AGENTOS "+tag+"".join(f" {key.upper()}={v:016x}" for key,v in kw.items())+"\r\n").encode()

def transcript():
    out=b""
    for role,id,base in (("BSP",7,0xfee00d00),("AP",19,0xfee00c00)):
        out+=row("LAPIC",apic=id,base=base)
        out+=row("TASK "+role,apic=id,**{"timer-wakes":3})
    out+=b"AGENTOS MANAGER SESSION STOP PID=0000000000000001 STATUS=0000000000000000 FRAMES=OK\r\n"
    out+=row("LAPIC IRQ",apic=7,self=2,remote=8,handled=5,timers=6)
    out+=row("LAPIC IRQ",apic=19,self=1,remote=5,handled=8,timers=3)
    return out+lapic.FINISH

class LocalApicTests(unittest.TestCase):
    def test_actual_mode_and_both_directions(self):
        r=lapic.verify(transcript(),[7,19],session=True,extended=True,contract=lapic.HISTORICAL_CONTRACT)
        self.assertEqual([x["remote_received_lower_bound"] for x in r],[3,7])
        self.assertEqual([x["mode"] for x in r],["x2apic","x2apic"])
    def test_reject_incomplete_or_wrong_transport(self):
        t=transcript()
        for old,new in [(b"fee00c00",b"fee00800"),(b"fee00c00",b"fee00d00"),
                        (b"HANDLED=0000000000000005",b"HANDLED=0000000000000002"),
                        (b"TIMERS=0000000000000003",b"TIMERS=0000000000000000"),
                        (b"REMOTE=0000000000000008",b"REMOTE=0000000000000001")]:
            with self.subTest(old=old):
                with self.assertRaises(ValueError):
                    lapic.verify(t.replace(old,new),[7,19],session=True,extended=True,contract=lapic.HISTORICAL_CONTRACT)
        with self.assertRaises(ValueError):
            lapic.verify(t,[7,19],session=True,extended=False,contract=lapic.HISTORICAL_CONTRACT)
        with self.assertRaises(ValueError):
            lapic.verify(t.replace(b"AGENTOS LAPIC IRQ",b"AGENTOS OTHER IRQ",1),[7,19],session=True,extended=True,contract=lapic.HISTORICAL_CONTRACT)
        with self.assertRaises(ValueError):
            lapic.verify(t.replace(lapic.FINISH,b"garbage"),[7,19],session=True,extended=True,contract=lapic.HISTORICAL_CONTRACT)

def current():
    return b"".join(line for line in transcript().splitlines(keepends=True)
                    if not line.startswith(b"AGENTOS LAPIC IRQ "))

def fake_trace():
    # Pure parser fixture only. A real receipt must come from the stopped
    # guest and the exact signed ELF, not this synthetic sequence.
    ids=[7,19]
    request={"contract":lapic.TRACE_CONTRACT,"apics":ids,"kvm":{"enabled":True,"present":True},"base":0x200000,
             "qmp":[{"cpu-index":i,"thread-id":100+i,"qom-path":"/cpu"+str(i),"target":"x86_64","apic-id":a}
                    for i,a in enumerate(ids)],
             "sites":{k:{"offset":0x100+i*4,"bytes":"0f309090"} for i,k in enumerate(lapic.FUNCTIONS)}}
    bindings=[{"thread":[1,i+1,0],"packet":"qThreadExtraInfo,p1.%x"%(i+1),
               "response":'received: "'+("CPU#%d [running]"%i).encode().hex()+'"\n'} for i in range(2)]
    trace={"request":request,"apics":ids,"bindings":bindings,"detached":True,"events":[],
           "live_code":{k:v["bytes"] for k,v in request["sites"].items()}}
    def hmp(i,isr,irr="(none)"):
        return f"dumping local APIC state for CPU {i} \n\nLVTT\t 0x000000e0\nISR\t {isr}\nIRR\t {irr}\n"
    def event(site,i,target=None):
        pc=request["base"]+request["sites"][site]["offset"]
        row={"seq":len(trace["events"])+1,"site":site,"thread":[1,i+1,0],"after_thread":[1,i+1,0],
             "pc":pc,"after_pc":pc+2,"cs":8,"flags":2,"peer_before":123,"peer_after":123,
             "ecx":0x830 if site=="icr" else 0x80b,"eax":0xe3 if site=="icr" else 0,
             "edx":target if site=="icr" else 0}
        if site!="icr":
            row.update(before=hmp(i,224 if site=="timer" else 227),after=hmp(i,"(none)"))
        trace["events"].append(row)
    event("reschedule",0)
    event("reschedule",1)
    event("icr",0,19)
    event("reschedule",1)
    event("icr",1,7)
    event("reschedule",0)
    event("timer",0)
    event("timer",1)
    return trace

class ExternalProofTests(unittest.TestCase):
    def test_explicit_historical_and_current_contracts(self):
        lapic.verify(current(),[7,19],session=True)
        with self.assertRaises(ValueError):
            lapic.verify(transcript(),[7,19],session=True)
        with self.assertRaises(ValueError):
            lapic.verify(current(),[7,19],session=True,contract=lapic.HISTORICAL_CONTRACT)
        with self.assertRaises(ValueError):
            lapic.verify(current(),[7,19],session=True,extended=True)
        self.assertEqual(len(lapic.verify(current(),[7,19],session=True,extended=True,trace=fake_trace())),2)

    def test_actual_directed_intervals_and_eoi(self):
        result=lapic.replay(fake_trace())
        self.assertEqual(result["directions"],[(7,19),(19,7)])
        self.assertEqual(result["timer_apics"],[7,19])
        for index,key,value in [(2,"edx",7),(4,"edx",19),(2,"after_pc",0),
                                (4,"peer_after",456),(3,"after_thread",[1,1,0]),
                                (6,"ecx",0x830),(7,"eax",1),
                                (3,"before",""),(5,"after","")]:
            with self.subTest(index=index,key=key):
                data=fake_trace()
                data["events"][index][key]=value
                with self.assertRaises(ValueError): lapic.replay(data)
        # A pending or self-IPI in the alleged remote interval defeats
        # attribution; no arithmetic on attempted dispatches can pass it.
        for i in (0,1):
            data=fake_trace()
            data["events"][i]["after"]=data["events"][i]["after"].replace("IRR\t (none)","IRR\t 227")
            with self.assertRaises(ValueError): lapic.replay(data)
        data=fake_trace()
        data["events"].pop()
        with self.assertRaises(ValueError): lapic.replay(data)

    def test_actual_hmp_crlf(self):
        # GDB monitor replies retain QEMU's CRLF, unlike the older LF fixture.
        trace=fake_trace()
        for event in trace["events"]:
            for key in ("before","after"):
                if key in event:
                    event[key]=event[key].replace("\n","\r\n")
        self.assertEqual(lapic.replay(trace)["directions"],[(7,19),(19,7)])

    def test_actual_single_cpu_packets(self):
        trace=fake_trace()
        log="\n".join("Sending packet: $vCont;s:p1.%x#00"%e["thread"][1] for e in trace["events"])
        lapic.verify_step_packets(log,trace)
        with self.assertRaises(ValueError):
            lapic.verify_step_packets(log.replace("#00",";c#00",1),trace)
        with self.assertRaises(ValueError):
            lapic.verify_step_packets(log.replace("p1.1","p1.2",1),trace)

if __name__=="__main__":
    unittest.main()
