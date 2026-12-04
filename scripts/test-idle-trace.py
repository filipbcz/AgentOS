"""Synthetic rejection tests for passive runtime TCG observation.

These fixtures are never signed guest evidence.
"""
import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("idle_trace",Path(__file__).with_name("idle-trace.py"))
t=importlib.util.module_from_spec(spec); spec.loader.exec_module(t)
BASE=0x100000
SITES=dict(contract=t.CONTRACT,kernel_sha256="a"*64,signed_sha256="b"*64,
           hlt=0x100,gates={name:0x200+i*0x10 for i,name in enumerate(t.GATES)})
START=1_000_000_000
END=31_000_000_000
POST=40_000_000_000
WINDOW=dict(begin_ns=START,end_ns=END,post_ns=POST)
GUEST=dict(pid=5,begin_ms=1000,end_ms=31000,deadline_ms=31000)

def fixture():
    qmp=dict(accelerator="tcg",kvm=dict(enabled=False),cpus=[
        {"cpu-index":i,"thread-id":100+i,"apic-id":7+2*i,"target":"x86_64","qom-path":f"/cpu{i}"}
        for i in range(2)])
    hlt=BASE+SITES["hlt"]
    timer=BASE+SITES["gates"]["timer_gate"]
    serial=BASE+SITES["gates"]["serial_gate"]
    events={
        0:[(100,"I",0),(200,"R",0),
           (900_000_000,"H",hlt),(950_000_000,"I",0),
           (10_000_000_000,"R",0),(10_001_000_000,"E",timer),
           (10_010_000_000,"H",hlt),(10_011_000_000,"I",0),
           (20_000_000_000,"R",0),(20_001_000_000,"E",serial),
           (20_010_000_000,"H",hlt),(20_011_000_000,"I",0),
           (32_000_000_000,"R",0),(32_001_000_000,"E",timer),
           (33_100_000_000,"H",hlt)],
        1:[(900_000_000,"H",hlt),(950_000_000,"I",0),
           (32_000_000_000,"R",0),(32_001_000_000,"E",timer),
           (33_200_000_000,"H",hlt)]}
    return qmp,events

def encode(events):
    rows=["AGENTOS-IDLE-TCG 1 555 2\n"]
    # Writes from distinct threads may arrive in any order.
    for index in reversed(sorted(events)):
        for seq,(ns,kind,pc) in enumerate(events[index],1):
            rows.append(f"{seq} {index} {100+index} {ns} {kind} {pc:016x}\n")
    return "".join(rows).encode()

def measure(qmp,events,window=WINDOW,guest=GUEST):
    return t.measure(encode(events),qmp,555,SITES,BASE,window,guest)

class PassiveReplayTests(unittest.TestCase):
    def test_tickless_ap_and_actual_timer_wake(self):
        qmp,events=fixture()
        r=measure(qmp,events)
        self.assertEqual(r["result"],"observed")
        self.assertTrue(r["guest_clock_verified"])
        self.assertFalse(r["guest_tsc_residency_verified"])
        self.assertTrue(r["all_timer_wakes"])
        a,b=r["cpus"]
        self.assertEqual((a["apic"],b["apic"]),(7,9))
        self.assertEqual(a["confirmed_halted_ns"],29_978_000_000)
        self.assertEqual(a["active_upper_bound_ns"],22_000_000)
        self.assertEqual(b["confirmed_halted_ns"],END-START)
        self.assertEqual(b["window_wakes"]["timer_gate"],0)
        self.assertEqual(b["post_wakes"]["timer_gate"],1)
        self.assertEqual(a["window_wakes"]["serial_gate"],1)

    def test_missing_timer_is_reported_not_invented(self):
        qmp,events=fixture()
        ns,kind,_=events[1][3]
        events[1][3]=(ns,kind,BASE+SITES["gates"]["reschedule_gate"])
        result=measure(qmp,events)
        self.assertFalse(result["all_timer_wakes"])
        self.assertFalse(result["cpus"][1]["timer_wake_observed"])
        self.assertEqual(result["cpus"][1]["post_wakes"]["reschedule_gate"],1)

    def test_emulator_wait_alone_is_not_hlt(self):
        qmp,events=fixture()
        events[1]=[event for event in events[1] if event[1] not in ("H","E")]
        events[1].append((33_000_000_000,"I",0))
        with self.assertRaises(ValueError):
            measure(qmp,events)

    def test_reject_wrong_code_unfinished_span_and_overlap(self):
        for change in ("hlt","gate","unfinished","no_bracket","overlap"):
            qmp,events=fixture()
            if change=="hlt":
                ns,kind,pc=events[1][0]
                events[1][0]=(ns,kind,pc+1)
            elif change=="gate":
                ns,kind,pc=events[1][3]
                events[1][3]=(ns,kind,pc+1)
            elif change=="unfinished":
                events[1]=events[1][:3]
            elif change=="no_bracket":
                events[1]=events[1][:2]
            else:
                events[1].insert(1,(930_000_000,"I",0))
            with self.subTest(change=change),self.assertRaises(ValueError):
                measure(qmp,events)

    def test_identity_sequence_and_clock_fail_closed(self):
        qmp,events=fixture()
        good=encode(events)
        for bad in (good[:-1],good.replace(b"3 1 101",b"4 1 101",1),
                    good.replace(b"1 1 101",b"1 1 199",1),good.replace(b"555 2",b"556 2",1)):
            with self.assertRaises(ValueError):
                t.measure(bad,qmp,555,SITES,BASE,WINDOW,GUEST)
        changed=copy.deepcopy(qmp)
        changed["cpus"][1]["apic-id"]=changed["cpus"][0]["apic-id"]
        with self.assertRaises(ValueError):
            measure(changed,events)
        for bad in (dict(GUEST,end_ms=30999),dict(GUEST,deadline_ms=31001),
                    dict(GUEST,end_ms=40001),dict(GUEST,pid=1)):
            with self.assertRaises(ValueError):
                measure(qmp,events,guest=bad)
        with self.assertRaises(ValueError):
            measure(qmp,events,window=dict(WINDOW,end_ns=END-1_000_000_000))

if __name__=="__main__":
    unittest.main()
