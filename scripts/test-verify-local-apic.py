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
    def test_requires_runtime_timer_on_every_cpu(self):
        boot = b"".join(line for line in transcript().splitlines(keepends=True)
                        if not line.startswith(b"AGENTOS TASK "))
        self.assertEqual([row["timers"] for row in lapic.verify(boot,[7,19],session=True,
                                                               runtime_timers=True)], [6,3])
        for bad in (transcript(),
                    boot.replace(b"TIMERS=0000000000000003",b"TIMERS=0000000000000000"),
                    boot.replace(b"APIC=0000000000000013 BASE=",b"APIC=0000000000000007 BASE=")):
            with self.assertRaises(ValueError):
                lapic.verify(bad,[7,19],session=True,runtime_timers=True)

    def test_actual_mode_and_both_directions(self):
        r=lapic.verify(transcript(),[7,19],session=True,extended=True)
        self.assertEqual([x["remote_received_lower_bound"] for x in r],[3,7])
        self.assertEqual([x["mode"] for x in r],["x2apic","x2apic"])
    def test_external_shutdown_is_explicit(self):
        old=transcript()
        current=old.replace(b" FRAMES=OK",b"")
        self.assertEqual(len(lapic.verify(current,[7,19],session=True,extended=True,external_frames=True)),2)
        with self.assertRaises(ValueError):
            lapic.verify(old,[7,19],session=True,extended=True,external_frames=True)
        with self.assertRaises(ValueError):
            lapic.verify(current,[7,19],session=True,extended=True)

    def test_reject_incomplete_or_wrong_transport(self):
        t=transcript()
        for old,new in [(b"fee00c00",b"fee00800"),(b"fee00c00",b"fee00d00"),
                        (b"HANDLED=0000000000000005",b"HANDLED=0000000000000002"),
                        (b"TIMERS=0000000000000003",b"TIMERS=0000000000000000"),
                        (b"REMOTE=0000000000000008",b"REMOTE=0000000000000001")]:
            with self.subTest(old=old):
                with self.assertRaises(ValueError):
                    lapic.verify(t.replace(old,new),[7,19],session=True,extended=True)
        with self.assertRaises(ValueError):
            lapic.verify(t,[7,19],session=True,extended=False)
        with self.assertRaises(ValueError):
            lapic.verify(t.replace(b"AGENTOS LAPIC IRQ",b"AGENTOS OTHER IRQ",1),[7,19],session=True,extended=True)
        with self.assertRaises(ValueError):
            lapic.verify(t.replace(lapic.FINISH,b"garbage"),[7,19],session=True,extended=True)

if __name__=="__main__":
    unittest.main()
