"""Synthetic verification of the raw KVM capture, not actual guest evidence."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

spec=importlib.util.spec_from_file_location("kvm_idle",Path(__file__).with_name("kvm-idle-trace.py"))
v=importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
PID,TID=55,101
HLT=0x100101

def formats():
    result={}
    for event_id,(name,fields) in enumerate(v.FIELDS.items(),11):
        text=f"name: {name}\nID: {event_id}\nformat:\n"
        off=0
        # Intentionally use noncanonical aligned offsets. The reader must
        # derive them from the actual tracepoint format, not struct layouts.
        for key,size in (v.COMMON|fields).items():
            text+=f"\tfield:unsigned int {key};\toffset:{off};\tsize:{size};\tsigned:0;\n"
            off+=size+3
        result[name]=v.parse_format(text,name,event_id)
    return result

def sample(fmt,ns,fields):
    entries=fmt["fields"]
    payload=bytearray(max(off+width for off,width,_ in entries.values()))
    for key,value in (fields|{"common_type":fmt["id"],"common_pid":TID}).items():
        off,width,signed=entries[key]
        payload[off:off+width]=value.to_bytes(width,"little",signed=bool(signed))
    raw=struct.pack("<IIQI",PID,TID,ns,len(payload))+payload
    raw+=bytes((-(8+len(raw)))%8)
    return struct.pack("<IHH",9,0,len(raw)+8)+raw

def trace(*,missing=False):
    f=formats(); records={k:[] for k in f}
    events=[
        ("kvm_exit",100,dict(exit_reason=12,isa=1,guest_rip=HLT,vcpu_id=3)),
        ("kvm_vcpu_wakeup",200,dict(ns=90,waited=1,valid=1)),
        ("kvm_inj_virq",210,dict(vector=224,soft=0,reinjected=0)),
        ("kvm_entry",220,dict(vcpu_id=3,rip=HLT+1)),
    ]
    for name,ns,fields in events:
        if missing and name=="kvm_inj_virq":
            continue
        records[name].append(sample(f[name],ns,fields))
    lines=[f"READY {TID} 90"]
    for name in reversed(list(f)):
        eid=f[name]["id"]
        lines.extend(f"{eid} {i} {raw.hex()}" for i,raw in enumerate(records[name],1))
    for name in f:
        lines.append(f"COUNT {f[name]['id']} {len(records[name])} 150 150 0")
    lines.append(f"STOP {TID} 300")
    return f,("\n".join(lines)+"\n").encode()

def stats_fixture():
    r=dict(accelerator="kvm",kvm=dict(enabled=True),cpus=[
        {"cpu-index":0,"thread-id":101,"apic-id":7,"target":"x86_64","qom-path":"/a"},
        {"cpu-index":1,"thread-id":102,"apic-id":9,"target":"x86_64","qom-path":"/b"}])
    schemas=[dict(provider="kvm",target="vcpu",stats=[
        dict(name="halt_exits",type="cumulative",exponent=0),
        dict(name="halt_wait_ns",type="cumulative",unit="seconds",exponent=-9,base=10)])]
    before=[dict(provider="kvm",**{"qom-path":c["qom-path"]},stats=[
        dict(name="halt_exits",value=2),dict(name="halt_wait_ns",value=100)])
        for c in r["cpus"]]
    after=copy.deepcopy(before)
    for c in after:
        c["stats"][0]["value"]=4; c["stats"][1]["value"]=500
    return r,schemas,before,after

class KvmIdleTests(unittest.TestCase):
    def test_exact_sequence_and_real_vector(self):
        f,raw=trace()
        decoded=v.replay(raw,f,PID,TID)
        self.assertEqual(decoded["vcpu_id"],3)
        self.assertTrue(decoded["coverage_complete"])
        result=v.wake_candidates(decoded,HLT,(120,230))
        self.assertEqual(result["quiet_timer_injection_candidates"],1)
        self.assertEqual(result["candidates"][0]["window_overlap_ns"],80)
        self.assertEqual(result["candidates"][0]["kvm_reported_halt_ns"],90)

    def test_missing_or_unrelated_injection_is_not_proof(self):
        f,raw=trace(missing=True)
        decoded=v.replay(raw,f,PID,TID)
        self.assertEqual(v.wake_candidates(decoded,HLT,(120,230))["timer_injection_candidates"],0)
        f,raw=trace()
        decoded=v.replay(raw,f,PID,TID)
        self.assertEqual(v.wake_candidates(decoded,HLT+1,(120,230))["timer_injection_candidates"],0)
        decoded["events"][2]["reinjected"]=1
        self.assertEqual(v.wake_candidates(decoded,HLT,(120,230))["timer_injection_candidates"],0)

    def test_loss_identity_order_and_raw_length(self):
        f,raw=trace()
        for bad in (raw[:-1],raw.replace(b"COUNT 11 1 150 150 0",b"COUNT 11 1 150 150 1"),
                    raw.replace(b"COUNT 11 1",b"COUNT 11 2"),raw.replace(b"11 1 ",b"11 2 ",1),
                    raw.replace(b"STOP 101",b"STOP 102")):
            with self.assertRaises(ValueError):
                v.replay(bad,f,PID,TID)
        with self.assertRaises(ValueError):
            v.replay(raw,f,PID+1,TID)
        partial=raw.replace(b"COUNT 11 1 150 150",b"COUNT 11 1 150 100")
        self.assertFalse(v.replay(partial,f,PID,TID)["coverage_complete"])

    def test_qmp_counts_are_not_residency(self):
        r,s,a,b=stats_fixture()
        schema=v.stats_schema(s)
        deltas=v.deltas(a,b,r,schema)
        self.assertEqual(deltas[0],dict(apic=7,thread_id=101,deltas={"halt_exits":2,"halt_wait_ns":400}))
        for bad in (b[:-1],b+b[:1],list(reversed(copy.deepcopy(b)))+[a[0]]):
            with self.assertRaises(ValueError):
                v.deltas(a,bad,r,schema)
        bad=copy.deepcopy(b); bad[0]["stats"][0]["value"]=1
        with self.assertRaises(ValueError):
            v.deltas(a,bad,r,schema)
        s[0]["stats"][1]["exponent"]=-6
        with self.assertRaises(ValueError):
            v.stats_schema(s)

if __name__=="__main__":
    unittest.main()
