"""Deterministic tests of the fresh observer; synthetic data is never guest proof."""
import copy
import importlib.util
from pathlib import Path
import unittest

HERE=Path(__file__).with_name("preemption-observer.py")
spec=importlib.util.spec_from_file_location("preemption_observer",HERE)
o=importlib.util.module_from_spec(spec); spec.loader.exec_module(o)
spec=importlib.util.spec_from_file_location("layout_fixture",HERE.with_name("test-preemption-layout.py"))
f=importlib.util.module_from_spec(spec); spec.loader.exec_module(f)
put=f.put


def sequence(n):
    l,*_=f.fixture(); tags,_=o.profile(n)
    windows={label:[0x800000+i*4096+j for j in (0,2,5)] for i,label in enumerate(tags)}
    config=dict(contract=o.CONTRACT,cpus=n,ram=f.RAM,base=0x8000000,windows=windows,
        preflight=dict(contract="preemption-layout-v1",layout=l,rx=dict(sha256="a"*64),
                       sites=dict(site=0x180,symbols={"main::smp::gCpus":[0x2000,n*8]})),
        qmp=dict(accelerator="tcg",kvm=dict(enabled=False),cpus=[]))
    ready=dict(site=config["base"]+0x180,hardware=True,threads=n,online=n,runtime=1,armed_ns=99,
               rx_sha256="a"*64,kernel_roster="",bindings=[])
    ids={}; states=[]; table=bytearray(n*8)
    c,q,t=(l[k] for k in ("cpu","queue","task"))
    for i in range(n):
        _,cpu,pages,row,*_=f.fixture()
        addr=0x100000+i*4096; apic=19+2*i; page_addr=0x200000+i*4096
        page=pages[0x200000]; start=c["queue"]; owner=start+q["slots"]
        put(cpu,c["self_address"],addr); put(cpu,c["apic"],apic,4)
        put(cpu,owner+q["head"],page_addr); put(table,i*8,addr)
        ptid=[1,1+i,0]
        config["qmp"]["cpus"].append({"cpu-index":i,"thread-id":100+i,"apic-id":apic,"target":"x86_64","qom-path":f"/cpu{i}"})
        response='received: "'+f"CPU#{i} [running]".encode().hex()+'"'
        ready["bindings"].append(dict(thread=ptid,cpu_index=i,apic=apic,cpu=addr,
             gs_base=addr,kernel_gs_base=0,packet=o.thread_packet(ptid),response=response,identity=cpu.hex()))
        contexts=[]; addresses=[]
        for j,label in enumerate(list(tags)[2*i:2*i+2]):
            raw=cpu if j==0 else page
            off=owner+120+8 if j==0 else 24
            pid=5+i*2+j; cr3=0x300000+(i*2+j)*0x10000
            pl=t["process_layout"]; pp=off+t["process"]["offset"]
            put(raw,pp+pl["pid"],pid); put(raw,pp+pl["cr3"],cr3)
            base=0xffff800000000000+((2*i+j)*4+1)*4096
            stack=base+8192-672
            put(raw,off+t["stack_base"],base); put(raw,off+t["context"],stack)
            put(raw,off+t["stack_frames"],0x500000+(2*i+j)*8192)
            put(raw,off+t["stack_frames"]+8,0x501000+(2*i+j)*8192)
            ctx=bytearray.fromhex(row["out_context" if j==0 else "next_context"])
            a,b=tags[label]
            for off2,val in ((632,windows[label][0]),(512+56,a),(512+8,b),(160,a),(168,b),(400,b),(408,a)):
                put(ctx,off2,val)
            put(ctx,l["context"]["flags"],o.word(ctx,l["context"]["flags"])|o.AC)
            contexts.append(ctx); addresses.append(stack)
            ids[label]=(pid,4,cr3)
        states.append((cpu,page_addr,page,contexts,addresses,addr,apic,ptid))
    ready["kernel_roster"]=table.hex()
    rows=[]
    for step in range(o.CHAIN):
        for i,(cpu,page_addr,page,contexts,addresses,addr,apic,ptid) in enumerate(states):
            prev=step%2; nxt=1-prev
            if step:
                put(contexts[prev],512+104,o.word(contexts[prev],512+104)-1)
            put(cpu,c["irq"],7+step)
            put(cpu,c["queue"]+q["current"]["offset"]+8,nxt+1)
            put(cpu,c["queue"]+q["fRetiring"]["offset"]+8,prev+1)
            row=dict(seq=len(rows)+1,host_ns=101+len(rows),thread=ptid,cpu_index=i,apic=apic,cpu=addr,gs_base=addr,
                kernel_gs_base=0,cs=8,pc=ready["site"],eflags=2,irq=7+step,runtime=1,online=n,
                rsp=addresses[prev],rax=addresses[nxt],cr3=ids[list(tags)[2*i+nxt]][2],cpu_image=cpu.hex())
            memory={page_addr:bytes(page),addresses[0]:bytes(contexts[0]),addresses[1]:bytes(contexts[1])}
            def read(address,size):
                data=memory[address]
                if len(data)!=size:
                    raise AssertionError("Wrong captured raw size")
                return data
            o.capture_pair(read,l,cpu,row,f.RAM)
            rows.append(row)
    return config,ready,rows,ids,(100,1000)


class FreshObserverTests(unittest.TestCase):
    def test_explicit_window_profiles_and_historical_replay(self):
        for cpus in (1,2,4,8):
            tags,iterations=o.profile(cpus)
            old_tags,old_iterations=o.profile(cpus,o.HISTORICAL_CONTRACT)
            self.assertEqual(tags,old_tags)
            self.assertEqual(iterations,0x400000 if cpus in (1,2) else 0x100000)
            self.assertEqual(old_iterations,0x4000000 if cpus in (1,2) else 0x100000)
        with self.assertRaises(ValueError):
            o.profile(2,"unknown")
        c,r,rows,ids,bounds=sequence(2)
        # Make the exact same six local switches at a remaining count
        # possible in v1 but impossible in the freshly linked v2 client.
        for row in rows:
            for key in ("out_context","next_context"):
                raw=bytearray.fromhex(row[key])
                put(raw,512+104,o.word(raw,512+104)+0x400000)
                row[key]=raw.hex()
        with self.assertRaises(ValueError):
            o.verify(c,r,rows,ids,bounds)
        self.assertEqual(len(o.verify(dict(c,contract=o.HISTORICAL_CONTRACT),r,rows,ids,bounds)),2)

    def test_user_ac_preserved_but_kernel_ac_cleared(self):
        c,r,rows,ids,bounds=sequence(2)
        for key in ("out_context","next_context"):
            changed=copy.deepcopy(rows)
            raw=bytearray.fromhex(changed[2][key])
            put(raw,c["preflight"]["layout"]["context"]["flags"],0x202)
            changed[2][key]=raw.hex()
            with self.subTest(key=key),self.assertRaises(ValueError):
                o.verify(c,r,changed,ids,bounds)
        changed=copy.deepcopy(rows)
        changed[0]["eflags"]|=o.AC
        with self.assertRaisesRegex(ValueError,"Actual supervisor timer return retains AC"):
            o.verify(c,r,changed,ids,bounds)
        # Historical v2 raw records had no AC challenge. Replay their
        # original requirements, never relabel them as the current proof.
        changed=copy.deepcopy(rows)
        for row in changed:
            for key in ("out_context","next_context"):
                raw=bytearray.fromhex(row[key])
                put(raw,c["preflight"]["layout"]["context"]["flags"],0x202)
                row[key]=raw.hex()
        with self.assertRaises(ValueError):
            o.verify(c,r,changed,ids,bounds)
        self.assertEqual(len(o.verify(dict(c,contract=o.PREVIOUS_CONTRACT),r,changed,ids,bounds)),2)

    def test_disjoint_complete_real_shape_all_profiles(self):
        for cpus in (1,2,4,8):
            config,ready,rows,ids,bounds=sequence(cpus)
            chains=o.verify(config,ready,rows,ids,bounds)
            self.assertEqual(len(chains),cpus)
            self.assertTrue(all(len(c)==6 for c in chains.values()))
            self.assertEqual({v["label"] for c in chains.values() for v in (c[0]["out"],c[0]["next"])},set(ids))

    def test_missing_or_broken_local_chain(self):
        c,r,rows,ids,bounds=sequence(2)
        for mutation in ("missing","irq_gap","context","rcx","foreign","page","order"):
            changed=copy.deepcopy(rows)
            if mutation=="missing":
                changed.pop()
            elif mutation=="irq_gap":
                for row in changed[2::2]:
                    row["irq"]+=1
                    raw=bytearray.fromhex(row["cpu_image"]); put(raw,c["preflight"]["layout"]["cpu"]["irq"],row["irq"])
                    row["cpu_image"]=raw.hex()
            elif mutation=="context":
                raw=bytearray.fromhex(changed[2]["next_context"]); raw[0]^=1
                changed[2]["next_context"]=raw.hex()
            elif mutation=="rcx":
                raw=bytearray.fromhex(changed[2]["out_context"]); put(raw,512+104,99)
                changed[2]["out_context"]=raw.hex()
            elif mutation=="foreign":
                ids=dict(ids,A=(999,4,ids["A"][2]))
            elif mutation=="page":
                changed[0]["pages"]={}
            else:
                changed[0],changed[1]=changed[1],changed[0]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                o.verify(c,r,changed,ids,bounds)
            ids=sequence(2)[3]

    def test_exact_adjacent_stop_is_not_an_additional_irq(self):
        c,r,rows,ids,bounds=sequence(2)

        def reindex(values):
            for i,row in enumerate(values):
                row["seq"]=i+1
                row["host_ns"]=101+i
            return values

        changed=copy.deepcopy(rows)
        changed.insert(3,copy.deepcopy(changed[2]))
        chains=o.verify(c,r,reindex(changed),ids,bounds)
        self.assertTrue(all(len(chain)==o.CHAIN for chain in chains.values()))
        self.assertNotIn(4,{entry["seq"] for chain in chains.values() for entry in chain})

        # A repeated capture cannot replace a missing real sixth IRQ.
        missing=copy.deepcopy(rows[:-2]+rows[-1:])
        missing.insert(3,copy.deepcopy(missing[2]))
        with self.assertRaises(ValueError):
            o.verify(c,r,reindex(missing),ids,bounds)

        for mutation in ("different_state","nonadjacent","reversed"):
            changed=copy.deepcopy(rows)
            if mutation=="different_state":
                duplicate=copy.deepcopy(changed[2])
                duplicate["eflags"]^=4
                changed.insert(3,duplicate)
            elif mutation=="nonadjacent":
                changed.insert(4,copy.deepcopy(changed[2]))
            else:
                changed.insert(5,copy.deepcopy(changed[2]))
            with self.subTest(mutation=mutation),self.assertRaisesRegex(ValueError,"Repeated/reversed local IRQ"):
                o.verify(c,r,reindex(changed),ids,bounds)

    def test_binding_and_foreground_bounds_fail_closed(self):
        c,r,rows,ids,bounds=sequence(2)
        for mutation in ("rx","metadata","apic","gs","pointer","thread"):
            changed=copy.deepcopy(r)
            if mutation=="rx": changed["rx_sha256"]="0"*64
            elif mutation=="metadata": changed["bindings"][0]["response"]=changed["bindings"][1]["response"]
            elif mutation=="apic": changed["bindings"][0]["apic"]+=1
            elif mutation=="gs": changed["bindings"][0]["kernel_gs_base"]=changed["bindings"][1]["cpu"]
            elif mutation=="pointer": changed["kernel_roster"]="00"*16
            else: changed["bindings"][1]["thread"]=changed["bindings"][0]["thread"]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                o.verify(c,changed,rows,ids,bounds)
        with self.assertRaises(ValueError):
            o.verify(c,r,rows,ids,(103,1000))


if __name__=="__main__":
    unittest.main()
