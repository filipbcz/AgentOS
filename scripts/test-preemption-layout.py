"""Synthetic checks of dynamic layout/slot decoding; not runtime evidence."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("preemption_layout",Path(__file__).with_name("preemption-layout.py"))
p=importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
RAM=256*1024*1024


def put(raw,offset,value,width=8):
    raw[offset:offset+width]=value.to_bytes(width,"little")


def fixture():
    # Deliberately unlike the real compiled Rust offsets and array lengths.
    slot=dict(size=120,discr=0,width=1,value=8,None_=0,Some=1)
    slot["None"]=slot.pop("None_")
    idx=dict(size=16,discr=0,width=1,value=8,Some=1)
    idx["None"]=0
    status=dict(idx,offset=0)
    procopt=dict(size=48,discr=0,width=1,value=0,offset=16,Some=None)
    procopt["None"]=2
    layout={
        "cpu":dict(size=384,self_address=8,apic=16,irq=24,lock=36,ready=37,queue=48),
        "queue":dict(size=336,active=8,slots=48,head=240,inline=dict(offset=0,count=2,option=slot),
                     current=dict(idx,offset=16),fRetiring=dict(idx,offset=32)),
        "task":dict(size=112,context=72,runnable=0,ran=1,moves=80,stack_base=64,
                    stack_pages=2,stack_frames=88,process=procopt,
                    process_layout=dict(size=48,pid=32,parent=24,cr3=16,status=status)),
        "page":dict(size=256,next=0,slots=dict(offset=16,count=2,option=slot)),
        "context":dict(size=672,fx=0,registers=512,rip=632,cs=640,flags=648,rsp=656,ss=664)}
    cpu=bytearray(layout["cpu"]["size"]); c=layout["cpu"]; q=layout["queue"]; t=layout["task"]
    for key,value,width in (("self_address",0x100000,8),("apic",19,4),("irq",7,8),("ready",1,1)):
        put(cpu,c[key],value,width)
    start=c["queue"]; owner=start+q["slots"]
    put(cpu,start+q["active"],1,1)
    for key,index in (("current",2),("fRetiring",1)):
        off=start+q[key]["offset"]; put(cpu,off,1,1); put(cpu,off+8,index)
    put(cpu,owner+q["head"],0x200000)
    page=bytearray(layout["page"]["size"])
    windows={"A":[0x400000],"B":[0x401000]}; tags={"A":(11,22),"B":(33,44)}
    row=dict(gs_base=0x100000,apic=19,irq=7,eflags=2,cr3=0x310000)
    for i,label in enumerate(("A","B")):
        task=bytearray(t["size"]); task[0]=task[1]=1
        pp=t["process"]["offset"]; pl=t["process_layout"]
        put(task,pp+pl["pid"],5+i); put(task,pp+pl["parent"],4); put(task,pp+pl["cr3"],0x300000+i*0x10000)
        base=0xffff800000000000+(i*4+1)*4096
        address=base+8192-672
        put(task,t["stack_base"],base); put(task,t["context"],address)
        put(task,t["stack_frames"],0x400000+i*0x2000); put(task,t["stack_frames"]+8,0x401000+i*0x2000)
        ctx=bytearray(672); a,b=tags[label]
        for off,val in ((632,windows[label][0]),(640,0x33),(648,0x202),(656,0x700000),(664,0x2b),
                        (512+56,a),(512+8,b),(512+104,100-i),(160,a),(168,b),(400,b),(408,a)):
            put(ctx,off,val)
        if i==0:
            slot_start=owner+q["inline"]["option"]["size"]
            cpu[slot_start]=1; cpu[slot_start+8:slot_start+120]=task
            row.update(rsp=address,out_context=ctx.hex())
        else:
            page[16]=1; page[24:136]=task
            row.update(rax=address,next_context=ctx.hex())
    return layout,cpu,{0x200000:page},row,windows,tags,200,RAM


class DynamicLayoutTests(unittest.TestCase):
    def test_inline_and_page_competitors(self):
        layout,cpu,pages,*rest=fixture()
        self.assertIsNone(p.task_slot(layout,cpu,pages,0,RAM))
        self.assertIsNotNone(p.task_slot(layout,cpu,pages,1,RAM))
        self.assertIsNotNone(p.task_slot(layout,cpu,pages,2,RAM))
        self.assertIsNone(p.task_slot(layout,cpu,pages,3,RAM))
        a,b=p.switch_pair(layout,cpu,pages,*rest)
        self.assertEqual((a["label"],a["pid"],b["label"],b["pid"]),("A",5,"B",6))
        self.assertEqual((a["remaining"],b["remaining"]),(100,99))

    def test_reject_invalid_page_chain(self):
        layout,cpu,pages,*_=fixture()
        for changed in ({},{0x200000:bytes(20)}):
            with self.assertRaises(ValueError): p.task_slot(layout,cpu,changed,2,RAM)
        put(pages[0x200000],0,0x200000)
        with self.assertRaises(ValueError): p.task_slot(layout,cpu,pages,5,RAM)
        with self.assertRaises(ValueError): p.task_slot(layout,cpu,pages,-1,RAM)
        cpu[48+48+120]=7
        with self.assertRaises(ValueError): p.task_slot(layout,cpu,pages,1,RAM)

    def test_reject_wrong_switch_context(self):
        for key,val in (("cr3",0x300000),("apic",20),("eflags",0x202),("irq",8),("rsp",0)):
            layout,cpu,pages,row,*rest=fixture()
            row[key]=val
            with self.subTest(key=key),self.assertRaises(ValueError):
                p.switch_pair(layout,cpu,pages,row,*rest)
        for off in (160,400,512+56,512+8,632,640,648,664):
            layout,cpu,pages,row,*rest=fixture()
            raw=bytearray.fromhex(row["out_context"]); put(raw,off,0)
            row["out_context"]=raw.hex()
            with self.subTest(off=off),self.assertRaises(ValueError):
                p.switch_pair(layout,cpu,pages,row,*rest)
        layout,cpu,pages,row,*rest=fixture()
        # Mark outgoing process exited while leaving the rest of the context intact.
        cpu[48+48+120+8+16]=1
        with self.assertRaises(ValueError): p.switch_pair(layout,cpu,pages,row,*rest)

    def test_missing_dwarf_not_a_layout(self):
        with self.assertRaises(ValueError): p.layout_from_dwarf("")


if __name__=="__main__":
    unittest.main()
