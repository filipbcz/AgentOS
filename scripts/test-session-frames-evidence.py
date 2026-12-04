"""Synthetic raw data only; live evidence comes from the real signed guest."""
import copy
import struct
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("session_frames",Path(__file__).with_name("session-frames-evidence.py"))
frames=importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)


def put(raw,offset,value,width=8):
    raw[offset:offset+width]=value.to_bytes(width,"little")


def fixture(cpus):
    # Deliberately different field order from the archived 81dd7ebe build.
    layout={
        "Cpu":{"size":64,"self_address":0,"shared_frames":8,"expected_id":20,"fRuntimeReady":24},
        "SharedFrames":{"size":80,"locked":72,"frames":0},
        "SmpStorage":{"size":96,"frames":8},
        "Frames":{"size":72,"free":16,"refs":32,"regions":56,"available":0,"next_word":8,"kernel_root":48},
        "UnsafeCell<main::frames::Frames>":{"size":72,"value":0},
        "AtomicBool":{"size":1,"v":0},"UnsafeCell<u8>":{"size":1,"value":0},
        "&mut [usize]":{"size":16,"data_ptr":8,"length":0},
        "&mut [u16]":{"size":16,"data_ptr":0,"length":8}}
    sites={"entry":0x1000,"call":0x2500,"returned":0x2505,"roster":[0x5000,128],"count":[0x5100,8],"runtime":[0x5110,1]}
    config=dict(cpus=cpus,ram=256*1024*1024,layout=layout,sites=sites,rx={"sha256":"a"*64},
                allocator_layout=frames.ALLOCATOR_LAYOUT,
                commit="b"*40,tree="c"*40,signed_sha256="d"*64)
    base=0x1000000; allocator=0x120008; pointers=[0x130000+i*4096 for i in range(cpus)]
    apics=[i*2+1 for i in range(cpus)]
    cr3=0x110000; shared=bytearray(80); f=layout["Frames"]
    for field,kind,addr,count in (("free","&mut [usize]",0x140000,2),("refs","&mut [u16]",0x140010,128),
                                  ("regions","&mut [usize]",0x140110,6)):
        put(shared,f[field]+layout[kind]["data_ptr"],addr)
        put(shared,f[field]+layout[kind]["length"],count)
    put(shared,f["available"],2); put(shared,f["kernel_root"],cr3)
    refs=bytearray(256); put(refs,4,1,2)
    roster=bytearray(sites["roster"][1]); images={}
    for i,p in enumerate(pointers):
        put(roster,8*i,p); raw=bytearray(64); c=layout["Cpu"]
        put(raw,c["self_address"],p); put(raw,c["shared_frames"],allocator)
        put(raw,c["expected_id"],apics[i],4); put(raw,c["fRuntimeReady"],int(i!=0),1)
        images[str(p)]=raw.hex()
    before=dict(pc=base+sites["entry"],return_pc=base+sites["returned"],sp=0x1f0000,
                gs=pointers[0],cs=8,flags=2,cr3=cr3,host_ns=1,threads=[[1,i+1,0] for i in range(cpus)],
                thread=[1,1,0],roster=roster.hex(),cpus=images,allocator=allocator,shared=shared.hex(),
                online=cpus,runtime=0,rx_sha256=config["rx"]["sha256"],bitmap=(3).to_bytes(16,"little").hex(),refs=refs.hex(),
                regions=struct.pack("<6Q",0x100,0x130,0,0x140,0x190,48).hex())
    after=copy.deepcopy(before); after.update(pc=base+sites["returned"],sp=before["sp"]+8,host_ns=2)
    return config,before,after,base,apics,apics[0]


class SessionFramesTests(unittest.TestCase):
    def test_early_arm_without_idle_marker(self):
        line=b"[INFO] KERNEL IMAGE BASE=000000000d0b5000\r\n"
        boot=b"[INFO] KERNEL ENTRY\r\n"
        self.assertIsNone(frames.pre_session_base(boot))
        self.assertIsNone(frames.pre_session_base(boot+line[:-1]))
        self.assertEqual(frames.pre_session_base(boot+line),0xd0b5000)
        for bad in (line+line,line.replace(b"0d0b5000",b"0d0b5001"),
                    line.replace(b"000000000d0b5000",b"0000008000000000"),
                    line.replace(b"000000000d0b5000",b"0000000000000000"),
                    line.replace(b"0d0b5000",b"bad"),
                    line+b"AGENTOS USER START PID=",
                    line+b"AGENTOS MANAGER SESSION START",
                    line+b"AGENTOS SHELL READY",
                    b"AGENTOS SHELL READY"):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                frames.pre_session_base(bad)

    def test_persisted_capture_replay(self):
        import json
        import tempfile
        c,b,a,base,apics,bsp=fixture(4)
        c["base"]=base
        roster={"cpus":apics}
        with tempfile.TemporaryDirectory() as directory:
            dest=Path(directory)
            for name,value in (("frames-request.json",c),("frames-entry.json",b),
                               ("frames-returned.json",a),("frames-qmp.json",roster)):
                frames.save(dest/name,value)
            proof=frames.read_proof(dest,c,roster,apics,bsp)
            self.assertEqual(proof["result"],"pass")
            self.assertEqual(proof["before_sha256"],frames.sha((dest/"frames-entry.json").read_bytes()))
            with self.assertRaises(ValueError):
                frames.read_proof(dest,c,{"cpus":[0]},apics,bsp)
            frames.save(dest/"frames-returned.json",dict(a,refs="00"))
            with self.assertRaises(ValueError):
                frames.read_proof(dest,c,roster,apics,bsp)

    def test_complete_pair(self):
        for cpus in (1,2,4,8):
            with self.subTest(cpus=cpus):
                proof=frames.verify_pair(*fixture(cpus))
                self.assertEqual(proof["available"],2)
                self.assertEqual(len(proof["apics"]),cpus)
                self.assertEqual(proof["result"],"pass")
                self.assertEqual(proof["allocator_layout"],frames.ALLOCATOR_LAYOUT)
                self.assertEqual(proof["regions_sha256"],frames.sha(bytes.fromhex(fixture(cpus)[1]["regions"])))

    def test_wrong_allocator_layout(self):
        c,b,a,base,apics,bsp=fixture(4)
        c.pop("allocator_layout")
        with self.assertRaises(ValueError):
            frames.verify_pair(c,b,a,base,apics,bsp)

    def test_invalid_pair(self):
        for name,change in (
            ("wrong runtime",lambda a:a.update(runtime=1)),
            ("wrong return",lambda a:a.update(pc=a["pc"]+1)),
            ("wrong stack",lambda a:a.update(sp=a["sp"]-8)),
            ("duplicate thread",lambda a:a["threads"].__setitem__(1,a["threads"][0])),
            ("wrong thread",lambda a:a.update(thread=a["threads"][1])),
            ("wrong GS",lambda a:a.update(gs=a["gs"]+4096)),
            ("wrong CR3",lambda a:a.update(cr3=a["cr3"]+4096)),
            ("wrong image",lambda a:a.update(rx_sha256="0"*64)),
            ("truncated bitmap",lambda a:a.update(bitmap="03")),
            ("truncated refs",lambda a:a.update(refs="0000")),
            ("same count different bitmap",lambda a:a.update(bitmap=(9).to_bytes(16,"little").hex())),
            ("live reference leak",lambda a:a.update(refs=bytes(256).hex())),
            ("missing CPU",lambda a:a["cpus"].pop(next(iter(a["cpus"])))),
            ("allocator locked",lambda a:a.update(shared=a["shared"][:144]+"01"+a["shared"][146:])),
            ("truncated region table",lambda a:a.update(regions="00")),
            ("overlapping regions",lambda a:a.update(regions=struct.pack("<6Q",0x100,0x130,0,0x12f,0x17f,48).hex())),
            ("wrong packed offset",lambda a:a.update(regions=struct.pack("<6Q",0x100,0x130,0,0x140,0x190,49).hex())),
            ("changed physical mapping",lambda a:a.update(regions=struct.pack("<6Q",0x101,0x131,0,0x140,0x190,48).hex())),
            ("metadata outside map",lambda a:a.update(regions=struct.pack("<6Q",0x100,0x130,0,0x150,0x1a0,48).hex())),
            ("metadata free",lambda a:a.update(bitmap=((1<<48)|1).to_bytes(16,"little").hex())),
            ("retained free frame",lambda a:a.update(refs="0100"+a["refs"][4:])),
            ("wrong available",lambda a:a.update(shared="0300000000000000"+a["shared"][16:])),
        ):
            with self.subTest(name=name):
                c,b,a,base,apics,bsp=fixture(4)
                change(a)
                with self.assertRaises(ValueError):
                    frames.verify_pair(c,b,a,base,apics,bsp)

    def test_foreign_qmp_roster(self):
        c,b,a,base,apics,bsp=fixture(4)
        with self.assertRaises(ValueError):
            frames.verify_pair(c,b,a,base,[0,1,2,3],bsp)


def protected_fixture(cpus):
    # Synthetic physical RAM only. Model the complete actual production
    # stack pool, three ELF segments, bootstrap guard and per-CPU TSS.
    # The ordinary allocator tests above retain their small fixtures.
    c,b,_,base,apics,bsp=fixture(cpus)
    c["base"]=base
    c["protection_contract"]=frames.PROTECTION_CONTRACT
    c["kernel_segments"]=[dict(flags=5,va=0,memsz=0x1001),
                          dict(flags=4,va=0x2000,memsz=0x1000),
                          dict(flags=6,va=0x3000,memsz=0x2800)]
    c["layout"]["BootInfo"]={"size":136,"version":0,"image_base":104,
                            "image_size":112,"stack_base":120}
    c["layout"]["Cpu"]["rsp0"]=32
    page=frames.PAGE; address=frames.ADDRESS; nx=frames.NX
    flags=frames.PRESENT|frames.WRITE
    root=b["cr3"]
    refs=bytearray(2048)
    tables={root:[0]*512}
    next_table=0x200000
    first,end=0x100,0x500
    def own(physical):
        assert first<=physical//page<end
        put(refs,2*(physical//page-first),1,2)
    own(root)
    def new_table():
        nonlocal next_table
        physical=next_table
        next_table+=page
        tables[physical]=[0]*512
        own(physical)
        return physical
    def entry_address(virtual,ancestor):
        node=root
        for shift in (39,30,21):
            index=(virtual>>shift)&511
            if not tables[node][index]:
                tables[node][index]=new_table()|ancestor
            node=tables[node][index]&address
        return node,(virtual>>12)&511
    def map_page(virtual,physical,leaf_flags,ancestor=flags):
        node,index=entry_address(virtual,ancestor)
        assert tables[node][index]==0
        tables[node][index]=physical|leaf_flags|frames.PRESENT
    for i in range(6):
        map_page(base+i*page,base+i*page,0 if i<2 else nx if i==2 else flags|nx)
    boot=0x810000
    info_address=0x800080
    map_page(info_address&~(page-1),info_address&~(page-1),nx)
    for i in range(1,8):
        map_page(boot+i*page,boot+i*page,flags|nx)
    info=bytearray(c["layout"]["BootInfo"]["size"])
    for key,value in (("version",3),("image_base",0x800000),
                      ("image_size",page),("stack_base",boot)):
        put(info,c["layout"]["BootInfo"][key],value)
    # Materialize all 48 leaf tables, even if no live stack uses a slot.
    stack_base=frames.STACK_BASE
    for i in range(48):
        entry_address(stack_base+i*512*page,flags|nx)
    physical=0x300000
    slot=0
    def allocate_stack():
        nonlocal slot,physical
        start=stack_base+(slot*6+1)*page
        for i in range(4):
            own(physical)
            map_page(start+i*page,physical,flags|nx,flags|nx)
            map_page(physical,physical,flags|nx)
            physical+=page
        slot+=1
        return start+4*page
    controls=[]; tss={}
    for i,(pointer,raw) in enumerate(b["cpus"].items()):
        pointer=int(pointer)
        image=bytearray.fromhex(raw)
        gdt=0x170000+i*page
        own(gdt)
        map_page(gdt,gdt,flags|nx)
        put(image,c["layout"]["Cpu"]["rsp0"],gdt+68)
        b["cpus"][str(pointer)]=image.hex()
        record=bytearray(104)
        put(record,36,allocate_stack()); put(record,44,allocate_stack())
        tss[str(pointer)]=record.hex()
        rsp=boot+7*page+128 if i==0 else allocate_stack()-128
        controls.append(dict(thread=b["threads"][i],gs=pointer,rsp=rsp,
                             cs=8,cr3=root,cr0=0x80010033,cr4=0x620,efer=0xd01))
    b["sp"]=controls[0]["rsp"]
    f=c["layout"]["Frames"]
    shared=bytearray.fromhex(b["shared"])
    for name,kind,physical,count in (("free","&mut [usize]",0x140000,16),
                   ("refs","&mut [u16]",0x140080,1024),
                   ("regions","&mut [usize]",0x140880,3)):
        put(shared,f[name]+c["layout"][kind]["data_ptr"],physical)
        put(shared,f[name]+c["layout"][kind]["length"],count)
    b.update(shared=shared.hex(),refs=refs.hex(),bitmap=(3).to_bytes(128,"little").hex(),
             regions=struct.pack("<3Q",first,end,0).hex())
    b["protection"]=dict(contract=frames.PROTECTION_CONTRACT,physical_mode=["0","OK","1","OK","0"],
        controls=controls,boot_info_address=info_address,boot_info=info.hex(),tss=tss,
        tables={str(p):struct.pack("<512Q",*entries).hex() for p,entries in tables.items()})
    a=copy.deepcopy(b)
    a.update(pc=base+c["sites"]["returned"],sp=b["sp"]+8,host_ns=2)
    a["protection"]["controls"][0]["rsp"]=a["sp"]
    return c,b,a,base,apics,bsp


def replace_leaf(raw,va,change):
    tables=raw["protection"]["tables"]
    node=raw["cr3"]
    for shift in (39,30,21):
        data=bytes.fromhex(tables[str(node)])
        index=(va>>shift)&511
        node=int.from_bytes(data[index*8:index*8+8],"little")&frames.ADDRESS
    data=bytearray.fromhex(tables[str(node)])
    index=(va>>12)&511
    old=int.from_bytes(data[index*8:index*8+8],"little")
    put(data,index*8,change(old))
    tables[str(node)]=data.hex()


class SupervisorProtectionTests(unittest.TestCase):
    def test_live_supervisor_mapping_proof(self):
        for cpus in (1,2,4,8):
            with self.subTest(cpus=cpus):
                proof=frames.verify_pair(*protected_fixture(cpus))["supervisor_protection"]
                self.assertEqual(proof["kernel_pages"],6)
                self.assertEqual(proof["live_stacks"],3*cpus-1)
                self.assertEqual(proof["dynamic_guards"],2*(3*cpus-1))
                self.assertEqual(len(proof["owners"]),cpus)

    def test_reject_missing_or_weakened_real_protection_fields(self):
        for name,change in (
            ("missing capture",lambda r:r.pop("protection")),
            ("missing physical mode",lambda r:r["protection"].update(physical_mode=["0"])),
            ("WP disabled",lambda r:r["protection"]["controls"][1].update(cr0=0x80000033)),
            ("NX disabled",lambda r:r["protection"]["controls"][1].update(efer=0x501)),
            ("cache disabled",lambda r:r["protection"]["controls"][1].update(cr0=0xe0010013)),
            ("wrong CR3",lambda r:r["protection"]["controls"][1].update(cr3=r["cr3"]+4096)),
            ("writable text",lambda r:replace_leaf(r,0x1000000,lambda e:e|2)),
            ("executable data",lambda r:replace_leaf(r,0x1003000,lambda e:e&~frames.NX)),
            ("present bootstrap guard",lambda r:replace_leaf(r,0x810000,lambda e:0x810000|3|frames.NX)),
            ("present lower stack guard",lambda r:replace_leaf(r,frames.STACK_BASE,lambda e:0x300000|3|frames.NX)),
            ("present upper stack guard",lambda r:replace_leaf(r,frames.STACK_BASE+5*4096,lambda e:0x300000|3|frames.NX)),
            ("partial stack",lambda r:replace_leaf(r,frames.STACK_BASE+4096,lambda e:0)),
            ("aliased stack",lambda r:replace_leaf(r,frames.STACK_BASE+2*4096,lambda e:0x300000|3|frames.NX)),
            ("wrong TSS",lambda r:r["protection"]["tss"].update({next(iter(r["cpus"])):"00"*104})),
            ("missing root",lambda r:r["protection"]["tables"].pop(str(r["cr3"]))),
        ):
            with self.subTest(name=name),self.assertRaises(ValueError):
                c,b,a,base,apics,bsp=protected_fixture(2)
                change(a)
                frames.verify_pair(c,b,a,base,apics,bsp)


if __name__=="__main__":
    unittest.main()
