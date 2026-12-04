"""Synthetic inventory rejection tests; genuine proof comes only from QEMU."""
import importlib.util
from pathlib import Path
import unittest
import struct
import copy

spec=importlib.util.spec_from_file_location("console_runner",Path(__file__).with_name("qemu-console-no-uart.py"))
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class InventoryTests(unittest.TestCase):
    def test_legacy_keyboard_without_uart(self):
        runner.verify_hardware('bus: isa.0\n  dev: i8042, id ""\n  dev: isa-debugcon, id ""\n')
    def test_uart_or_missing_controller_rejected(self):
        for tree in ('bus: isa.0\n',
                     '  dev: i8042, id ""\n  dev: isa-serial, id ""\n',
                     '  dev: i8042, id ""\n  dev: pci-serial, id ""\n',
                     '  dev: i8042, id ""\n  dev: pci-serial-4x, id ""\n'):
            with self.subTest(tree=tree),self.assertRaises(ValueError):
                runner.verify_hardware(tree)



def fatal_pixels(width,scale,columns,report):
    # Synthetic independent raster fixture only, with explicit known
    # column counts and row wrapping; not a captured NMI or VM result.
    height=480
    rgb=bytearray(width*height*3)
    row=0
    for line in report.splitlines():
        for start in range(0,len(line),columns):
            for col,char in enumerate(line[start:start+columns]):
                for dy,bits in enumerate(runner.console.FONT[char]):
                    for dx in range(5):
                        if not bits & (16>>dx):
                            continue
                        for sy in range(scale):
                            for sx in range(scale):
                                i=((row*9*scale+dy*scale+sy)*width+
                                   col*6*scale+dx*scale+sx)*3
                                rgb[i:i+3]=b"\xff\xff\xff"
            row+=1
    return runner.console.Image(width,height,bytes(rgb))


class FatalScreenTests(unittest.TestCase):
    report=("FATAL VECTOR=0000000000000002 ERROR=0000000000000000 "
            "RIP=123456789abcdef0 CR2=ffff800000001000\n"
            "CS=0000000000000008 RFLAGS=0000000000000202")

    def test_exact_registers_at_both_scales(self):
        for width,scale,columns in ((640,1,80),(1024,2,80)):
            with self.subTest(scale=scale):
                image=fatal_pixels(width,scale,columns,self.report)
                self.assertEqual(runner.fatal_scales(image),[scale])
                self.assertEqual(runner.decode_nmi(image),
                                 dict(vector=2,error=0,rip=0x123456789abcdef0,
                                      cr2=0xffff800000001000,cs=8,rflags=0x202))

    def test_missing_or_inconsistent_fields_rejected(self):
        for invalid in ("",self.report[:-4],
                        self.report.replace("VECTOR=0000000000000002","VECTOR=000000000000000e"),
                        self.report.replace("ERROR=0000000000000000","ERROR=0000000000000001"),
                        self.report.replace("CS=0000000000000008","CS=0000000000000000"),
                        self.report.replace("RFLAGS=0000000000000202","RFLAGS=0000000000000200"),
                        self.report.replace("RIP=123456789abcdef0","RIP=0000000000000000")):
            with self.subTest(invalid=invalid),self.assertRaises(runner.console.VerificationError):
                runner.decode_nmi(fatal_pixels(640,1,80,invalid))



class CacheControlTests(unittest.TestCase):
    def rows(self, values):
        return [{"cpu_index":i,"registers":f"\r\nCPU#{i}\r\nCR0={value:08x} CR2=0000000000000000\r\n"}
                for i,value in enumerate(values)]

    def test_reference_processors_preserve_wp_and_enable_normal_caching(self):
        for cpus in (1,2):
            values=[0x80010033,0x80010013][:cpus]
            self.assertEqual(runner.verify_cache_controls(self.rows(values),cpus),
                             [{"cpu_index":i,"cr0":v} for i,v in enumerate(values)])

    def test_reject_inherited_init_mode_missing_wp_or_wrong_cpu(self):
        for value in (0xe0010013,0xc0010013,0xa0010013,0x80000013,0x00010013):
            with self.subTest(cr0=value),self.assertRaises(ValueError):
                runner.verify_cache_controls(self.rows([0x80010033,value]),2)
        rows=self.rows([0x80010033,0x80010013])
        rows[1]["registers"]=rows[0]["registers"]
        with self.assertRaises(ValueError):
            runner.verify_cache_controls(rows,2)


class CpuProtectionTests(unittest.TestCase):
    def fixture(self,values):
        state=[]; features=[]
        for index,(smep,smap) in enumerate(values):
            cr4=0x620|(int(smep)<<20)|(int(smap)<<21)
            state.append(dict(cpu_index=index,registers=f"CPU#{index}\r\nCR4={cr4:08x}\r\n"))
            features.append(dict(cpu_index=index,qom_path=f"/cpu/{index}",smep=smep,smap=smap))
        return state,features,len(values)

    def test_each_cpu_matches_independent_feature_enumeration(self):
        for values in ([(False,False)],[(True,False)],[(False,True)],
                       [(True,True)],[(True,True),(False,False)]):
            result=runner.verify_cpu_protections(*self.fixture(values))
            self.assertEqual([(r["smep"],r["smap"]) for r in result],values)

    def test_reject_missing_protection_or_unsupported_enable(self):
        for features,actual in (((True,True),0x620),((True,True),0x100620),
                                ((False,False),0x300620),((True,True),0x320620),
                                ((True,True),0x340620),((True,True),0x300600)):
            state,props,count=self.fixture([features])
            state[0]["registers"]=f"CPU#0\nCR4={actual:08x}\n"
            with self.subTest(actual=actual),self.assertRaises(ValueError):
                runner.verify_cpu_protections(state,props,count)
        for change in (lambda s,f:f.pop(),lambda s,f:f[1].update(qom_path=f[0]["qom_path"]),
                       lambda s,f:f[1].update(smep=1),
                       lambda s,f:s[1].update(registers=s[0]["registers"])):
            state,props,count=self.fixture([(True,True),(True,True)])
            change(state,props)
            with self.assertRaises(ValueError):
                runner.verify_cpu_protections(state,props,count)


class LiveDescriptorTests(unittest.TestCase):
    def fixture(self,cpus):
        module=runner.descriptors
        offsets={v:16*(i+1) for i,v in enumerate(sorted(module.GATES))}
        rx=b"\x90"*4096
        base=0x200000
        state=[]; memory={}
        for i in range(cpus):
            gdt=0x300000+i*0x2000
            idt=gdt+4096; tss=gdt+64
            regs=(f"CPU#{i}\r\nGDT=     {gdt:016x} 00000037\r\n"
                  f"IDT=     {idt:016x} 00000fff\r\n"
                  f"TR =0018 {tss:016x} 00000067 00008b00 DPL=0 TSS64-busy\r\n")
            state.append(dict(cpu_index=i,registers=regs))
            gates=bytearray(4096)
            for vector,offset in offsets.items():
                target=base+offset
                struct.pack_into("<HHBBHII",gates,16*vector,target&0xffff,8,
                    {2:2,8:1}.get(vector,0),0x8e,(target>>16)&0xffff,target>>32,0)
            desc=103|((tss&0xffffff)<<16)|(0x8b<<40)|(((tss>>24)&255)<<56)
            task=bytearray(104)
            struct.pack_into("<QQ",task,36,0xffff800000005000+i*0xc000,
                             0xffff80000000b000+i*0xc000)
            struct.pack_into("<H",task,102,104)
            memory[i,idt,"idt"]=bytes(gates)
            memory[i,gdt,"gdt"]=struct.pack("<7Q",0,0x00af9b000000ffff,
                       0x00cf93000000ffff,desc,tss>>32,0x00cff3000000ffff,0x00affb000000ffff)
            memory[i,tss,"tss"]=bytes(task)
            memory[i,base,"rx"]=rx
        return offsets,rx,state,memory

    def verify(self,fixture):
        offsets,rx,state,memory=fixture
        def read(index,address,size,name):
            return memory.get((index,address,name),b"")
        return runner.descriptors.verify_tables(offsets,rx,state,read)

    def test_real_gate_decoder_synthetic_one_and_two_cpu(self):
        for cpus in (1,2):
            proof=self.verify(self.fixture(cpus))
            self.assertEqual(proof["gates_per_cpu"],39)
            self.assertEqual(len(proof["cpus"]),cpus)
            self.assertEqual(proof["base"],0x200000)

    def test_reject_weakened_or_foreign_descriptors(self):
        original=self.fixture(2)
        # Modify each actual field without changing the signed target table.
        for name,byte in (("BP selector",3*16+2),("PF gate target",14*16),
                          ("NMI IST",2*16+4),("DF IST",8*16+4),
                          ("DPL/present",14*16+5),("reserved",14*16+12),
                          ("unused gate",32*16)):
            with self.subTest(name=name),self.assertRaises(ValueError):
                f=copy.deepcopy(original); key=(1,0x303000,"idt")
                raw=bytearray(f[3][key]); raw[byte]^=1; f[3][key]=bytes(raw)
                self.verify(f)
        for name,key,byte in (("changed code",(1,0x200000,"rx"),0),
                              ("wrong TSS descriptor",(1,0x302000,"gdt"),24),
                              ("TSS I/O bitmap",(1,0x302040,"tss"),102)):
            with self.subTest(name=name),self.assertRaises(ValueError):
                f=copy.deepcopy(original); raw=bytearray(f[3][key])
                raw[byte]^=1; f[3][key]=bytes(raw); self.verify(f)
        for old,new in (("CPU#1","CPU#0"),("00000fff","00000ffe"),
                        ("00000037","00000036"),("TR =0018","TR =0020")):
            with self.subTest(register=old),self.assertRaises(ValueError):
                f=copy.deepcopy(original)
                f[2][1]["registers"]=f[2][1]["registers"].replace(old,new)
                self.verify(f)
        with self.assertRaises(ValueError):
            f=copy.deepcopy(original); del f[3][1,0x303000,"idt"]; self.verify(f)


if __name__=="__main__":unittest.main()
