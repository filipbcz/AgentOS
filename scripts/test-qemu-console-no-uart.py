"""Synthetic inventory rejection tests; genuine proof comes only from QEMU."""
import importlib.util
from pathlib import Path
import unittest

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


if __name__=="__main__":unittest.main()
