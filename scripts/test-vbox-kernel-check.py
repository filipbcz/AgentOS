import importlib.util
import io
from pathlib import Path
import struct
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("check", Path(__file__).with_name("vbox-kernel-check.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class KernelEvidence(unittest.TestCase):
    def test_native_all_stop_consumes_both_events_before_selecting_bsp(self):
        class Console:
            data = bytearray(b"VBoxDbg> ")
            log = io.BytesIO()
            pending = iter((b"dbgf event/1: CPU 1 has halted! (other)\r\n"
                            b"u: error: Too many disassembly failures: VERR_PAGE_TABLE_NOT_PRESENT\r\nVBoxDbg> ",
                            b"dbgf event/0: CPU 0 has halted! (hwaccl)\r\nVBoxDbg> "))

            def until(self, token, offset=0, seconds=15):
                while token not in self.data[offset:]:
                    self.data.extend(next(self.pending))

        console = Console()
        commands = []

        class Wire:
            def sendall(self, cmd):
                commands.append(cmd)
                if cmd == b"cpu 0\n":
                    assert b"CPU 0 has halted!" in console.data and b"CPU 1 has halted!" in console.data
                    console.data.extend(b"Changed CPU from 1 to 0.\r\nVBoxDbg> ")

        check.Debugger(console, Wire(), 2).stop()
        self.assertEqual(commands, [b"stop\n", b"cpu 0\n"])

    def test_core_reads_physical_load_range_and_rejects_truncation(self):
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", header, 16, 4, 62, 1)
        struct.pack_into("<Q", header, 32, len(header))
        struct.pack_into("<HH", header, 54, 56, 1)
        region = struct.pack("<II6Q", 1, 0, 120, 0x3000, 0x5000, 4, 4, 0)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vm.core"
            path.write_bytes(header + region + b"data")
            core = check.Core(path)
            self.assertEqual(core.read(0x5001, 3), b"ata")
            with self.assertRaises(ValueError):
                core.read(0x3000, 4)
            path.write_bytes(header + region + b"dat")
            with self.assertRaises(ValueError):
                check.Core(path)

    def test_fault_requires_real_matching_context(self):
        report = (b"FATAL VECTOR=000000000000000e ERROR=0000000000000003 RIP=0000000000102200 "
                  b"CR2=0000000000105000\r\nCS=0000000000000008 RFLAGS=0000000000000002\r\n")
        expected = (14, 3, 0x102200, 0x105000)
        self.assertEqual(check.verify_fault(report, expected)["error"], 3)
        for invalid in (b"", report + report, report.replace(b"105000", b"105001"),
                        report.replace(b"0003 RIP=", b"0000 RIP="),
                        report.replace(b"0008 RFLAGS=", b"000b RFLAGS="),
                        b"AGENTOS USER START PID=0000000000000001\r\n" + report):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check.verify_fault(invalid, expected)

    def test_dynamic_guards_follow_observed_bsp_stack(self):
        config = {"base": 0x200000, "sites": {"entry": 0x1400}, "kernel_segments": [{}, {"va": 0x8000}]}
        top = 0xffff800000023000
        captured = {"bsp": 3, "protection": {"boot_stack": 0x5000,
                    "owners": [{"apic": 0, "ist1": 0x10000}, {"apic": 3, "ist1": top}]}}
        lower = check.fault_spec("lower-guard", config, captured)
        upper = check.fault_spec("upper-guard", config, captured)
        self.assertEqual(lower[3], (14, 0, 0x201400, top - 5 * 4096))
        self.assertEqual(upper[3], (14, 0, 0x201400, top))


if __name__ == "__main__":
    unittest.main()
