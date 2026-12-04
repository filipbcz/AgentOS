"""Host mutations of the external high-RAM evidence decoder."""
import importlib.util
from pathlib import Path
import struct
import unittest

spec=importlib.util.spec_from_file_location("high_ram",Path(__file__).with_name("high-ram-evidence.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class HighRamEvidence(unittest.TestCase):
    def fixture(self,physical):
        va=m.USER_START+128
        alias=m.HIGH_BASE+physical
        tables={}
        root=4096
        next_table=8192
        for address,flags in ((va,7),(alias,3)):
            node=root
            for shift in (39,30,21):
                slot=node+8*((address>>shift)&511)
                if slot not in tables:
                    tables[slot]=next_table|flags
                    next_table+=4096
                node=tables[slot]&m.ADDR
            tables[node+8*((address>>12)&511)]=(physical&~4095)|flags|(1<<63)
        read=lambda p,n:struct.pack("<Q",tables[p])
        a,u=m.walk(read,root,va,True)
        b,k=m.walk(read,root,alias,False)
        self.assertEqual(a,b)
        payload=m.MARKER.hex()
        return dict(contract=m.CONTRACT,syscall=0x10002,fd=1,cs=0x33,cr3=root,
                    user_va=va,physical=a,kernel_va=alias,user_entries=u,kernel_entries=k,
                    user_bytes=payload,physical_bytes=payload,kernel_bytes=payload,
                    physical_mode=["0","OK","1","OK","0"])

    def test_high_and_slot_collision_ranges(self):
        for base in (m.HIGH_START,m.USER_START,m.USER_END-4096,m.HIGH_END-4096):
            raw=self.fixture(base+128)
            self.assertEqual(m.validate(raw),raw)

    def test_reject_wrong_identity_or_permissions(self):
        for key,value in (("physical",0x100080),("kernel_va",m.USER_START+128),
                          ("physical_bytes","00"),("cs",8),("physical_mode",["0"])):
            raw=self.fixture(m.USER_START+128)
            raw[key]=value
            with self.assertRaises(RuntimeError):
                m.validate(raw)
        for key,mask in (("user_entries",4),("kernel_entries",4),("kernel_entries",1<<63),
                         ("kernel_entries",1<<12)):
            raw=self.fixture(m.USER_START+128)
            raw[key][-1]^=mask
            with self.assertRaises(RuntimeError):
                m.validate(raw)


if __name__=="__main__":
    unittest.main()
