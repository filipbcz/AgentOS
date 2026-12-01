"""Synthetic host rejection tests; never guest boot or signature evidence."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import re
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


images = load("verify-supervisor-image.py")
session = load("verify-stage3-session.py")
supervisor = load("verify-supervisor.py")
managed = load("verify-managed-test.py")


def archive(entries):
    output = bytearray()
    for inode, (name, contents) in enumerate([*entries, ("TRAILER!!!", b"")]):
        path = name.encode("ascii")+b"\0"
        mode=0o040755 if name=="etc" else 0o100644 if name in (images.FLAKY_MANIFEST,images.OS_RELEASE_PATH) else 0o100755
        fields = (inode,mode,0,0,1,0,len(contents),0,0,0,0,len(path),0)
        output += b"070701"+b"".join(f"{f:08x}".encode("ascii") for f in fields)+path
        output += b"\0"*((-len(output))%4)
        output += contents
        output += b"\0"*((-len(output))%4)
    return bytes(output)


def pe(kernel, initrd):
    # Minimal synthetic PE headers and sections. No valid signature is created.
    image = bytearray(512)
    image[:2] = b"MZ"
    struct.pack_into("<I",image,60,128)
    image[128:132] = b"PE\0\0"
    struct.pack_into("<HH",image,132,0x8664,3)
    struct.pack_into("<H",image,148,240)
    opt=152
    struct.pack_into("<H",image,opt,0x20b)
    struct.pack_into("<H",image,opt+68,10)
    struct.pack_into("<I",image,opt+108,16)
    for i,(name,payload) in enumerate(((b".text",b"loader"),(b".kernel",kernel),(b".initrd",initrd))):
        at=opt+240+i*40
        image[at:at+8]=name.ljust(8,b"\0")
        raw_size=(len(payload)+511)&~511
        struct.pack_into("<IIII",image,at+8,len(payload),4096*(i+1),raw_size,len(image))
        image+=payload+b"\0"*(raw_size-len(payload))
    return bytes(image)


def fake_certificate(unsigned):
    signed=bytearray(unsigned)
    struct.pack_into("<I",signed,152+64,1)
    struct.pack_into("<II",signed,152+144,len(unsigned),8)
    signed+=b"fixture!"
    return bytes(signed)


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.entries=[(n,n.encode()) for n in ("stage","init","fault","shell","svc_ok",
                      "svc_fail","svc_hang","orphan_parent","manager","svc_alive","svc_flaky","data")]
        self.entries.append(("data/transfer.bin",bytes((i*73+i//251*19)%256 for i in range(8193))))
        self.control=archive(self.entries)
        self.runner=b"isolated test fixture"
        self.pipe_runner=b"pipe sender fixture"
        self.pipe_receiver=b"pipe receiver fixture"
        self.cow_runner=b"cow runner fixture"
        self.demand_runner=b"demand runner fixture"
        self.adoption_runner=b"adoption runner fixture"
        self.ipc_runner=b"ipc runner fixture"
        self.ipc_service=b"ipc service fixture"
        self.migration_runner=b"migration runner fixture"
        self.fault_runner=b"fault runner fixture"
        self.fault_probe=b"fault probe fixture"
        self.oom_runner=b"oom runner fixture"
        self.oom_pressure=b"oom pressure fixture"
        self.oom_survivor=b"oom survivor fixture"
        self.additions=[(images.RUNNER,self.runner),(images.PIPE_RUNNER,self.pipe_runner),
                        (images.PIPE_RECEIVER,self.pipe_receiver),(images.COW_RUNNER,self.cow_runner),
                        (images.DEMAND_RUNNER,self.demand_runner),(images.ADOPTION_RUNNER,self.adoption_runner),
                        (images.IPC_RUNNER,self.ipc_runner),(images.IPC_SERVICE,self.ipc_service),
                        (images.MIGRATION_RUNNER,self.migration_runner),
                        (images.FAULT_RUNNER,self.fault_runner),(images.FAULT_PROBE,self.fault_probe),
                        (images.OOM_RUNNER,self.oom_runner),(images.OOM_PRESSURE,self.oom_pressure),
                        (images.OOM_SURVIVOR,self.oom_survivor)]
        self.staged=archive([*self.entries,*self.additions])
        self.kernel=b"kernel fixture"

    def check(self, control, staged, runner=None, *, contract=images.SHARED_TRANSFER, **optional):
        a=pe(self.kernel,control)
        b=pe(self.kernel,staged)
        return images.verify_contents(images.signed_payload(a,fake_certificate(a)),
            images.signed_payload(b,fake_certificate(b)),self.kernel,control,staged,
            self.runner if runner is None else runner,self.pipe_runner,self.pipe_receiver,
            self.cow_runner,self.demand_runner,self.adoption_runner,self.ipc_runner,self.ipc_service,self.migration_runner,self.fault_runner,self.fault_probe,
            self.oom_runner,self.oom_pressure,self.oom_survivor,contract=contract,**optional)

    def test_exact_archive_addition(self):
        result=self.check(self.control,self.staged)
        self.assertEqual(set(result),{name for name,_ in self.entries})
        self.assertNotIn(images.RUNNER,result)

    def test_current_staging_only_transfer_contract(self):
        ordinary=self.entries[:-1]
        control=archive(ordinary)
        current=images.STAGED_TRANSFER
        historic=images.SHARED_TRANSFER
        self.assertEqual(set(images.verify_distribution(control)),{n for n,_ in ordinary})
        self.assertEqual(set(self.check(control,self.staged,contract=current)),{n for n,_ in ordinary})
        self.assertEqual(images.cpio_entries(self.staged)[images.TRANSFER_PATH][1],images.TRANSFER_BYTES)
        # Neither version can be selected by omitting or including the file.
        for a,contract in ((self.control,current),(control,historic),(control,"unknown")):
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(a,contract=contract)
        for bad in (archive([*ordinary,*self.additions]),
                    archive([*ordinary,(images.TRANSFER_PATH,b"wrong"),*self.additions]),
                    archive([*ordinary,(images.TRANSFER_PATH,images.TRANSFER_BYTES[:-1]),*self.additions]),
                    archive([*ordinary,(images.TRANSFER_PATH,bytes(8193)),*self.additions]),
                    archive([*ordinary,("other/transfer.bin",images.TRANSFER_BYTES),*self.additions]),
                    archive([*self.entries,*self.additions,(images.TRANSFER_PATH,images.TRANSFER_BYTES)]),
                    archive([("init",b"changed"),*self.entries[1:],*self.additions]),
                    archive([*self.entries,*self.additions,("extra",b"x")]),
                    archive([*self.entries,*self.additions[:-1]])):
            with self.assertRaises(images.VerificationError):
                self.check(control,bad,contract=current)
        for name in (images.TRANSFER_PATH,"other/transfer.bin","renamed"):
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*ordinary,(name,images.TRANSFER_BYTES)]))
        with self.assertRaises(images.VerificationError):
            self.check(self.control,self.staged,contract=current)

    def test_pid1_only_archive_and_staged_pair(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0]!="orphan_parent"]
        control=archive(ordinary)
        stage=archive([*ordinary,self.entries[-1],*self.additions])
        current=images.PID1_ONLY
        images.verify_archive_contract({"schema":1,"initramfs_contract":current},current)
        self.assertEqual(set(images.verify_distribution(control,contract=current)),{n for n,_ in ordinary})
        self.assertEqual(set(self.check(control,stage,contract=current)),{n for n,_ in ordinary})
        for a,contract in ((archive(self.entries[:-1]),current),(control,images.STAGED_TRANSFER),
                           (archive([*ordinary,("orphan_parent",b"legacy")]),current),
                           (archive([*ordinary,("adoption-runner",b"staged")]),current),
                           (archive([(n,b"AGENTOS ORPHAN BEGIN" if n=="init" else b) for n,b in ordinary]),current)):
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(a,contract=contract)

    def test_optional_service_archive_contract(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        control=archive(ordinary)
        worker=b"separately linked failure fixture"
        extras=[(images.FLAKY_ELF,worker),(images.FLAKY_MANIFEST,images.FLAKY_CONFIG)]
        entries=[*ordinary,self.entries[-1],*self.additions,*extras]
        kwargs={"contract":images.OPTIONAL_SERVICE,"flaky_worker":worker,"service_config":images.FLAKY_CONFIG}
        images.verify_archive_contract({"initramfs_contract":images.OPTIONAL_SERVICE},images.OPTIONAL_SERVICE)
        self.assertEqual(set(self.check(control,archive(entries),**kwargs)),{n for n,_ in ordinary})
        for addition in extras:
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*ordinary,addition]),contract=images.OPTIONAL_SERVICE)
        for bad in (entries[:-1],entries[:-2]+extras[1:],
                    entries[:-1]+[(images.FLAKY_MANIFEST,b"wrong")],
                    entries[:-2]+[(images.FLAKY_ELF,b"wrong"),extras[1]],
                    entries+[("extra",b"x")]):
            with self.assertRaises(images.VerificationError):
                self.check(control,archive(bad),**kwargs)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(control,contract=images.PID1_ONLY)
        with self.assertRaises(images.VerificationError):
            images.verify_archive_contract({"initramfs_contract":images.PID1_ONLY},images.OPTIONAL_SERVICE)

    def test_current_distribution_and_staged_runtime_fixtures(self):
        old=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        ordinary=[entry for entry in old if entry[0] not in images.RUNTIME_FIXTURES]
        fixtures={name:payload for name,payload in old if name in images.RUNTIME_FIXTURES}
        control=archive(ordinary)
        extras=[(images.FLAKY_ELF,b"separately linked failure fixture"),
                (images.FLAKY_MANIFEST,images.FLAKY_CONFIG)]
        additions=[self.entries[-1],*self.additions,*extras,*fixtures.items()]
        entries=[*ordinary,*additions]
        kwargs={"contract":images.STAGED_FIXTURES,"flaky_worker":extras[0][1],
                "service_config":images.FLAKY_CONFIG,"runtime_fixtures":fixtures}
        self.assertEqual(set(images.verify_distribution(control,contract=images.STAGED_FIXTURES)),
                         {n for n,_ in ordinary})
        self.assertEqual(set(self.check(control,archive(entries),**kwargs)),{n for n,_ in ordinary})
        images.verify_archive_contract({"initramfs_contract":images.STAGED_FIXTURES},images.STAGED_FIXTURES)
        for name,payload in fixtures.items():
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*ordinary,(name,payload)]),contract=images.STAGED_FIXTURES)
            with self.assertRaises(images.VerificationError):
                self.check(control,archive([entry for entry in entries if entry[0]!=name]),**kwargs)
            with self.assertRaises(images.VerificationError):
                self.check(control,archive([(n,b"wrong" if n==name else v) for n,v in entries]),**kwargs)
        with self.assertRaises(images.VerificationError):
            images.verify_archive_contract({"initramfs_contract":images.OPTIONAL_SERVICE},images.STAGED_FIXTURES)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(archive(old),contract=images.STAGED_FIXTURES)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(control,contract=images.OPTIONAL_SERVICE)

    def test_single_manager_archive_excludes_duplicate_entry_in_all_variants(self):
        old=[entry for entry in self.entries[:-1] if entry[0] not in
             ("orphan_parent",images.FLAKY_ELF,*images.RUNTIME_FIXTURES)]
        ordinary=[entry for entry in old if entry[0]!="manager"]
        fixtures={n:v for n,v in self.entries if n in images.RUNTIME_FIXTURES}
        additions=[self.entries[-1],*self.additions,
                   (images.FLAKY_ELF,b"separately linked failure fixture"),
                   (images.FLAKY_MANIFEST,images.FLAKY_CONFIG),*fixtures.items()]
        contract=images.SINGLE_MANAGER
        control=archive(ordinary)
        kwargs={"contract":contract,"flaky_worker":b"separately linked failure fixture",
                "service_config":images.FLAKY_CONFIG,"runtime_fixtures":fixtures}
        self.assertEqual(set(images.verify_distribution(control,contract=contract)),
                         {"stage","init","shell","svc_alive","data"})
        self.assertEqual(set(self.check(control,archive([*ordinary,*additions]),**kwargs)),
                         {n for n,_ in ordinary})
        images.verify_archive_contract({"initramfs_contract":contract},contract)
        with self.assertRaises(images.VerificationError):
            images.verify_archive_contract({"initramfs_contract":images.STAGED_FIXTURES},contract)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(archive(old),contract=contract)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(control,contract=images.STAGED_FIXTURES)
        with self.assertRaises(images.VerificationError):
            self.check(control,archive([*old,*additions]),**kwargs)
        with self.assertRaises(images.VerificationError):
            self.check(control,archive([entry for entry in [*ordinary,*additions] if entry[0]!="init"]),**kwargs)

    def test_system_identity_replaces_stage_in_distribution_and_foreground(self):
        old=[entry for entry in self.entries[:-1] if entry[0] not in
             ("orphan_parent",images.FLAKY_ELF,"manager",*images.RUNTIME_FIXTURES)]
        ordinary=[entry for entry in old if entry[0]!="stage"]+[
            ("etc",b""),(images.OS_RELEASE_PATH,b"NAME=AgentOS\nID=agentos\n")]
        fixtures={n:v for n,v in self.entries if n in images.RUNTIME_FIXTURES}
        additions=[self.entries[-1],*self.additions,
                   (images.FLAKY_ELF,b"separately linked failure fixture"),
                   (images.FLAKY_MANIFEST,images.FLAKY_CONFIG),*fixtures.items()]
        contract=images.CURRENT_ARCHIVE
        self.assertEqual(contract,images.SYSTEM_IDENTITY)
        control=archive(ordinary)
        kwargs={"contract":contract,"flaky_worker":b"separately linked failure fixture",
                "service_config":images.FLAKY_CONFIG,"runtime_fixtures":fixtures}
        self.assertEqual(set(images.verify_distribution(control,contract=contract)),
                         {"etc","etc/os-release","init","shell","svc_alive","data"})
        self.assertEqual(set(self.check(control,archive([*ordinary,*additions]),**kwargs)),
                         {n for n,_ in ordinary})
        for bad in (archive(old),archive([*ordinary,("stage",b"legacy")]),
                    archive([entry for entry in ordinary if entry[0]!="etc"]),
                    archive([(n,b"wrong" if n==images.OS_RELEASE_PATH else v) for n,v in ordinary]),
                    control.replace(b"000081a4",b"000081ed",1)):
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(bad,contract=contract)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(control,contract=images.SINGLE_MANAGER)
        with self.assertRaises(images.VerificationError):
            self.check(control,archive([*ordinary,*additions,("stage",b"legacy")]),**kwargs)
        with self.assertRaises(images.VerificationError):
            images.verify_archive_contract({"initramfs_contract":images.SINGLE_MANAGER},contract)

    def test_managed_pipe_service_is_a_distinct_minimal_archive(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        control=archive(ordinary)
        client=b"native managed test fixture"
        extras=[(images.TEST_SERVICE,client),(images.FLAKY_MANIFEST,images.TEST_CONFIG),
                self.entries[-1],(images.PIPE_RUNNER,self.pipe_runner),(images.PIPE_RECEIVER,self.pipe_receiver)]
        def check(entries, *, service=client, config=images.TEST_CONFIG, embedded=None, kernel=None):
            payload=archive(entries)
            sections=images.pe_sections(pe(self.kernel if kernel is None else kernel,
                                            payload if embedded is None else embedded))[2]
            return images.verify_managed_contents(images.pe_sections(pe(self.kernel,control))[2],
                sections,self.kernel,control,payload,service,self.pipe_runner,self.pipe_receiver,config,
                contract=images.MANAGED_PIPE)
        entries=[*ordinary,*extras]
        result=check(entries)
        self.assertEqual(result,{name:{"size":len(value),"sha256":images.digest(value)}
                                 for name,value in ordinary})
        for i in range(len(extras)):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:i],*extras[i+1:]])
        for changed in (
            [*ordinary,*extras,(images.FLAKY_ELF,b"flaky")],
            [*ordinary,*extras,(images.RUNNER,self.runner)],
            [*ordinary,extras[0],(images.FLAKY_MANIFEST,images.FLAKY_CONFIG),*extras[2:]],
            [*ordinary,(images.TEST_SERVICE,b"changed"),*extras[1:]],
            [*ordinary,*extras[:2],(images.TRANSFER_PATH,b"wrong"),*extras[3:]],
            [*ordinary,*extras[:3],(images.PIPE_RUNNER,b"changed"),extras[4]],
            [*ordinary,*extras[:4],(images.PIPE_RECEIVER,b"changed")],
            [(ordinary[0][0],b"changed"),*ordinary[1:],*extras],
            [ordinary[1],ordinary[0],*ordinary[2:],*extras],
            [*ordinary,*extras,("extra",b"x")],
        ):
            with self.assertRaises(images.VerificationError):
                check(changed)
        for kwargs in ({"service":b""},{"config":images.FLAKY_CONFIG},
                       {"embedded":control},{"kernel":b"wrong kernel"}):
            with self.assertRaises(images.VerificationError):
                check(entries,**kwargs)
        for addition in extras:
            with self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*ordinary,addition]),contract=images.OPTIONAL_SERVICE)
        # The original flaky verifier must not silently accept this image.
        with self.assertRaises(images.VerificationError):
            self.check(control,archive(entries),contract=images.OPTIONAL_SERVICE,
                       flaky_worker=b"flaky",service_config=images.FLAKY_CONFIG)
        with self.assertRaises(images.VerificationError):
            images.verify_distribution(archive([(n,b"AGENTOS TEST SERVICE PIPE " if n=="init" else value)
                                                for n,value in ordinary]),contract=images.OPTIONAL_SERVICE)

    def test_managed_memory_suite_archive_contract(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        control=archive(ordinary)
        service=b"native managed suite fixture"
        extras=[(images.TEST_SERVICE,service),(images.FLAKY_MANIFEST,images.TEST_CONFIG),
                self.entries[-1],(images.PIPE_RUNNER,self.pipe_runner),(images.PIPE_RECEIVER,self.pipe_receiver),
                (images.COW_RUNNER,self.cow_runner),(images.DEMAND_RUNNER,self.demand_runner)]
        def check(entries,contract=images.MANAGED_MEMORY):
            payload=archive(entries)
            return images.verify_managed_contents(images.pe_sections(pe(self.kernel,control))[2],
                images.pe_sections(pe(self.kernel,payload))[2],self.kernel,control,payload,
                service,self.pipe_runner,self.pipe_receiver,images.TEST_CONFIG,contract=contract,
                cow_runner=self.cow_runner,demand_runner=self.demand_runner)
        self.assertEqual(set(check([*ordinary,*extras])),{n for n,_ in ordinary})
        for idx in (5,6):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:idx],*extras[idx+1:]])
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:idx],(extras[idx][0],b"wrong"),*extras[idx+1:]])
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras],images.MANAGED_PIPE)
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras,(images.RUNNER,self.runner)])

    def test_managed_ipc_suite_archive_contract(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        control=archive(ordinary)
        service=b"native managed IPC suite fixture"
        extras=[(images.TEST_SERVICE,service),(images.FLAKY_MANIFEST,images.TEST_CONFIG),
                self.entries[-1],(images.PIPE_RUNNER,self.pipe_runner),(images.PIPE_RECEIVER,self.pipe_receiver),
                (images.COW_RUNNER,self.cow_runner),(images.DEMAND_RUNNER,self.demand_runner),
                (images.IPC_RUNNER,self.ipc_runner),(images.IPC_SERVICE,self.ipc_service)]
        def check(entries,contract=images.MANAGED_IPC):
            payload=archive(entries)
            return images.verify_managed_contents(images.pe_sections(pe(self.kernel,control))[2],
                images.pe_sections(pe(self.kernel,payload))[2],self.kernel,control,payload,
                service,self.pipe_runner,self.pipe_receiver,images.TEST_CONFIG,contract=contract,
                cow_runner=self.cow_runner,demand_runner=self.demand_runner,
                ipc_runner=self.ipc_runner,ipc_service=self.ipc_service)
        self.assertEqual(set(check([*ordinary,*extras])),{n for n,_ in ordinary})
        for idx in (7,8):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:idx],*extras[idx+1:]])
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:idx],(extras[idx][0],b"wrong"),*extras[idx+1:]])
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras],images.MANAGED_MEMORY)
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras,(images.RUNNER,self.runner)])

    def test_managed_fault_supervisor_suite_archive_contract(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        control=archive(ordinary)
        service=b"native managed protection and supervisor suite fixture"
        extras=[(images.TEST_SERVICE,service),(images.FLAKY_MANIFEST,images.TEST_CONFIG),
                self.entries[-1],(images.PIPE_RUNNER,self.pipe_runner),(images.PIPE_RECEIVER,self.pipe_receiver),
                (images.COW_RUNNER,self.cow_runner),(images.DEMAND_RUNNER,self.demand_runner),
                (images.IPC_RUNNER,self.ipc_runner),(images.IPC_SERVICE,self.ipc_service),
                (images.FAULT_RUNNER,self.fault_runner),(images.FAULT_PROBE,self.fault_probe),
                (images.RUNNER,self.runner)]
        def check(entries,contract=images.MANAGED_SUPERVISOR):
            payload=archive(entries)
            return images.verify_managed_contents(images.pe_sections(pe(self.kernel,control))[2],
                images.pe_sections(pe(self.kernel,payload))[2],self.kernel,control,payload,
                service,self.pipe_runner,self.pipe_receiver,images.TEST_CONFIG,contract=contract,
                cow_runner=self.cow_runner,demand_runner=self.demand_runner,
                ipc_runner=self.ipc_runner,ipc_service=self.ipc_service,
                fault_runner=self.fault_runner,fault_probe=self.fault_probe,supervisor_runner=self.runner)
        self.assertEqual(set(check([*ordinary,*extras])),{n for n,_ in ordinary})
        for idx in (9,10,11):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:idx],*extras[idx+1:]])
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*extras[:idx],(extras[idx][0],b"wrong"),*extras[idx+1:]])
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras],images.MANAGED_IPC)
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras,(images.MIGRATION_RUNNER,self.migration_runner)])

    def test_managed_migration_suite_archive_contract(self):
        ordinary=[entry for entry in self.entries[:-1] if entry[0] not in ("orphan_parent",images.FLAKY_ELF)]
        control=archive(ordinary)
        service=b"native managed migration suite fixture"
        extras=[(images.TEST_SERVICE,service),(images.FLAKY_MANIFEST,images.TEST_CONFIG),
                self.entries[-1],(images.PIPE_RUNNER,self.pipe_runner),(images.PIPE_RECEIVER,self.pipe_receiver),
                (images.COW_RUNNER,self.cow_runner),(images.DEMAND_RUNNER,self.demand_runner),
                (images.IPC_RUNNER,self.ipc_runner),(images.IPC_SERVICE,self.ipc_service),
                (images.FAULT_RUNNER,self.fault_runner),(images.FAULT_PROBE,self.fault_probe),
                (images.RUNNER,self.runner),(images.MIGRATION_RUNNER,self.migration_runner)]
        def check(entries,contract=images.MANAGED_MIGRATION,*,base=control,runtime_fixtures=None):
            payload=archive(entries)
            return images.verify_managed_contents(images.pe_sections(pe(self.kernel,base))[2],
                images.pe_sections(pe(self.kernel,payload))[2],self.kernel,base,payload,
                service,self.pipe_runner,self.pipe_receiver,images.TEST_CONFIG,contract=contract,
                cow_runner=self.cow_runner,demand_runner=self.demand_runner,
                ipc_runner=self.ipc_runner,ipc_service=self.ipc_service,
                fault_runner=self.fault_runner,fault_probe=self.fault_probe,supervisor_runner=self.runner,
                migration_runner=self.migration_runner,
                adoption_runner=self.adoption_runner if contract in (images.MANAGED_ADOPTION,images.MANAGED_OOM,*images.MANAGED_RUNTIME_FIXTURE_CONTRACTS) else None,
                oom_runner=self.oom_runner if contract in (images.MANAGED_OOM,*images.MANAGED_RUNTIME_FIXTURE_CONTRACTS) else None,
                oom_pressure=self.oom_pressure if contract in (images.MANAGED_OOM,*images.MANAGED_RUNTIME_FIXTURE_CONTRACTS) else None,
                oom_survivor=self.oom_survivor if contract in (images.MANAGED_OOM,*images.MANAGED_RUNTIME_FIXTURE_CONTRACTS) else None,
                runtime_fixtures=runtime_fixtures)
        self.assertEqual(set(check([*ordinary,*extras])),{n for n,_ in ordinary})
        adopted=[*extras,(images.ADOPTION_RUNNER,self.adoption_runner)]
        self.assertEqual(set(check([*ordinary,*adopted],images.MANAGED_ADOPTION)),{n for n,_ in ordinary})
        pressure=[(images.OOM_RUNNER,self.oom_runner),(images.OOM_PRESSURE,self.oom_pressure),
                  (images.OOM_SURVIVOR,self.oom_survivor)]
        self.assertEqual(set(check([*ordinary,*adopted,*pressure],images.MANAGED_OOM)),{n for n,_ in ordinary})
        for i in range(len(pressure)):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*adopted,*pressure[:i],*pressure[i+1:]],images.MANAGED_OOM)
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*adopted,*pressure[:i],(pressure[i][0],b"wrong"),*pressure[i+1:]],
                      images.MANAGED_OOM)
        clean=[entry for entry in ordinary if entry[0] not in images.RUNTIME_FIXTURES]
        fixtures={n:v for n,v in ordinary if n in images.SUPERVISOR_FIXTURES}
        current=[*clean,*adopted,*pressure,*fixtures.items()]
        def check_current(entries):
            return check(entries,images.MANAGED_STAGED_FIXTURES,base=archive(clean),runtime_fixtures=fixtures)
        self.assertEqual(set(check_current(current)),{n for n,_ in clean})
        for name in fixtures:
            with self.assertRaises(images.VerificationError):
                check_current([entry for entry in current if entry[0]!=name])
            with self.assertRaises(images.VerificationError):
                check_current([(n,b"wrong" if n==name else v) for n,v in current])
        with self.assertRaises(images.VerificationError):
            check_current([*current,("fault",b"foreground only")])
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*adopted,*pressure],images.MANAGED_TEST)
        with self.assertRaises(images.VerificationError):
            check(current,images.MANAGED_OOM,base=archive(clean))
        single=[entry for entry in clean if entry[0]!="manager"]
        single_current=[*single,*adopted,*pressure,*fixtures.items()]
        def check_single(entries,contract=images.MANAGED_SINGLE_MANAGER,base=archive(single)):
            return check(entries,contract,base=base,runtime_fixtures=fixtures)
        self.assertEqual(set(check_single(single_current)),{n for n,_ in single})
        for entries,base,contract in (
                (current,archive(clean),images.MANAGED_SINGLE_MANAGER),
                (current,archive(single),images.MANAGED_SINGLE_MANAGER),
                (single_current,archive(single),images.MANAGED_STAGED_FIXTURES),
                (single_current,archive(clean),images.MANAGED_SINGLE_MANAGER),
                (single_current+[("fault",b"foreground only")],archive(single),images.MANAGED_SINGLE_MANAGER)):
            with self.assertRaises(images.VerificationError):
                check_single(entries,contract,base)
        identified=[entry for entry in single if entry[0]!="stage"]+[
            ("etc",b""),(images.OS_RELEASE_PATH,b"NAME=AgentOS\nID=agentos\n")]
        identified_entries=[*identified,*adopted,*pressure,*fixtures.items()]
        def check_identified(entries,contract=images.MANAGED_TEST,base=archive(identified)):
            return check(entries,contract,base=base,runtime_fixtures=fixtures)
        self.assertEqual(set(check_identified(identified_entries)),{n for n,_ in identified})
        for entries,contract,base in (
                (single_current,images.MANAGED_TEST,archive(single)),
                (identified_entries,images.MANAGED_SINGLE_MANAGER,archive(identified)),
                (identified_entries+[("stage",b"legacy")],images.MANAGED_TEST,archive(identified)),
                ([(n,b"wrong" if n==images.OS_RELEASE_PATH else v) for n,v in identified_entries],
                 images.MANAGED_TEST,archive(identified))):
            with self.assertRaises(images.VerificationError):
                check_identified(entries,contract,base)
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*adopted,*pressure],images.MANAGED_ADOPTION)
        for changed in (extras,[*extras,(images.ADOPTION_RUNNER,b"wrong")]):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*changed],images.MANAGED_ADOPTION)
        for changed in (extras[:-1], [*extras[:-1],(images.MIGRATION_RUNNER,b"wrong")],
                        [*extras,(images.ADOPTION_RUNNER,self.adoption_runner)]):
            with self.assertRaises(images.VerificationError):
                check([*ordinary,*changed])
        with self.assertRaises(images.VerificationError):
            check([*ordinary,*extras],images.MANAGED_SUPERVISOR)

    def test_explicit_archive_provenance_contract(self):
        current=images.STAGED_TRANSFER
        historic=images.SHARED_TRANSFER
        images.verify_archive_contract({"schema":1,"initramfs_contract":current},current)
        images.verify_archive_contract({"schema":1},historic)
        for build,contract in (({},current),({"initramfs_contract":historic},current),
                               ({"initramfs_contract":current},historic),({"initramfs_contract":None},historic),
                               ({},"unknown")):
            with self.assertRaises(images.VerificationError):
                images.verify_archive_contract(build,contract)

    def test_oom_payloads_and_marker_cannot_leak(self):
        for name,data in ((images.OOM_RUNNER,b"elf"),(images.OOM_PRESSURE,b"elf"),
                          (images.OOM_SURVIVOR,b"elf"),("nested/oom-pressure",b"elf"),
                          ("renamed",b"AGENTOS TEST OOM BEGIN")):
            with self.subTest(name=name),self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*self.entries,(name,data)]),contract=images.SHARED_TRANSFER)
        for name in (images.OOM_RUNNER,images.OOM_PRESSURE,images.OOM_SURVIVOR):
            for changed in ([(n,v) for n,v in self.additions if n!=name],
                            [(n,b"wrong" if n==name else v) for n,v in self.additions]):
                with self.assertRaises(images.VerificationError):
                    self.check(self.control,archive([*self.entries,*changed]))

    def test_fault_payloads_and_marker_cannot_leak(self):
        for name,data in ((images.FAULT_RUNNER,b"elf"),(images.FAULT_PROBE,b"elf"),
                          ("nested/fault-probe",b"elf"),("renamed",b"AGENTOS TEST FAULT PROBE")):
            with self.subTest(name=name),self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*self.entries,(name,data)]),contract=images.SHARED_TRANSFER)
        for name in (images.FAULT_RUNNER,images.FAULT_PROBE):
            for changed in ([(n,v) for n,v in self.additions if n!=name],
                            [(n,b"wrong" if n==name else v) for n,v in self.additions]):
                with self.assertRaises(images.VerificationError):
                    self.check(self.control,archive([*self.entries,*changed]))

    def test_migration_payload_and_marker_cannot_leak(self):
        for name,data in ((images.MIGRATION_RUNNER,b"elf"),("nested/migration-runner",b"elf"),
                          ("renamed",b"AGENTOS MIGRATION OWNER")):
            with self.subTest(name=name),self.assertRaises(images.VerificationError):
                images.verify_distribution(archive([*self.entries,(name,data)]),contract=images.SHARED_TRANSFER)
        for changed in ([(n,v) for n,v in self.additions if n!=images.MIGRATION_RUNNER],
                        [(n,b"wrong" if n==images.MIGRATION_RUNNER else v) for n,v in self.additions]):
            with self.assertRaises(images.VerificationError):
                self.check(self.control,archive([*self.entries,*changed]))

    def test_missing_extra_changed_runner_or_common_entry(self):
        for a,b in ((self.staged,self.staged),(self.control,self.control),
                    (self.control,archive([*self.entries,*self.additions,("extra",b"x")])),
                    (self.control,archive([("init",b"changed"),*self.entries[1:],*self.additions])),
                    (self.control,archive([*self.entries[1:],*self.additions]))):
            with self.subTest(a=len(a),b=len(b)), self.assertRaises(images.VerificationError):
                self.check(a,b)
        with self.assertRaises(images.VerificationError):
            self.check(self.control,self.staged,b"wrong runner")

    def test_removed_pipe_payload_and_shared_data(self):
        for extra in (("receiver",b"legacy receiver"),("other/receiver",b"alias"),
                      ("renamed",b"AGENTOS PIPE RECEIVED PID=")):
            with self.subTest(extra=extra),self.assertRaises(images.VerificationError):
                self.check(archive([*self.entries,extra]),archive([*self.entries,extra,*self.additions]))
        for marker in (b"AGENTOS PIPE SENT PID=",b"AGENTOS PIPE TEST SENT PID="):
            bad=[(name,payload+marker if name=="init" else payload) for name,payload in self.entries]
            with self.subTest(marker=marker),self.assertRaises(images.VerificationError):
                self.check(archive(bad),archive([*bad,*self.additions]))
        for shared in (self.entries[:-1], self.entries[:-1]+[("data/transfer.bin",b"wrong")]):
            with self.subTest(shared=len(shared)),self.assertRaises(images.VerificationError):
                self.check(archive(shared),archive([*shared,*self.additions]))
        with self.assertRaises(images.VerificationError):
            self.check(self.control,archive([*self.entries,*self.additions,("receiver",b"legacy")]))
        with self.assertRaises(images.VerificationError):
            self.check(self.control,archive([*self.entries,*self.additions[:-1]]))

    def test_memory_clients_and_code_forbidden_in_distribution_and_required_staged(self):
        for name in (images.COW_RUNNER,images.DEMAND_RUNNER,"other/cow-runner","forktest","demand"):
            extra=(name,b"memory fixture")
            with self.subTest(name=name),self.assertRaises(images.VerificationError):
                self.check(archive([*self.entries,extra]),archive([*self.entries,extra,*self.additions]))
        for marker in (b"AGENTOS COW BEGIN ROOT=",b"AGENTOS DEMAND BASE ROOT="):
            changed=[(name,payload+marker if name=="init" else payload) for name,payload in self.entries]
            with self.subTest(marker=marker),self.assertRaises(images.VerificationError):
                self.check(archive(changed),archive([*changed,*self.additions]))
        for name in (images.COW_RUNNER,images.DEMAND_RUNNER):
            for changed in ([(n,v) for n,v in self.additions if n!=name],
                            [(n,b"wrong" if n==name else v) for n,v in self.additions]):
                with self.subTest(name=name),self.assertRaises(images.VerificationError):
                    self.check(self.control,archive([*self.entries,*changed]))

    def test_adoption_client_and_code_forbidden_in_distribution_and_required_staged(self):
        for name in (images.ADOPTION_RUNNER,"other/adoption-runner"):
            extra=(name,b"adoption fixture")
            with self.subTest(name=name),self.assertRaises(images.VerificationError):
                self.check(archive([*self.entries,extra]),archive([*self.entries,extra,*self.additions]))
        changed=[(name,payload+b"AGENTOS ADOPTION TEST " if name=="init" else payload)
                 for name,payload in self.entries]
        with self.assertRaises(images.VerificationError):
            self.check(archive(changed),archive([*changed,*self.additions]))
        for changed in ([(n,v) for n,v in self.additions if n!=images.ADOPTION_RUNNER],
                        [(n,b"wrong" if n==images.ADOPTION_RUNNER else v) for n,v in self.additions]):
            with self.assertRaises(images.VerificationError):
                self.check(self.control,archive([*self.entries,*changed]))

    def test_ipc_clients_legacy_service_and_code_forbidden_in_distribution(self):
        for name in ("service","other/service","ipc-test.h",images.IPC_RUNNER,images.IPC_SERVICE,
                     "nested/ipc-runner","nested/ipc-service"):
            extra=(name,b"ipc fixture")
            with self.subTest(name=name),self.assertRaises(images.VerificationError):
                self.check(archive([*self.entries,extra]),archive([*self.entries,extra,*self.additions]))
        for marker in (b"AGENTOS IPC TEST ",b"AGENTOS IPC SERVICE ",b"AGENTOS IPC REPLY "):
            entries=[(name,payload+marker if name=="init" else payload) for name,payload in self.entries]
            with self.subTest(marker=marker),self.assertRaises(images.VerificationError):
                self.check(archive(entries),archive([*entries,*self.additions]))
        for name in (images.IPC_RUNNER,images.IPC_SERVICE):
            for changed in ([(n,v) for n,v in self.additions if n!=name],
                            [(n,b"wrong" if n==name else v) for n,v in self.additions]):
                with self.assertRaises(images.VerificationError):
                    self.check(self.control,archive([*self.entries,*changed]))

    def test_archive_duplicates_aliases_truncation_and_junk(self):
        for bad in (archive([*self.entries,self.entries[0]]),archive([("./init",b"alias")]),
                    self.control[:-4],self.control+b"junk",archive([("../init",b"alias")])):
            with self.subTest(bad=len(bad)), self.assertRaises(images.VerificationError):
                images.cpio_entries(bad)

    def test_signing_may_not_change_any_payload_or_header(self):
        unsigned=pe(self.kernel,self.control)
        signed=fake_certificate(unsigned)
        self.assertEqual(images.signed_payload(unsigned,signed)[".kernel"][1],self.kernel)
        for offset in (0,156,400,512,1024,1536,152+144):
            bad=bytearray(signed)
            bad[offset]^=1
            with self.subTest(offset=offset), self.assertRaises(images.VerificationError):
                images.signed_payload(unsigned,bytes(bad))
        with self.assertRaises(images.VerificationError):
            images.signed_payload(unsigned,signed[:-1])
        with self.assertRaises(images.VerificationError):
            images.signed_payload(unsigned,unsigned)


def supervisor_phase(parent, first, cr3=0x600000):
    records=[f"AGENTOS SUPERVISOR BEGIN PARENT={parent:016x}"]
    def exit_line(pid,status):
        records.append(f"AGENTOS USER EXIT PID={pid:016x} CR3={cr3:016x} STATUS={status:016x}")
    def event(name,pid,status,attempt):
        records.append(f"AGENTOS SERVICE {name} PARENT={parent:016x} CHILD={pid:016x} "
                       f"STATUS={status:016x} ATTEMPT={attempt:08x}")
    exit_line(first,0)
    event("DONE",first,0,1)
    for attempt in range(1,4):
        exit_line(first+attempt,42)
        event("REAP",first+attempt,42,attempt)
    event("STOP",first+3,42,3)
    records.append(f"AGENTOS USER KILL PID={first+4:016x} PARENT={parent:016x} STATUS={137:016x}")
    records.append(f"AGENTOS SERVICE DURATION PARENT={parent:016x} CHILD={first+4:016x} MS={250:016x}")
    event("TIME",first+4,137,1)
    event("STOP",first+4,137,1)
    records.append(f"AGENTOS SUPERVISOR ENDED PARENT={parent:016x}")
    return records


def ipc_phase(pid,child,cpu,cpus,total,ms,initial=7):
    """Synthetic data for rejecting malformed proof, never a VM receipt."""
    records=[]
    def event(kind,**fields):
        records.append("AGENTOS IPC TEST "+kind+"".join(
            f" {name}={value & ((1<<64)-1):016x}" for name,value in fields.items()))
    event("TIMER_BEFORE",PID=pid,VERSION=2,MS=ms+1,TIMERS=10,IDLE=2)
    event("TIMER_ERRORS",PID=pid,NULL=-14,WRAP=-14,RO=-14,SIZE=-22,FLAGS=-22)
    event("TIMER_AFTER",PID=pid,VERSION=2,MS=ms+2,TIMERS=11,IDLE=2)
    event("CHANNEL_ERRORS",PID=pid,FULL=-11,SHORT=-90,NULL=-14,RO=-14,WRAP=-14)
    assert initial in (6,7)
    held,first,second,duplicate=(4,3,5,6) if initial==7 else (3,0,4,5)
    inherited=0x8000000f if initial==7 else 0x80000007
    remaining=0x80000007 if initial==7 else 0x80000006
    for seq,fd,length in ((1,second,1024),(2,first,1),(3,second,7),(4,duplicate,1024)):
        digest=2166136261
        for i in range(length):
            digest=((digest^((i*73+i//251)&255))*16777619)&0xffffffff
        event("MESSAGE",PID=pid,SEQ=seq,PEER=pid,UID=1000,GID=1000,FD=fd,BYTES=length,FNV=digest)
    event("CHANNEL_END",PID=pid,EMPTY=-11,EOF=0,TRYPIPE=-32,PIPE=-32)
    event("FDS",PID=pid,INITIAL=initial,OCCUPIED=23 if initial==7 else 14,
          HELD=held,FIRST=first,SECOND=second,DUP=duplicate,RESTORED=initial)
    event("SERVICE_CPU",PID=child,PARENT=pid,APIC=cpu,CPUS=cpus,MOVES=0,TOTAL=total,MS=ms+3)
    event("SERVICE_FDS",PID=child,INHERITED=inherited,REMAINING=remaining,SHORT=-90,NULL=-14)
    challenge=(pid*0x9e3779b97f4a7c15+child)&((1<<64)-1)
    response=(((challenge<<9)|(challenge>>55))&((1<<64)-1))^0x6d97341b
    event("SERVICE",PID=child,PEER=pid,UID=1000,GID=1000,CHALLENGE=challenge,ANSWER=response,DENIED=-1)
    records.append(f"AGENTOS USER EXIT PID={child:016x} CR3=0000000000600000 STATUS=0000000000000000")
    event("REPLY",PID=pid,PEER=child,UID=1000,GID=1000,OBSERVED=pid,CHALLENGE=challenge,ANSWER=response)
    event("REAP",PID=pid,CHILD=child,STATUS=0,AGAIN=-10,EOF=0,PIPE=-32,INHERITED=inherited,RESTORED=initial)
    return records


def fault_phase(pid,child,cpu,cpus,total,ms):
    """Synthetic rejection fixture, never a VM proof."""
    records=[]
    def event(kind,**fields):
        records.append("AGENTOS TEST FAULT "+kind+"".join(
            f" {name}={value & ((1<<64)-1):016x}" for name,value in fields.items()))
    va=0x10000000000-8
    event("BEFORE",PID=pid,VA=va,VALUE=pid,INVALID=-14,CROSS=-14,UNKNOWN=-38,EMPTY=-10)
    event("PROBE",PID=child,PARENT=pid,APIC=cpu,CPUS=cpus,MOVES=0,TOTAL=total,
          MS=ms+2,VA=va,VALUE=-1)
    records.append(f"AGENTOS USER FAULT PID={child:016x} PARENT={pid:016x} "
                   "CR3=0000000000600000 VECTOR=000000000000000e ERROR=0000000000000005 "
                   "ADDRESS=0000000002000000")
    event("COLLECT",PID=pid,CHILD=child,START=ms+1,UNTIL=ms+5001,END=ms+3,
          STATUS=270,AGAIN=-10,EMPTY=-10,VA=va,VALUE=pid)
    return records


def supervisor_transcript(shell=9,runner=20,apics=(7,),moving=False,skipping=False,
                          peer_moving=False,peer_missed=False,peer_unpaired=False,pipe=False,probe="runnable",
                          memory=None,ipc=False,fault=False,ipc_initial=7,epoch=False,epoch_gap=False):
    """Synthetic evidence, not a guest execution or signature proof."""
    cpus=len(apics)
    count=1 if cpus==1 else 2*cpus
    total=0 if cpus==1 else 4
    records=["run /"+memory+"-runner" if memory else session.PIPE_COMMAND if pipe else session.IPC_COMMAND if ipc else session.FAULT_COMMAND if fault else session.SUPERVISOR_COMMAND]
    def note(kind,**fields):
        records.append("AGENTOS TEST "+kind+"".join(f" {k}={v:016x}" for k,v in fields.items()))
    def snap(kind,pid,parent,cpu,ms,moves=0,work=None):
        fields=dict(PID=pid,PARENT=parent,APIC=cpu,CPUS=cpus,MOVES=moves,TOTAL=total,MS=ms)
        if work is not None:
            fields["WORK"]=work
        note(kind,**fields)
    def exit_line(pid,status,cr3):
        records.append(f"AGENTOS USER EXIT PID={pid:016x} CR3={cr3:016x} STATUS={status:016x}")
    snap("RUNNER",runner,shell,apics[0],1000)
    covered=set()
    next_pid=runner+1
    ms=1100
    pair_number=0
    for rnd in range(1,5):
        if len(covered)==cpus:
            break
        note("WAVE",ROOT=runner,ROUND=rnd,COUNT=count)
        candidates=list(range(next_pid,next_pid+count))
        next_pid+=count
        placement={pid:apics[i%cpus] for i,pid in enumerate(candidates)}
        for i,pid in enumerate(candidates):
            note("CANDIDATE",ROOT=runner,ROUND=rnd,SLOT=i,PID=pid)
        for pid in candidates:
            snap("READY",pid,runner,placement[pid],ms)
            ms+=1
        ms+=100
        remaining=candidates.copy()
        def collect(pid,status):
            exit_line(pid,status,0x500000+candidates.index(pid)*4096)
            note("REAP",ROOT=runner,PID=pid,STATUS=status)
            remaining.remove(pid)
        def wait_trace(pid,kind,cpu,moves=0,peer_epoch=None):
            if probe is None:
                return
            prior_total=total-moves
            note("WAIT_SEND",ROOT=runner,ROUND=rnd,TARGET=pid,KIND=kind,APIC=apics[0],MS=ms,TOTAL=prior_total)
            note("WAIT_ENTER",PID=pid,PARENT=runner,APIC=placement[pid],CPUS=cpus,
                 MOVES=0,TOTAL=prior_total,MS=ms)
            snap("WAIT_RETURN",pid,runner,cpu,ms,moves)
            snap("WAIT_RECEIVED",pid,runner,cpu,ms,moves)
            note("WAIT_RESULT",PID=pid,MODE=1 if probe=="blocked" else 2,KIND=kind,
                 POLLS=0 if probe=="blocked" else 3,EVENTS=4 if probe=="blocked" else 0,
                 BYTES=32 if peer_epoch is not None else 24)
            if peer_epoch is not None:
                note("WAIT_EPOCH",ROOT=runner,ROUND=rnd,PID=pid,TOTAL=peer_epoch)
        def attempt(pid,run,first,peer_epoch=None):
            nonlocal ms,total,next_pid
            cpu=placement[pid]
            note("SELECT",ROOT=runner,PID=pid,APIC=cpu,RUN=int(run))
            if peer_epoch is not None and first and epoch_gap:
                total+=1
            wait_trace(pid,2 if run else 3,cpu,peer_epoch=peer_epoch)
            status=84 if peer_epoch is not None and peer_epoch!=total else 0
            if run and first and skipping:
                total+=1
                snap("SKIP",pid,runner,next(a for a in apics if a!=cpu),ms,1)
                status=75
            elif run:
                snap("BEGIN",pid,runner,cpu,ms)
                if pipe:
                    child=next_pid
                    for phase,at in (("BEGIN",ms+1),("ENDED",ms+50)):
                        records.append(f"AGENTOS PIPE TEST {phase} PID={child:016x} PARENT={pid:016x} APIC={cpu:016x} CPUS={cpus:016x} MOVES=0000000000000000 TOTAL={total:016x} MS={at:016x}")
                    records.append(f"AGENTOS PIPE TEST RECEIVED PID={child:016x} BYTES=00002001 FNV32=1490a95f EOF=00000002")
                    exit_line(child,0,0x600000)
                    records.append(f"AGENTOS PIPE TEST SENT PID={pid:016x} CHILD={child:016x} BYTES=0000000000002001 DIRECT=000000000000000c DUP=000000000000000b WRITES=0000000000000018 SHORT=0000000000000001")
                    next_pid+=1
                elif ipc:
                    records.extend(ipc_phase(pid,next_pid,cpu,cpus,total,ms,ipc_initial))
                    next_pid+=1
                elif fault:
                    records.extend(fault_phase(pid,next_pid,cpu,cpus,total,ms))
                    next_pid+=1
                elif memory:
                    child=next_pid
                    if memory=="cow":
                        block=load("test-verify-cow.py").block(pid)
                        original=pid+11
                        count=1
                    else:
                        block=load("test-verify-demand-paging.py").block(pid,runtime=True)
                        original=pid+12
                        count=6
                    # Rewrite synthetic fixture descendant identities to the
                    # real allocation ordering expected by the protocol.
                    mapping={f"{original+i:016x}":f"{child+i:016x}" for i in range(count)}
                    import re
                    for row in block:
                        row=re.sub(r"(?:CHILD|PID)=([0-9a-f]{16})",
                                   lambda m:m[0].split("=")[0]+"="+mapping.get(m[1],m[1]),row)
                        records.append(row)
                    next_pid+=count
                else:
                    records.extend(supervisor_phase(pid,next_pid))
                    next_pid+=5
                ms+=350
                if first and moving:
                    total+=1
                    status=76
                snap("ENDED",pid,runner,cpu,ms)
            collect(pid,status)
            ms+=10
            return status
        if cpus==2:
            while len(covered)<cpus:
                peer=next((peer for fallback in (False,True)
                           for pid in remaining if placement[pid] not in covered
                           for peer in remaining if peer!=pid and
                           (fallback or placement[peer]!=placement[pid])),None)
                if peer is None:
                    break
                first=pair_number==0
                pair_number+=1
                note("PEER_ACTIVATE",ROOT=runner,ROUND=rnd,PEER=peer)
                peer_cpu=placement[peer]
                moves=0
                if (first and peer_missed) or (pair_number==2 and peer_unpaired):
                    total+=1
                    moves=1
                    peer_cpu=next(a for a in apics if a!=peer_cpu)
                wait_trace(peer,4,peer_cpu,moves)
                snap("PEER_BEGIN",peer,runner,peer_cpu,ms,moves,0)
                ms+=10
                pid=next((pid for pid in remaining if pid!=peer and
                          placement[pid]!=peer_cpu and placement[pid] not in covered),None)
                status=None
                if pid is None:
                    note("UNPAIRED",ROOT=runner,PEER=peer)
                else:
                    note("PAIR",ROOT=runner,PID=pid,PEER=peer)
                    status=attempt(pid,True,first,total if epoch else None)
                if first and peer_moving:
                    total+=1
                    moves+=1
                    peer_cpu=next(a for a in apics if a!=peer_cpu)
                snap("PEER_END",peer,runner,peer_cpu,ms,moves,200)
                collect(peer,0)
                ms+=10
                if pid is not None and (status in (0,84) and not (first and peer_moving) or
                                        epoch and status==0):
                    covered.add(placement[pid])
            for pid in remaining.copy():
                attempt(pid,False,False)
        else:
            for pid in remaining.copy():
                run=placement[pid] not in covered
                status=attempt(pid,run,False)
                if run and status==0:
                    covered.add(placement[pid])
    snap("COMPLETE",runner,shell,apics[0],ms)
    exit_line(runner,0,0x700000)
    records.append("exit status 0")
    return ("\r\n".join(records)+"\r\nagentos> ").encode("ascii")


def adoption_transcript(shell=9,runner=100,apics=(7,),*,coverage=False,autonomous=False):
    """Synthetic rejection fixture only; the guest must provide real records."""
    parent,zombie,live,pulse,shutdown_parent,shutdown=range(runner+1,runner+7)
    if coverage and len(apics)>1:
        cover_parent=runner+5
        cover_pids=list(range(cover_parent+1,cover_parent+1+len(apics)+2))
        shutdown_parent=cover_pids[-1]+1
        shutdown=shutdown_parent+1
    records=[] if autonomous else [session.ADOPTION_COMMAND]
    def fields(prefix,**kv):
        records.append(prefix+"".join(f" {k.upper()}={v:016x}" for k,v in kv.items()))
    def snap(role,step,pid,owner,aux=0):
        fields("AGENTOS ADOPTION TEST SNAP",role=role,step=step,pid=pid,parent=owner,
               apic=apics[role%len(apics)],cpus=len(apics),moves=0,total=0,
               token=1<<32 if (role,step)==(0,0) else 0x9b1735ac82000000 | role<<8 | step,aux=aux)
    def exit_line(pid,status):
        fields("AGENTOS USER EXIT",pid=pid,cr3=0x800000+pid*4096,status=status)
    def reap(pid,status):
        fields("AGENTOS MANAGER REAP",root=1,pid=pid,status=status)
    def action(kind,step,pid):
        fields("AGENTOS ADOPTION TEST "+kind,step=step,pid=pid)
    snap(4,0,runner,shell)
    exit_line(zombie,57)
    snap(0,0,parent,runner,zombie)
    snap(1,0,live,parent)
    snap(2,0,pulse,parent)
    exit_line(parent,0)
    action("PARENT_REAP",0,parent)
    action("WAIT",1,zombie)
    reap(zombie,57)
    if autonomous:
        action("GONE",1,zombie)
    else:
        records.append("A")
    action("GO",1,zombie)
    snap(1,1,live,1)
    snap(2,1,pulse,1)
    exit_line(pulse,58)
    action("WAIT",2,pulse)
    reap(pulse,58)
    if autonomous:
        action("GONE",2,pulse)
    else:
        records.append("B")
    action("GO",2,pulse)
    snap(1,2,live,1)
    exit_line(live,59)
    action("WAIT",3,live)
    reap(live,59)
    if autonomous:
        action("GONE",3,live)
    else:
        records.append("C")
    action("GO",3,live)
    if coverage and len(apics)>1:
        action("COVER_BEGIN",len(cover_pids),cover_parent)
        for role,pid in enumerate(cover_pids,5):
            snap(role,0,pid,cover_parent)
        exit_line(cover_parent,0)
        action("COVER_PARENT",0,cover_parent)
        for step in range(1,7):
            for role,pid in enumerate(cover_pids,5):
                snap(role,step,pid,1)
        for i,pid in enumerate(cover_pids):
            exit_line(pid,60+i)
            reap(pid,60+i)
        action("WAIT",4,cover_parent)
        if autonomous:
            for pid in cover_pids:
                action("GONE",4,pid)
        else:
            records.append("D")
        action("GO",4,cover_parent)
    if autonomous:
        action("DONE",0,runner)
        exit_line(runner,0)
        return ("\r\n".join(records)+"\r\n").encode("ascii")
    snap(0,4,shutdown_parent,runner)
    snap(3,0,shutdown,shutdown_parent)
    exit_line(shutdown_parent,0)
    action("PARENT_REAP",4,shutdown_parent)
    snap(3,1,shutdown,1)
    action("DONE",3,shutdown)
    exit_line(runner,0)
    records.append("exit status 0")
    return ("\r\n".join(records)+"\r\nagentos> ").encode("ascii")


class RuntimeTests(unittest.TestCase):
    def managed_fixture(self, service=19, runner=20, apics=(7,), *,
                        initially_completed=False, command="start", polls=1,
                        scope=False, already_started=False,suite=False,epoch=False):
        # Independent synthetic records only; not a QEMU run. Do not use
        # managed's expected-byte helpers to generate the fixture.
        initial=(b"test: completed (attempts=1, last-result=0)\r\n"
                 if initially_completed else
                 b"test: stopped (attempts=0, last-result=none)\r\n")
        start=(b"service status test\r\n"+initial+b"agentos> "+
               ("service "+command+" test\r\n").encode()+
               b"core: running (attempts=1)\r\n"
               b"test: starting (attempts=1)\r\n"
               b"shell: running (attempts=1)\r\nagentos> ")
        foreground=supervisor_transcript(shell=service,runner=runner,apics=apics,pipe=True,
                                        epoch=epoch,peer_moving=epoch)
        echo=b"run /pipe-runner\r\n"
        reply=b"exit status 0\r\nagentos> "
        self.assertTrue(foreground.startswith(echo) and foreground.endswith(reply))
        raw=foreground[len(echo):-len(reply)]
        summary=(f"AGENTOS TEST SERVICE PIPE PID={service:016x} CHILD={runner:016x}"
                 " PHASE=00 STATUS=0000000000000000 COLLECTED=1"
                 " REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000"
                 " RESULT=PASS\r\n"+
                 f"AGENTOS USER EXIT PID={service:016x} CR3=0000000000800000"
                 " STATUS=0000000000000000\r\n").encode()
        if suite:
            # Independently generate the additional native runner transcripts.
            # Preserve real ordering: one summary after each collected runner,
            # the service itself exits only after the last result.
            exit_line=summary[summary.index(b"AGENTOS USER EXIT "):]
            raw+=summary[:summary.index(b"AGENTOS USER EXIT ")]
            for kind,index in (("cow",1),("demand",2),("ipc",3),("fault",4),("sup",5)):
                current=runner+20*index
                records=supervisor_transcript(shell=service,runner=current,apics=apics,
                     memory=kind if kind in ("cow","demand") else None,ipc=kind=="ipc",
                     ipc_initial=6,fault=kind=="fault",epoch=epoch,peer_moving=epoch)
                # The historical memory fixtures use CR3=0x400000 for
                # their reaped descendants. In this managed session that
                # is the still-live PID1 root, so use a disjoint synthetic
                # descendant root (the same slot may be reused after reap).
                # This changes only test fixture bytes, never guest evidence.
                records=records.replace(b" CR3=0000000000400000",b" CR3=0000000000600000")
                command_echo=("run /"+("supervisor" if kind=="sup" else kind)+"-runner\r\n").encode()
                self.assertTrue(records.startswith(command_echo) and records.endswith(reply))
                raw+=records[len(command_echo):-len(reply)]
                raw+=(f"AGENTOS TEST SERVICE {kind.upper()} PID={service:016x} CHILD={current:016x}"
                      " PHASE=00 STATUS=0000000000000000 COLLECTED=1"
                      " REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000"
                      " RESULT=PASS\r\n").encode()
            current=runner+120
            migration_fixture=load("test-verify-migration.py")
            raw+=migration_fixture.foreground(apics,root=current,shell=service,managed=True)
            raw+=(f"AGENTOS TEST SERVICE MIG PID={service:016x} CHILD={current:016x}"
                  " PHASE=00 STATUS=0000000000000000 COLLECTED=1"
                  " REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000"
                  " RESULT=PASS\r\n").encode()
            if suite=="oom-v7":
                current=runner+140
                oom_fixture=load("test-verify-oom-workload.py")
                raw+=oom_fixture.transcript(root=current,shell=service,apic=apics[0],cpus=len(apics),managed=True)
                raw+=(f"AGENTOS TEST SERVICE OOM PID={service:016x} CHILD={current:016x}"
                      " PHASE=00 STATUS=0000000000000000 COLLECTED=1"
                      " REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000"
                      " RESULT=PASS\r\n").encode()
            if suite in ("adoption-v6","oom-v7"):
                current=runner+150
                raw+=adoption_transcript(shell=service,runner=current,apics=apics,
                                         coverage=True,autonomous=True)
                raw+=(f"AGENTOS TEST SERVICE ADOPT PID={service:016x} CHILD={current:016x}"
                      " PHASE=00 STATUS=0000000000000000 COLLECTED=1"
                      " REAP=0000000000000000 DIRECT_EMPTY=1 CLEANUP=0000000000000000"
                      " RESULT=PASS\r\n").encode()
            summary=exit_line
        status=(b"service status test\r\n"
                b"test: running (attempts=1, last-result=none)\r\nagentos> ")*polls
        scope_log=b""
        if scope:
            scope_log=self.scope_fixture(service,apics[0],len(apics),natural=True)
        return ((b"" if already_started else start)+scope_log+raw+summary+status+
                b"service status test\r\n"
                b"test: completed (attempts=1, last-result=0)\r\nagentos> ")

    def scope_fixture(self,service,apic,cpus,*,natural):
        child,grand=service+1,service+2
        data=(f"AGENTOS TEST SCOPE LIVE SERVICE={service:016x} CHILD={child:016x}"
              f" GRANDCHILD={grand:016x} APIC={apic:016x} CPUS={cpus:016x}"
              " MS=0000000000000100 UNTIL=00000000000009fc\r\n").encode()
        if natural:
            data+=(f"AGENTOS USER EXIT PID={grand:016x} CR3=0000000000b00000 STATUS=0000000000000000\r\n"
                   f"AGENTOS TEST SCOPE REAP CHILD={child:016x} GRANDCHILD={grand:016x}"
                   " STATUS=0000000000000000 SECOND=fffffffffffffff6 DIRECT=fffffffffffffff6 MS=00000000000009fc\r\n"
                   f"AGENTOS USER EXIT PID={child:016x} CR3=0000000000c00000 STATUS=0000000000000000\r\n").encode()
        return data

    def cancelled_fixture(self,service,apics,action,*,after_stop):
        initial=(b"test: stopped (attempts=0, last-result=137)\r\n" if after_stop else
                 b"test: completed (attempts=1, last-result=0)\r\n")
        starting=(b"core: running (attempts=1)\r\ntest: starting (attempts=1)\r\n"
                  b"shell: running (attempts=1)\r\nagentos> ")
        reply=(starting if action=="restart" else
               starting.replace(b"starting (attempts=1)",b"stopped (attempts=0)"))
        return (b"service status test\r\n"+initial+b"agentos> service start test\r\n"+starting+
                self.scope_fixture(service,apics[0],len(apics),natural=False)+
                b"service status test\r\ntest: running (attempts=1, last-result=none)\r\nagentos> "+
                ("service "+action+" test\r\n").encode()+
                (f"AGENTOS USER KILL PID={service:016x} PARENT=0000000000000001 STATUS=0000000000000089\r\n").encode()+reply)

    def test_managed_natural_pipe_preserves_per_cpu_and_actual_completion(self):
        for apics in ((7,),(7,13)):
            prior={1,2,9}
            first=self.managed_fixture(apics=apics)
            end,proof,pids=managed.verify_natural(first,9,0x300000,prior,apics)
            self.assertEqual(end,len(first))
            self.assertEqual(proof["service_pid"],19)
            self.assertEqual(proof["runner_pid"],20)
            self.assertEqual(proof["status_queries"],2)
            self.assertEqual(proof["manager_state"],"completed")
            self.assertEqual(proof["workload"]["covered_apics"],list(apics))
            self.assertTrue(all(v["bytes"]==8193 and v["fnv32"]==0x1490a95f
                                for v in proof["workload"]["intervals"]))
            service=max(pids)+1
            second=self.managed_fixture(service,service+1,apics,
                        initially_completed=True,command="restart",polls=0)
            # Prefix consumption must leave the next real invocation intact.
            self.assertEqual(managed.verify_natural(first+second,9,0x300000,prior,apics)[0],len(first))
            end2,proof2,pids2=managed.verify_natural(second,9,0x300000,
                    prior|pids,apics,command="restart",initially_completed=True)
            self.assertEqual(end2,len(second))
            self.assertEqual(proof2["status_queries"],1)
            self.assertEqual(proof2["service_pid"],service)
            self.assertTrue(pids.isdisjoint(pids2))
            with self.assertRaises(managed.VerificationError):
                managed.verify_natural(first,9,0x300000,prior|pids,apics)

    def test_managed_natural_rejects_missing_or_false_evidence(self):
        data=self.managed_fixture(apics=(7,13))
        def verify(raw):
            return managed.verify_natural(raw,9,0x300000,{1,2,9},(7,13))
        for old,new in (
            (b"test: stopped",b"test: running"),
            (b"service start test",b"service start flaky"),
            (b"test: starting",b"test: running"),
            (b"PARENT=0000000000000013",b"PARENT=0000000000000009"),
            (b"FNV32=1490a95f",b"FNV32=1490a95e"),
            (b"CHILD=0000000000000014 PHASE=00",b"CHILD=0000000000000015 PHASE=00"),
            (b"PHASE=00",b"PHASE=01"),
            (b"COLLECTED=1",b"COLLECTED=0"),
            (b"REAP=0000000000000000",b"REAP=000000000000002a"),
            (b"DIRECT_EMPTY=1",b"DIRECT_EMPTY=0"),
            (b"CLEANUP=0000000000000000",b"CLEANUP=0000000000000001"),
            (b"RESULT=PASS",b"RESULT=FAIL"),
            (b"AGENTOS USER EXIT PID=0000000000000013",b"AGENTOS USER EXIT PID=0000000000000012"),
            (b"CR3=0000000000800000",b"CR3=0000000000700000"),
            (b"CR3=0000000000800000",b"CR3=0000000000600000"),
            (b"CR3=0000000000600000",b"CR3=0000000000300000"),
            (b"CR3=0000000000800000 STATUS=0000000000000000",
             b"CR3=0000000000800000 STATUS=0000000000000089"),
            (b"AGENTOS TEST SERVICE PIPE",b"exit status 0\r\nagentos> AGENTOS TEST SERVICE PIPE"),
            (b"test: completed (attempts=1, last-result=0)",
             b"test: completed (attempts=1, last-result=1)"),
            (b"test: completed (attempts=1, last-result=0)",
             b"test: completed (attempts=2, last-result=0)"),
            (b"test: completed (attempts=1, last-result=0)",
             b"test: running (attempts=1, last-result=none)"),
        ):
            with self.subTest(old=old,new=new):
                self.assertIn(old,data)
                with self.assertRaises(managed.VerificationError):
                    verify(data.replace(old,new,1))
        for prefix in (b"AGENTOS TEST COMPLETE ",b"AGENTOS TEST SERVICE PIPE ",
                       b"AGENTOS USER EXIT PID=0000000000000013 ",
                       b"test: completed "):
            rows=data.splitlines(keepends=True)
            bad=b"".join(row for row in rows if not row.startswith(prefix))
            self.assertNotEqual(bad,data)
            with self.assertRaises(managed.VerificationError):
                verify(bad)
        too_many=self.managed_fixture(apics=(7,13),polls=64)
        with self.assertRaises(managed.VerificationError):
            verify(too_many)
        foreground=supervisor_transcript(shell=19,runner=20,apics=(7,13),pipe=True)
        with self.assertRaises(managed.VerificationError):
            verify(foreground)

    def test_managed_ordinary_control_requires_real_unavailable_responses(self):
        listing=(b"core: running (attempts=1)\r\n"
                 b"optional: unavailable (attempts=0)\r\n"
                 b"shell: running (attempts=1)\r\nagentos> ")
        data=b"services\r\n"+listing
        for command in ("status","start","stop","restart","status"):
            data+=("service "+command+" test\r\n").encode()+b"service: unavailable\r\nagentos> "
        data+=b"services\r\n"+listing
        self.assertEqual(managed.verify_absent(data),(len(data),{"present":False}))
        for bad in (data.replace(b"service: unavailable",b"service: already running",1),
                    data.replace(b"optional: unavailable",b"test: stopped",1),
                    data.replace(b"service stop test\r\n",b"",1),
                    data.replace(b"service start test\r\n",
                        b"service start test\r\nAGENTOS USER EXIT PID=0000000000000013\r\n",1)):
            with self.assertRaises(managed.VerificationError):
                managed.verify_absent(bad)

    def test_managed_adoption_natural_requires_actual_pid1_collection(self):
        for apics in ((7,),(7,13)):
            raw=self.managed_fixture(service=19,runner=22,apics=apics,scope=True,suite="adoption-v6")
            def verify(data):
                return managed.verify_natural(data,9,0x300000,{1,2,9},apics,
                    manager_cr3=0x400000,scope=True,suite="adoption-v6")
            end,proof,pids=verify(raw)
            self.assertEqual(end,len(raw))
            adopted=proof["workloads"]["adopt"]
            self.assertEqual(adopted["covered_apics"],list(apics))
            self.assertEqual(len(adopted["normal_collections"]),3+(len(apics)+2 if len(apics)>1 else 0))
            self.assertIn(adopted["runner_pid"],pids)
            self.assertTrue(managed.adoption_finished(raw))
            reaps=re.findall(rb"(?m)^AGENTOS MANAGER REAP [^\r\n]+\r\n",raw)
            # Real collection can precede its diagnostic on another CPU.
            # Both positions remain independently checked against EXIT.
            late=raw.replace(reaps[-1],b"",1)
            status=late.index(b"service status test\r\n",late.index(b"AGENTOS TEST SERVICE ADOPT "))
            late=late[:status]+reaps[-1]+late[status:]
            self.assertTrue(managed.adoption_finished(late))
            self.assertEqual(verify(late)[0],len(late))
            missing=raw.replace(reaps[0],b"",1)
            self.assertFalse(managed.adoption_finished(missing))
            first_probe=re.search(rb"(?m)^AGENTOS ADOPTION TEST GONE [^\r\n]+\r\n",raw)[0]
            for bad in (missing,
                        raw.replace(reaps[0],reaps[0]+reaps[0],1),
                        raw.replace(first_probe,first_probe.replace(b"GONE",b"FAKE"),1),
                        raw.replace(first_probe,first_probe.replace(b"PID="+first_probe.split(b"PID=")[1][:16],
                                                                    b"PID=0000000000000001"),1),
                        raw.replace(reaps[0],reaps[0].replace(b"ROOT=0000000000000001",b"ROOT=0000000000000002"),1),
                        raw.replace(reaps[0],reaps[0].replace(b"STATUS=0000000000000039",b"STATUS=0000000000000000"),1)):
                with self.assertRaises(managed.VerificationError):
                    verify(bad)

    def test_managed_oom_requires_real_pressure_and_recovery(self):
        fixture=load("test-verify-oom-workload.py")
        for apics in ((7,),(7,13)):
            raw=self.managed_fixture(service=19,runner=22,apics=apics,scope=True,suite="oom-v7")
            def verify(data,layout=fixture.LAYOUT):
                return managed.verify_natural(data,9,0x300000,{1,2,9},apics,
                    manager_cr3=0x400000,scope=True,suite="oom-v7",oom_layout=layout)
            end,proof,pids=verify(raw)
            self.assertEqual(end,len(raw))
            pressure=proof["workloads"]["oom"]
            self.assertEqual(pressure["status"],270)
            self.assertEqual(pressure["survivor_status"],0)
            self.assertEqual(pressure["recovery"]["sum"],136)
            self.assertIn(pressure["runner_pid"],pids)
            self.assertIn(pressure["pressure_pid"],pids)
            self.assertIn(pressure["survivor_pid"],pids)
            with self.assertRaises(managed.VerificationError):
                verify(raw,None)
            for bad in (raw.replace(b"AGENTOS PAGE OOM ",b"AGENTOS PAGE LOST ",1),
                        raw.replace(b"AGENTOS TEST SERVICE OOM ",b"AGENTOS TEST SERVICE MIG ",1),
                        raw.replace(b"AGENTOS TEST OOM RECOVERY_2 ",b"AGENTOS TEST OOM RECOVERY_FAKE ",1),
                        raw.replace(b"CR3=00000000007a2000",b"CR3=0000000000400000",1)):
                with self.assertRaises(managed.VerificationError):
                    verify(bad)

    def test_managed_full_session_requires_raw_input_and_frame_cleanup(self):
        fixture=load("test-verify-stage3-session.py")
        for apics,suite in ((a,v) for a in ((7,),(7,13)) for v in (True,"adoption-v6","oom-v7")):
            adoption=suite in ("adoption-v6","oom-v7")
            pressure=suite=="oom-v7"
            layout=load("test-verify-oom-workload.py").LAYOUT if pressure else None
            first=self.managed_fixture(service=19,runner=22,apics=apics,polls=1,scope=True,suite=suite)
            second=self.managed_fixture(service=200,runner=203,apics=apics,
                       initially_completed=True,command="restart",polls=0,scope=True,suite=suite)
            stop=self.cancelled_fixture(400,apics,"stop",after_stop=False)
            restart=self.cancelled_fixture(500,apics,"restart",after_stop=True)
            third=self.managed_fixture(service=600,runner=603,apics=apics,polls=0,
                       initially_completed=True,command="restart",scope=True,already_started=True,suite=suite)
            prefix=first+second+stop+restart+third
            base=fixture.transcript(True).replace(fixture.HELP.encode(),fixture.NAMED_HELP.encode(),1)
            cut=base.index(b"services\r\ncore: running")
            keyboard=base.index(b"echo ps2-ox\b \bk\r\n")
            completed=(b"core: running (attempts=1)\r\ntest: completed (attempts=1)\r\n"
                       b"shell: running (attempts=1)\r\n")
            stopped=completed.replace(b"completed (attempts=1)",b"stopped (attempts=0)")
            replies=[
                ("services",completed),
                ("service status shell",b"shell: running (attempts=1, last-result=none)\r\n"),
                ("service status test",b"test: completed (attempts=1, last-result=0)\r\n"),
                ("idle",b"AGENTOS RUNTIME IDLE MS=0000000000001388 TIMERS=0000000000000005 IDLE=0000000000000005\r\n"),
                ("services",completed),
                ("service stop test",stopped),
                ("service status test",b"test: stopped (attempts=0, last-result=0)\r\n"),
                ("services",stopped),
                ("service status flaky",b"service: unavailable\r\n"),
                ("service start unavailable-name",b"service: unavailable\r\n")]
            middle=b"".join(cmd.encode()+b"\r\n"+reply+b"agentos> " for cmd,reply in replies)
            boot=b"".join((f"AGENTOS TASK {'BSP' if i==0 else 'AP'} APIC={apic:016x}"
                          " TIMER-WAKES=0000000000000003\r\n").encode() for i,apic in enumerate(apics))
            boot+=b"AGENTOS USER PARK PID=0000000000000001 CR3=0000000000400000 STATUS=0000000000000000\r\n"
            log=boot+(base[:cut]+middle+base[keyboard:]).replace(session.READY,session.READY+prefix,1)
            sent=(b"service status test\rservice start test\rservice status test\rservice status test\r"
                  b"service status test\rservice restart test\rservice status test\r"
                  b"service status test\rservice start test\rservice status test\rservice stop test\r"
                  b"service status test\rservice start test\rservice status test\rservice restart test\r"
                  b"service status test\r"
                  b"help\rpid\recho shell-ox\x08k\rcat /stage\rcat /missing\rrun /missing\rno-such-command\r"+
                  b"".join(cmd.encode()+b"\r" for cmd,_ in replies))
            def verify(raw,actual,direct=False):
                return session.verify(raw,actual,True,len(apics),aMigrationStaged=True,
                         aFaultStaged=True,aServiceCli=session.SERVICE_CLI_MANAGED,aManagedTest="test",
                         aManagedAdoption=adoption,aManagedOomLayout=layout,aDirectPid1=direct)
            proof=verify(log,sent)["managed_test"]
            park=b"AGENTOS USER PARK PID=0000000000000001 CR3=0000000000400000 STATUS=0000000000000000\r\n"
            created=b"AGENTOS USER START PID=0000000000000001 CR3=0000000000400000\r\n"
            direct=log.replace(park,created,1)
            direct_proof=verify(direct,sent,True)["managed_test"]
            lo,hi=proof["interval_bytes"]
            dlo,dhi=direct_proof["interval_bytes"]
            shift=len(created)-len(park)
            self.assertEqual((dlo,dhi),(lo+shift,hi+shift))
            self.assertEqual(direct[dlo:dhi],log[lo:hi])
            self.assertEqual({**direct_proof,"interval_bytes":[lo,hi]},proof)
            for bad in (log,direct.replace(created,created+park),direct.replace(created,created*2),
                        direct.replace(created,created.replace(b"00400000",b"00300000"))):
                with self.assertRaises(session.VerificationError):
                    verify(bad,sent,True)
            self.assertEqual([i["service_pid"] for i in proof["invocations"]],[19,200,600])
            self.assertEqual([(i["service_pid"],i["action"]) for i in proof["cancellations"]],
                             [(400,"stop"),(500,"restart")])
            self.assertEqual(proof["invocations"][2]["scope"]["grandchild_pid"],602)
            for inv in proof["invocations"]:
                self.assertEqual(set(inv["workloads"]),{"pipe","cow","demand","ipc","fault","sup","mig"}|
                                 ({"adopt"} if adoption else set())|({"oom"} if pressure else set()))
                mig=inv["workloads"]["mig"]
                self.assertEqual(mig["stdio_mask"],6)
                self.assertEqual(mig["workers"],4)
                self.assertEqual(mig["worker_apics"],list(apics))
                self.assertEqual(mig["work_observed_moves"],2 if len(apics)==2 else 0)
                self.assertEqual(mig["remote_kill"],len(apics)==2)
                self.assertEqual(len(mig["worker_pids"]),4)
                self.assertEqual(len(mig["worker_exits"]),3)
                for interval in inv["workloads"]["fault"]["intervals"]:
                    self.assertEqual(interval["fault"],{"vector":14,"error":5,"address":0x02000000})
                    self.assertEqual(interval["collected_status"],270)
                    self.assertEqual(interval["second_wait"],-10)
                    self.assertEqual(interval["sentinel"]["before"],interval["sentinel"]["after"])
                for interval in inv["workloads"]["sup"]["intervals"]:
                    self.assertEqual(len(interval["failed_pids"]),3)
                    self.assertEqual(len({interval["healthy_pid"],*interval["failed_pids"],interval["killed_pid"]}),5)
                    self.assertGreaterEqual(interval["duration_ms"],250)
                for interval in inv["workloads"]["ipc"]["intervals"]:
                    self.assertEqual(interval["fd_initial"],6)
                    self.assertEqual(interval["fd_restored"],6)
                    self.assertEqual(interval["fd_pair"],[0,4])
                    self.assertEqual(interval["fd_duplicate"],5)
                    self.assertEqual(interval["inherited"],0x80000007)
                    self.assertEqual(interval["child_remaining"],0x80000006)
                    self.assertEqual([msg["fd"] for msg in interval["messages"]],[4,0,4,5])
                self.assertTrue(all(w["covered_apics"]==list(apics) for kind,w in inv["workloads"].items() if kind!="oom"))
                for kind in ("cow","demand"):
                    self.assertTrue(all(i["child_cr3s"] and
                                        all(cr3==0x600000 for cr3 in i["child_cr3s"])
                                        for i in inv["workloads"][kind]["intervals"]))
            # Explicitly prove the previously accidental alias is rejected
            # for a real COW child exit and each demand protection fault.
            import re
            for inv in proof["invocations"]:
                for kind in ("cow","demand"):
                    for interval in inv["workloads"][kind]["intervals"]:
                        child_pids=([interval["child_pid"]] if kind=="cow" else
                                    [c[0] for c in interval["children"]])
                        for child in child_pids:
                            pattern=(rb"(?m)^AGENTOS USER (?:EXIT|FAULT) PID="+f"{child:016x}".encode()+
                                     rb"(?: PARENT=[0-9a-f]{16})? CR3=0000000000600000")
                            match=re.search(pattern,log)
                            self.assertIsNotNone(match)
                            bad=log[:match.start()]+match[0].replace(
                                b"CR3=0000000000600000",b"CR3=0000000000400000")+log[match.end():]
                            with self.assertRaises(session.VerificationError):
                                verify(bad,sent)
            lo,hi=proof["interval_bytes"]
            self.assertEqual(log[lo:hi],prefix)
            for bad,actual in (
                    (log,sent.replace(b"service restart test\r",b"",1)),
                    (log.replace(b"FRAMES=OK",b"FRAMES=NO",1),sent),
                    (log.replace(b"AGENTOS SHELL READY\r\n",b"AGENTOS TEST unexpected\r\nAGENTOS SHELL READY\r\n",1),sent),
                    (log.replace(b"CR3=0000000000800000",b"CR3=0000000000400000",1),sent),
                    (log.replace(b"service stop test\r\n",b"AGENTOS USER EXIT PID=0000000000000999 CR3=0000000000a00000 STATUS=0000000000000000\r\nservice stop test\r\n",1),sent),
                    (log.replace(b"test: stopped (attempts=0, last-result=0)",b"test: completed (attempts=1, last-result=0)",1),sent),
                    (log.replace(b"test: stopped (attempts=0, last-result=137)",b"test: stopped (attempts=0, last-result=0)",1),sent),
                    (log.replace(b"PID=0000000000000190 PARENT=0000000000000001 STATUS=0000000000000089",b"PID=0000000000000191 PARENT=0000000000000001 STATUS=0000000000000089",1),sent),
                    (log.replace(b"AGENTOS TEST SCOPE LIVE SERVICE=00000000000001f4",b"AGENTOS TEST SCOPE LIVE SERVICE=0000000000000190",1),sent),
                    (log.replace(b"SECOND=fffffffffffffff6",b"SECOND=0000000000000000",1),sent),
                    (log.replace(b"UNTIL=00000000000009fc",b"UNTIL=0000000000000101",1),sent),
                    (log.replace(b"AGENTOS TEST SERVICE COW ",b"AGENTOS TEST SERVICE PIPE ",1),sent),
                    (log.replace(b"AGENTOS TEST SERVICE DEMAND ",b"AGENTOS TEST SERVICE COW ",1),sent),
                    (log.replace(b"AGENTOS TEST SERVICE IPC ",b"AGENTOS TEST SERVICE DEMAND ",1),sent),
                    (log.replace(b"AGENTOS TEST SERVICE FAULT ",b"AGENTOS TEST SERVICE IPC ",1),sent),
                    (log.replace(b"AGENTOS TEST SERVICE SUP ",b"AGENTOS TEST SERVICE FAULT ",1),sent),
                    (log.replace(b"AGENTOS TEST SERVICE MIG ",b"AGENTOS TEST SERVICE SUP ",1),sent),
                    (log.replace(b"FDS=0000000000000006 CHILD_AFTER",b"FDS=0000000000000007 CHILD_AFTER",1),sent),
                    (log.replace(b"AGENTOS MIGRATION ENDED",b"AGENTOS MIGRATION LOST",1),sent),
                    (log.replace(b"VECTOR=000000000000000e ERROR=0000000000000005 ADDRESS=0000000002000000",
                                 b"VECTOR=000000000000000e ERROR=0000000000000004 ADDRESS=0000000002000000",1),sent),
                    (log.replace(b"ATTEMPT=00000003",b"ATTEMPT=00000004",1),sent),
                    (log.replace(b"MS=00000000000000fa\r\n",b"MS=00000000000000f9\r\n",1),sent),
                    (log.replace(b"INITIAL=0000000000000006",b"INITIAL=0000000000000007",1),sent),
                    (log.replace(b"HELD=0000000000000003",b"HELD=0000000000000001",1),sent),
                    (log.replace(b"REMAINING=0000000080000006",b"REMAINING=0000000080000007",1),sent),
                    (log.replace(b"RESTORED=0000000000000006",b"RESTORED=0000000000000007",1),sent),
                    (log.replace(stop,stop+b"AGENTOS USER EXIT PID=0000000000000191 CR3=0000000000c00000 STATUS=0000000000000000\r\n",1),sent)):
                with self.assertRaises(session.VerificationError):
                    verify(bad,actual)

    def test_distinct_post_adoption_cpu_coverage(self):
        for n in (1,2,4,8):
            apics=tuple(range(7,7+2*n,2))
            data=adoption_transcript(apics=apics,coverage=True)
            def verify(raw,contract=session.ADOPTION_COVERAGE):
                return session.adoption_prefix(raw,1,9,0x300000,{1,2,9},"test",set(apics),contract=contract)
            end,proof,pids=verify(data)
            self.assertEqual(end,len(data))
            self.assertEqual(proof["coverage"]["covered_apics"],list(apics))
            self.assertEqual(len({s["pid"] for s in proof["coverage"]["witnesses"]}),n)
            if n>1:
                with self.assertRaises(session.VerificationError):
                    verify(data,session.ADOPTION_HISTORICAL)
                with self.assertRaises(session.VerificationError):
                    verify(adoption_transcript(apics=apics))
                rows=data.splitlines(keepends=True)
                coverage_rows=[i for i,row in enumerate(rows) if b"SNAP ROLE=" in row and
                    int(row.split(b"ROLE=")[1][:16],16)>=5]
                with self.assertRaises(session.VerificationError):
                    verify(b"".join(row for i,row in enumerate(rows) if i!=coverage_rows[-1]))
                with self.assertRaises(session.VerificationError):
                    verify(b"".join(re.sub(rb" APIC=[0-9a-f]{16}",b" APIC="+f"{apics[0]:016x}".encode(),row) if i in coverage_rows else row
                                    for i,row in enumerate(rows)))


    def verify(self,data,variant="test",prior=None,apics=(7,)):
        return session.supervisor_prefix(data,9,0x300000,{1,2,9} if prior is None else prior,variant,set(apics))

    def test_real_event_contract(self):
        data=supervisor_transcript()
        offset,receipt,seen=self.verify(data)
        self.assertEqual(offset,len(data))
        self.assertEqual(receipt["intervals"][0]["child_statuses"],[0,42,42,42,137])
        self.assertEqual(receipt["covered_apics"],[7])
        self.assertEqual(receipt["runner_pid"],20)
        self.assertEqual(receipt["shell_pid"],9)
        self.assertEqual(seen,set(range(20,27)))
        self.assertEqual(receipt["intervals"][0]["duration_ms"],250)

    def test_control_requires_missing_runner(self):
        data=(session.SUPERVISOR_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING
        self.assertEqual(self.verify(data,"control"),(len(data),{"absent":True},set()))
        for bad in (data.replace(b"(-2)",b"(-8)"),supervisor_transcript()):
            with self.assertRaises(session.VerificationError):
                self.verify(bad,"control")
        with self.assertRaises(session.VerificationError):
            self.verify(data)

    def test_missing_duplicate_reordered_and_foreign_evidence(self):
        data=supervisor_transcript()
        lines=data.splitlines(keepends=True)
        for i in range(len(lines)):
            with self.subTest(line=i), self.assertRaises(session.VerificationError):
                self.verify(b"".join(lines[:i]+lines[i+1:]))
        for bad in (b"".join(lines[:5]+[lines[4]]+lines[5:]),
                    b"".join(lines[:4]+[lines[5],lines[4]]+lines[6:])):
            with self.assertRaises(session.VerificationError):
                self.verify(bad)
        for old,new in ((b"PARENT=0000000000000009",b"PARENT=0000000000000001"),
                        (b"STATUS=000000000000002a",b"STATUS=0000000000000000"),
                        (b"STATUS=0000000000000089",b"STATUS=0000000000000088"),
                        (b"MS=00000000000000fa",b"MS=00000000000000f9"),
                        (b"ATTEMPT=00000003",b"ATTEMPT=00000004"),
                        (b"CR3=0000000000600000",b"CR3=0000000000500000"),
                        (b"PID=0000000000000015",b"PID=0000000000000014"),
                        (b"exit status 0",b"exit status 1")):
            with self.subTest(old=old),self.assertRaises(session.VerificationError):
                self.verify(data.replace(old,new,1))
        for reused in (20,21,25):
            with self.assertRaises(session.VerificationError):
                self.verify(data,prior={1,9,reused})

    def test_full_session_preserves_foreground_fault_and_manager_regressions(self):
        # Reuse the existing independent stage-3 synthetic session fixture.
        fixture=load("test-verify-stage3-session.py")
        base=(b"AGENTOS TASK BSP APIC=0000000000000007 TIMER-WAKES=0000000000000003\r\n"
              +fixture.transcript(True))
        for old,new in ((10,110),(11,111),(12,112),(13,113)):
            base=base.replace(f"PID={old:016x}".encode(),f"PID={new:016x}".encode())
        fg=(b"run /svc_ok\r\n"
            b"AGENTOS USER EXIT PID=0000000000000010 CR3=0000000000500000 STATUS=0000000000000000\r\n"
            b"exit status 0\r\nagentos> run /svc_fail\r\n"
            b"AGENTOS USER EXIT PID=0000000000000011 CR3=0000000000500000 STATUS=000000000000002a\r\n"
            b"exit status 42\r\nagentos> run /fault\r\n"
            b"AGENTOS USER FAULT PID=0000000000000012 PARENT=0000000000000009 CR3=0000000000500000 VECTOR=000000000000000e ERROR=0000000000000005 ADDRESS=0000000002000000\r\n"
            b"exit status 270\r\nagentos> ")
        common_input=session.runtime_input()+session.MIGRATION_INPUT+session.SUPERVISOR_INPUT+session.PIPE_INPUT+session.MEMORY_INPUT+session.IPC_INPUT+session.FAULT_INPUT+session.ADOPTION_INPUT
        for variant,prefix in (("control",(session.SUPERVISOR_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING+
                                          (session.PIPE_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING+
                                          b"".join((command+"\r\n").encode()+session.SUPERVISOR_MISSING
                                                   for command in session.MEMORY_COMMANDS)+
                                          (session.IPC_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING),
                               ("test",supervisor_transcript(runner=24)+supervisor_transcript(runner=40,pipe=True)+
                                supervisor_transcript(runner=60,memory="cow")+supervisor_transcript(runner=80,memory="demand")+
                                supervisor_transcript(runner=90,ipc=True))):
            migration_echo=(session.MIGRATION_COMMAND+"\r\n").encode()
            migration_fixture=load("test-verify-migration.py")
            prefix=migration_echo+(session.SUPERVISOR_MISSING if variant=="control" else
                                   migration_fixture.foreground((7,),root=19))+prefix
            prefix+=((session.FAULT_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING
                     if variant=="control" else supervisor_transcript(runner=94,fault=True))
            prefix+=((session.ADOPTION_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING
                     if variant=="control" else adoption_transcript())
            serial=common_input+(session.ADOPTION_BYTES if variant=="test" else b"")+session.transmitted_input(9,True)
            log=base.replace(session.READY,session.READY+fg+prefix,1)
            if variant=="test":
                ending=b"AGENTOS MANAGER ENDED ROOT="
                cleanup=(b"AGENTOS USER KILL PID=000000000000006a PARENT=0000000000000001 STATUS=0000000000000089\r\n"
                         b"AGENTOS MANAGER REAP ROOT=0000000000000001 PID=000000000000006a STATUS=0000000000000089\r\n")
                log=log.replace(ending,cleanup+ending,1)
            result=session.verify(log,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)
            absent=b"".join((command+"\r\n").encode()+b"run: spawn failed (-2)\r\nagentos> "
                            for command,_ in session.RUNTIME_PROGRAMS)
            current_log=log.replace(fg,absent,1) if variant=="control" else log
            current=session.verify(current_log,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,
                                   aMigrationStaged=True,aFaultStaged=True,aStagedRuntimeFixtures=True)
            if variant=="control":
                self.assertTrue(all(item["absent"] for item in current["runtime_process_regression"]))
                with self.assertRaises(session.VerificationError):
                    session.verify(log,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,
                                   aMigrationStaged=True,aFaultStaged=True,aStagedRuntimeFixtures=True)
            else:
                self.assertEqual(current,result)
            oom=load("test-verify-oom-workload.py")
            adoption_echo=(session.ADOPTION_COMMAND+"\r\n").encode()
            interval=((session.OOM_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING
                      if variant=="control" else oom.transcript())
            oom_log=log.replace(adoption_echo,interval+adoption_echo,1)
            oom_input=serial.replace(session.ADOPTION_INPUT,session.OOM_INPUT+session.ADOPTION_INPUT,1)
            verified=session.verify(oom_log,oom_input,True,1,aRuntimeProcess=True,aSupervisorImage=variant,
                                    aMigrationStaged=True,aFaultStaged=True,aOomLayout=oom.LAYOUT)
            self.assertEqual(verified["runtime_oom"].get("absent",False),variant=="control")
            with self.assertRaises(session.VerificationError):
                session.verify(oom_log,oom_input,True,1,aRuntimeProcess=True,aSupervisorImage=variant,
                               aMigrationStaged=True,aFaultStaged=True)
            with self.assertRaises(session.VerificationError):
                session.verify(log,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,
                               aMigrationStaged=True,aFaultStaged=True,aOomLayout=oom.LAYOUT)
            if variant=="test":
                self.assertEqual(verified["runtime_oom"]["status"],270)
                record=next(row for row in interval.splitlines(keepends=True) if row.startswith(oom.oom.OOM))
                for bad in (oom_log.replace(record,b"",1),record+oom_log,oom_log+record):
                    with self.assertRaises(session.VerificationError):
                        session.verify(bad,oom_input,True,1,aRuntimeProcess=True,aSupervisorImage=variant,
                                       aMigrationStaged=True,aFaultStaged=True,aOomLayout=oom.LAYOUT)
            self.assertEqual(result["runtime_adoption"]["absent"],variant=="control")
            self.assertEqual(result["runtime_ipc"]["absent"],variant=="control")
            self.assertEqual(result["runtime_fault"]["absent"],variant=="control")
            self.assertEqual(result["runtime_migration"].get("absent",False),variant=="control")
            if variant=="test":
                self.assertEqual(result["runtime_adoption"]["shutdown_collection"],{"pid":106,"status":137})
                self.assertEqual(result,json.loads(json.dumps(result)))
                for bad in (log.replace(cleanup,b"",1),log.replace(cleanup,cleanup+cleanup,1),
                            log.replace(b"PID=000000000000006a STATUS=0000000000000089",
                                        b"PID=000000000000006a STATUS=0000000000000000",1)):
                    self.assertNotEqual(bad,log)
                    with self.assertRaises(session.VerificationError):
                        session.verify(bad,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)
            self.assertEqual([r["status"] for r in result["runtime_process_regression"]],[0,42,270])
            self.assertEqual(result["restarted_pids"],[111,112,113])
            self.assertEqual(result["runtime_supervisor"]["absent"],variant=="control")
            self.assertEqual(result["runtime_pipe"]["absent"],variant=="control")
            for kind in ("cow","demand"):
                self.assertEqual(result["runtime_"+kind]["absent"],variant=="control")
            # The entire normal boot (and every non-workload byte afterward)
            # must be free of the relocated supervisor, even in the staged image.
            markers=(b"AGENTOS MIGRATION OWNER ROOT=0000000000000001\r\n",b"AGENTOS SUPERVISOR BEGIN PARENT=0000000000000001\r\n",
                     b"AGENTOS SERVICE DONE PARENT=0000000000000001\r\n",
                     b"AGENTOS TEST PEER_BEGIN PID=0000000000000001\r\n",
                     b"AGENTOS PIPE TEST RECEIVED PID=0000000000000001\r\n",
                     b"AGENTOS PIPE RECEIVED PID=0000000000000001\r\n",
                     b"AGENTOS PIPE SENT PID=0000000000000001\r\n",
                     b"AGENTOS COW BEGIN ROOT=0000000000000001\r\n",
                     b"AGENTOS DEMAND BASE ROOT=0000000000000001\r\n",
                     b"AGENTOS ADOPTION TEST SNAP ROLE=0000000000000001\r\n",
                     b"AGENTOS IPC TEST TIMER_BEFORE PID=0000000000000001\r\n",
                     b"AGENTOS IPC SERVICE PID=0000000000000001\r\n",
                     b"AGENTOS TEST FAULT PROBE PID=0000000000000001\r\n",
                     b"AGENTOS MANAGER REAP ROOT=0000000000000001 PID=000000000000006a STATUS=0000000000000089\r\n")
            for marker in markers:
                for bad in (marker+log,log.replace(prefix,prefix+marker,1)):
                    with self.assertRaises(session.VerificationError):
                        session.verify(bad,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)
            for bad in (log.replace(b"run /migration-runner\r\n",b"",1),
                        log.replace(b"APIC=0000000000000007 TIMER-WAKES=",b"APIC=0000000000000008 TIMER-WAKES=",1)
                        if variant=="test" else log.replace(b"TIMER-WAKES=0000000000000003",b"TIMER-WAKES=0000000000000002",1)):
                with self.assertRaises(session.VerificationError):
                    session.verify(bad,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)
            for bad,bad_input in ((log,serial[1:]),(log.replace(b"FRAMES=OK",b"FRAMES=LEAK"),serial),
                                  (log.replace(b"VECTOR=000000000000000e",b"VECTOR=000000000000000d"),serial),
                                  (log.replace(b"TIMERS=0000000000000005",b"TIMERS=0000000000000100"),serial)):
                with self.assertRaises(session.VerificationError):
                    session.verify(bad,bad_input,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)
            with self.assertRaises(session.VerificationError):
                session.verify(log,serial,True,1,aRuntimeProcess=True,
                               aSupervisorImage="test" if variant=="control" else "control",aMigrationStaged=True,aFaultStaged=True)
            with self.assertRaises(session.VerificationError):
                session.verify(log,serial,True,1,aRuntimeProcess=True)
            if variant=="test":
                with self.assertRaises(session.VerificationError):
                    session.verify(log.replace(supervisor_transcript(runner=40,pipe=True),b"",1),
                                   serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)
                duplicate=log.replace(b"PID=000000000000006f CR3=",b"PID=0000000000000014 CR3=",1)
                self.assertNotEqual(duplicate,log)
                with self.assertRaises(session.VerificationError):
                    session.verify(duplicate,serial,True,1,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True)

    def test_adoption_requires_original_status_owner_distinct_passes_and_actual_cpu(self):
        for apics in ((7,),(7,19)):
            data=adoption_transcript(apics=apics)
            def verify(log):
                return session.adoption_prefix(log,1,9,0x300000,{1,2,9},"test",set(apics))
            consumed,result,pids=verify(data)
            self.assertEqual(consumed,len(data))
            self.assertEqual(pids,set(range(100,107)))
            self.assertEqual([v["status"] for v in result["normal_collections"]],[57,58,59])
            self.assertEqual({s["apic"] for s in result["snapshots"]},set(apics))
            self.assertEqual(result,json.loads(json.dumps(result)))
            lines=data.splitlines(keepends=True)
            for i,row in enumerate(lines):
                if row.startswith((b"AGENTOS ADOPTION TEST ",b"AGENTOS MANAGER REAP ",b"AGENTOS USER EXIT ")):
                    with self.subTest(apics=apics,removed=i),self.assertRaises(session.VerificationError):
                        verify(b"".join(lines[:i]+lines[i+1:]))
            for old,new in (
                (b"PARENT=0000000000000001",b"PARENT=0000000000000065"),
                (b"ROOT=0000000000000001 PID=0000000000000066",b"ROOT=0000000000000002 PID=0000000000000066"),
                (b"STATUS=0000000000000039",b"STATUS=0000000000000089"),
                (b"APIC=0000000000000007",b"APIC=0000000000000008"),
                (b"TOKEN=9b1735ac82000101",b"TOKEN=9b1735ac82000102"),
                (b"CR3=0000000000866000",b"CR3=0000000000300000"),
            ):
                self.assertIn(old,data)
                with self.subTest(old=old),self.assertRaises(session.VerificationError):
                    verify(data.replace(old,new,1))
            # Moving the first collection after GO would turn the proof into
            # a delay-based guess rather than observed manager progress.
            reap=next(row for row in lines if row.startswith(b"AGENTOS MANAGER REAP "))
            go=next(row for row in lines if row.startswith(b"AGENTOS ADOPTION TEST GO "))
            with self.assertRaises(session.VerificationError):
                verify(data.replace(reap,b"",1).replace(go,go+reap,1))
            with self.assertRaises(session.VerificationError):
                verify(data.replace(reap,reap+reap,1))

    def test_ipc_preserves_complete_message_timer_and_peer_evidence_per_cpu(self):
        for apics in ((7,),(7,19)):
            data=supervisor_transcript(apics=apics,ipc=True)
            def verify(log,roster=apics):
                return session.supervisor_prefix(log,9,0x300000,{1,2,9},"test",set(roster),ipc=True)
            consumed,result,pids=verify(data)
            self.assertEqual(consumed,len(data))
            self.assertEqual(result["covered_apics"],list(apics))
            self.assertEqual(result,json.loads(json.dumps(result)))
            for interval in result["intervals"]:
                self.assertEqual(interval["child"]["apic"],interval["apic"])
                self.assertEqual(interval["timer_errors"],[-14,-14,-14,-22,-22])
                self.assertEqual([v["bytes"] for v in interval["messages"]],[1024,1,7,1024])
                self.assertEqual(interval["fd_pair"],[3,5])
                self.assertEqual(interval["fd_restored"],7)
                self.assertEqual(interval["collected_status"],0)
                self.assertEqual(interval["second_wait"],-10)
                self.assertIn(interval["child_pid"],pids)
            lines=data.splitlines(keepends=True)
            for i,row in enumerate(lines):
                if row.startswith(b"AGENTOS IPC TEST "):
                    with self.subTest(apics=apics,removed=i),self.assertRaises(session.VerificationError):
                        verify(b"".join(lines[:i]+lines[i+1:]))
                    with self.subTest(apics=apics,duplicate=i),self.assertRaises(session.VerificationError):
                        verify(b"".join(lines[:i]+[row]+lines[i:]))
            for old,new in (
                (b"UID=00000000000003e8",b"UID=00000000000003e9"),
                (b"GID=00000000000003e8",b"GID=0000000000000000"),
                (b"FLAGS=ffffffffffffffea",b"FLAGS=fffffffffffffff2"),
                (b"FULL=fffffffffffffff5",b"FULL=0000000000000001"),
                (b"SECOND=0000000000000005",b"SECOND=0000000000000004"),
                (b"RESTORED=0000000000000007",b"RESTORED=0000000000000006"),
                (b"AGAIN=fffffffffffffff6",b"AGAIN=0000000000000000"),
                (b"ANSWER=",b"ANSWER=1"),
                (b"FNV=",b"FNV=1"),
            ):
                self.assertIn(old,data)
                with self.subTest(old=old),self.assertRaises(session.VerificationError):
                    verify(data.replace(old,new,1))
            child_cpu=next(row for row in lines if row.startswith(b"AGENTOS IPC TEST SERVICE_CPU "))
            import re
            for name,value in ((b"PARENT",0),(b"APIC",31),(b"CPUS",0)):
                bad=re.sub(name+rb"=[0-9a-f]{16}",name+f"={value:016x}".encode(),child_cpu)
                self.assertNotEqual(bad,child_cpu)
                with self.assertRaises(session.VerificationError):
                    verify(data.replace(child_cpu,bad,1))
            if len(apics)==2:
                with self.assertRaises(session.VerificationError):
                    verify(supervisor_transcript(apics=(7,),ipc=True))
        missing=(session.IPC_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING
        self.assertEqual(session.supervisor_prefix(missing,9,0x300000,{1,2,9},"control",{7},ipc=True),
                         (len(missing),{"absent":True},set()))
        with self.assertRaises(session.VerificationError):
            session.supervisor_prefix(missing,9,0x300000,{1,2,9},"test",{7},ipc=True)

    def test_fault_requires_real_child_syscalls_private_sentinel_and_cpu_bracket(self):
        import re
        for apics in ((7,),(7,19)):
            data=supervisor_transcript(apics=apics,fault=True)
            def verify(log,roster=apics,variant="test"):
                return session.supervisor_prefix(log,9,0x300000,{1,2,9},variant,set(roster),fault=True)
            consumed,result,pids=verify(data)
            self.assertEqual(consumed,len(data))
            self.assertEqual(result["covered_apics"],list(apics))
            self.assertEqual(result,json.loads(json.dumps(result)))
            for interval in result["intervals"]:
                self.assertEqual(interval["child"]["apic"],interval["apic"])
                self.assertEqual(interval["syscall_results"],[-14,-14,-38])
                self.assertEqual(interval["sentinel"]["before"],interval["sentinel"]["after"])
                self.assertEqual(interval["sentinel"]["child"],(1<<64)-1)
                self.assertEqual(interval["collected_status"],270)
                self.assertEqual(interval["wait_deadline_ms"]-interval["wait_start_ms"],5000)
                self.assertEqual(interval["second_wait"],-10)
                self.assertNotEqual(interval["parent_cr3"],interval["child_cr3"])
                self.assertIn(interval["child_pid"],pids)
            lines=data.splitlines(keepends=True)
            for i,row in enumerate(lines):
                if row.startswith((b"AGENTOS TEST FAULT ",b"AGENTOS USER FAULT ")):
                    for bad in (b"".join(lines[:i]+lines[i+1:]),b"".join(lines[:i]+[row]+lines[i:])):
                        with self.subTest(apics=apics,record=i),self.assertRaises(session.VerificationError):
                            verify(bad)
            for prefix,name,value in (
                (b"AGENTOS TEST FAULT BEFORE ",b"INVALID",0),
                (b"AGENTOS TEST FAULT BEFORE ",b"CROSS",0),
                (b"AGENTOS TEST FAULT BEFORE ",b"UNKNOWN",0),
                (b"AGENTOS TEST FAULT BEFORE ",b"VALUE",0),
                (b"AGENTOS TEST FAULT PROBE ",b"PARENT",1),
                (b"AGENTOS TEST FAULT PROBE ",b"APIC",31),
                (b"AGENTOS TEST FAULT PROBE ",b"VALUE",0),
                (b"AGENTOS TEST FAULT PROBE ",b"MOVES",1),
                (b"AGENTOS TEST FAULT PROBE ",b"TOTAL",100),
                (b"AGENTOS USER FAULT ",b"PARENT",1),
                (b"AGENTOS USER FAULT ",b"CR3",0x300000),
                (b"AGENTOS USER FAULT ",b"VECTOR",13),
                (b"AGENTOS USER FAULT ",b"ERROR",4),
                (b"AGENTOS USER FAULT ",b"ADDRESS",0),
                (b"AGENTOS TEST FAULT COLLECT ",b"STATUS",0),
                (b"AGENTOS TEST FAULT COLLECT ",b"AGAIN",0),
                (b"AGENTOS TEST FAULT COLLECT ",b"UNTIL",1),
                (b"AGENTOS TEST FAULT COLLECT ",b"VALUE",0),
            ):
                row=next(v for v in lines if v.startswith(prefix))
                bad=re.sub(name+rb"=[0-9a-f]{16}",name+f"={value:016x}".encode(),row)
                self.assertNotEqual(bad,row)
                with self.subTest(apics=apics,name=name),self.assertRaises(session.VerificationError):
                    verify(data.replace(row,bad,1))
            # The parent candidate's real EXIT root must differ from the
            # child's fault root, not merely from the shell.
            parent=result["intervals"][0]["pid"]
            row=next(v for v in lines if v.startswith(f"AGENTOS USER EXIT PID={parent:016x} ".encode()))
            bad=re.sub(rb"CR3=[0-9a-f]{16}",b"CR3=0000000000600000",row)
            with self.assertRaises(session.VerificationError):
                verify(data.replace(row,bad,1))
            if len(apics)==2:
                with self.assertRaises(session.VerificationError):
                    verify(supervisor_transcript(apics=(7,),fault=True))
                _,moved,_=verify(supervisor_transcript(apics=apics,moving=True,fault=True))
                self.assertTrue(any(v["reason"]=="migration" for v in moved["rejected"]))
                for interval in moved["intervals"]:
                    self.assertEqual(interval["before"]["total"],interval["after"]["total"])
                # Falsely promote the genuinely moved candidate by changing
                # its actual exit status: the parser must still demand 76.
                rejected=next(v for v in moved["rejected"] if v["reason"]=="migration")
                moving_log=supervisor_transcript(apics=apics,moving=True,fault=True)
                row=next(v for v in moving_log.splitlines(keepends=True)
                         if v.startswith(f"AGENTOS USER EXIT PID={rejected['pid']:016x} ".encode()))
                with self.assertRaises(session.VerificationError):
                    verify(moving_log.replace(row,row.replace(b"STATUS=000000000000004c",
                                                             b"STATUS=0000000000000000"),1))
        missing=(session.FAULT_COMMAND+"\r\n").encode()+session.SUPERVISOR_MISSING
        self.assertEqual(verify(missing,roster=(7,),variant="control"),(len(missing),{"absent":True},set()))
        with self.assertRaises(session.VerificationError):
            verify(missing,roster=(7,))
        with self.assertRaises(session.VerificationError):
            verify(supervisor_transcript(apics=(7,),fault=True),roster=(7,),variant="control")

    def test_memory_full_locality_and_descendant_evidence(self):
        for kind in ("cow","demand"):
            def verify(data,apics=(7,19),variant="test"):
                return session.supervisor_prefix(data,9,0x300000,{1,2,9},variant,set(apics),memory=kind)
            for apics in ((7,),(7,19)):
                data=supervisor_transcript(apics=apics,memory=kind)
                consumed,result,seen=verify(data,apics)
                self.assertEqual(consumed,len(data))
                self.assertEqual(result["covered_apics"],list(apics))
                self.assertEqual(result,json.loads(json.dumps(result)))
                self.assertEqual(len(result["intervals"]),len(apics))
                for proof in result["intervals"]:
                    self.assertEqual(proof["child_statuses"],[0] if kind=="cow" else [0,270,270,270,270,270])
                    if kind=="demand":
                        self.assertEqual(proof["return_stack_contract"],"invalid-rsp-demand-cow-v1")
                        self.assertEqual(proof["protection_errors"],[4,20,6,4,7])
                    self.assertEqual(proof["before"]["total"],proof["after"]["total"])
                    self.assertEqual(proof["before"]["moves"],proof["after"]["moves"])
                    self.assertIn(proof["pid"],seen)
            data=supervisor_transcript(apics=(7,19),memory=kind)
            with self.assertRaises(session.VerificationError):
                verify(data,(7,23))
            with self.assertRaises(session.VerificationError):
                verify(supervisor_transcript(apics=(7,),memory=kind))
            # Reject missing records and foreign/fabricated child identity,
            # non-private CR3, fault/status mutations and stale snapshots.
            lines=data.splitlines(keepends=True)
            for i,row in enumerate(lines):
                if row.startswith((b"AGENTOS COW ",b"AGENTOS DEMAND ",
                                   b"AGENTOS USER ",b"AGENTOS TEST BEGIN ",
                                   b"AGENTOS TEST ENDED ",b"AGENTOS TEST REAP ")):
                    with self.subTest(kind=kind,removed=i),self.assertRaises(session.VerificationError):
                        verify(b"".join(lines[:i]+lines[i+1:]))
            for old,new in ((b"CR3=0000000000400000",b"CR3=0000000000300000"),
                            (b"CR3=0000000000400000",b"CR3=0000000000500000"),
                            (b"STATUS=0000000000000000",b"STATUS=0000000000000001")):
                self.assertIn(old,data)
                with self.subTest(kind=kind,field=old),self.assertRaises(session.VerificationError):
                    verify(data.replace(old,new,1))
            if kind=="demand":
                # A noncanonical-RSP demand fault and a COW write must be
                # independently attributed to their actual children/addresses.
                for old,new in ((b"ERROR=0000000000000014",b"ERROR=0000000000000004"),
                                (b"ERROR=0000000000000007",b"ERROR=0000000000000006"),
                                (b"AGENTOS DEMAND BADRSP-DEMAND ",b"AGENTOS DEMAND GUARD "),
                                (b"ADDRESS=0000008000400000",b"ADDRESS=0000008000401000"),
                                (b"RESIDENT=0000000000000024",b"RESIDENT=0000000000000020")):
                    self.assertIn(old,data)
                    with self.assertRaises(session.VerificationError):
                        verify(data.replace(old,new,1))
            absent=("run /"+kind+"-runner\r\n").encode()+session.SUPERVISOR_MISSING
            self.assertEqual(verify(absent,variant="control"),(len(absent),{"absent":True},set()))
            with self.assertRaises(session.VerificationError):
                verify(data,variant="control")
            with self.assertRaises(session.VerificationError):
                verify(absent)
            module=load("verify-"+("cow" if kind=="cow" else "demand-paging")+".py")
            module.verify_absent("normal boot")
            with self.assertRaises(module.VerificationError):
                module.verify_absent(data.decode("ascii"))

    def test_pipe_full_locality_and_receiver_evidence(self):
        for apics in ((7,),(7,19)):
            data=supervisor_transcript(apics=apics,pipe=True)
            def check(value):
                return session.supervisor_prefix(value,9,0x300000,{1,2,9},"test",set(apics),pipe=True)
            offset,receipt,_=check(data)
            self.assertEqual(offset,len(data))
            self.assertEqual(receipt["covered_apics"],list(apics))
            for interval in receipt["intervals"]:
                self.assertEqual(interval["bytes"],8193)
                self.assertEqual(interval["fnv32"],0x1490a95f)
                self.assertEqual(interval["eof_reads"],2)
                self.assertEqual(interval["partial_writes"],1)
                self.assertEqual(interval["child_statuses"],[0])
            lines=data.splitlines(keepends=True)
            for i in range(len(lines)):
                with self.subTest(apics=apics,line=i),self.assertRaises(session.VerificationError):
                    check(b"".join(lines[:i]+lines[i+1:]))
            for old,new in ((b"FNV32=1490a95f",b"FNV32=1490a950"),
                            (b"BYTES=00002001",b"BYTES=00002000"),
                            (b"EOF=00000002",b"EOF=00000001"),
                            (b"DUP=000000000000000b",b"DUP=0000000000000000"),
                            (b"SHORT=0000000000000001",b"SHORT=0000000000000000"),
                            (b"CR3=0000000000600000",b"CR3=0000000000500000")):
                with self.subTest(old=old),self.assertRaises(session.VerificationError):
                    check(data.replace(old,new,1))
        data=supervisor_transcript(apics=(7,19),pipe=True,moving=True)
        _,receipt,_=session.supervisor_prefix(data,9,0x300000,{1,2,9},"test",{7,19},pipe=True)
        self.assertTrue(any(r["reason"]=="migration" for r in receipt["rejected"]))

    def test_two_cpu_roster_and_rejected_complete_attempts(self):
        for flags in ({},{"moving":True},{"skipping":True},{"peer_moving":True},{"peer_missed":True},{"peer_unpaired":True}):
            data=supervisor_transcript(apics=(7,19),**flags)
            offset,result,seen=self.verify(data,apics=(7,19))
            self.assertEqual(offset,len(data))
            self.assertEqual(result["covered_apics"],[7,19])
            self.assertEqual(len(result["intervals"]),2)
            self.assertEqual(len(result["rejected"]),int(bool(flags)))
            for interval in result["intervals"]:
                self.assertEqual(interval["child_statuses"],[0,42,42,42,137])
                self.assertNotEqual(interval["peer"]["apic"],interval["apic"])
                self.assertGreater(interval["peer"]["after"]["work"],0)
                for field in ("apic","moves","total"):
                    self.assertEqual(interval["before"][field],interval["after"][field])
            self.assertEqual(len(seen),len(set(seen)))

    def test_peer_first_reselects_after_wake_and_retains_unpaired_candidates(self):
        import re
        for pipe in (False,True):
            def check(data):
                return session.supervisor_prefix(data,9,0x300000,{1,2,9},"test",{7,19},pipe=pipe)
            data=supervisor_transcript(apics=(7,19),peer_missed=True,pipe=pipe)
            _,result,_=check(data)
            first=result["intervals"][0]
            self.assertEqual(first["pid"],24)
            self.assertEqual(first["apic"],19)
            self.assertEqual(first["peer"]["pid"],22)
            self.assertEqual(first["peer"]["ready"]["apic"],19)
            self.assertEqual(first["peer"]["before"]["apic"],7)
            self.assertEqual(first["peer"]["after"]["apic"],7)
            self.assertEqual(first["peer"]["before"]["moves"],1)
            self.assertEqual(first["peer"]["after"]["moves"],1)
            self.assertEqual(result["covered_apics"],[7,19])
            lines=data.splitlines(keepends=True)
            activate=next(l for l in lines if l.startswith(b"AGENTOS TEST PEER_ACTIVATE "))
            start=next(l for l in lines if l.startswith(b"AGENTOS TEST PEER_BEGIN "))
            pair=next(l for l in lines if l.startswith(b"AGENTOS TEST PAIR "))
            self.assertLess(lines.index(activate),lines.index(start))
            self.assertLess(lines.index(start),lines.index(pair))
            for bad in (
                data.replace(start,re.sub(rb"MS=[0-9a-f]{16}",b"MS=0000000000000000",start),1),
                data.replace(start,start.replace(b"MOVES=0000000000000001",b"MOVES=0000000000000000"),1),
                data.replace(start,start.replace(b"APIC=0000000000000007",b"APIC=0000000000000013"),1),
                data.replace(pair,pair.replace(b"PID=0000000000000018",b"PID=0000000000000015"),1),
                data.replace(activate,activate.replace(b"PEER=0000000000000016",b"PEER=0000000000000015"),1),
                data.replace(start+pair,pair+start,1),
                data.replace(pair,b"AGENTOS TEST UNPAIRED ROOT=0000000000000014 PEER=0000000000000016\r\n",1),
            ):
                self.assertNotEqual(bad,data)
                with self.assertRaises(session.VerificationError):
                    check(bad)
            data=supervisor_transcript(apics=(7,19),peer_unpaired=True,pipe=pipe)
            _,result,_=check(data)
            self.assertEqual(result["covered_apics"],[7,19])
            misses=[r for r in result["rejected"] if r["reason"]=="peer-unpaired"]
            self.assertEqual(len(misses),1)
            peer=misses[0]["peer"]["pid"]
            self.assertEqual(peer,23)
            unpaired=next(l for l in data.splitlines(keepends=True) if l.startswith(b"AGENTOS TEST UNPAIRED "))
            peer_end=data.index(b"AGENTOS TEST PEER_END ",data.index(unpaired))
            # Candidate 24 is not spent on a stale pair. Its only SELECT
            # follows the peer's full work/stop/collection.
            remaining=b"AGENTOS TEST SELECT ROOT=0000000000000014 PID=0000000000000018"
            self.assertGreater(data.index(remaining),peer_end)
            self.assertEqual(data.count(remaining),1)
            for bad in (data.replace(unpaired,b"",1),
                        data.replace(unpaired,unpaired.replace(b"PEER=0000000000000017",b"PEER=0000000000000018"),1)):
                self.assertNotEqual(bad,data)
                with self.assertRaises(session.VerificationError):
                    check(bad)

    def test_wait_probe_requires_authentic_bounded_transitions(self):
        import re
        for pipe in (False,True):
            data=supervisor_transcript(apics=(7,19),peer_missed=True,pipe=pipe)
            def check(log):
                return session.supervisor_prefix(log,9,0x300000,{1,2,9},"test",{7,19},pipe=pipe)
            offset,result,_=check(data)
            self.assertEqual(offset,len(data))
            self.assertEqual(result["covered_apics"],[7,19])
            transitions=result["wait_transitions"]
            first=transitions[0]
            self.assertEqual(first["entry"]["apic"],19)
            self.assertEqual(first["return"]["apic"],7)
            self.assertEqual(first["return"]["moves"],1)
            lines=data.splitlines(keepends=True)
            selected={kind:next(l for l in lines if l.startswith(b"AGENTOS TEST "+kind+b" "))
                      for kind in (b"WAIT_SEND",b"WAIT_ENTER",b"WAIT_RETURN",b"WAIT_RECEIVED",b"WAIT_RESULT")}
            for line in selected.values():
                with self.assertRaises(session.VerificationError):
                    check(data.replace(line,b"",1))
                with self.assertRaises(session.VerificationError):
                    check(data.replace(line,line+line,1))
            for kind,old,new in (
                (b"WAIT_SEND",b"TARGET=0000000000000016",b"TARGET=0000000000000015"),
                (b"WAIT_RETURN",b"MOVES=0000000000000001",b"MOVES=0000000000000000"),
                (b"WAIT_RECEIVED",b"MOVES=0000000000000001",b"MOVES=0000000000000000"),
                (b"WAIT_RESULT",b"BYTES=0000000000000018",b"BYTES=0000000000000000"),
                (b"WAIT_RESULT",b"MODE=0000000000000002",b"MODE=0000000000000001"),
                (b"WAIT_RESULT",b"EVENTS=0000000000000000",b"EVENTS=0000000000000004"),
            ):
                line=selected[kind]
                bad=line.replace(old,new,1)
                self.assertNotEqual(line,bad)
                with self.assertRaises(session.VerificationError):
                    check(data.replace(line,bad,1))
            for polls in (b"0000000000000000",b"00000000001e8481"):
                line=selected[b"WAIT_RESULT"]
                with self.assertRaises(session.VerificationError):
                    check(data.replace(line,re.sub(rb"POLLS=[0-9a-f]{16}",b"POLLS="+polls,line),1))
            for kind in (b"WAIT_ENTER",b"WAIT_RETURN",b"WAIT_RECEIVED"):
                line=selected[kind]
                with self.assertRaises(session.VerificationError):
                    check(data.replace(line,re.sub(rb"MS=[0-9a-f]{16}",b"MS=0000000000000000",line),1))
            # There is no ordinary staged mode that may omit the wait proof
            # or silently fall back to the blocked control experiment.
            for mode in (None,"blocked"):
                with self.assertRaises(session.VerificationError):
                    check(supervisor_transcript(apics=(7,19),peer_missed=True,pipe=pipe,probe=mode))

    def test_reject_fake_locality_duplicate_cpu_pid_incomplete_and_replay(self):
        data=supervisor_transcript(apics=(7,19))
        lines=data.splitlines(keepends=True)
        end=next(l for l in lines if l.startswith(b"AGENTOS TEST ENDED "))
        begin=next(l for l in lines if l.startswith(b"AGENTOS TEST BEGIN "))
        for bad in (
            data.replace(end,end.replace(b"TOTAL=0000000000000004",b"TOTAL=0000000000000005"),1),
            data.replace(end,end.replace(b"MOVES=0000000000000000",b"MOVES=0000000000000001"),1),
            data.replace(b"APIC=0000000000000013",b"APIC=0000000000000007"),
            data.replace(b"PID=0000000000000016",b"PID=0000000000000015",1),
            data.replace(begin,begin+begin,1),
            data.replace(end,b"",1),
            data.replace(b"ROUND=0000000000000001",b"ROUND=0000000000000002",1),
            supervisor_transcript(apics=(7,19),moving=True).replace(b"STATUS=000000000000004c",b"STATUS=0000000000000000",1),
        ):
            with self.assertRaises(session.VerificationError):
                self.verify(bad,apics=(7,19))
        with self.assertRaises(session.VerificationError):
            self.verify(data,apics=(7,23))

    def test_managed_oom_suite_accepts_only_authenticated_epoch_or_stationary_peer(self):
        layout=load("test-verify-oom-workload.py").LAYOUT
        raw=self.managed_fixture(service=19,runner=22,apics=(7,13),scope=True,suite="oom-v7",epoch=True)
        def check(data):
            return managed.verify_natural(data,9,0x300000,{1,2,9},(7,13),
                         manager_cr3=0x400000,scope=True,suite="oom-v7",oom_layout=layout)
        consumed,proof,pids=check(raw)
        self.assertEqual(consumed,len(raw))
        self.assertEqual(proof["workloads"]["oom"]["status"],270)
        self.assertEqual(proof["workloads"]["adopt"]["covered_apics"],[7,13])
        for kind in ("pipe","cow","demand","ipc","fault","sup"):
            w=proof["workloads"][kind]
            self.assertEqual(w["covered_apics"],[7,13])
            self.assertEqual(w["rejected"],[])
            self.assertTrue(w["intervals"][0]["peer"]["epoch_proven_through_ended"])
            self.assertFalse(w["intervals"][0]["peer"]["stationary_through_stop"])
        self.assertIn(proof["service_pid"],pids)
        with self.assertRaises(managed.VerificationError):
            check(raw.replace(b"AGENTOS TEST WAIT_EPOCH ",b"AGENTOS TEST LOST_EPOCH ",1))

    def test_authenticated_epoch_excludes_only_movement_after_work(self):
        for options in ({},{"pipe":True},{"memory":"cow"},{"memory":"demand"},{"ipc":True},{"fault":True}):
            def check(raw):
                return session.supervisor_prefix(raw,9,0x300000,{1,2,9},"test",{7,19},**options)
            raw=supervisor_transcript(apics=(7,19),peer_moving=True,epoch=True,**options)
            end,proof,pids=check(raw)
            self.assertEqual(end,len(raw))
            self.assertEqual(proof["covered_apics"],[7,19])
            self.assertEqual(proof["rejected"],[])
            self.assertEqual(proof["rounds"],1)
            first=proof["intervals"][0]
            self.assertTrue(first["peer"]["epoch_proven_through_ended"])
            self.assertFalse(first["peer"]["stationary_through_stop"])
            self.assertEqual(first["peer_epoch"],first["before"]["total"])
            self.assertGreater(first["peer"]["after"]["total"],first["after"]["total"])
            self.assertIn(first["peer"]["pid"],pids)
            # A changed epoch before BEGIN plus a moved peer cannot prove
            # concurrent locality. Collect the failed witness and cover the
            # missing CPU with a different genuine interval.
            ambiguous=supervisor_transcript(apics=(7,19),peer_moving=True,epoch=True,epoch_gap=True,**options)
            _,proof,_=check(ambiguous)
            self.assertEqual(proof["covered_apics"],[7,19])
            self.assertEqual(len(proof["rejected"]),1)
            self.assertEqual(proof["rejected"][0]["reason"],"peer-migration")
            self.assertFalse(proof["rejected"][0]["peer"]["epoch_proven_through_ended"])
            # A gap alone still permits the older stronger stationary
            # peer evidence, and a move during the candidate never passes.
            stationary=supervisor_transcript(apics=(7,19),epoch=True,epoch_gap=True,**options)
            _,proof,_=check(stationary)
            self.assertEqual(proof["rejected"],[])
            self.assertFalse(proof["intervals"][0]["peer"]["epoch_proven_through_ended"])
            self.assertTrue(proof["intervals"][0]["peer"]["stationary_through_stop"])
            uncertain_exit=next(l for l in ambiguous.splitlines(keepends=True)
                                if l.startswith(b"AGENTOS USER EXIT ") and
                                b"STATUS=0000000000000054" in l)
            with self.assertRaises(session.VerificationError):
                check(ambiguous.replace(uncertain_exit,uncertain_exit.replace(
                      b"STATUS=0000000000000054",b"STATUS=0000000000000000"),1))
            if not options:
                _,proof,_=check(supervisor_transcript(apics=(7,19),moving=True,epoch=True))
                self.assertEqual(proof["rejected"][0]["reason"],"migration")
            marker=next(l for l in raw.splitlines(keepends=True) if l.startswith(b"AGENTOS TEST WAIT_EPOCH "))
            result=next(l for l in raw.splitlines(keepends=True) if l.startswith(b"AGENTOS TEST WAIT_RESULT ") and
                        b"BYTES=0000000000000020" in l)
            changed=[
                raw.replace(marker,b"",1),
                raw.replace(marker,marker+marker,1),
                raw.replace(marker,re.sub(rb"TOTAL=[0-9a-f]{16}",b"TOTAL=0000000000000000",marker),1),
                raw.replace(marker,marker.replace(b"ROUND=0000000000000001",b"ROUND=0000000000000002"),1),
                raw.replace(marker,re.sub(rb"PID=[0-9a-f]{16}",b"PID=0000000000000001",marker),1),
                raw.replace(result,result.replace(b"BYTES=0000000000000020",b"BYTES=0000000000000018"),1),
                raw.replace(marker,b"",1).replace(result,result.replace(b"BYTES=0000000000000020",
                                                                        b"BYTES=0000000000000018"),1),
            ]
            for bad in changed:
                self.assertNotEqual(bad,raw)
                with self.assertRaises(session.VerificationError):
                    check(bad)
        # The historical 24-byte command still requires the full
        # stationary peer interval; it cannot use the new epoch proof.
        _,proof,_=session.supervisor_prefix(supervisor_transcript(apics=(7,19),peer_moving=True),
                                             9,0x300000,{1,2,9},"test",{7,19})
        self.assertEqual(len(proof["rejected"]),1)

    def test_peer_identity_work_time_stop_and_replay(self):
        import re
        data=supervisor_transcript(apics=(7,19))
        lines=data.splitlines(keepends=True)
        start=next(l for l in lines if l.startswith(b"AGENTOS TEST PEER_BEGIN "))
        end=next(l for l in lines if l.startswith(b"AGENTOS TEST PEER_END "))
        pair=next(l for l in lines if l.startswith(b"AGENTOS TEST PAIR "))
        for bad in (
            data.replace(start,b"",1),data.replace(end,b"",1),
            data.replace(start,start+start,1),
            data.replace(pair,pair.replace(b"PEER=0000000000000016",b"PEER=0000000000000015"),1),
            data.replace(start,start.replace(b"PARENT=0000000000000014",b"PARENT=0000000000000009"),1),
            data.replace(end,end.replace(b"PID=0000000000000016",b"PID=0000000000000015"),1),
            data.replace(end,end.replace(b"WORK=00000000000000c8",b"WORK=0000000000000000"),1),
            data.replace(end,end.replace(b"WORK=00000000000000c8",b"WORK=00000000001e8481"),1),
            data.replace(end,re.sub(rb"MS=[0-9a-f]{16}",b"MS=0000000000000000",end),1),
            data.replace(end,end.replace(b"APIC=0000000000000013",b"APIC=0000000000000007"),1),
            data.replace(end,end.replace(b"MOVES=0000000000000000",b"MOVES=0000000000000001"),1),
        ):
            self.assertNotEqual(bad,data)
            with self.assertRaises(session.VerificationError):
                self.verify(bad,apics=(7,19))
        for i in range(len(lines)):
            with self.subTest(line=i), self.assertRaises(session.VerificationError):
                self.verify(b"".join(lines[:i]+lines[i+1:]),apics=(7,19))
        # Even a complete prior idle-peer transcript or early peer exit is
        # not a substitute for the new continuously runnable peer bracket.

    def test_old_supervisor_interval_checks_still_apply(self):
        phase="\n".join(supervisor_phase(20,21))+"\n"
        phase+="AGENTOS PROCESS OK APIC=0000000000000000 PARENT=0000000000000014\n"
        self.assertEqual(supervisor.verify(phase,1),1)
        with self.assertRaises(supervisor.VerificationError):
            supervisor.verify(phase.replace("MS=00000000000000fa","MS=00000000000000f9"),1)


if __name__=="__main__":
    unittest.main()
