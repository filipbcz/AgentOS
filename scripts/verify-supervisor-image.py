"""Host-only signed image and paired foreground supervisor verification.

Receipts describe verified files, not attestations. The actual signed images,
embedded archives, independent relinks and real UART captures are required.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
RUNNER = "supervisor-runner"
PIPE_RUNNER = "pipe-runner"
PIPE_RECEIVER = "pipe-receiver"
COW_RUNNER = "cow-runner"
DEMAND_RUNNER = "demand-runner"
ADOPTION_RUNNER = "adoption-runner"
IPC_RUNNER = "ipc-runner"
IPC_SERVICE = "ipc-service"
MIGRATION_RUNNER = "migration-runner"
FAULT_RUNNER = "fault-runner"
FAULT_PROBE = "fault-probe"
OOM_RUNNER = "oom-runner"
OOM_PRESSURE = "oom-pressure"
OOM_SURVIVOR = "oom-survivor"
SECTIONS = (".text", ".sdata", ".data", ".dynamic", ".dynsym", ".rela",
            ".reloc", ".kernel", ".initrd")
CFLAGS = ("-std=c11", "-Os", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
          "-fno-stack-protector", "-fno-pie", "-fno-asynchronous-unwind-tables",
          "-mno-red-zone", "-mcmodel=large")


class VerificationError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise VerificationError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    return digest(path.read_bytes())


def load(root, filename):
    spec = importlib.util.spec_from_file_location(filename, root / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def span(data, offset, size):
    require(0 <= offset <= len(data) and 0 <= size <= len(data)-offset,
            "Image field exceeds file bounds")
    return data[offset:offset+size]


def pe_sections(data):
    require(span(data, 0, 2)==b"MZ", "Missing DOS header")
    pe = struct.unpack("<I", span(data, 60, 4))[0]
    require(span(data, pe, 4)==b"PE\0\0", "Missing PE signature")
    machine, count = struct.unpack("<HH", span(data, pe+4, 4))
    opt_size = struct.unpack("<H", span(data, pe+20, 2))[0]
    opt = pe+24
    header = span(data, opt, opt_size)
    require(machine==0x8664 and 0<count<=len(SECTIONS) and len(header)>=152 and
            struct.unpack_from("<H", header)[0]==0x20b and
            struct.unpack_from("<H", header, 68)[0]==10 and
            struct.unpack_from("<I", header, 108)[0]>=5,
            "Expected x86-64 PE32+ EFI application")
    cert = struct.unpack_from("<II", header, 144)
    table = opt+opt_size
    sections, ranges = {}, []
    for i in range(count):
        entry = span(data, table+40*i, 40)
        name = entry[:8].rstrip(b"\0").decode("ascii")
        size, rva, raw_size, offset = struct.unpack_from("<IIII", entry, 8)
        require(name in SECTIONS and name not in sections and 0<size<=raw_size and
                offset>=table+40*count, "Invalid or duplicate PE section: "+name)
        payload = span(data, offset, raw_size)
        ranges.append((offset, offset+raw_size))
        sections[name] = (rva, payload[:size])
    ranges.sort()
    require(all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:])) and
            {".text", ".kernel", ".initrd"}<=set(sections),
            "Overlapping or missing PE sections")
    if cert!=(0,0):
        require(cert[0]%8==0 and cert[0]>=ranges[-1][1] and cert[1]>0 and
                cert[0]+cert[1]==len(data), "Invalid certificate table range")
    return opt, cert, sections


def signed_payload(unsigned, signed):
    """Authenticode signing may only update checksum/security directory and
    append the certificate. The actual signature is separately checked by
    sbverify against the build's enrolled certificate.
    """
    opt, cert, sections = pe_sections(unsigned)
    signed_opt, signed_cert, actual = pe_sections(signed)
    require(cert==(0,0) and signed_opt==opt and signed_cert[0]==len(unsigned) and
            signed_cert[1]>0 and sections==actual,
            "Signed EFI differs from its unsigned payload")
    before, after = bytearray(unsigned), bytearray(signed[:len(unsigned)])
    for offset, size in ((opt+64,4),(opt+144,8)):
        before[offset:offset+size]=after[offset:offset+size]=b"\0"*size
    require(before==after,"Signing changed bytes outside the Authenticode fields")
    return actual


def cpio_entries(data):
    """Parse the embedded newc stream, including trailer and padding.

    Names use the same canonical relative form as the current VFS. Reject
    aliases, duplicates, special files, hard-linked regular files and junk.
    """
    entries, at = {}, 0
    while True:
        header = span(data, at, 110)
        require(header[:6]==b"070701" and re.fullmatch(b"[0-9a-fA-F]{104}",header[6:]),
                "Invalid newc header")
        fields = tuple(int(header[i:i+8],16) for i in range(6,110,8))
        size, name_size = fields[6], fields[11]
        require(name_size>1 and fields[12]==0,"Invalid newc name or checksum")
        raw_name = span(data,at+110,name_size)
        require(raw_name[-1:]==b"\0" and b"\0" not in raw_name[:-1],"Invalid newc name")
        name = raw_name[:-1].decode("ascii")
        name_end = at+110+name_size
        start = (name_end+3)&~3
        end = start+size
        next_at = (end+3)&~3
        require(not any(span(data,name_end,start-name_end)) and
                not any(span(data,end,next_at-end)),"Nonzero newc alignment padding")
        payload = span(data,start,size)
        if name=="TRAILER!!!":
            require(size==0 and not any(data[next_at:]),"Invalid newc trailer or trailing data")
            return entries
        require(all(part not in ("", ".", "..") for part in name.split("/")) and
                name not in entries,"Duplicate or noncanonical newc path: "+name)
        kind=fields[1]&0o170000
        require((kind==0o100000 and fields[4]==1) or (kind==0o040000 and size==0),
                "Unsupported newc node: "+name)
        entries[name]=(fields,payload)
        at=next_at


# Archive policy is selected explicitly, never inferred from a missing fixture.
PID1_ONLY = "pid1-only-v2"
OPTIONAL_SERVICE = "optional-service-v3"
STAGED_FIXTURES = "optional-service-staged-fixtures-v4"
SINGLE_MANAGER = "optional-service-single-manager-v5"
SYSTEM_IDENTITY = "optional-service-system-identity-v6"
SINGLE_MANAGER_CONTRACTS = (SINGLE_MANAGER, SYSTEM_IDENTITY)
RUNTIME_FIXTURE_CONTRACTS = (STAGED_FIXTURES, *SINGLE_MANAGER_CONTRACTS)
OS_RELEASE_PATH = "etc/os-release"
OS_RELEASE_BYTES = b"NAME=AgentOS\nID=agentos\n"
OPTIONAL_CONTRACTS = (OPTIONAL_SERVICE, *RUNTIME_FIXTURE_CONTRACTS)
PID1_CONTRACTS = (PID1_ONLY, *OPTIONAL_CONTRACTS)
CURRENT_ARCHIVE = SYSTEM_IDENTITY
SUPERVISOR_FIXTURES = ("svc_ok","svc_fail","svc_hang")
RUNTIME_FIXTURES = ("fault",*SUPERVISOR_FIXTURES)
FLAKY_ELF = "svc_flaky"
FLAKY_MANIFEST = "service.conf"
FLAKY_CONFIG = (b"AGENTOS-SERVICE 1\nname=flaky\nexec=/svc_flaky\n"
                b"mode=resident\nchannel=release\nrestart-limit=3\n")
MANAGED_PIPE = "managed-test-pipe-v1"
MANAGED_MEMORY = "managed-test-memory-v2"
MANAGED_IPC = "managed-test-ipc-v3"
MANAGED_SUPERVISOR = "managed-test-supervisor-v4"
MANAGED_MIGRATION = "managed-test-migration-v5"
MANAGED_ADOPTION = "managed-test-adoption-v6"
MANAGED_OOM = "managed-test-oom-v7"
MANAGED_STAGED_FIXTURES = "managed-test-staged-fixtures-v8"
MANAGED_SINGLE_MANAGER = "managed-test-single-manager-v9"
MANAGED_TEST = "managed-test-system-identity-v10"
MANAGED_RUNTIME_FIXTURE_CONTRACTS = (MANAGED_STAGED_FIXTURES, MANAGED_SINGLE_MANAGER, MANAGED_TEST)
TEST_SERVICE = "test-service"
TEST_CONFIG = (b"AGENTOS-SERVICE 1\nname=test\nexec=/test-service\n"
               b"mode=oneshot\nchannel=release\nrestart-limit=1\n")
STAGED_TRANSFER = "staged-transfer-v1"
SHARED_TRANSFER = "shared-transfer-v1"
TRANSFER_PATH = "data/transfer.bin"
TRANSFER_BYTES = bytes((i*73+i//251*19)%256 for i in range(8193))


def verify_archive_contract(build, contract):
    require(contract in (*OPTIONAL_CONTRACTS,PID1_ONLY,STAGED_TRANSFER,SHARED_TRANSFER),"Unknown initramfs contract")
    if contract in (*PID1_CONTRACTS,STAGED_TRANSFER):
        require(build.get("initramfs_contract")==contract,"Missing current initramfs contract in provenance")
    else:
        # The original schema-1 receipts predate the explicit archive field.
        # Only an explicitly selected historical verifier may accept them.
        require("initramfs_contract" not in build,"Not an original shared-transfer provenance")


def verify_transfer(entries):
    require(TRANSFER_PATH in entries and entries[TRANSFER_PATH][0][1]&0o170000==0o100000 and
            entries[TRANSFER_PATH][1]==TRANSFER_BYTES,"Missing or changed transfer fixture")


def verify_distribution(archive, *, contract=STAGED_TRANSFER):
    """Validate actual CPIO using the chosen version, not payload autodetection."""
    require(contract in (*OPTIONAL_CONTRACTS,PID1_ONLY,STAGED_TRANSFER,SHARED_TRANSFER),"Unknown initramfs contract")
    distribution=cpio_entries(archive)
    required={"stage","init","fault","shell","svc_ok","svc_fail","svc_hang",
              "manager","svc_alive","svc_flaky","data"}
    if contract in OPTIONAL_CONTRACTS:
        required.remove(FLAKY_ELF)
    if contract in RUNTIME_FIXTURE_CONTRACTS:
        required.difference_update(RUNTIME_FIXTURES)
    if contract in SINGLE_MANAGER_CONTRACTS:
        required.remove("manager")
    if contract==SYSTEM_IDENTITY:
        required.remove("stage")
        required.update(("etc",OS_RELEASE_PATH))
    if contract not in PID1_CONTRACTS:
        required.add("orphan_parent")
    if contract==SHARED_TRANSFER:
        required.add(TRANSFER_PATH)
    else:
        require(set(distribution)==required,"Current distribution must contain only ordinary entries (no transfer fixture)")
    if contract==SYSTEM_IDENTITY:
        require(distribution["etc"][0][1]&0o170777==0o040755 and
                distribution[OS_RELEASE_PATH][0][1]&0o170777==0o100644 and
                distribution[OS_RELEASE_PATH][1]==OS_RELEASE_BYTES,
                "Missing or invalid signed OS identity metadata")
    forbidden={"receiver","forktest","demand","service","ipc-test.h","client.c","service.c",
               RUNNER,PIPE_RUNNER,PIPE_RECEIVER,COW_RUNNER,DEMAND_RUNNER,ADOPTION_RUNNER,IPC_RUNNER,IPC_SERVICE,MIGRATION_RUNNER,"migration.c","migration-workload.c",
               FAULT_RUNNER,FAULT_PROBE,"fault-workload.c","fault-probe.S",
               OOM_RUNNER,OOM_PRESSURE,OOM_SURVIVOR,"oom-workload.c","oom-entry.S",
               "smp-soak","smp-soak.c","smp-soak-entry.S",TEST_SERVICE,"test-service.c","test-service.S","test-service.conf"}
    require(required<=set(distribution) and
            not any(name.rsplit("/",1)[-1] in forbidden for name in distribution),
            "Distribution is missing boot files or contains a historical/staged test ELF")
    require(not any(marker in payload for _,payload in distribution.values()
                    for marker in (b"AGENTOS PIPE ",b"AGENTOS COW ",b"AGENTOS DEMAND ",b"AGENTOS ADOPTION TEST ",b"AGENTOS IPC ",b"AGENTOS MIGRATION",b"AGENTOS TEST FAULT ",b"AGENTOS TEST OOM ",b"AGENTOS TEST SMP SOAK ",b"AGENTOS TEST SERVICE ")),
            "Distribution contains historical or staged pipe/COW/demand/IPC/migration/syscall/fault workload code")
    if contract in PID1_CONTRACTS:
        require(not any(b"AGENTOS ORPHAN " in payload for _,payload in distribution.values()),
                "Historical orphan workload linked into ordinary distribution")
    if contract==SHARED_TRANSFER:
        verify_transfer(distribution)
    return distribution


def verify_contents(control, test, kernel, control_cpio, test_cpio, runner, pipe_runner, pipe_receiver,
                    cow_runner, demand_runner, adoption_runner, ipc_runner, ipc_service, migration_runner,
                    fault_runner, fault_probe, oom_runner, oom_pressure, oom_survivor, *, contract=STAGED_TRANSFER,
                    flaky_worker=None, service_config=None, runtime_fixtures=None):
    for sections, archive in ((control,control_cpio),(test,test_cpio)):
        require(sections[".kernel"][1]==kernel and sections[".initrd"][1]==archive,
                "Actual embedded kernel/initramfs differs from build files")
    distribution, staged = verify_distribution(control_cpio,contract=contract), cpio_entries(test_cpio)
    verify_transfer(staged)
    additions={RUNNER:runner,PIPE_RUNNER:pipe_runner,PIPE_RECEIVER:pipe_receiver,
               COW_RUNNER:cow_runner,DEMAND_RUNNER:demand_runner,ADOPTION_RUNNER:adoption_runner,
               IPC_RUNNER:ipc_runner,IPC_SERVICE:ipc_service,MIGRATION_RUNNER:migration_runner,
               FAULT_RUNNER:fault_runner,FAULT_PROBE:fault_probe,
               OOM_RUNNER:oom_runner,OOM_PRESSURE:oom_pressure,OOM_SURVIVOR:oom_survivor}
    extra_data={TRANSFER_PATH} if contract in (*PID1_CONTRACTS,STAGED_TRANSFER) else set()
    if contract in OPTIONAL_CONTRACTS:
        require(isinstance(flaky_worker,bytes) and bool(flaky_worker) and service_config==FLAKY_CONFIG,
                "Missing separately linked optional worker or canonical declaration")
        additions[FLAKY_ELF]=flaky_worker
        extra_data.add(FLAKY_MANIFEST)
        require(FLAKY_MANIFEST in staged and staged[FLAKY_MANIFEST][0][1]&0o170777==0o100644 and
                staged[FLAKY_MANIFEST][1]==FLAKY_CONFIG,
                "Staged optional declaration differs from its signed contract")
    else:
        require(flaky_worker is None and service_config is None,"Mixed historical and current archive contracts")
    if contract in RUNTIME_FIXTURE_CONTRACTS:
        require(isinstance(runtime_fixtures,dict) and set(runtime_fixtures)==set(RUNTIME_FIXTURES) and
                all(isinstance(v,bytes) and v for v in runtime_fixtures.values()),
                "Missing separately linked runtime fixtures")
        additions.update(runtime_fixtures)
    else:
        require(runtime_fixtures is None,"Mixed runtime fixture archive contracts")
    require(set(staged)==set(distribution)|set(additions)|extra_data,
            "Staged archive must add exactly the separate test ELFs and required fixture")
    require(all(staged[name]==entry for name,entry in distribution.items()),
            "A common CPIO entry changed")
    for name,payload in additions.items():
        require(staged[name][0][1]&0o170000==0o100000 and
                staged[name][0][1]&0o111!=0 and staged[name][1]==payload,
                "Embedded test ELF differs from linked ELF: "+name)
    return {name: {"size":len(entry[1]), "sha256":digest(entry[1])}
            for name,entry in sorted(distribution.items())}


def verify_managed_contents(control, managed, kernel, control_cpio, managed_cpio,
                            test_service, pipe_runner, pipe_receiver, service_config, *,
                            contract=MANAGED_TEST,cow_runner=None,demand_runner=None,
                            ipc_runner=None,ipc_service=None,
                            fault_runner=None,fault_probe=None,supervisor_runner=None,
                            migration_runner=None,adoption_runner=None,
                            oom_runner=None,oom_pressure=None,oom_survivor=None,
                            runtime_fixtures=None):
    """Explicit third-image contract; never reinterpret the flaky staging
    archive or infer the service declaration from whatever files exist."""
    for sections, archive in ((control,control_cpio),(managed,managed_cpio)):
        require(sections[".kernel"][1]==kernel and sections[".initrd"][1]==archive,
                "Managed-service pair differs from the actual embedded build files")
    # Select archive policy explicitly by the managed contract, never by
    # the presence or absence of any file. Older contracts remain readable.
    ordinary_contract={
        MANAGED_STAGED_FIXTURES:STAGED_FIXTURES,
        MANAGED_SINGLE_MANAGER:SINGLE_MANAGER,
        MANAGED_TEST:SYSTEM_IDENTITY,
    }.get(contract,OPTIONAL_SERVICE)
    ordinary=verify_distribution(control_cpio,contract=ordinary_contract)
    entries=cpio_entries(managed_cpio)
    additions={TEST_SERVICE:test_service,PIPE_RUNNER:pipe_runner,PIPE_RECEIVER:pipe_receiver}
    require(contract in (MANAGED_PIPE,MANAGED_MEMORY,MANAGED_IPC,MANAGED_SUPERVISOR,MANAGED_MIGRATION,MANAGED_ADOPTION,MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS),
            "Unknown managed archive contract")
    if contract in (MANAGED_MEMORY,MANAGED_IPC,MANAGED_SUPERVISOR,MANAGED_MIGRATION,MANAGED_ADOPTION,MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS):
        additions.update({COW_RUNNER:cow_runner,DEMAND_RUNNER:demand_runner})
    else:
        require(cow_runner is None and demand_runner is None,"Mixed managed archive contracts")
    if contract in (MANAGED_IPC,MANAGED_SUPERVISOR,MANAGED_MIGRATION,MANAGED_ADOPTION,MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS):
        additions.update({IPC_RUNNER:ipc_runner,IPC_SERVICE:ipc_service})
    else:
        require(ipc_runner is None and ipc_service is None,"Mixed managed IPC archive contracts")
    if contract in (MANAGED_SUPERVISOR,MANAGED_MIGRATION,MANAGED_ADOPTION,MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS):
        additions.update({FAULT_RUNNER:fault_runner,FAULT_PROBE:fault_probe,RUNNER:supervisor_runner})
    else:
        require(fault_runner is None and fault_probe is None and supervisor_runner is None,
                "Mixed managed fault/supervisor archive contracts")
    if contract in (MANAGED_MIGRATION,MANAGED_ADOPTION,MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS):
        additions[MIGRATION_RUNNER]=migration_runner
    else:
        require(migration_runner is None,"Mixed managed migration archive contracts")
    if contract in (MANAGED_ADOPTION,MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS):
        additions[ADOPTION_RUNNER]=adoption_runner
    else:
        require(adoption_runner is None,"Mixed managed adoption archive contracts")
    if contract in (MANAGED_OOM,*MANAGED_RUNTIME_FIXTURE_CONTRACTS):
        additions.update({OOM_RUNNER:oom_runner,OOM_PRESSURE:oom_pressure,OOM_SURVIVOR:oom_survivor})
    else:
        require(oom_runner is None and oom_pressure is None and oom_survivor is None,
                "Mixed managed OOM archive contracts")
    if contract in MANAGED_RUNTIME_FIXTURE_CONTRACTS:
        require(isinstance(runtime_fixtures,dict) and set(runtime_fixtures)==set(SUPERVISOR_FIXTURES) and
                all(isinstance(v,bytes) and v for v in runtime_fixtures.values()),
                "Missing separately linked managed supervisor fixtures")
        additions.update(runtime_fixtures)
    else:
        require(runtime_fixtures is None,"Mixed managed runtime fixture contracts")
    require(service_config==TEST_CONFIG,"Invalid managed test declaration")
    require(set(entries)==set(ordinary)|set(additions)|{FLAKY_MANIFEST,TRANSFER_PATH},
            "Managed test image must add exactly its declared native clients, manifest and fixture")
    require(all(entries[name]==entry for name,entry in ordinary.items()),
            "Managed test image changed a common CPIO entry")
    require(entries[FLAKY_MANIFEST][0][1]&0o170777==0o100644 and
            entries[FLAKY_MANIFEST][1]==TEST_CONFIG,
            "Embedded managed test declaration differs from its canonical bytes/mode")
    verify_transfer(entries)
    for name,payload in additions.items():
        require(isinstance(payload,bytes) and bool(payload) and
                entries[name][0][1]&0o170000==0o100000 and
                entries[name][0][1]&0o111!=0 and entries[name][1]==payload,
                "Managed test ELF differs from separately linked ELF: "+name)
    return {name:{"size":len(entry[1]),"sha256":digest(entry[1])}
            for name,entry in sorted(ordinary.items())}


def command(work, *args):
    subprocess.run(args,cwd=work,check=True,
                   env={**os.environ,"LC_ALL":"C","SOURCE_DATE_EPOCH":"0"})


def reproduce(root, out, stage, write_maps, *, contract=STAGED_TRANSFER, include_managed_test=False):
    """Rebuild both complete unsigned EFI files from the one archived loader
    object and the actual CPIOs. This verifies all link-time changes, not just
    selected instruction bytes. Recompile the common object from the pinned
    source and check the linked runner and the supervisor-free production
    init, without touching either signed image.
    """
    with tempfile.TemporaryDirectory(prefix="agentos-relink-") as directory:
        work=Path(directory)
        for name in ("loader.o","supervisor.o","layout.ld"):
            shutil.copyfile(stage/name,work/name)
        shutil.copyfile(out/"kernel.elf",work/"kernel.elf")
        command(work,"gcc-13","-I/usr/include/efi","-I/usr/include/efi/x86_64",
                "-DGNU_EFI_USE_MS_ABI","-O2","-Wall","-Wextra","-Werror","-fpic",
                "-ffreestanding","-fno-stack-protector","-fshort-wchar","-mno-red-zone",
                "-c",str(root/"boot/loader.c"),"-o","loader.check.o")
        require((work/"loader.check.o").read_bytes()==(work/"loader.o").read_bytes(),
                "Common loader object does not match the source")
        # Independently reproduce the actual production /init from only its
        # remaining modules. No acceptance workload object may enter this link.
        command(work,"gcc-13","-c",str(root/"user/init.S"),"-o","init-entry.o")
        init_objects=["init-entry.o"]
        for name in (("service_manager",) if contract in PID1_CONTRACTS else ("orphans","service_manager")):
            obj=name+".init.o"
            command(work,"gcc-13",*CFLAGS,"-c",str(root/"user"/(name+".c")),"-o",obj)
            init_objects.append(obj)
        command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                "-T",str(root/"user/user.ld"),"-o","init",*init_objects)
        require((work/"init").read_bytes()==cpio_entries((out/"initramfs.cpio").read_bytes())["init"][1],
                "Embedded production init does not reproduce without supervisor/pipe/COW/demand/IPC/migration workloads")
        if contract in OPTIONAL_CONTRACTS:
            command(work,"gcc-13","-c",str(root/"scripts/tests/flaky-service.S"),"-o","flaky-entry.o")
            command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/flaky-service.c"),"-o","flaky-service.o")
            command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                    "-T",str(root/"user/user.ld"),"-o",FLAKY_ELF,"flaky-entry.o","flaky-service.o")
            require((work/FLAKY_ELF).read_bytes()==(stage/FLAKY_ELF).read_bytes() and
                    (root/"scripts/tests/flaky-service.conf").read_bytes()==FLAKY_CONFIG,
                    "Optional staged fixture differs from its sources")
        if contract in RUNTIME_FIXTURE_CONTRACTS:
            for name in RUNTIME_FIXTURES:
                command(work,"gcc-13","-c",str(root/"scripts/tests"/(name+".S")),"-o",name+".o")
                command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                        "-T",str(root/"user/user.ld"),"-o",name,name+".o")
                require((work/name).read_bytes()==(stage/name).read_bytes(),
                        "Runtime fixture relink differs: "+name)
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/supervisor-workload.c"),"-o","supervisor.check.o")
        require((work/"supervisor.check.o").read_bytes()==(work/"supervisor.o").read_bytes(),
                "Runner supervisor object differs from source")
        command(work,"gcc-13","-c",str(root/"scripts/tests/supervisor-runner.S"),"-o","runner-entry.o")
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/supervisor-runner.c"),"-o","runner.o")
        command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                "-T",str(root/"user/user.ld"),"-o",RUNNER,"runner-entry.o","runner.o","supervisor.o")
        require((work/RUNNER).read_bytes()==(stage/RUNNER).read_bytes(),"Runner relink differs")
        command(work,"gcc-13",*CFLAGS,"-DPIPE_WORKLOAD","-c",str(root/"scripts/tests/supervisor-runner.c"),"-o","pipe-runner.o")
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/pipe-workload.c"),"-o","pipe-workload.o")
        command(work,"gcc-13","-c",str(root/"scripts/tests/pipe-receiver.S"),"-o","pipe-receiver-entry.o")
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/pipe-receive.c"),"-o","pipe-receive.o")
        for name,objects in ((PIPE_RUNNER,("runner-entry.o","pipe-runner.o","pipe-workload.o")),
                             (PIPE_RECEIVER,("pipe-receiver-entry.o","pipe-receive.o"))):
            command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                    "-T",str(root/"user/user.ld"),"-o",name,*objects)
            require((work/name).read_bytes()==(stage/name).read_bytes(),"Test ELF relink differs: "+name)
        for app in ("cow","demand","ipc","fault"):
            runner_name=app+"-runner"
            command(work,"gcc-13",*CFLAGS,"-D"+app.upper()+"_WORKLOAD",
                    "-c",str(root/"scripts/tests/supervisor-runner.c"),"-o",runner_name+".o")
            command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests"/(app+"-workload.c")),
                    "-o",app+"-workload.o")
            command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                    "-T",str(root/"user/user.ld"),"-o",runner_name,"runner-entry.o",
                    runner_name+".o",app+"-workload.o")
            require((work/runner_name).read_bytes()==(stage/runner_name).read_bytes(),
                    "Memory test ELF relink differs: "+runner_name)
        command(work,"gcc-13","-c",str(root/"scripts/tests/ipc-service.S"),"-o","ipc-service-entry.o")
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/ipc-service.c"),"-o","ipc-service.o")
        command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                "-T",str(root/"user/user.ld"),"-o",IPC_SERVICE,"ipc-service-entry.o","ipc-service.o")
        require((work/IPC_SERVICE).read_bytes()==(stage/IPC_SERVICE).read_bytes(),
                "IPC counterpart relink differs")
        command(work,"gcc-13","-c",str(root/"scripts/tests/migration-runner.S"),"-o","migration-runner-entry.o")
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/migration-workload.c"),"-o","migration-workload.o")
        command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                "-T",str(root/"user/user.ld"),"-o",MIGRATION_RUNNER,"migration-runner-entry.o","migration-workload.o")
        require((work/MIGRATION_RUNNER).read_bytes()==(stage/MIGRATION_RUNNER).read_bytes(),
                "Migration runner relink differs")
        command(work,"gcc-13","-c",str(root/"scripts/tests/fault-probe.S"),"-o","fault-probe-entry.o")
        command(work,"gcc-13",*CFLAGS,"-DFAULT_PROBE","-c",
                str(root/"scripts/tests/fault-workload.c"),"-o","fault-probe.o")
        command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                "-T",str(root/"user/user.ld"),"-o",FAULT_PROBE,"fault-probe-entry.o","fault-probe.o")
        require((work/FAULT_PROBE).read_bytes()==(stage/FAULT_PROBE).read_bytes(),
                "Fault probe relink differs")
        command(work,"gcc-13","-c",str(root/"scripts/tests/adoption-runner.S"),"-o","adoption-entry.o")
        command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/adoption-runner.c"),"-o","adoption-runner.o")
        command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                "-T",str(root/"user/user.ld"),"-o",ADOPTION_RUNNER,"adoption-entry.o","adoption-runner.o")
        require((work/ADOPTION_RUNNER).read_bytes()==(stage/ADOPTION_RUNNER).read_bytes(),
                "Adoption runner relink differs")
        command(work,"gcc-13","-c",str(root/"scripts/tests/oom-entry.S"),"-o","oom-entry.o")
        for role in ("runner","pressure","survivor"):
            app="oom-"+role
            command(work,"gcc-13",*CFLAGS,"-DOOM_"+role.upper(),"-c",
                    str(root/"scripts/tests/oom-workload.c"),"-o",app+".o")
            command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                    "-T",str(root/"user/user.ld"),"-o",app,"oom-entry.o",app+".o")
            require((work/app).read_bytes()==(stage/app).read_bytes(),"OOM ELF differs: "+app)
        variants=[
            ("control",out/"initramfs.cpio",out/"agentos.unsigned.efi"),
            ("test",stage/"test.cpio",stage/"test.unsigned.efi")]
        if include_managed_test:
            require(contract==CURRENT_ARCHIVE,"Managed test requires current ordinary archive")
            command(work,"gcc-13","-c",str(root/"scripts/tests/test-service.S"),"-o","test-service-entry.o")
            command(work,"gcc-13",*CFLAGS,"-c",str(root/"scripts/tests/test-service.c"),"-o","test-service.o")
            command(work,"ld","--no-undefined","--build-id=none","-z","noexecstack","-s",
                    "-T",str(root/"user/user.ld"),"-o",TEST_SERVICE,"test-service-entry.o","test-service.o")
            require((work/TEST_SERVICE).read_bytes()==(stage/TEST_SERVICE).read_bytes() and
                    (root/"scripts/tests/test-service.conf").read_bytes()==TEST_CONFIG,
                    "Managed test ELF or declaration differs from its sources")
            variants.append(("managed-test",stage/"managed-test.cpio",stage/"managed-test.unsigned.efi"))
        for variant,archive,expected in variants:
            shutil.copyfile(archive,work/"initramfs.cpio")
            command(work,"gcc-13","-c",str(root/"boot/payload.S"),"-o","payload.o")
            command(work,"ld","-nostdlib","--build-id=none","-znocombreloc","-T","layout.ld",
                    "-shared","-Bsymbolic","-Map",variant+".map","/usr/lib/crt0-efi-x86_64.o",
                    "loader.o","payload.o","-L/usr/lib","-lefi","-lgnuefi","-o","loader.so")
            options=[arg for name in SECTIONS for arg in ("-j",name)]
            command(work,"objcopy","--strip-all",*options,"--target=efi-app-x86_64","loader.so","image.efi")
            require((work/"image.efi").read_bytes()==expected.read_bytes(),
                    variant+" unsigned image did not reproduce from common objects")
            if write_maps:
                shutil.copyfile(work/(variant+".map"),stage/(variant+".map"))
        # Verify both actual signed EFI files with the same enrolled public cert.
        command(work,"openssl","x509","-inform","DER","-in",str(out/"db.cer"),"-out","db.crt")
        signed_images=[out/"agentos.efi",stage/"test.efi"]
        if include_managed_test:
            signed_images.append(stage/"managed-test.efi")
        for image in signed_images:
            command(work,"sbverify","--cert","db.crt",str(image))


def verify_identity(root=ROOT, *, write=False, contract=PID1_ONLY, include_managed_test=False):
    root=Path(root).resolve()
    out,stage=root/"build",root/"build/supervisor-staging"
    path=stage/"identity.json"
    managed_path=stage/"managed-test-identity.json"
    require(not include_managed_test or contract==CURRENT_ARCHIVE,
            "Managed test is a separate current-image contract")
    if write:
        path.unlink(missing_ok=True)
        if include_managed_test:
            managed_path.unlink(missing_ok=True)
    evidence=load(root,"verify-vm-evidence.py")
    commit=subprocess.check_output(["git","rev-parse","--verify","HEAD"],cwd=root,text=True).strip()
    build=evidence.verify_build(root,commit)
    verify_archive_contract(build,contract)
    require(build.get("profile")=="default" and not subprocess.check_output(
        ["git","status","--porcelain","--untracked-files=normal"],cwd=root),
        "Staging requires the clean, ordinary production build")
    control_unsigned=(out/"agentos.unsigned.efi").read_bytes()
    control_signed=(out/"agentos.efi").read_bytes()
    test_unsigned=(stage/"test.unsigned.efi").read_bytes()
    test_signed=(stage/"test.efi").read_bytes()
    control=signed_payload(control_unsigned,control_signed)
    test=signed_payload(test_unsigned,test_signed)
    kernel,control_cpio,test_cpio,runner,pipe_runner,pipe_receiver,cow_runner,demand_runner,adoption_runner,ipc_runner,ipc_service,migration_runner,fault_runner,fault_probe,oom_runner,oom_pressure,oom_survivor=(p.read_bytes() for p in
        (out/"kernel.elf",out/"initramfs.cpio",stage/"test.cpio",stage/RUNNER,stage/PIPE_RUNNER,
         stage/PIPE_RECEIVER,stage/COW_RUNNER,stage/DEMAND_RUNNER,stage/ADOPTION_RUNNER,stage/IPC_RUNNER,stage/IPC_SERVICE,stage/MIGRATION_RUNNER,stage/FAULT_RUNNER,stage/FAULT_PROBE,
         stage/OOM_RUNNER,stage/OOM_PRESSURE,stage/OOM_SURVIVOR))
    require(build["initramfs_sha256"]==digest(control_cpio),"Distribution receipt archive mismatch")
    optional={}
    if contract in OPTIONAL_CONTRACTS:
        optional={"flaky_worker":(stage/FLAKY_ELF).read_bytes(),"service_config":(stage/FLAKY_MANIFEST).read_bytes()}
        load(root,"verify-user-abi.py").verify(optional["flaky_worker"])
    if contract in RUNTIME_FIXTURE_CONTRACTS:
        optional["runtime_fixtures"]={name:(stage/name).read_bytes() for name in RUNTIME_FIXTURES}
        for elf in optional["runtime_fixtures"].values():
            load(root,"verify-user-abi.py").verify(elf)
    common=verify_contents(control,test,kernel,control_cpio,test_cpio,runner,pipe_runner,pipe_receiver,cow_runner,demand_runner,adoption_runner,ipc_runner,ipc_service,migration_runner,fault_runner,fault_probe,oom_runner,oom_pressure,oom_survivor,contract=contract,**optional)
    for elf in (runner,pipe_runner,pipe_receiver,cow_runner,demand_runner,adoption_runner,ipc_runner,ipc_service,migration_runner,fault_runner,fault_probe,oom_runner,oom_pressure,oom_survivor):
        load(root,"verify-user-abi.py").verify(elf)
    oom_layout=load(root,"verify-oom-workload.py").verify_layout(oom_pressure)
    if include_managed_test:
        managed_unsigned=(stage/"managed-test.unsigned.efi").read_bytes()
        managed_signed=(stage/"managed-test.efi").read_bytes()
        managed_sections=signed_payload(managed_unsigned,managed_signed)
        managed_cpio=(stage/"managed-test.cpio").read_bytes()
        test_service=(stage/TEST_SERVICE).read_bytes()
        test_config=(stage/"managed-test.conf").read_bytes()
        load(root,"verify-user-abi.py").verify(test_service)
        require(verify_managed_contents(control,managed_sections,kernel,control_cpio,managed_cpio,
                    test_service,pipe_runner,pipe_receiver,test_config,
                    cow_runner=cow_runner,demand_runner=demand_runner,
                    ipc_runner=ipc_runner,ipc_service=ipc_service,
                    fault_runner=fault_runner,fault_probe=fault_probe,supervisor_runner=runner,
                    migration_runner=migration_runner,adoption_runner=adoption_runner,
                    oom_runner=oom_runner,oom_pressure=oom_pressure,oom_survivor=oom_survivor,
                    runtime_fixtures={name:optional["runtime_fixtures"][name] for name in SUPERVISOR_FIXTURES})==common,
                "Managed test and flaky staging disagree about their ordinary archive")
    reproduce(root,out,stage,write,contract=contract,include_managed_test=include_managed_test)

    def describe(unsigned,signed,sections):
        return {"unsigned_sha256":digest(unsigned),"signed_sha256":digest(signed),
                "sections":{name:{"rva":rva,"size":len(payload),"sha256":digest(payload)}
                            for name,(rva,payload) in sorted(sections.items())}}

    result={"schema":1,"source_commit":commit,"source_tree":subprocess.check_output(
                ["git","rev-parse","HEAD^{tree}"],cwd=root,text=True).strip(),
            "build_provenance_sha256":sha(out/"build-provenance.json"),
            "loader_source_sha256":sha(root/"boot/loader.c"),
            "loader_object_sha256":sha(stage/"loader.o"),"layout_sha256":sha(stage/"layout.ld"),
            "supervisor_object_sha256":sha(stage/"supervisor.o"),"kernel_sha256":digest(kernel),
            "common_entries":common,"runner_sha256":digest(runner),
            "pipe_runner_sha256":digest(pipe_runner),"pipe_receiver_sha256":digest(pipe_receiver),
            "cow_runner_sha256":digest(cow_runner),"demand_runner_sha256":digest(demand_runner),
            "adoption_runner_sha256":digest(adoption_runner),
            "ipc_runner_sha256":digest(ipc_runner),"ipc_service_sha256":digest(ipc_service),
            "migration_runner_sha256":digest(migration_runner),
            "fault_runner_sha256":digest(fault_runner),"fault_probe_sha256":digest(fault_probe),
            "oom_runner_sha256":digest(oom_runner),"oom_pressure_sha256":digest(oom_pressure),
            "oom_survivor_sha256":digest(oom_survivor),"oom_layout":oom_layout,
            "map_sha256":{v:sha(stage/(v+".map")) for v in ("control","test")},
            "control":describe(control_unsigned,control_signed,control),
            "test":describe(test_unsigned,test_signed,test)}
    if contract in (*PID1_CONTRACTS,STAGED_TRANSFER):
        result["initramfs_contract"]=contract
        result["transfer_fixture"]={"path":TRANSFER_PATH,"size":len(TRANSFER_BYTES),"sha256":digest(TRANSFER_BYTES)}
    if contract in OPTIONAL_CONTRACTS:
        result["optional_service"]={"elf_path":FLAKY_ELF,"elf_sha256":digest(optional["flaky_worker"]),
            "manifest_path":FLAKY_MANIFEST,"manifest_sha256":digest(optional["service_config"])}
    if contract in RUNTIME_FIXTURE_CONTRACTS:
        result["runtime_fixtures"]={name:digest(elf) for name,elf in optional["runtime_fixtures"].items()}
    require(result["control"]["signed_sha256"]!=result["test"]["signed_sha256"],"Expected distinct signed images")
    if write:
        path.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    else:
        require(json.loads(path.read_text())==result,"Staging identity receipt differs from verified files")
    if include_managed_test:
        managed={"schema":1,"contract":MANAGED_TEST,"source_commit":result["source_commit"],
                 "source_tree":result["source_tree"],"supervisor_identity_sha256":sha(path),
                 "build_provenance_sha256":result["build_provenance_sha256"],
                 "kernel_sha256":result["kernel_sha256"],"common_entries":common,
                 "control":result["control"],
                 "managed_test":describe(managed_unsigned,managed_signed,managed_sections),
                 "map_sha256":sha(stage/"managed-test.map"),
                 "manifest":{"path":FLAKY_MANIFEST,"sha256":digest(test_config)},
                 "test_service_sha256":digest(test_service),
                 "pipe_runner_sha256":digest(pipe_runner),"pipe_receiver_sha256":digest(pipe_receiver),
                 "cow_runner_sha256":digest(cow_runner),"demand_runner_sha256":digest(demand_runner),
                 "ipc_runner_sha256":digest(ipc_runner),"ipc_service_sha256":digest(ipc_service),
                 "fault_runner_sha256":digest(fault_runner),"fault_probe_sha256":digest(fault_probe),
                 "supervisor_runner_sha256":digest(runner),
                 "migration_runner_sha256":digest(migration_runner),
                 "adoption_runner_sha256":digest(adoption_runner),
                 "oom_runner_sha256":digest(oom_runner),"oom_pressure_sha256":digest(oom_pressure),
                 "oom_survivor_sha256":digest(oom_survivor),"oom_layout":oom_layout,
                 "runtime_fixtures":{name:digest(optional["runtime_fixtures"][name]) for name in SUPERVISOR_FIXTURES},
                 "transfer_fixture":result["transfer_fixture"]}
        require(len({result["control"]["signed_sha256"],result["test"]["signed_sha256"],
                     managed["managed_test"]["signed_sha256"]})==3,
                "Expected three distinct signed images")
        if write:
            managed_path.write_text(json.dumps(managed,sort_keys=True,indent=2)+"\n",encoding="utf-8")
        else:
            require(json.loads(managed_path.read_text())==managed,
                    "Managed test identity receipt differs from verified files")
        return managed
    return result


def verify_pair(root, cpus, no_hpet=False, guest_oom=False, *, contract=PID1_ONLY, adoption_contract="pid1-coverage-v2", service_cli="fixed-service-cli-v1"):
    require(not guest_oom or not no_hpet,"OOM pair requires HPET")
    require((contract in OPTIONAL_CONTRACTS)==(service_cli=="optional-service-cli-v3"),
            "Mixed archive and optional-service session contracts")
    root=Path(root).resolve()
    clock_suffix="-no-hpet" if no_hpet else ""
    path=root/"build/supervisor-staging"/f"pair-cpu{cpus}{clock_suffix}.json"
    path.unlink(missing_ok=True)
    identity=verify_identity(root,contract=contract)
    # The independently authenticated build receipt selects the process
    # lifecycle contract, not the presence of a marker in a UART capture.
    build=json.loads((root/"build/build-provenance.json").read_text())
    boot_contract=build.get("boot_process_contract",
        "pid1-start-v2" if contract in PID1_CONTRACTS else "root-orphan-v1")
    require(boot_contract==("root-orphan-v1" if contract not in PID1_CONTRACTS else "pid1-start-v2") or
            (boot_contract=="pid1-direct-v3" and contract==SYSTEM_IDENTITY),
            "Invalid build boot-process contract")
    frame_contract=build.get("session_frame_contract")
    require(frame_contract in (None,"external-session-frames-v1"),"Unknown explicit frame contract")
    external_frames=frame_contract=="external-session-frames-v1"
    stress_contract=build.get("boot_stress_contract")
    require(stress_contract in (None,"external-runtime-stress-v1"),"Unknown explicit stress contract")
    require(stress_contract is None or external_frames,"External stress requires independent frame proof")
    require(not external_frames or boot_contract=="pid1-direct-v3","External frames require direct PID1")
    oom_layout=identity["oom_layout"] if guest_oom else None
    session=load(root,"verify-stage3-session.py")
    processes=load(root,"verify-processes.py")
    orphans=load(root,"verify-orphans.py")
    manager=load(root,"verify-service-manager.py")
    records, inputs, receipts = {}, [], []
    for variant in ("control","test"):
        folder=root/"build/check"/f"qemu-cpu{cpus}{clock_suffix}-session-sv-{variant}"
        receipt=json.loads((folder/"smoke.json").read_text())
        expected=identity[variant]["signed_sha256"]
        require(receipt.get("result")=="pass" and receipt.get("supervisor_image")==variant and
                receipt.get("source_commit")==identity["source_commit"] and receipt.get("cpus")==cpus and
                receipt.get("interactive_com1_manager_session") is True and
                receipt.get("ps2_keyboard_session") is True and
                receipt.get("accelerator")=="tcg" and receipt.get("hpet_enabled") is (not no_hpet) and
                receipt.get("system_clock") in (("ACPI PM24","ACPI PM32") if no_hpet else ("HPET64","HPET32")) and
                receipt.get("signed_efi_sha256")==receipt.get("esp_boot_efi_sha256")==expected and
                sha(folder/"esp-bootx64.efi")==expected,
                "Incomplete or mismatched real signed boot: "+variant)
        # Independently re-read the actual FAT32 boot file, including after the VM run.
        raw=folder/"esp.raw"
        require(sha(raw)==receipt.get("esp_sha256"),"Actual ESP differs from receipt: "+variant)
        with tempfile.TemporaryDirectory(prefix="agentos-esp-") as directory:
            extracted=Path(directory)/"bootx64.efi"
            command(Path(directory),"mcopy","-i",str(raw)+"@@1048576",
                    "::EFI/BOOT/BOOTX64.EFI",str(extracted))
            require(sha(extracted)==expected,"Actual ESP signed image differs: "+variant)
        log=(folder/"com1.log").read_bytes()
        if stress_contract is not None:
            require(receipt.get("boot_stress_contract")==stress_contract and
                    b"AGENTOS FRAME STRESS" not in log and b"AGENTOS SCHED " not in log,
                    "Historical stress workload or missing explicit contract: "+variant)
        require(receipt.get("physical_oom")==load(root,"physical_oom_evidence.py").verify_boot(
            log,root,folder,identity["source_commit"]),"Missing current physical allocator OOM evidence: "+variant)
        sent=(folder/"com1-input.bin").read_bytes()
        require(digest(log)==receipt.get("com1_sha256") and digest(sent)==receipt.get("com1_input_sha256"),
                "Actual UART evidence differs from receipt: "+variant)
        if external_frames:
            unsigned=(root/"build/agentos.unsigned.efi" if variant=="control"
                      else root/"build/supervisor-staging/test.unsigned.efi")
            frames=load(root,"session-frames-evidence.py")
            observed=frames.replay(root,folder,identity["source_commit"],expected,cpus,"tcg",
                                   folder/"esp-bootx64.efi",unsigned)
            require(receipt.get("session_frame_contract")==frame_contract and receipt.get("session_frames")==observed,
                    "Missing independently verified complete allocator restoration: "+variant)
        text=log.decode("ascii",errors="replace")
        try:
            boot_roots=processes.verify(text,session.bootCpuRoster(log,cpus),ipc_staged=True,
                                        allow_ipc_workload=variant=="test",root_orphan_v1=contract not in PID1_CONTRACTS,
                                        pid1_start_v2=boot_contract=="pid1-start-v2",
                                        pid1_direct_v3=boot_contract=="pid1-direct-v3",require_shutdown=True,external_frames=external_frames)
            if contract in PID1_CONTRACTS:
                orphans.verify_absent(text)
            else:
                orphans.verify(text,cpus)
            manager.verify(text,migration_staged=True,allow_migration_workload=variant=="test",
                           optional_manual=contract in OPTIONAL_CONTRACTS,
                           direct_pid1=boot_contract=="pid1-direct-v3")
        except (processes.VerificationError,orphans.VerificationError,manager.VerificationError) as error:
            raise VerificationError("Invalid boot root/orphan evidence: "+str(error)) from error
        require(receipt.get("boot_process_contract")==boot_contract and
                receipt.get("boot_roots")==boot_roots,"Missing explicitly verified boot root/orphan contract: "+variant)
        selected_cli=(session.SERVICE_CLI_STAGED if variant=="test" else session.SERVICE_CLI_ABSENT) if contract in OPTIONAL_CONTRACTS else service_cli
        result=session.verify(log,sent,True,cpus,aRuntimeProcess=True,aSupervisorImage=variant,aMigrationStaged=True,aFaultStaged=True,aOomLayout=oom_layout,aAdoptionContract=adoption_contract,aServiceCli=selected_cli,
                              aStagedRuntimeFixtures=contract in RUNTIME_FIXTURE_CONTRACTS,
                              aSystemIdentity=contract==SYSTEM_IDENTITY,aDirectPid1=boot_contract=="pid1-direct-v3",aExternalFrames=external_frames)
        require(receipt.get("migration_contract")=="foreground-v1" and receipt.get("migration")==result["runtime_migration"],
                "Missing explicitly verified migration contract: "+variant)
        require(receipt.get("fault_contract")=="staged-v1" and receipt.get("fault")==result["runtime_fault"],
                "Missing explicitly verified syscall/fault locality contract: "+variant)
        if guest_oom:
            require(receipt.get("memory_mib")==256 and receipt.get("guest_oom_contract")=="bounded-demand-oom-v1" and
                    receipt.get("guest_oom")==result["runtime_oom"],"Invalid guest OOM receipt: "+variant)
        else:
            require("guest_oom" not in receipt and "guest_oom_contract" not in receipt,"Unexpected guest OOM receipt")
        require(result==receipt.get("runtime_session"),"Runtime evidence differs from receipt: "+variant)
        require(log.endswith(b"[INFO] INTERACTIVE SHELL STOPPED\r\n"),"Incomplete real shutdown")
        records[variant]={"receipt_sha256":sha(folder/"smoke.json"),"efi_sha256":expected,
                          "com1_sha256":digest(log),"com1_input_sha256":digest(sent),
                          "boot_roots":boot_roots,"runtime":result}
        inputs.append(sent)
        receipts.append(receipt)
    # The independently verified foreground adoption scenario consumes
    # exactly three canonical gate lines only in the staged image. All ordinary
    # shell commands and every other input byte must still be identical.
    gate=session.ADOPTION_INPUT+session.adoption_bytes(cpus,adoption_contract)
    require(inputs[1].count(gate)==1 and
            inputs[0]==inputs[1].replace(gate,session.ADOPTION_INPUT,1) and
            all(receipts[0].get(k)==receipts[1].get(k) for k in
                ("ovmf_code_sha256","memory_mib","accelerator","qemu_version","system_clock")),
            "Paired sessions differ beyond the authenticated adoption gate bytes")
    result={"source_commit":identity["source_commit"],"cpus":cpus,
            "identity_sha256":sha(root/"build/supervisor-staging/identity.json"),"sessions":records}
    path.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=ROOT)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write-identity",action="store_true")
    mode.add_argument("--verify-managed-test",action="store_true",help="Independently verify the third signed image and its receipt")
    parser.add_argument("--include-managed-test",action="store_true",help="Write the additional managed test identity, preserving the original pair")
    mode.add_argument("--distribution-archive",type=Path)
    mode.add_argument("--cpus",type=int,choices=(1,2))
    parser.add_argument("--no-hpet",action="store_true")
    parser.add_argument("--guest-oom",action="store_true")
    parser.add_argument("--archive-contract",choices=(*OPTIONAL_CONTRACTS,PID1_ONLY,STAGED_TRANSFER,SHARED_TRANSFER),default=CURRENT_ARCHIVE,
                        help="Select shared-transfer-v1 only for original historical archives")
    parser.add_argument("--adoption-contract",choices=("pid1-adoption-v1","pid1-coverage-v2"),default="pid1-coverage-v2")
    parser.add_argument("--service-cli",choices=("fixed-service-cli-v1","named-service-cli-v2","optional-service-cli-v3"),
                        help="Explicit session CLI contract (defaults from the selected archive version)")
    args=parser.parse_args()
    if args.include_managed_test and not args.write_identity:
        parser.error("--include-managed-test requires --write-identity")
    selected_cli=args.service_cli or ("optional-service-cli-v3" if args.archive_contract in OPTIONAL_CONTRACTS
        else "named-service-cli-v2" if args.archive_contract==PID1_ONLY else "fixed-service-cli-v1")
    if args.distribution_archive is not None:
        require(not args.no_hpet and not args.guest_oom,"Clock/OOM options require paired sessions")
        verify_distribution(args.distribution_archive.read_bytes(),contract=args.archive_contract)
        print("Verified distribution archive: "+args.archive_contract)
    elif args.write_identity or args.verify_managed_test:
        require(not args.no_hpet and not args.guest_oom,"Clock/OOM options require paired sessions")
        result=verify_identity(args.root,write=args.write_identity,contract=args.archive_contract,
                               include_managed_test=args.include_managed_test or args.verify_managed_test)
        print("Verified signed image identity: "+json.dumps(result,sort_keys=True))
    else:
        print("Verified paired real supervisor sessions: "+json.dumps(verify_pair(args.root,args.cpus,args.no_hpet,args.guest_oom,contract=args.archive_contract,adoption_contract=args.adoption_contract,service_cli=selected_cli),sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
