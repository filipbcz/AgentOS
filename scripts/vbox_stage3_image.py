"""Package the separate VirtualBox scheduler client with the signed stage-3 fixtures."""
import argparse
from pathlib import Path
import os
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
STAGED = BUILD / "supervisor-staging"
OUTPUT = BUILD / "vbox-stage3"
CLIENT = "vbox-preempt"


def load(name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify():
    images = load("verify-supervisor-image")
    images.verify_identity(ROOT, contract=images.CURRENT_ARCHIVE)
    staged = images.signed_payload((STAGED / "test.unsigned.efi").read_bytes(),
                                   (STAGED / "test.efi").read_bytes())
    actual = images.signed_payload((OUTPUT / "test.unsigned.efi").read_bytes(),
                                    (OUTPUT / "test.efi").read_bytes())
    original = images.cpio_entries(staged[".initrd"][1])
    archive = images.cpio_entries(actual[".initrd"][1])
    distribution = images.cpio_entries((BUILD / "initramfs.cpio").read_bytes())
    clients = {name:(OUTPUT/name).read_bytes() for name in (CLIENT,"migration-runner")}
    images.require(CLIENT not in original and CLIENT not in distribution
                   and "migration-runner" not in distribution
                   and set(archive) == set(original) | {CLIENT}
                   and all(archive[k] == v for k,v in original.items() if k != "migration-runner"),
                   "VirtualBox fixture image changed unrelated archive entries")
    for name,payload in clients.items():
        images.require(archive[name][0][1] == 0o100755 and archive[name][1] == payload,
                       f"Signed fixture differs from the linked ELF: {name}")
        load("verify-user-abi").verify(payload)
    images.require(staged[".kernel"] == actual[".kernel"], "VirtualBox fixture image changed the kernel")
    with tempfile.TemporaryDirectory(prefix="agentos-vbox-relink-") as work:
        reproduced = Path(work)
        relink(reproduced,actual[".initrd"][1])
        images.require((reproduced / "test.unsigned.efi").read_bytes() == (OUTPUT / "test.unsigned.efi").read_bytes(),
                       "Fixture EFI was not reproduced from the verified production loader object")
        certificate = reproduced / "db.pem"
        subprocess.run(["openssl","x509","-inform","DER","-in",BUILD/"db.cer",
                        "-out",certificate],check=True)
        subprocess.run(["sbverify","--cert",certificate,OUTPUT/"test.efi"],check=True)


def relink(directory, archive):
    def run(*command):
        subprocess.run(command, cwd=directory, check=True)
    (directory / "initramfs.cpio").write_bytes(archive)
    shutil.copyfile(BUILD / "kernel.elf", directory / "kernel.elf")
    run("gcc-13", "-c", ROOT / "boot/payload.S", "-o", "payload.o")
    run("ld", "-nostdlib", "-znocombreloc", "-T", STAGED / "layout.ld", "-shared", "-Bsymbolic",
        "/usr/lib/crt0-efi-x86_64.o", STAGED / "loader.o", "payload.o",
        "-L/usr/lib", "-lefi", "-lgnuefi", "-o", "loader.so")
    options = [entry for name in load("verify-supervisor-image").SECTIONS for entry in ("-j", name)]
    run("objcopy", "--strip-all", *options, "--target=efi-app-x86_64", "loader.so", "test.unsigned.efi")


def encode(path, fields, payload):
    fields = list(fields)
    name = path.encode("ascii") + b"\0"
    fields[1] = 0o100755 if path == "migration-runner" else fields[1]
    fields[6],fields[11] = len(payload),len(name)
    record = b"070701"+b"".join(f"{value:08x}".encode() for value in fields)+name
    return record + bytes((-len(record))%4) + payload + bytes((-len(payload))%4)


def build():
    OUTPUT.mkdir(exist_ok=True)
    def run(*command, **kwargs):
        subprocess.run(command, cwd=OUTPUT, check=True, **kwargs)
    run("gcc-13", "-c", ROOT / "scripts/tests/migration-runner.S", "-o", "entry.o")
    for name,source,defines in (
            (CLIENT,"vbox-preempt.c",[]),
            ("migration-runner","migration-workload.c",["-DMIGRATION_SLEEP_MS=10000","-DMIGRATION_TIMEOUT_MS=24000",
             "-DMIGRATION_DEADLINE_SPACING_MS=750","-DMIGRATION_ARM_LEAD_MS=750"])):
        run("gcc-13", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
            "-fno-stack-protector", "-fno-pie", "-fno-asynchronous-unwind-tables", "-mno-red-zone",
            "-mcmodel=large", *defines, "-c", ROOT / "scripts/tests" / source, "-o", "client.o")
        run("ld", "--no-undefined", "--build-id=none", "-z", "noexecstack", "-s",
            "-T", ROOT / "user/user.ld", "-o", name, "entry.o", "client.o")
    images = load("verify-supervisor-image")
    archive = images.cpio_entries((STAGED / "test.cpio").read_bytes())
    original_fields, _ = archive["migration-runner"]
    archive["migration-runner"] = (original_fields,(OUTPUT / "migration-runner").read_bytes())
    inode = max(fields[0] for fields,_ in archive.values()) + 1
    archive[CLIENT] = ((inode,0o100755,0,0,1,0,0,0,0,0,0,0,0),(OUTPUT / CLIENT).read_bytes())
    archive["TRAILER!!!"] = ((0,0,0,0,1,0,0,0,0,0,0,0,0),b"")
    relink(OUTPUT,b"".join(encode(name,fields,payload) for name,(fields,payload) in archive.items()))
    keys = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "agentos/stage1-test-keys"
    run("sbsign", "--key", keys / "db.key", "--cert", keys / "db.crt",
        "--output", "test.efi", "test.unsigned.efi")
    run("openssl", "x509", "-inform", "DER", "-in", BUILD / "db.cer", "-out", "verified-db.pem")
    run("sbverify", "--cert", "verified-db.pem", "test.efi")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", action="store_true")
    if parser.parse_args().build:
        build()
    verify()
