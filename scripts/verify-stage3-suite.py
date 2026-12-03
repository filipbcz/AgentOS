"""Verify all required *current* stage-3 signed EFI/VirtualBox integration profiles.

A green host CI does not satisfy this suite. Each of the thirteen receipts
must document a real VirtualBox 7.1.12 run, include integrity hashes, and
match the exact source commit and signed image. The VirtualBox harness checks
COW, IPC, PID1 service supervision, interactive control, screenshots and Secure
Boot rejection. Later storage/login acceptance remains in implementation stage 7.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

# Verification must not dirty the checkout by caching the sibling verifier.
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "vm_receipt", Path(__file__).with_name("verify-vm-evidence.py"))
receipt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receipt)

EXPECTED = set()
for cpu in (1, 2):
    EXPECTED.update((
        ("signed", cpu, False, False, "info", "both"),
        ("signed", cpu, True, False, "debug", "serial"),
        ("signed", cpu, True, True, "info", "serial"),
        ("signed", cpu, False, False, "quiet", "none"),
        ("signed", cpu, False, False, "debug", "screen"),
    ))
for mutation in ("loader", "kernel", "initrd"):
    EXPECTED.add((mutation, 1, False, False, "info", "both"))

VM_NAME = re.compile(r"AgentOS-(signed|loader|kernel|initrd)-[0-9a-f]{10}\Z")


def verify_current_checkout(root, source):
    """Current acceptance must describe this exact, unmodified checkout.

    Historical per-run receipt inspection intentionally remains available in
    verify-vm-evidence.py; only the current complete-matrix gate owns this check.
    """
    def git(*arguments):
        try:
            return subprocess.run(
                ["git", "-C", str(root), *arguments], check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as error:
            raise receipt.EvidenceError(
                "Current source checkout cannot be verified: Git must be available "
                "and --root must be a repository with a committed HEAD") from error

    current = git("rev-parse", "--verify", "HEAD")
    receipt.require(current == source,
                    "Stale acceptance matrix: source commit differs from current Git HEAD")
    receipt.require(not git("status", "--porcelain", "--untracked-files=normal"),
                    "Current acceptance requires a clean checkout without modified/untracked source")


def verify_kernel_evidence(root, digest):
    root = root.resolve()
    path = root / "build/runs/vbox-kernel-acceptance.json"
    receipt.require(isinstance(digest, str) and receipt.HEX_SHA.fullmatch(digest) and
                    path.is_file() and receipt.sha256(path) == digest,
                    "Missing or modified external supervisor and allocator evidence")
    checked = subprocess.run([sys.executable, str(root / "scripts/vbox-kernel-check.py"),
                              "--verify-suite", str(path.resolve())], cwd=root)
    receipt.require(checked.returncode == 0, "External supervisor and allocator replay failed")


def verify(root, manifest_path, *, historical=False):
    root = Path(root)
    manifest_path = Path(manifest_path)
    data = receipt.json_file(manifest_path)
    receipt.require(data.get("schema") == (1 if historical else 3), "Unsupported stage-3 suite schema")
    source = data.get("source_commit")
    receipt.require(isinstance(source, str) and receipt.HEX_COMMIT.fullmatch(source),
                    "Invalid suite commit")
    verify_current_checkout(root, source)
    build = receipt.verify_build(root, source)
    receipt.require(build.get("profile", "default") == "default",
                    "Stage-3 matrix requires the default signed build, not a storage fixture")
    receipt.require(data.get("signed_efi_sha256") ==
                    build["artifacts"]["agentos.efi"],
                    "Suite signed image differs from its original build")
    if not historical:
        verify_kernel_evidence(root, data.get("kernel_evidence_sha256"))
    records = data.get("runs")
    receipt.require(isinstance(records, list) and len(records) == len(EXPECTED),
                    f"Suite must contain exactly {len(EXPECTED)} accepted VM runs")
    seen_vms = set()
    seen_profiles = set()
    def read(entry):
        receipt.require(isinstance(entry, dict) and set(entry) == {"vm", "sha256"},
                        "Invalid matrix entry")
        vm = entry["vm"]
        digest = entry["sha256"]
        receipt.require(isinstance(vm, str) and VM_NAME.fullmatch(vm) and
                        vm not in seen_vms, "Unsafe or duplicate VM name")
        receipt.require(isinstance(digest, str) and receipt.HEX_SHA.fullmatch(digest),
                        f"Invalid acceptance receipt hash for {vm}")
        seen_vms.add(vm)
        directory = root / "build/runs" / vm
        receipt.require(receipt.sha256(directory / "acceptance.json") == digest,
                        f"Acceptance receipt modified: {vm}")
        observed = receipt.verify_run(root, directory)
        receipt.require(observed["source_commit"] == source,
                        f"Different source revision in {vm}")
        return observed

    def profile_key(observed):
        return (observed["case"], observed["cpus"], observed["shell"],
                observed["keyboard"], observed["boot_log_level"], observed["boot_log_output"])

    for entry in records:
        if historical:
            runs = [read(entry)]
        else:
            receipt.require(isinstance(entry, dict) and set(entry) in ({"negative"},{"control","staged"}),
                            "Each signed profile requires related distribution and staged runs")
            runs = [read(entry["negative"])] if "negative" in entry else [
                    read(entry["control"]),read(entry["staged"])]
            if len(runs)==2:
                receipt.require([run.get("stage3_runtime") for run in runs]==["control","staged"] and
                                all(run["case"]=="signed" for run in runs) and
                                profile_key(runs[0])==profile_key(runs[1]),
                                "Runtime proof does not match the ordinary profile")
            else:
                receipt.require(runs[0]["case"]!="signed" and "stage3_runtime" not in runs[0],
                                "Negative profile was replaced by a signed runtime")
        for observed in runs:
            if observed["case"] == "signed":
                receipt.require(observed.get("physical_oom_contract") == receipt.PHYSICAL_OOM_CONTRACT and
                                receipt.PHYSICAL_OOM_ARTIFACTS <= set(observed["artifacts"]),
                                f"Missing separate physical OOM evidence: {observed.get('vm')}")
                receipt.require("idle.csv" in observed["artifacts"],
                                f"Missing verified host/guest idle measurement: {observed.get('vm')}")
        profile = profile_key(runs[0])
        receipt.require(profile in EXPECTED and profile not in seen_profiles,
                        f"Unexpected or duplicated VM profile: {profile}")
        seen_profiles.add(profile)
    receipt.require(seen_profiles == EXPECTED,
                    f"Missing stage-3 profiles: {sorted(EXPECTED-seen_profiles)}")
    return len(seen_profiles)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--historical-matrix", action="store_true")
    args = parser.parse_args()
    try:
        count = verify(args.root, args.manifest, historical=args.historical_matrix)
    except (receipt.EvidenceError, OSError, TypeError, ValueError) as error:
        print(f"Stage-3 acceptance matrix failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified all {count} independent signed/negative VirtualBox acceptance runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
