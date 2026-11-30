"""One linked kernel; remove only nonallocated DWARF for distribution.

The full linked ELF is the load-byte authority, never the debug-only file.
No new compiler invocation or test-specific code is involved in this split.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse(blob):
    def get(fmt, offset):
        require(0 <= offset <= len(blob) - struct.calcsize(fmt), "Truncated ELF")
        return struct.unpack_from(fmt, blob, offset)

    def span(offset, size):
        require(0 <= offset <= len(blob) and 0 <= size <= len(blob) - offset, "Invalid ELF span")
        return blob[offset:offset+size]

    require(blob[:7] == b"\x7fELF\x02\x01\x01", "Expected little endian ELF64")
    h = get("<16sHHIQQQIHHHHHH", 0)
    require(h[1:4] == (3, 62, 1) and h[8:10] == (64, 56) and h[10:12] == (4, 64)
            and 0 < h[13] < h[12] < 1024, "Unexpected ELF headers")
    ph = [get("<II6Q", h[5]+i*56) for i in range(h[10])]
    sh = [get("<IIQQQQIIQQ", h[6]+i*64) for i in range(h[12])]
    strings = span(sh[h[13]][4], sh[h[13]][5])

    def string(table, offset):
        require(0 <= offset < len(table) and b"\0" in table[offset:], "Invalid ELF name")
        return table[offset:table.index(b"\0", offset)].decode("ascii")

    names = [string(strings, s[0]) for s in sh]
    require(len(set(names)) == len(names), "Duplicate ELF section name")
    sections = dict(zip(names, sh))
    data = {name: span(s[4], s[5]) for name, s in sections.items() if s[1] != 8}
    symbols = []
    require(".symtab" in sections, "Missing static symbol table")
    sym = sections[".symtab"]
    require(sym[1] == 2 and sym[9] == 24 and sym[5] % 24 == 0 and sym[6] < len(sh),
            "Malformed symbols")
    table = data[names[sym[6]]]
    for offset in range(sym[4], sym[4]+sym[5], 24):
        name, info, other, ndx, value, size = get("<IBBHQQ", offset)
        # FILE and SECTION entries are container metadata, not named runtime symbols.
        if not name or info & 15 in (3, 4):
            continue
        section = names[ndx] if ndx < len(names) else str(ndx)
        if not is_debug(section):
            symbols.append((string(table, name), info, other, section, value, size))
    return h, ph, sections, data, sorted(symbols)


def is_debug(name):
    return name.startswith((".debug_", ".zdebug_")) or name in (".gdb_index", ".stab", ".stabstr")


def removable(full):
    h, ph, sections, data, _ = parse(full)
    require([p[0] for p in ph] == [1, 1, 1, 2], "Unexpected load/dynamic segments")
    names = sorted(name for name in sections if is_debug(name))
    require({".debug_info", ".debug_abbrev", ".debug_line", ".debug_str"} <= set(names),
            "Missing canonical DWARF")
    for name in names:
        s = sections[name]
        require(not s[2] & 2 and s[1] != 8 and s[5] > 0 and name in data,
                "Debug section is allocated or missing: " + name)
        require(all(s[4]+s[5] <= p[2] or s[4] >= p[2]+p[5] for p in ph),
                "Debug section overlaps loaded bytes: " + name)
    return names


def verify(full, sidecar, distribution):
    names = removable(full)
    h, ph, sections, data, symbols = parse(full)
    d, dph, ds, dd, dsyms = parse(distribution)
    b, _, bs, bd, bsyms = parse(sidecar)
    require(h[4] == d[4] == b[4] and ph == dph, "Changed entry/program headers")
    require(set(ds) == set(sections) - set(names), "Unexpected section added/removed")
    require(set(names) <= set(bs) and all(data[n] == bd[n] for n in names),
            "Sidecar lost or changed DWARF")
    require(symbols == dsyms == bsyms, "Named kernel symbols differ")
    require(not any(is_debug(n) for n in ds), "Debug section in distribution")
    # Check all allocated sections including NOBITS; symbol/string table
    # container offsets and section indices may be rewritten by objcopy.
    for name, s in sections.items():
        if s[2] & 2:
            t = ds[name]
            require(s[1:4] == t[1:4] and s[5] == t[5] and s[8:10] == t[8:10]
                    and data.get(name) == dd.get(name), "Allocated section changed: " + name)
    segments = []
    for kind, flags, off, va, pa, filesz, memsz, align in ph:
        require(filesz <= memsz and off+filesz <= len(full) and off+filesz <= len(distribution),
                "Invalid program span")
        raw = full[off:off+filesz]
        require(raw == distribution[off:off+filesz], "Changed actual segment bytes")
        segments.append(dict(kind=kind, flags=flags, offset=off, va=va, pa=pa,
                             filesz=filesz, memsz=memsz, align=align, sha256=digest(raw)))
    return dict(full_sha256=digest(full), sidecar_sha256=digest(sidecar),
                distribution_sha256=digest(distribution), entry=h[4], segments=segments,
                debug_sections={n:digest(data[n]) for n in names}, symbols=len(symbols))


def split(full, sidecar, distribution):
    raw = full.read_bytes()
    names = removable(raw)
    subprocess.run(["objcopy", "--only-keep-debug", str(full), str(sidecar)], check=True)
    subprocess.run(["objcopy", *["--remove-section="+n for n in names], str(full), str(distribution)], check=True)
    require(full.read_bytes() == raw, "Original link changed")
    return verify(raw, sidecar.read_bytes(), distribution.read_bytes())


def verify_signed(out, extract=None):
    """The exact packed ELF, not just a loose copy, must match the full link."""
    images = load_script("verify-supervisor-image")
    unsigned = (out/"agentos.unsigned.efi").read_bytes()
    signed = (out/"agentos.efi").read_bytes()
    sections = images.signed_payload(unsigned, signed)
    actual, initrd = sections[".kernel"][1], sections[".initrd"][1]
    require(actual == (out/"kernel.elf").read_bytes() and initrd == (out/"initramfs.cpio").read_bytes(),
            "Signed PE has wrong kernel or initramfs")
    # The current ordinary archive is the explicit v6 contract, not the
    # historical 13-entry archive used by the earlier candidate.
    entries = images.verify_distribution(initrd, contract=images.SYSTEM_IDENTITY)
    require("preempt-runner" not in entries, "Unexpected distribution payload")
    proof = verify((out/"debug/kernel.full.elf").read_bytes(),
                   (out/"debug/kernel.debug.elf").read_bytes(), actual)
    if extract is not None:
        (extract/"packed-kernel.elf").write_bytes(actual)
        (extract/"packed-initramfs.cpio").write_bytes(initrd)
    proof.update(initramfs_sha256=digest(initrd), signed_sha256=digest(signed),
                 unsigned_sha256=digest(unsigned))
    return proof


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "split":
        result = split(*map(Path, sys.argv[2:]))
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "signed":
        result = verify_signed(Path(sys.argv[2]), Path(sys.argv[3]) if len(sys.argv) == 4 else None)
    else:
        raise ValueError("Usage: kernel-debug.py split FULL DEBUG DIST | signed BUILD")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
