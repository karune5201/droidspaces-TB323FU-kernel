#!/usr/bin/env python3
"""Audit vendor .ko files against our kernel's Module.symvers.

Why: an Android vendor kernel module is loaded only when
  1. vermagic matches character-for-character, and
  2. every symbol it imports exists in the kernel with the same CRC
     (CONFIG_MODVERSIONS is on, so the loader compares __versions entries).
A mismatch prints "disagrees about version of symbol ..." and the module fails
to load, which on a device whose display/bluetooth/wifi live in modules means a
bootloop. This script answers "will it boot" before flashing.

Module.symvers line format:
   0x<CRC>\\t<symbol>\\t<vmlinux|module>\\t<export namespace>\\t<path>

vmlinux ELF .ko __versions section: array of struct modversion_info
   { char name[56 or 64]; uint32_t crc }   (MODULE_NAME_LEN-dependent)

Usage:
  audit_modules.py --symvers Module.symvers --modules DIR [--modules DIR ...]
                   [--vermagic 6.12.30-android16-5-g1750f757fabe-ab13938768-4k]
                   [--report REPORT.md] [-v]
"""
import argparse
import pathlib
import struct
import sys


def parse_symvers(path: pathlib.Path) -> dict[str, int]:
    syms: dict[str, int] = {}
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        crc, name = parts[0].strip(), parts[1].strip()
        try:
            syms[name] = int(crc, 16)
        except ValueError:
            continue
    return syms


def find_section(blob: bytes, want: str) -> tuple[int, int, int] | None:
    """Minimal ELF64 little-endian section lookup -> (offset, size, entsize)."""
    if blob[:4] != b"\x7fELF" or blob[4] != 2:
        return None
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", blob, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", blob, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", blob, 0x3E)[0]
    if not e_shoff or not e_shnum:
        return None
    sh_str = e_shoff + e_shstrndx * e_shentsize
    str_off = struct.unpack_from("<Q", blob, sh_str + 0x18)[0]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", blob, off)[0]
        end = blob.index(b"\0", str_off + name_off)
        name = blob[str_off + name_off:end].decode("latin1")
        if name == want:
            sh_offset = struct.unpack_from("<Q", blob, off + 0x18)[0]
            sh_size = struct.unpack_from("<Q", blob, off + 0x20)[0]
            sh_entsize = struct.unpack_from("<Q", blob, off + 0x38)[0]
            return sh_offset, sh_size, sh_entsize
    return None


def _sections(blob: bytes) -> dict[str, tuple[int, int]]:
    """Map section name -> (offset, size) for a 64-bit little-endian ELF."""
    out: dict[str, tuple[int, int]] = {}
    if blob[:4] != b"\x7fELF" or blob[4] != 2:
        return out
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", blob, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", blob, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", blob, 0x3E)[0]
    if not e_shoff or not e_shnum:
        return out
    str_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", blob, off)[0]
        end = blob.index(b"\0", str_off + name_off)
        name = blob[str_off + name_off:end].decode("latin1")
        out[name] = (struct.unpack_from("<Q", blob, off + 0x18)[0],
                     struct.unpack_from("<Q", blob, off + 0x20)[0])
    return out


def parse_versions(blob: bytes) -> dict[str, int]:
    """Return {imported symbol: crc}.

    Entry layout on arm64 (sizeof(unsigned long) == 8):
        struct modversion_info { unsigned long crc; char name[56]; }  -> 64 bytes
    Symbols whose name does not fit live in __version_ext_names with their CRCs
    in __version_ext_crcs (CONFIG_EXTENDED_MODVERSIONS); those are merged in.
    """
    secs = _sections(blob)
    out: dict[str, int] = {}

    if "__versions" in secs:
        off, size = secs["__versions"]
        for crc_size, name_len in ((8, 56), (4, 56), (8, 64), (4, 64)):
            ent = crc_size + name_len
            if not size or size % ent:
                continue
            parsed: dict[str, int] = {}
            good = True
            for i in range(size // ent):
                base = off + i * ent
                nb = blob[base + crc_size:base + ent].split(b"\0", 1)[0]
                if not nb:
                    continue
                if not all(32 <= c < 127 for c in nb):
                    good = False
                    break
                if crc_size == 8:
                    crc = struct.unpack_from("<Q", blob, base)[0]
                else:
                    crc = struct.unpack_from("<I", blob, base)[0]
                parsed[nb.decode()] = crc & 0xFFFFFFFF
            if good and parsed:
                out = parsed
                break

    if "__version_ext_names" in secs and "__version_ext_crcs" in secs:
        noff, nsize = secs["__version_ext_names"]
        coff, csize = secs["__version_ext_crcs"]
        names = [x.decode("latin1") for x in blob[noff:noff + nsize].split(b"\0") if x]
        for idx, nm in enumerate(names):
            if (idx + 1) * 4 > csize:
                break
            out.setdefault(nm, struct.unpack_from("<I", blob, coff + idx * 4)[0])
    return out


def parse_vermagic(blob: bytes) -> str | None:
    sec = find_section(blob, ".modinfo")
    if not sec:
        return None
    off, size, _ = sec
    for line in blob[off:off + size].split(b"\0"):
        if line.startswith(b"vermagic="):
            return line[len(b"vermagic="):].decode("latin1").strip()
    return None


def parse_depends(blob: bytes) -> list[str]:
    sec = find_section(blob, ".modinfo")
    if not sec:
        return []
    off, size, _ = sec
    for line in blob[off:off + size].split(b"\0"):
        if line.startswith(b"depends="):
            val = line[len(b"depends="):].decode("latin1").strip()
            return [d for d in val.split(",") if d]
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--symvers", required=True, type=pathlib.Path)
    ap.add_argument("--modules", action="append", required=True, type=pathlib.Path)
    ap.add_argument("--vermagic")
    ap.add_argument("--report", type=pathlib.Path)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    syms = parse_symvers(a.symvers)
    print(f"kernel exports: {len(syms)} symbols with CRC")

    kos: list[pathlib.Path] = []
    for d in a.modules:
        kos.extend(sorted(d.rglob("*.ko")))
    print(f"vendor modules: {len(kos)} .ko")

    bad_vermagic: list[tuple[str, str]] = []
    missing: list[tuple[str, str]] = []
    crc_mismatch: list[tuple[str, str, int, int]] = []
    checked = 0
    no_versions = 0

    for ko in kos:
        blob = ko.read_bytes()
        rel = ko.name
        if a.vermagic:
            vm = parse_vermagic(blob)
            if vm is not None:
                vm_release = vm.split()[0] if vm.split() else vm
                if vm_release != a.vermagic:
                    bad_vermagic.append((rel, vm_release))
        imports, _ = parse_versions(blob)
        if not imports:
            no_versions += 1
            continue
        checked += 1
        for name, crc in imports.items():
            if name not in syms:
                missing.append((rel, name))
            elif syms[name] != crc:
                crc_mismatch.append((rel, name, crc, syms[name]))

    print()
    print(f"modules with __versions parsed : {checked}")
    print(f"modules with no __versions     : {no_versions}")
    print(f"vermagic mismatches            : {len(bad_vermagic)}")
    print(f"missing imported symbols       : {len(missing)}")
    print(f"CRC mismatches                 : {len(crc_mismatch)}")

    if a.report:
        lines = ["<!-- generated by scripts/audit_modules.py -->",
                 "# Vendor module KMI audit", "",
                 f"- kernel symbols: **{len(syms)}**",
                 f"- vendor modules: **{len(kos)}** ({checked} with __versions)",
                 f"- vermagic mismatches: **{len(bad_vermagic)}**",
                 f"- missing symbols: **{len(missing)}**",
                 f"- CRC mismatches: **{len(crc_mismatch)}**", ""]
        for title, rows in (
            ("vermagic mismatch", [f"| `{m}` | `{v}` |" for m, v in bad_vermagic]),
            ("missing symbol", [f"| `{m}` | `{s}` |" for m, s in missing]),
            ("CRC mismatch", [f"| `{m}` | `{s}` | `{a:#x}` | `{b:#x}` |" for m, s, a, b in crc_mismatch]),
        ):
            if rows:
                lines += [f"## {title}", "", *rows[:200], ""]
        a.report.write_text("\n".join(lines))

    if a.verbose:
        for m, v in bad_vermagic[:10]:
            print("  vermagic:", m, v)
        for m, s in missing[:10]:
            print("  missing:", m, s)
        for m, s, x, y in crc_mismatch[:10]:
            print(f"  crc: {m} {s} ko={x:#x} kernel={y:#x}")

    ok = not bad_vermagic and not missing and not crc_mismatch
    print()
    print("RESULT:", "PASS - vendor modules will load" if ok else "FAIL - do not flash")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
