#!/usr/bin/env python3
"""Replace the kernel inside a stock Android boot image, keeping OEM AVB intact.

Supports the GKI layout this device uses (boot header v4, ramdisk_size == 0,
signature_size == 0, uncompressed arm64 Image), e.g.:

    ANDROID! v4 | kernel (Image) | pad | boot-signature vbmeta | chained
    vbmeta | pad | AVBf footer (64 B)

Two packing modes:

  inplace (default when it fits)
      The new kernel fits in the space the stock kernel occupied, so every byte
      after the kernel keeps its original offset. The result differs from stock
      only inside the kernel region -- the boot-signature block, the chained
      vbmeta and the 64-byte footer stay bit-identical. This is the least
      invasive form of a kernel swap and the one to prefer.

  shift (fallback when the new kernel is bigger)
      Content is rebuilt: header + kernel, then the stock boot-signature block
      is relocated verbatim right behind it, then the stock chained vbmeta is
      relocated behind that, then the footer is rewritten with the new offsets
      (the footer itself is unsigned, so this is safe). This is what
      KernelSU/Magisk-class tools do. Nothing is regenerated or re-signed: the
      OEM vbmeta blob keeps its signature, so a fake-relocked ABL
      (androidboot.vbmeta.device_state=locked, verifiedbootstate=green) still
      accepts the key chain and only sees a content hash mismatch, which such
      an ABL tolerates. Regenerating a hash footer with algorithm NONE instead
      (--avb none) makes first-stage init fail with ERROR_PUBLIC_KEY_REJECTED
      and the device bootloops.

Usage:
  repack_boot.py --stock stock_boot.img --kernel Image --out new_boot.img
  repack_boot.py --stock ... --kernel ... --out ... --mode shift|inplace
  repack_boot.py --stock ... --kernel ... --out ... --avb none --avbtool avbtool.py
"""
import argparse
import pathlib
import re
import struct
import subprocess
import sys

PAGE = 4096
FOOTER_SIZE = 64


def align_up(value: int, page: int = PAGE) -> int:
    return (value + page - 1) // page * page


class Boot:
    def __init__(self, data: bytes):
        if data[:8] != b"ANDROID!":
            sys.exit("stock image is not an Android boot image")
        self.data = data
        self.kernel_size, self.ramdisk_size, self.os_version, self.header_size = \
            struct.unpack_from("<IIII", data, 8)
        self.header_version, = struct.unpack_from("<I", data, 40)
        self.signature_size, = struct.unpack_from("<I", data, 44 + 1536)
        if self.header_version != 4:
            sys.exit(f"unsupported boot header v{self.header_version} (need v4)")
        if self.ramdisk_size or self.signature_size:
            sys.exit(f"unsupported layout: ramdisk={self.ramdisk_size} "
                     f"signature={self.signature_size} (need a GKI kernel-only image)")
        self.kernel_start = PAGE
        self.kernel_end = PAGE + self.kernel_size
        self.after_kernel = align_up(self.kernel_end)
        self.footer = data[-FOOTER_SIZE:]
        if self.footer[:4] != b"AVBf":
            sys.exit("stock image has no AVB footer")
        (self.avb_major, self.avb_minor, self.image_size,
         self.vbmeta_offset, self.vbmeta_size) = struct.unpack_from(">IIQQQ", self.footer, 4)
        self.vbmeta = data[self.vbmeta_offset:self.vbmeta_offset + self.vbmeta_size]
        if self.vbmeta[:4] != b"AVB0":
            sys.exit("stock vbmeta blob not found at footer offset")
        # Everything between the kernel and the chained vbmeta: GKI boot
        # signature block (AVB0) plus padding. Preserved verbatim.
        self.middle = data[self.after_kernel:self.vbmeta_offset]

    def header_with(self, kernel_size: int) -> bytes:
        header = bytearray(self.data[:PAGE])
        struct.pack_into("<I", header, 8, kernel_size)
        return bytes(header)


def build_inplace(stock: Boot, kernel: bytes) -> bytes:
    end = PAGE + len(kernel)
    if align_up(end) > stock.after_kernel:
        sys.exit("kernel does not fit in place")
    body = stock.header_with(len(kernel)) + kernel
    body += b"\0" * (stock.after_kernel - len(body))
    # everything from the stock kernel end onwards, byte-for-byte, same offsets
    return body + stock.data[stock.after_kernel:]


def build_shift(stock: Boot, kernel: bytes) -> bytes:
    partition_size = len(stock.data)
    body = stock.header_with(len(kernel)) + kernel
    body += b"\0" * (-len(body) % PAGE)
    content = body + stock.middle
    vbmeta_offset = len(content)
    if vbmeta_offset + stock.vbmeta_size > partition_size - FOOTER_SIZE:
        sys.exit("new content + vbmeta does not fit in the partition")
    footer = bytearray(stock.footer)
    struct.pack_into(">IIQQQ", footer, 4, stock.avb_major, stock.avb_minor,
                     vbmeta_offset, vbmeta_offset, stock.vbmeta_size)
    out = content + stock.vbmeta
    out += b"\0" * (partition_size - FOOTER_SIZE - len(out))
    return out + bytes(footer)


def rebuild_hash_footer(stock_path: pathlib.Path, out_path: pathlib.Path,
                        avbtool: pathlib.Path, body: bytes) -> None:
    """Only for genuinely unlocked bootloaders: regenerate an unsigned footer."""
    info = subprocess.run([sys.executable, str(avbtool), "info_image", "--image", str(stock_path)],
                          check=True, capture_output=True, text=True).stdout
    partition_size = int(re.search(r"^Image size:\s+(\d+) bytes", info, re.M).group(1))
    rollback = int(re.search(r"^Rollback Index:\s+(\d+)", info, re.M).group(1))
    out_path.write_bytes(body)
    cmd = [sys.executable, str(avbtool), "add_hash_footer", "--image", str(out_path),
           "--partition_size", str(partition_size), "--partition_name", "boot",
           "--hash_algorithm", "sha256", "--algorithm", "NONE",
           "--rollback_index", str(rollback)]
    for k, v in re.findall(r"Prop: (\S+) -> '(.*)'", info):
        cmd += ["--prop", f"{k}:{v}"]
    subprocess.run(cmd, check=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock", required=True, type=pathlib.Path)
    ap.add_argument("--kernel", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    ap.add_argument("--mode", choices=["auto", "inplace", "shift"], default="auto")
    ap.add_argument("--avb", choices=["keep", "none"], default="keep")
    ap.add_argument("--avbtool", type=pathlib.Path)
    a = ap.parse_args()

    stock = Boot(a.stock.read_bytes())
    kernel = a.kernel.read_bytes()
    if kernel[56:60] != b"ARMd":
        sys.exit("kernel is not an uncompressed arm64 Image")

    mode = a.mode
    if mode == "auto":
        mode = "inplace" if align_up(PAGE + len(kernel)) <= stock.after_kernel else "shift"

    if a.avb == "keep":
        out = build_inplace(stock, kernel) if mode == "inplace" else build_shift(stock, kernel)
        a.out.write_bytes(out)
    else:
        if not a.avbtool:
            sys.exit("--avb none needs --avbtool")
        body = stock.header_with(len(kernel)) + kernel
        body += b"\0" * (-len(body) % PAGE)
        rebuild_hash_footer(a.stock, a.out, a.avbtool, body)

    print(f"wrote {a.out} ({a.out.stat().st_size} bytes, mode={mode}, avb={a.avb}, "
          f"kernel={len(kernel)} stock_kernel={stock.kernel_size})")


if __name__ == "__main__":
    main()
