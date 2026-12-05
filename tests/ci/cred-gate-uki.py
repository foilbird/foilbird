#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sample UKIs for tests/ci/cred-gate-selftest.sh: a minimal PE file whose only section carries the given bytes.

  cred-gate-uki.py [--cmdline TEXT]... OUT.efi cpio TREE   .initrd = a plain newc cpio archive of TREE (files, dirs, symlinks)
  cred-gate-uki.py [--cmdline TEXT]... OUT.efi raw HEX     .initrd = the bytes HEX (a broken zstd frame, an unknown format, ...)
  cred-gate-uki.py [--cmdline TEXT]... OUT.efi nosection   a PE file with a .text section only (no .initrd)
  --cmdline    one .cmdline section with TEXT (G1); repeated, one section each; none: no .cmdline section
Not a bootable image: only what cred-gate.py reads (MZ, PE header, section table).
"""
import os
import struct
import sys


def cpio(tree):
    out = bytearray()
    ino = 1

    def add(name, mode, body):
        nonlocal ino
        nb = name.encode() + b"\0"
        hdr = "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X" % (
            ino, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(nb), 0)
        ino += 1
        out.extend(hdr.encode() + nb)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(body)
        out.extend(b"\0" * (-len(out) % 4))

    for dp, dns, fns in os.walk(tree):
        dns.sort()
        rel = os.path.relpath(dp, tree)
        if rel != ".":
            add(rel, 0o040755, b"")
        for n in sorted(fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]):
            p = os.path.join(dp, n)
            r = os.path.normpath(os.path.join(rel, n))
            if os.path.islink(p):
                add(r, 0o120777, os.readlink(p).encode())
            else:
                with open(p, "rb") as f:
                    add(r, 0o100644, f.read())
    add("TRAILER!!!", 0, b"")
    return bytes(out)


def pe(sections):
    off = 0x200
    head = bytearray(b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40))
    head += b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, 0, 0x22)
    body = bytearray()
    for name, data in sections:
        head += name.encode().ljust(8, b"\0") + struct.pack("<IIIIIIHHI", len(data), 0, len(data), off + len(body), 0, 0, 0, 0, 0)
        body += data + b"\0" * (-len(data) % 0x200)
    return bytes(head.ljust(off, b"\0") + body)


def main():
    argv, cmd = sys.argv[1:], []
    while len(argv) >= 2 and argv[0] == "--cmdline":
        cmd.append((".cmdline", argv[1].encode() + b"\0"))
        argv = argv[2:]
    if len(argv) < 2:
        sys.exit("cred-gate-uki.py: [--cmdline TEXT]... OUT.efi cpio TREE|raw HEX|nosection")
    out, kind = argv[0], argv[1]
    if kind == "cpio":
        secs = [(".initrd", cpio(argv[2]))]
    elif kind == "raw":
        secs = [(".initrd", bytes.fromhex(argv[2]))]
    elif kind == "nosection":
        secs = [(".text", b"\xc3" * 16)]
    else:
        sys.exit("cred-gate-uki.py: kind cpio|raw|nosection")
    data = pe(cmd + secs)
    with open(out, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
