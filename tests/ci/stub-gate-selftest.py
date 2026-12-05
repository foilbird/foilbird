#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Selftest of images/debian/tools/stub-gate.py on generated inputs (no build, seconds).

  tests/ci/stub-gate-selftest.py

A minimal PE writer makes a "stub" (.text .data .sdmagic .sbat), a "systemd-boot" (other .text/.sdmagic) and "UKIs"
(the stub's sections plus .osrel .cmdline .linux, other PE headers); "signed" copies change the header checksum and
append a certificate blob, as sbsign does, sections untouched; a minimal ar/tar writer makes a foilbird-boot-efi .deb
around stub and systemd-boot. Every case passes the ESP's systemd-boot (--esp-boot, signed ours unless the case says
otherwise). Cases, each with the expected exit code and the word its FAIL line must carry:
  pass            our stub, two UKIs (slot, recovery), DEB_SHA256 right          -> 0
  pass-noshafile  the same without --deb-sha256                                  -> 0
  other-stub      one UKI built with another stub (.text differs)                -> 1 "section .text differs"
  missing-sec     UKI without the stub's .sdmagic                                 -> 1 "no section .sdmagic"
  sbat-prefix     UKI .sbat not starting with the stub's                          -> 1 ".sbat does not start"
  sbat-appended   UKI .sbat = stub's + ukify entries                              -> 0
  version         .deb Version not BASE foil_version                              -> 1 "BASE wants"
  package         .deb Package systemd-boot                                       -> 1 "BASE wants"
  sha-wrong       DEB_SHA256 lists another sha256                                 -> 1 "DEB_SHA256 lists"
  sha-absent      DEB_SHA256 does not list the file                               -> 1 "DEB_SHA256 lists nothing"
  no-stub         .deb without linuxx64.efi.stub                                  -> 1 "not in the archive"
  not-pe          UKI is not a PE image                                           -> 1 "not a PE image"
  debian-name     .deb Package systemd-boot-efi (Debian's name)                   -> 1 "BASE wants"
  no-boot         .deb without systemd-bootx64.efi                                -> 1 "not in the archive"
  esp-unsigned    ESP systemd-boot = ours unsigned                                -> 0
  esp-debian      ESP systemd-boot = Debian's, signed with the same key           -> 1 "differ from the package's"
  esp-sections    ESP systemd-boot with one section more                          -> 1 "the package's systemd-boot has"
  esp-not-pe      ESP systemd-boot is not a PE image                              -> 1 "not a PE image"
Prints one line per case, last line "result=PASS" or "result=FAIL <n>"; exit 0 / 1.
"""
import hashlib
import io
import os
import struct
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "..", "..", "images", "debian", "tools", "stub-gate.py")
VERSION = "257.13-1~deb13u1+foil1"
STUB_PATH = "./usr/lib/systemd/boot/efi/linuxx64.efi.stub"
BOOT_PATH = "./usr/lib/systemd/boot/efi/systemd-bootx64.efi"


def pe(secs, stamp=0, pad=0x200):
    """PE image with the sections [(name, data)]: DOS header, PE signature, COFF header, an empty optional header of
    0xF0 bytes, the section table, then each section's data at a 0x200 boundary (SizeOfRawData rounded up,
    VirtualSize = data length)"""
    opt = 0xF0
    pe_off = 0x80
    table = pe_off + 24 + opt
    first = (table + 40 * len(secs) + pad - 1) // pad * pad
    hdr, body, ptr = b"", b"", first
    for i, (name, data) in enumerate(secs):
        raw = (len(data) + pad - 1) // pad * pad
        hdr += struct.pack("<8sIIII12xI", name.encode(), len(data), 0x1000 * (i + 1), raw, ptr, 0x40000040)
        body += data + b"\0" * (raw - len(data))
        ptr += raw
    dos = b"MZ" + b"\0" * (0x3C - 2) + struct.pack("<I", pe_off) + b"\0" * (pe_off - 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, len(secs), stamp, 0, 0, opt, 0x22)
    head = dos + coff + b"\0" * opt + hdr
    return head + b"\0" * (first - len(head)) + body


def tar_xz(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:xz") as t:
        for name, data in files:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime, ti.mode = len(data), 0, 0o644
            t.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def ar(members):
    out = b"!<arch>\n"
    for name, data in members:
        out += ("%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name, 0, 0, 0, "100644", len(data))).encode()
        out += data + (b"\n" if len(data) & 1 else b"")
    return out


def deb(stub, boot=b"", package="foilbird-boot-efi", version=VERSION):
    control = ("Package: %s\nVersion: %s\nArchitecture: amd64\n" % (package, version)).encode()
    data = [("./usr/share/doc/x", b"x")]
    if stub is not None:
        data.append((STUB_PATH, stub))
    if boot is not None:
        data.append((BOOT_PATH, boot or pe(BOOT_SECS)))
    return ar([("debian-binary", b"2.0\n"), ("control.tar.xz", tar_xz([("./control", control)])),
               ("data.tar.xz", tar_xz(data))])


STUB_SECS = [(".text", b"\x55\x48\x89\xe5" * 300), (".data", b"data" * 50), (".sdmagic", b"#### LoaderInfo: stub ####\0"),
             (".sbat", b"sbat,1,SBAT Version,sbat,1,url\nsystemd-stub,1,The systemd Developers,systemd,257,url\n\0")]
UKI_ADD = [(".osrel", b"ID=foilbird\n"), (".cmdline", b"systemd.import_credentials=no"), (".linux", b"\x4d\x5a" + b"k" * 900)]
SBAT_ADD = b"foilbird,1,Foilbird,foilbird,1,url\n"
BOOT_SECS = [(".text", b"\x48\x83\xec\x28" * 400), (".data", b"boot" * 60), (".sdmagic", b"#### LoaderInfo: systemd-boot ####\0"),
             (".sbat", b"sbat,1,SBAT Version,sbat,1,url\nsystemd-boot,1,The systemd Developers,systemd,257,url\n\0")]
DEBIAN_BOOT_SECS = [(".text", b"\x48\x83\xec\x18" * 400)] + BOOT_SECS[1:]


def signed(img):
    """as sbsign: a checksum in the optional header and a certificate blob after the image; sections untouched"""
    b = bytearray(img)
    struct.pack_into("<I", b, 0x80 + 24 + 64, 0x1234567)
    return bytes(b) + b"\x30\x82" + b"cert" * 200


def uki(secs=None, sbat=None, stamp=0x5EED):
    s = [(n, d) for n, d in (secs or STUB_SECS)]
    if sbat is not None:
        s = [(n, sbat if n == ".sbat" else d) for n, d in s]
    return pe(s + UKI_ADD, stamp=stamp)


def main():
    stub = pe(STUB_SECS)
    other = pe([(".text", b"\x90" * 1200)] + STUB_SECS[1:])
    good_deb = deb(stub)
    base = "# SPDX-License-Identifier: Apache-2.0\nversion=257.13-1~deb13u1\nfoil_version=%s\n" % VERSION
    debname = "foilbird-boot-efi_%s_amd64.deb" % VERSION
    cases = [
        ("pass", {}, 0, None),
        ("pass-noshafile", {"nosha": True}, 0, None),
        ("other-stub", {"uki2": pe([(n, d) for n, d in [(".text", b"\x90" * 1200)] + STUB_SECS[1:]] + UKI_ADD)}, 1,
         "section .text differs"),
        ("missing-sec", {"uki2": pe([s for s in STUB_SECS if s[0] != ".sdmagic"] + UKI_ADD)}, 1, "no section .sdmagic"),
        ("sbat-prefix", {"uki2": uki(sbat=b"foilbird,1,Foilbird,foilbird,1,url\n")}, 1, ".sbat does not start"),
        ("sbat-appended", {"uki2": uki(sbat=STUB_SECS[3][1].rstrip(b"\0") + SBAT_ADD)}, 0, None),
        ("version", {"deb": deb(stub, version="257.13-1~deb13u1")}, 1, "BASE wants"),
        ("package", {"deb": deb(stub, package="systemd-boot")}, 1, "BASE wants"),
        ("sha-wrong", {"sha": "0" * 64}, 1, "DEB_SHA256 lists"),
        ("sha-absent", {"shaname": "other.deb"}, 1, "DEB_SHA256 lists nothing"),
        ("no-stub", {"deb": deb(None)}, 1, "not in the archive"),
        ("not-pe", {"uki2": b"not a PE at all" * 10}, 1, "not a PE image"),
        ("debian-name", {"deb": deb(stub, package="systemd-boot-efi")}, 1, "BASE wants"),
        ("no-boot", {"deb": deb(stub, boot=None)}, 1, "not in the archive"),
        ("esp-unsigned", {"esp": pe(BOOT_SECS)}, 0, None),
        ("esp-debian", {"esp": signed(pe(DEBIAN_BOOT_SECS))}, 1, "differ from the package's"),
        ("esp-sections", {"esp": signed(pe(BOOT_SECS + [(".extra", b"x" * 10)]))}, 1, "the package's systemd-boot has"),
        ("esp-not-pe", {"esp": b"not a PE either" * 10}, 1, "not a PE image"),
    ]
    assert other != stub
    failed = 0
    with tempfile.TemporaryDirectory() as d:
        for name, kw, want_rc, word in cases:
            c = os.path.join(d, name)
            os.mkdir(c)
            p = lambda f: os.path.join(c, f)
            debb = kw.get("deb", good_deb)
            open(p(debname), "wb").write(debb)
            open(p("BASE"), "w").write(base)
            sha = kw.get("sha", hashlib.sha256(debb).hexdigest())
            open(p("DEB_SHA256"), "w").write("%s  %s\n" % (sha, kw.get("shaname", debname)))
            open(p("slot.efi"), "wb").write(uki())
            open(p("recovery.efi"), "wb").write(kw.get("uki2", uki(stamp=0xBEEF)))
            open(p("BOOTX64.EFI"), "wb").write(kw.get("esp", signed(pe(BOOT_SECS))))
            open(p("systemd-bootx64.efi"), "wb").write(signed(pe(BOOT_SECS)))
            cmd = [sys.executable, "-I", GATE, "--deb", p(debname), "--base", p("BASE"),
                   "--uki", p("slot.efi"), "--uki", p("recovery.efi"),
                   "--esp-boot", p("systemd-bootx64.efi"), "--esp-boot", p("BOOTX64.EFI")]
            if not kw.get("nosha"):
                cmd += ["--deb-sha256", p("DEB_SHA256")]
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            out = r.stdout
            last = out.strip().splitlines()[-1] if out.strip() else ""
            good = r.returncode == want_rc and last.startswith("result=PASS" if want_rc == 0 else "result=FAIL")
            if word is not None:
                good = good and any(l.startswith("  FAIL ") and word in l for l in out.splitlines())
            print("  %s %-15s rc=%d want=%d%s" % ("ok  " if good else "FAIL", name, r.returncode, want_rc,
                                                 "" if good else "\n" + out))
            failed += not good
    print("result=%s" % ("PASS" if not failed else "FAIL %d" % failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
