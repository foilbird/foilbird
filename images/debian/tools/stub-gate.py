#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stub gate: every UKI of the build carries the systemd stub of our patched package, and the ESP our systemd-boot.

  stub-gate.py --deb DEB --base BASE [--deb-sha256 FILE] --uki EFI [--uki EFI ...] [--esp-boot EFI ...]

  --deb         foilbird-boot-efi .deb of images/debian/systemd-stub (build.sh --efi, out/); the stub is
                ./usr/lib/systemd/boot/efi/linuxx64.efi.stub, systemd-boot ./usr/lib/systemd/boot/efi/systemd-bootx64.efi
                of its data archive
  --base        images/debian/patches/systemd/BASE: the package must be Package: foilbird-boot-efi, Version: foil_version
  --deb-sha256  images/debian/patches/systemd/DEB_SHA256 ("<sha256>  <file name>" lines, sha256sum format): the .deb must
                be listed under its own name with its sha256
  --uki         a built UKI (the slot UKI and the recovery UKI)
  --esp-boot    a systemd-boot of the image's ESP (EFI/systemd/systemd-bootx64.efi, EFI/BOOT/BOOTX64.EFI). mkosi signs
                systemd-boot with the db key before bootctl installs it (mkosi 26 bootloader.py install_systemd_boot), so
                the file hash differs from the package; signing adds the certificate table and changes the checksum,
                not the sections: the check is the same section set with equal data, every section. This is the last
                fail-closed barrier against a systemd-boot that a postinst or trigger of Debian's systemd-boot copied
                before our package was in place.

A UKI is the stub with sections added by ukify, and ukify rewrites the PE headers (section table, sizes, checksum,
signature), so the file hash says nothing; the check is per section: every section of the stub is in the UKI under the
same name with the same data (sha256 of the section data, the first min(VirtualSize, SizeOfRawData) bytes), except
.sbat, where ukify appends its own entries: the UKI's .sbat must start with the stub's (NUL padding stripped). Sections
that only the UKI has (.osrel, .cmdline, .linux, .initrd, .pcrsig, ...) and the headers are not compared. A UKI built
with another stub (the distribution's) differs in .text and fails.
Prints one line per check, last line "result=PASS" or "result=FAIL ..."; exit 0 on PASS, 1 on FAIL, 2 on a usage
error. No shell, no third-party modules (python3 -I).
"""
import argparse
import hashlib
import io
import re
import struct
import sys
import tarfile

STUB_PATH = "usr/lib/systemd/boot/efi/linuxx64.efi.stub"
BOOT_PATH = "usr/lib/systemd/boot/efi/systemd-bootx64.efi"
PACKAGE = "foilbird-boot-efi"


def sections(img):
    """[(name, bytes)] of a PE image, in table order"""
    if img[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe = struct.unpack_from("<I", img, 0x3C)[0]
    if img[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    nsec, = struct.unpack_from("<H", img, pe + 6)
    opt, = struct.unpack_from("<H", img, pe + 20)
    t = pe + 24 + opt
    out, seen = [], set()
    for s in range(nsec):
        h = img[t + 40 * s:t + 40 * s + 40]
        if len(h) < 40:
            raise ValueError("truncated section table")
        name = h[:8].rstrip(b"\0").decode("ascii", "replace")
        vsize, _, rsize, ptr = struct.unpack_from("<IIII", h, 8)
        if name in seen:
            raise ValueError("section %s twice" % name)
        seen.add(name)
        n = min(vsize, rsize) if vsize else rsize
        if ptr + n > len(img):
            raise ValueError("section %s beyond the end of the file" % name)
        out.append((name, img[ptr:ptr + n]))
    return out


def ar_members(b):
    """{name: bytes} of a Debian ar archive"""
    if b[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    i, out = 8, {}
    while i < len(b):
        h = b[i:i + 60]
        if len(h) < 60 or h[58:60] != b"`\n":
            raise ValueError("bad ar member header")
        name = h[:16].decode("ascii").strip().rstrip("/")
        size = int(h[48:58].decode("ascii").strip())
        out[name] = b[i + 60:i + 60 + size]
        i += 60 + size + (size & 1)
    return out


def member(ar, prefix):
    names = [n for n in ar if n.startswith(prefix)]
    if len(names) != 1:
        raise ValueError("%s: %d members" % (prefix, len(names)))
    return ar[names[0]]


def tar_file(blob, path):
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
        for m in t.getmembers():
            if m.name.lstrip("./") == path:
                if not m.isfile():
                    raise ValueError("%s is not a regular file" % path)
                return t.extractfile(m).read()
    raise ValueError("%s not in the archive" % path)


def control_fields(text):
    f = {}
    for line in text.splitlines():
        m = re.match(r"([A-Za-z0-9-]+):\s*(.*)$", line)
        if m:
            f[m.group(1)] = m.group(2).strip()
    return f


def read_base(path):
    v = None
    for line in open(path, encoding="utf-8"):
        m = re.fullmatch(r"foil_version=(\S+)\s*", line)
        if m:
            if v is not None:
                raise ValueError("foil_version twice")
            v = m.group(1)
    if not v:
        raise ValueError("no foil_version=")
    return v


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--deb", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--deb-sha256")
    ap.add_argument("--uki", action="append", required=True)
    ap.add_argument("--esp-boot", action="append", default=[])
    o = ap.parse_args()
    bad = []

    def ok(msg):
        print("  ok   " + msg)

    def fail(msg):
        print("  FAIL " + msg)
        bad.append(msg)

    try:
        want = read_base(o.base)
        deb = open(o.deb, "rb").read()
        ar = ar_members(deb)
        ctl = control_fields(tar_file(member(ar, "control.tar"), "control").decode("utf-8"))
        data = member(ar, "data.tar")
        ssec = sections(tar_file(data, STUB_PATH))
        bsec = sections(tar_file(data, BOOT_PATH))
    except (OSError, UnicodeDecodeError, ValueError, tarfile.TarError, struct.error) as x:
        print("  FAIL --deb/--base: %s" % x)
        print("result=FAIL deb")
        return 1
    dsha = hashlib.sha256(deb).hexdigest()
    name = o.deb.rsplit("/", 1)[-1]
    if ctl.get("Package") != PACKAGE or ctl.get("Version") != want:
        fail("package %s %s, BASE wants %s %s" % (ctl.get("Package"), ctl.get("Version"), PACKAGE, want))
    else:
        ok("package %s %s (BASE foil_version)" % (PACKAGE, want))
    if o.deb_sha256:
        try:
            rows = [l.split() for l in open(o.deb_sha256, encoding="ascii") if l.strip() and not l.startswith("#")]
        except (OSError, UnicodeDecodeError) as x:
            rows = None
            fail("--deb-sha256: %s" % x)
        if rows is not None:
            hit = [r[0] for r in rows if len(r) == 2 and r[1].lstrip("*") == name]
            if hit != [dsha]:
                fail("%s sha256 %s, DEB_SHA256 lists %s" % (name, dsha, hit or "nothing"))
            else:
                ok("%s sha256 %s = DEB_SHA256" % (name, dsha[:16]))
    ok("stub %s: %d sections (%s)" % (STUB_PATH, len(ssec), " ".join(n for n, _ in ssec)))
    for path in o.uki:
        try:
            usec = dict(sections(open(path, "rb").read()))
        except (OSError, ValueError, struct.error) as x:
            fail("%s: %s" % (path, x))
            continue
        nbad = len(bad)
        for n, data in ssec:
            if n not in usec:
                fail("%s: no section %s of the stub" % (path, n))
            elif n == ".sbat":
                s, u = data.rstrip(b"\0"), usec[n].rstrip(b"\0")
                if not u.startswith(s):
                    fail("%s: .sbat does not start with the stub's .sbat" % path)
            elif hashlib.sha256(usec[n]).digest() != hashlib.sha256(data).digest():
                fail("%s: section %s differs from the stub's (%s, stub %s)" % (
                    path, n, hashlib.sha256(usec[n]).hexdigest()[:16], hashlib.sha256(data).hexdigest()[:16]))
        if len(bad) == nbad:
            ok("%s: every stub section equal (.sbat by prefix), %d UKI-only sections" % (
                path, len(set(usec) - {n for n, _ in ssec})))
    if o.esp_boot:
        ok("systemd-boot %s: %d sections (%s)" % (BOOT_PATH, len(bsec), " ".join(n for n, _ in bsec)))
    want_b = dict(bsec)
    for path in o.esp_boot:
        try:
            esec = dict(sections(open(path, "rb").read()))
        except (OSError, ValueError, struct.error) as x:
            fail("%s: %s" % (path, x))
            continue
        if set(esec) != set(want_b):
            fail("%s: sections %s, the package's systemd-boot has %s" % (path, " ".join(sorted(esec)), " ".join(sorted(want_b))))
            continue
        diff = [n for n in sorted(want_b) if hashlib.sha256(esec[n]).digest() != hashlib.sha256(want_b[n]).digest()]
        if diff:
            fail("%s: sections %s differ from the package's systemd-boot" % (path, " ".join(diff)))
        else:
            ok("%s: every section equal to the package's systemd-boot (%d)" % (path, len(want_b)))
    if bad:
        print("result=FAIL %d" % len(bad))
        return 1
    print("result=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
