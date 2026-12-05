#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PE signing gate: every PE the image build signs carries our db signature with signingTime == SOURCE_DATE_EPOCH.

  pe-signing-gate.py gate --sde S --sb-cert CRT --uki EFI --uki EFI --esp DIR (--usr-image RAW | --usr-root DIR)
  pe-signing-gate.py compare A.txt B.txt
  pe-signing-gate.py ukify-log LOG
  pe-signing-gate.py control --deb DEB --key KEY --cert CRT --patched BIN --pin-file SBSIGN_SHA256 --unpatched BIN
                             --tools-tree DIR --sde-x X --sde-y Y
  pe-signing-gate.py --selftest

gate: the PEs of one build, by name: each --uki (the slot UKI of the output directory, then the recovery UKI), the ESP
copy (--esp, as build-image.sh copies it out of the ESP image) EFI/systemd/systemd-bootx64.efi, EFI/BOOT/BOOTX64.EFI and
the two UKIs of EFI/Linux, the signed systemd-boot of the /usr image (usr/lib/systemd/boot/efi/*.efi.signed, at least
one), and the .linux section of each --uki (the kernel, signed by Debian and by us). systemd-sbsign with the
signing time patch (images/debian/patches/systemd/0002-...) writes signingTime = SOURCE_DATE_EPOCH; Debian's tool and
sbsigntool write the time of the run, or none. Per PE:
  - every SignerInfo of every certificate entry uses digestEncryptionAlgorithm rsaEncryption (1.2.840.113549.1.1.1), the
    algorithm of keys.sh's RSA db key and of the Debian kernel's signature; any other -> FAIL;
  - a PE: exactly one certificate entry with exactly one SignerInfo, ours: issuer and serial of --sb-cert;
  - a .linux: exactly two entries, the first byte-equal to the only entry of usr/lib/modules/*/vmlinuz of the /usr image
    (Debian's signature, kept), the second one SignerInfo, ours;
  - our SignerInfo has a signingTime attribute (UTCTime or GeneralizedTime) equal to --sde.
  One line per PE: "pe <name> signer=db signingTime=<UTC> (<epoch>) == SDE=<UTC> (<epoch>) sha256 <file sha256>", a
  missing PE of the list, a PE without its line or any check above -> "FAIL ..."; last line
  "PE-SIGNING GATE PASS <n> PE(s) SDE=<epoch>" or "PE-SIGNING GATE FAIL <k> of <n>".
compare: two gate outputs (an online and an offline build of the same tree, keys and SOURCE_DATE_EPOCH): both PASS, the
  same PE names, the same sha256 per PE: one line per PE "<name> A <sha256> B <sha256> EQUAL|DIFF", last line
  "signed-pe A==B: <n> file(s)" or "signed-pe A==B: FAIL ...".
ukify-log: a build-all.sh log. ukify prints every command it runs ("+ <cmd>"); it takes systemd-sbsign by its bare name
  when the name is on PATH (mkosi puts ExtraSearchPaths first), else its fallback /usr/lib/systemd/systemd-sbsign. In
  each "== build-all: recovery UKI (root)" and "== build-all: image (root)..." section (every occurrence counted
  together): exactly 2 lines "+ systemd-sbsign sign" (the kernel and the UKI); any "+ <path>/systemd-sbsign sign"
  line, any "+ sbsign " line, or a bare line outside those sections -> FAIL. Last line "UKIFY-LOG PASS ..." or
  "UKIFY-LOG FAIL ...".
control: the unsigned systemd-boot of the foilbird-boot-efi .deb signed with a throwaway or test key by the patched tool
  (sha256 == the pin of the pin file: its one line "<sha256>  systemd-sbsign", the line rule of tools/sbsign-check.sh;
  none or two such lines -> FAIL) twice with SOURCE_DATE_EPOCH x and once with y, and by Debian's tool of the tools tree
  (sha256 3a6292fd...) with x; both run with the tools tree's loader and libraries. x,x byte-equal; x,y differ only in
  the PE checksum, the signingTime value and the encryptedDigest; Debian's signingTime != x. Last line
  "signing-control: x,x EQUAL; x,y DIFF only signingTime+encryptedDigest; unpatched signingTime!=x: PASS" or "...: FAIL".
selftest: the cells of all modes on synthetic PEs and PKCS#7 built here and the tree's pin file; last line
  "PE-SIGNING SELFTEST PASS n/n".

Exit 0 on PASS, 1 on FAIL, 2 on a usage error. No signature is verified cryptographically (the firmware does that);
the gate reads who signed and when. No shell, no third-party modules (python3 -I); fsck.erofs for --usr-image.
"""
import argparse
import base64
import calendar
import glob
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_RSA = "1.2.840.113549.1.1.1"
OID_NAMES = {OID_RSA: "rsaEncryption", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
             "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.10045.2.1": "ecPublicKey"}
# X.509/CMS OIDs built from their arcs: written dotted, each would carry four dotted groups of 1-3 digits, which the
# publication check (tests/compliance/oss-gate.py) reads as an IPv4 address
OID_COMMON_NAME = ".".join(map(str, (2, 5, 4, 3)))
OID_SHA256 = ".".join(map(str, (2, 16, 840, 1, 101, 3, 4, 2, 1)))
OID_SPC_INDIRECT_DATA = ".".join(map(str, (1, 3, 6, 1, 4, 1, 311, 2, 1, 4)))
DEBIAN_SBSIGN_SHA256 = "3a6292fd1d05af80e08e7ecc06c27e55dec7ef584b2c38754bc9be2d1f037690"
BOOT_PATH = "usr/lib/systemd/boot/efi/systemd-bootx64.efi"
ESP_BOOT = ("EFI/systemd/systemd-bootx64.efi", "EFI/BOOT/BOOTX64.EFI")
SECTIONS = ("recovery UKI (root)", "image (root)")
WANT_PER_SECTION = 2


class Bad(Exception):
    pass


# ---- DER ---------------------------------------------------------------------------------------------------------------
def tlv(b, i, end=None):
    """(tag, value start, value end) of the DER element at i"""
    end = len(b) if end is None else end
    if i + 2 > end:
        raise Bad("DER cut at %d" % i)
    tag = b[i]
    if tag & 0x1F == 0x1F:
        raise Bad("multi-byte DER tag at %d" % i)
    n, j = b[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or j + k > end:
            raise Bad("DER length form at %d" % i)
        n, j = int.from_bytes(b[j:j + k], "big"), j + k
    if j + n > end:
        raise Bad("DER element at %d runs past its parent" % i)
    return tag, j, j + n


def kids(b, s, e):
    """[(tag, element start, value start, value end)] of the elements in b[s:e]"""
    out, i = [], s
    while i < e:
        tag, vs, ve = tlv(b, i, e)
        out.append((tag, i, vs, ve))
        i = ve
    return out


def oid(v):
    if not v:
        raise Bad("empty OID")
    a = [v[0] // 40 if v[0] < 80 else 2, v[0] % 40 if v[0] < 80 else v[0] - 80]
    n = 0
    for c in v[1:]:
        n = (n << 7) | (c & 0x7F)
        if not c & 0x80:
            a.append(n)
            n = 0
    return ".".join(map(str, a))


def der_time(tag, v):
    """epoch of a UTCTime (0x17) or GeneralizedTime (0x18) value, seconds, Z only"""
    s = bytes(v).decode("ascii", "replace")
    if tag == 0x17 and re.fullmatch(r"\d{12}Z", s):
        y = int(s[:2])
        y += 2000 if y < 50 else 1900
        rest = s[2:12]
    elif tag == 0x18 and re.fullmatch(r"\d{14}Z", s):
        y, rest = int(s[:4]), s[4:14]
    else:
        raise Bad("signingTime [%s] (tag 0x%02x) is not a UTCTime/GeneralizedTime in seconds with Z" % (s, tag))
    mo, d, h, mi, se = (int(rest[k:k + 2]) for k in range(0, 10, 2))
    return calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0))


def utc(ep):
    return time.strftime("%Y%m%d%H%M%SZ", time.gmtime(ep))


def name_cn(b, s, e):
    """the commonName values of a Name (for printing only)"""
    cns = []
    try:
        for _, _, rs, re_ in kids(b, s, e):
            for _, _, as_, ae in kids(b, rs, re_):
                k = kids(b, as_, ae)
                if len(k) == 2 and oid(b[k[0][2]:k[0][3]]) == OID_COMMON_NAME:
                    cns.append(bytes(b[k[1][2]:k[1][3]]).decode("utf-8", "replace"))
    except Bad:
        pass
    return ",".join(cns) or "?"


def signers(b, base=0):
    """the SignerInfos of a PKCS#7 ContentInfo (signedData) in b: [dict], offsets absolute (+ base)"""
    tag, vs, ve = tlv(b, 0)
    if tag != 0x30:
        raise Bad("ContentInfo is not a SEQUENCE")
    ci = kids(b, vs, ve)
    if len(ci) != 2 or ci[0][0] != 0x06 or oid(b[ci[0][2]:ci[0][3]]) != OID_SIGNED_DATA or ci[1][0] != 0xA0:
        raise Bad("not a signedData ContentInfo")
    t, s, e = tlv(b, ci[1][2], ci[1][3])
    if t != 0x30:
        raise Bad("SignedData is not a SEQUENCE")
    sd = kids(b, s, e)
    if len(sd) < 4 or sd[-1][0] != 0x31:
        raise Bad("SignedData without a signerInfos SET last")
    out = []
    for st, _, ss, se_ in kids(b, sd[-1][2], sd[-1][3]):
        if st != 0x30:
            raise Bad("SignerInfo is not a SEQUENCE")
        f = kids(b, ss, se_)
        if len(f) < 5 or f[1][0] != 0x30:
            raise Bad("SignerInfo without issuerAndSerialNumber (version 1 form)")
        ias = kids(b, f[1][2], f[1][3])
        if len(ias) != 2 or ias[0][0] != 0x30 or ias[1][0] != 0x02:
            raise Bad("issuerAndSerialNumber malformed")
        i = 3
        attrs = None
        if f[i][0] == 0xA0:
            attrs, i = f[i], i + 1
        if i + 1 >= len(f) or f[i][0] != 0x30 or f[i + 1][0] != 0x04:
            raise Bad("SignerInfo: no digestEncryptionAlgorithm + encryptedDigest")
        alg = kids(b, f[i][2], f[i][3])
        if not alg or alg[0][0] != 0x06:
            raise Bad("digestEncryptionAlgorithm without OID")
        r = {"issuer": bytes(b[ias[0][1]:ias[0][3]]), "issuer_cn": name_cn(b, ias[0][2], ias[0][3]),
             "serial": bytes(b[ias[1][2]:ias[1][3]]), "enc": oid(b[alg[0][2]:alg[0][3]]),
             "ed": (base + f[i + 1][2], base + f[i + 1][3]), "time": None, "time_at": None, "times": 0}
        if attrs:
            for at, _, as_, ae in kids(b, attrs[2], attrs[3]):
                a = kids(b, as_, ae)
                if at != 0x30 or len(a) != 2 or a[0][0] != 0x06 or a[1][0] != 0x31:
                    raise Bad("authenticated attribute malformed")
                if oid(b[a[0][2]:a[0][3]]) == OID_SIGNING_TIME:
                    vals = kids(b, a[1][2], a[1][3])
                    r["times"] += len(vals)
                    if len(vals) == 1:
                        r["time"] = der_time(vals[0][0], b[vals[0][2]:vals[0][3]])
                        r["time_at"] = (base + vals[0][2], base + vals[0][3])
        out.append(r)
    return out


def cert_id(der):
    """(issuer Name DER, serial value) of an X.509 certificate"""
    t, s, e = tlv(der, 0)
    c = kids(der, s, e)
    if t != 0x30 or not c or c[0][0] != 0x30:
        raise Bad("not a certificate")
    tbs = kids(der, c[0][2], c[0][3])
    k = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if len(tbs) < k + 3 or tbs[k][0] != 0x02 or tbs[k + 2][0] != 0x30:
        raise Bad("tbsCertificate malformed")
    return bytes(der[tbs[k + 2][1]:tbs[k + 2][3]]), bytes(der[tbs[k][2]:tbs[k][3]])


def pem_der(path):
    lines = open(path, "rb").read().decode("ascii", "replace").splitlines()
    if lines.count("-----BEGIN CERTIFICATE-----") != 1 or lines.count("-----END CERTIFICATE-----") != 1:
        raise Bad("%s: want exactly one PEM certificate" % path)
    a, z = lines.index("-----BEGIN CERTIFICATE-----"), lines.index("-----END CERTIFICATE-----")
    return base64.b64decode("".join(lines[a + 1:z]), validate=True)


# ---- PE ----------------------------------------------------------------------------------------------------------------
def pe_hdr(img):
    """(checksum offset, certificate directory offset, section table offset, number of sections)"""
    if len(img) < 0x40 or img[:2] != b"MZ":
        raise Bad("not a PE image")
    pe, = struct.unpack_from("<I", img, 0x3C)
    if pe + 24 > len(img) or img[pe:pe + 4] != b"PE\0\0":
        raise Bad("no PE signature")
    nsec, optsz = struct.unpack_from("<H", img, pe + 6)[0], struct.unpack_from("<H", img, pe + 20)[0]
    oh = pe + 24
    if oh + optsz > len(img) or optsz < 2:
        raise Bad("optional header cut")
    magic, = struct.unpack_from("<H", img, oh)
    if magic not in (0x10B, 0x20B):
        raise Bad("optional header magic 0x%04x" % magic)
    dd = oh + (96 if magic == 0x10B else 112)
    nrva, = struct.unpack_from("<I", img, dd - 4)
    if nrva < 5 or dd + 40 > oh + optsz:
        raise Bad("no certificate table entry")
    return oh + 64, dd + 32, oh + optsz, nsec


def cert_entries(img):
    """[(file offset of the PKCS#7, its DER bytes)] of the certificate table, in file order"""
    _, cdir, _, _ = pe_hdr(img)
    addr, size = struct.unpack_from("<II", img, cdir)
    if not size:
        return []
    if addr + size != len(img):
        raise Bad("the certificate table is not at the end of the file")
    out, p = [], addr
    while p < addr + size:
        if p + 8 > addr + size:
            raise Bad("certificate entry header cut")
        ln, rev, typ = struct.unpack_from("<IHH", img, p)
        if ln < 8 or p + ln > addr + size or typ != 2:
            raise Bad("certificate entry at %d: length %d, type %d (want PKCS_SIGNED_DATA 2)" % (p, ln, typ))
        _, _, e = tlv(img, p + 8, p + ln)
        if any(img[e:p + ln]):
            raise Bad("certificate entry at %d: non-zero bytes after the DER" % p)
        out.append((p + 8, bytes(img[p + 8:e])))
        p += (ln + 7) & ~7
    return out


def pe_section(img, want):
    _, _, tab, nsec = pe_hdr(img)
    for s in range(nsec):
        h = img[tab + 40 * s:tab + 40 * s + 40]
        if len(h) < 40:
            raise Bad("section table cut")
        if h[:8].rstrip(b"\0").decode("ascii", "replace") == want:
            vsize, _, rsize, ptr = struct.unpack_from("<IIII", h, 8)
            n = min(vsize, rsize) if vsize else rsize
            if ptr + n > len(img):
                raise Bad("section %s past the end of the file" % want)
            return bytes(img[ptr:ptr + n])
    raise Bad("no section %s" % want)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ---- gate --------------------------------------------------------------------------------------------------------------
def check_pe(name, img, kind, sde, ours, deb_entry, out):
    """lines into out; True on PASS. kind 'pe' or 'linux' (deb_entry: the vmlinuz's certificate entry)"""
    try:
        ents = cert_entries(img)
        sis = [[r for r in signers(d, base=o)] for o, d in ents]
    except (Bad, struct.error, ValueError) as x:
        out.append("FAIL pe %s: unreadable signature: %s" % (name, x))
        return False
    ok = True
    for k, lst in enumerate(sis):
        for r in lst:
            en = OID_NAMES.get(r["enc"], r["enc"])
            out.append("  %s entry %d signer issuer=%s enc=%s" % (name, k + 1, r["issuer_cn"], en))
            if r["enc"] != OID_RSA:
                out.append("FAIL pe %s: entry %d signer %s digestEncryptionAlgorithm %s (want rsaEncryption)" % (
                    name, k + 1, r["issuer_cn"], en))
                ok = False
    want_n = 2 if kind == "linux" else 1
    if len(ents) != want_n:
        out.append("FAIL pe %s: %d certificate entr%s (want %d)" % (name, len(ents), "y" if len(ents) == 1 else "ies", want_n))
        return False
    if kind == "linux":
        if deb_entry is None or ents[0][1] != deb_entry:
            out.append("FAIL pe %s: entry 1 is not the certificate entry of the image's vmlinuz (%s vs %s)" % (
                name, sha(ents[0][1])[:16], sha(deb_entry)[:16] if deb_entry else "none"))
            ok = False
        else:
            out.append("  %s entry 1 == vmlinuz entry sha256 %s" % (name, sha(deb_entry)[:16]))
    last = sis[-1]
    if len(last) != 1 or (last[0]["issuer"], last[0]["serial"]) != ours:
        out.append("FAIL pe %s: entry %d is not one SignerInfo of the db certificate (%s)" % (
            name, len(ents), ", ".join(r["issuer_cn"] for r in last) or "none"))
        return False
    r = last[0]
    if r["times"] != 1 or r["time"] is None:
        out.append("FAIL pe %s: our SignerInfo has %d signingTime value(s) (want 1)" % (name, r["times"]))
        return False
    if r["time"] != sde:
        out.append("FAIL pe %s: signingTime=%s (%d) != SDE=%s (%d)" % (name, utc(r["time"]), r["time"], utc(sde), sde))
        return False
    if ok:
        out.append("pe %s signer=db signingTime=%s (%d) == SDE=%s (%d) sha256 %s" % (
            name, utc(r["time"]), r["time"], utc(sde), sde, sha(img)))
    return ok


def find_ci(top, rel):
    """the file at rel under top, path components matched without case (FAT); None if absent"""
    cur = top
    for part in rel.split("/"):
        try:
            hit = [n for n in os.listdir(cur) if n.lower() == part.lower()]
        except OSError:
            return None
        if len(hit) != 1:
            return None
        cur = os.path.join(cur, hit[0])
    return cur if os.path.isfile(cur) else None


def gate(sde, sb_cert, ukis, esp, usr_root):
    """(lines, number of FAIL, number of PEs)"""
    out, fails, n = [], 0, 0
    ours = cert_id(pem_der(sb_cert))
    vml = sorted(glob.glob(os.path.join(usr_root, "usr/lib/modules/*/vmlinuz")))
    deb_entry = None
    if len(vml) != 1:
        out.append("FAIL vmlinuz: %d usr/lib/modules/*/vmlinuz in the /usr image (want 1)" % len(vml))
        fails += 1
    else:
        try:
            e = cert_entries(open(vml[0], "rb").read())
            if len(e) != 1:
                raise Bad("%d certificate entries (want 1, Debian's)" % len(e))
            deb_entry = e[0][1]
            out.append("vmlinuz %s: one certificate entry sha256 %s" % (os.path.relpath(vml[0], usr_root), sha(deb_entry)[:16]))
        except (Bad, OSError, struct.error) as x:
            out.append("FAIL vmlinuz %s: %s" % (vml[0], x))
            fails += 1
    pes = []
    for i, u in enumerate(ukis):
        pes.append(("%s:%s" % ("out" if i == 0 else "recovery", os.path.basename(u)), u, "pe"))
    for rel in ESP_BOOT:
        pes.append(("esp:" + rel, find_ci(esp, rel), "pe"))
    el = sorted(glob.glob(os.path.join(esp, "[Ee][Ff][Ii]", "[Ll][Ii][Nn][Uu][Xx]", "*.[Ee][Ff][Ii]")))
    if len(el) != 2:
        out.append("FAIL esp: %d UKIs in EFI/Linux (want 2)" % len(el))
        fails += 1
    pes += [("esp:EFI/Linux/" + os.path.basename(p), p, "pe") for p in el]
    signed = sorted(glob.glob(os.path.join(usr_root, "usr/lib/systemd/boot/efi/*.efi.signed")))
    if not signed:
        out.append("FAIL usr: no usr/lib/systemd/boot/efi/*.efi.signed (want >= 1)")
        fails += 1
    pes += [("usr:" + os.path.relpath(p, usr_root), p, "pe") for p in signed]
    for name, path, kind in pes:
        n += 1
        if not path or not os.path.isfile(path):
            out.append("FAIL pe %s: missing" % name)
            fails += 1
            continue
        img = open(path, "rb").read()
        if not check_pe(name, img, kind, sde, ours, deb_entry, out):
            fails += 1
        if name.startswith(("out:", "recovery:")):
            n += 1
            try:
                lin = pe_section(img, ".linux")
            except (Bad, struct.error) as x:
                out.append("FAIL pe %s:.linux: %s" % (name, x))
                fails += 1
                continue
            if not check_pe(name + ":.linux", lin, "linux", sde, ours, deb_entry, out):
                fails += 1
    if fails:
        out.append("PE-SIGNING GATE FAIL %d of %d" % (fails, n))
    else:
        out.append("PE-SIGNING GATE PASS %d PE(s) SDE=%d" % (n, sde))
    return out, fails, n


def unpack_usr(img, tmp):
    root = os.path.join(tmp, "root")
    os.mkdir(root)
    subprocess.run(["fsck.erofs", "--extract=" + os.path.join(root, "usr"), img], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return root


# ---- compare -----------------------------------------------------------------------------------------------------------
def read_gate(text):
    """({name: sha256}, passed, duplicate names)"""
    pes, dup = {}, []
    lines = text.splitlines()
    for l in lines:
        m = re.fullmatch(r"pe (\S+) signer=db .* sha256 ([0-9a-f]{64})", l)
        if m:
            if m.group(1) in pes:
                dup.append(m.group(1))
            pes[m.group(1)] = m.group(2)
    return pes, bool(lines) and lines[-1].startswith("PE-SIGNING GATE PASS "), dup


def compare(ta, tb):
    out, bad = [], []
    a, pa, da = read_gate(ta)
    b, pb, db = read_gate(tb)
    if not pa or not pb:
        bad.append("gate output not PASS (A %s, B %s)" % (pa, pb))
    if da or db:
        bad.append("a PE twice (A %s, B %s)" % (da, db))
    for nm in sorted(set(a) | set(b)):
        if nm not in a or nm not in b:
            out.append("%s only in %s" % (nm, "A" if nm in a else "B"))
            bad.append("%s only in %s" % (nm, "A" if nm in a else "B"))
            continue
        v = "EQUAL" if a[nm] == b[nm] else "DIFF"
        out.append("%s A %s B %s %s" % (nm, a[nm], b[nm], v))
        if v == "DIFF":
            bad.append(nm + " DIFF")
    if not a:
        bad.append("no PE line")
    if bad:
        out.append("signed-pe A==B: FAIL %s" % "; ".join(bad))
    else:
        out.append("signed-pe A==B: %d file(s)" % len(a))
    return out, len(bad)


# ---- ukify-log ---------------------------------------------------------------------------------------------------------
HDR = re.compile(r"(?:^|\s)== build-all: (.*)$")
BARE = re.compile(r"(?:^|\s)\+ systemd-sbsign sign(?:\s|$)")
PATHF = re.compile(r"(?:^|\s)\+ \S*/systemd-sbsign sign(?:\s|$)")
SBST = re.compile(r"(?:^|\s)\+ (?:\S*/)?sbsign\s")


def ukify_log(text):
    out, bad = [], []
    got = {s: 0 for s in SECTIONS}
    seen = {s: 0 for s in SECTIONS}
    cur = None
    for ln, l in enumerate(text.splitlines(), 1):
        l = l.rstrip("\r")
        m = HDR.search(l)
        if m:
            cur = next((s for s in SECTIONS if m.group(1).startswith(s)), None)
            if cur:
                seen[cur] += 1
            continue
        if PATHF.search(l) or SBST.search(l):
            out.append("FAIL line %d: %s" % (ln, l[-160:]))
            bad.append("line %d not the bare systemd-sbsign" % ln)
        elif BARE.search(l):
            if cur:
                got[cur] += 1
            else:
                out.append("FAIL line %d outside the signing sections: %s" % (ln, l[-160:]))
                bad.append("line %d outside" % ln)
    for s in SECTIONS:
        out.append("ukify-log %s: sections %d got=%d want=%d" % (s, seen[s], got[s], WANT_PER_SECTION))
        if seen[s] == 0:
            bad.append("no section %s" % s)
        elif got[s] != WANT_PER_SECTION:
            bad.append("%s got=%d want=%d" % (s, got[s], WANT_PER_SECTION))
    out.append(("UKIFY-LOG FAIL %d: %s" % (len(bad), "; ".join(bad[:6]))) if bad else
               "UKIFY-LOG PASS %s" % ", ".join("%s got=%d want=%d" % (s, got[s], WANT_PER_SECTION) for s in SECTIONS))
    return out, len(bad)


# ---- control -----------------------------------------------------------------------------------------------------------
def our_signer(img):
    ents = cert_entries(img)
    if len(ents) != 1:
        raise Bad("%d certificate entries (want 1)" % len(ents))
    s = signers(ents[0][1], base=ents[0][0])
    if len(s) != 1:
        raise Bad("%d SignerInfos (want 1)" % len(s))
    return s[0]


def only_time_digest(x, y):
    """None if x and y differ only in the PE checksum, the signingTime value and the encryptedDigest, else why not"""
    if len(x) != len(y):
        return "lengths %d / %d" % (len(x), len(y))
    sx, sy = our_signer(x), our_signer(y)
    if sx["time_at"] is None or sx["time_at"] != sy["time_at"] or sx["ed"] != sy["ed"]:
        return "signature layouts differ"
    cks = pe_hdr(x)[0]
    allow = [(cks, cks + 4), sx["time_at"], sx["ed"]]
    out = [i for i in range(len(x)) if x[i] != y[i] and not any(a <= i < e for a, e in allow)]
    if out:
        return "%d byte(s) differ outside them, first at %d" % (len(out), out[0])
    if x[sx["time_at"][0]:sx["time_at"][1]] == y[sy["time_at"][0]:sy["time_at"][1]]:
        return "signingTime equal"
    if x[sx["ed"][0]:sx["ed"][1]] == y[sy["ed"][0]:sy["ed"][1]]:
        return "encryptedDigest equal"
    return None


def control_verdict(x1, x2, y1, u1, sx, sy):
    out, bad = [], []
    v1 = "EQUAL" if x1 == x2 else "DIFF"
    out.append("control x,x (SDE %d): %s sha256 %s / %s" % (sx, v1, sha(x1)[:16], sha(x2)[:16]))
    if v1 != "EQUAL":
        bad.append("x,x not equal")
    try:
        for tag, img, want in (("x", x1, sx), ("y", y1, sy)):
            t = our_signer(img)["time"]
            out.append("control %s signingTime %s (want %d)" % (tag, t, want))
            if t != want:
                bad.append("%s signingTime %s != %d" % (tag, t, want))
        why = only_time_digest(x1, y1)
        out.append("control x,y: %s" % ("DIFF only signingTime+encryptedDigest" if why is None else why))
        if why is not None:
            bad.append("x,y: " + why)
        ut = our_signer(u1)["time"]
        out.append("control unpatched x: signingTime %s (want present, != %d)" % (ut, sx))
        if ut is None or ut == sx:
            bad.append("unpatched signingTime %s" % ut)
    except (Bad, struct.error) as x:
        bad.append("unreadable: %s" % x)
    out.append("signing-control: x,x EQUAL; x,y DIFF only signingTime+encryptedDigest; unpatched signingTime!=x: %s" % (
        "FAIL " + "; ".join(bad) if bad else "PASS"))
    return out, len(bad)


def deb_boot(deb):
    b = open(deb, "rb").read()
    if b[:8] != b"!<arch>\n":
        raise Bad("%s: not an ar archive" % deb)
    i, mem = 8, {}
    while i < len(b):
        h = b[i:i + 60]
        if len(h) < 60 or h[58:60] != b"`\n":
            raise Bad("bad ar member header")
        size = int(h[48:58].decode("ascii").strip())
        mem[h[:16].decode("ascii").strip().rstrip("/")] = b[i + 60:i + 60 + size]
        i += 60 + size + (size & 1)
    data = [n for n in mem if n.startswith("data.tar")]
    if len(data) != 1:
        raise Bad("%s: %d data.tar members" % (deb, len(data)))
    with tarfile.open(fileobj=io.BytesIO(mem[data[0]]), mode="r:*") as t:
        for m in t.getmembers():
            if m.name.lstrip("./") == BOOT_PATH and m.isfile():
                return t.extractfile(m).read()
    raise Bad("%s: no %s" % (deb, BOOT_PATH))


PIN_LINE = re.compile(r"^([0-9a-f]{64})  systemd-sbsign$")


def read_pin(text):
    """The pin of patches/systemd/SBSIGN_SHA256 as tools/sbsign-check.sh reads it: exactly one line
    '<sha256>  systemd-sbsign' (comments and other lines skipped); none or more than one -> Bad."""
    pins = [m.group(1) for m in (PIN_LINE.match(l) for l in text.split("\n")) if m]
    if len(pins) != 1:
        raise Bad("pin file: want one '<sha256>  systemd-sbsign' line, found %d" % len(pins))
    return pins[0]


def control(a):
    out = []
    try:
        pin = read_pin(open(a.pin_file).read())
    except Bad as x:
        out.append("control %s: %s" % (a.pin_file, x))
        out.append("signing-control: x,x EQUAL; x,y DIFF only signingTime+encryptedDigest; unpatched signingTime!=x: "
                   "FAIL pin file")
        return out, 1
    psha, usha = sha(open(a.patched, "rb").read()), sha(open(a.unpatched, "rb").read())
    out.append("control patched %s sha256 %s (pin %s)" % (a.patched, psha, pin))
    out.append("control unpatched %s sha256 %s (want %s)" % (a.unpatched, usha, DEBIAN_SBSIGN_SHA256))
    if psha != pin or usha != DEBIAN_SBSIGN_SHA256 or a.sde_x == a.sde_y:
        out.append("signing-control: x,x EQUAL; x,y DIFF only signingTime+encryptedDigest; unpatched signingTime!=x: "
                   "FAIL tool sha or x == y")
        return out, 1
    tt = a.tools_tree
    ld = os.path.join(tt, "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
    lp = os.path.join(tt, "usr/lib/x86_64-linux-gnu/systemd") + ":" + os.path.join(tt, "usr/lib/x86_64-linux-gnu")
    tmp = tempfile.mkdtemp(prefix="pe-signing-control.")
    try:
        fx = os.path.join(tmp, "systemd-bootx64.efi")
        with open(fx, "wb") as f:
            f.write(deb_boot(a.deb))
        res = []
        for k, (binp, sde) in enumerate(((a.patched, a.sde_x), (a.patched, a.sde_x), (a.patched, a.sde_y), (a.unpatched, a.sde_x))):
            o = os.path.join(tmp, "s%d.efi" % k)
            env = {"PATH": "/usr/bin:/bin", "SOURCE_DATE_EPOCH": str(sde)}
            r = subprocess.run([ld, "--library-path", lp, binp, "sign", "--private-key=" + a.key, "--certificate=" + a.cert,
                                "--output=" + o, fx], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out.append("control run %d: %s SDE %d rc %d %s" % (k + 1, os.path.basename(binp), sde, r.returncode,
                                                             r.stdout.decode("utf-8", "replace").strip()[-200:]))
            if r.returncode != 0:
                out.append("signing-control: x,x EQUAL; x,y DIFF only signingTime+encryptedDigest; unpatched "
                           "signingTime!=x: FAIL run %d rc %d" % (k + 1, r.returncode))
                return out, 1
            res.append(open(o, "rb").read())
        lines, nbad = control_verdict(res[0], res[1], res[2], res[3], a.sde_x, a.sde_y)
        return out + lines, nbad
    finally:
        shutil.rmtree(tmp)


# ---- selftest ----------------------------------------------------------------------------------------------------------
def d(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        k = (n.bit_length() + 7) // 8
        ln = bytes([0x80 | k]) + n.to_bytes(k, "big")
    return bytes([tag]) + ln + body


def d_oid(s):
    p = [int(x) for x in s.split(".")]
    body = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.insert(0, 0x80 | (v & 0x7F))
            v >>= 7
        body += bytes(enc)
    return d(0x06, body)


def d_name(cn):
    return d(0x30, d(0x31, d(0x30, d_oid(OID_COMMON_NAME) + d(0x0C, cn.encode()))))


def d_time(ep, gen=False):
    t = time.gmtime(ep)
    if gen:
        return d(0x18, time.strftime("%Y%m%d%H%M%SZ", t).encode())
    return d(0x17, time.strftime("%y%m%d%H%M%SZ", t).encode())


def mk_cert(issuer, serial):
    tbs = d(0x30, d(0xA0, d(0x02, b"\x02")) + d(0x02, serial) + d(0x30, d_oid("1.2.840.113549.1.1.11")) + d_name(issuer)
            + d(0x30, d_time(0) + d_time(86400)) + d_name("selftest db") + d(0x30, d(0x30, d_oid(OID_RSA)) + d(0x03, b"\x00\x01")))
    return d(0x30, tbs + d(0x30, d_oid("1.2.840.113549.1.1.11")) + d(0x03, b"\x00\x02"))


def mk_cms(issuer, serial, when=None, gen=False, enc=OID_RSA, digest=b"\x11" * 32, sig=b"\x22" * 32):
    attrs = d(0x30, d_oid("1.2.840.113549.1.9.3") + d(0x31, d_oid(OID_SPC_INDIRECT_DATA)))
    if when is not None:
        attrs += d(0x30, d_oid(OID_SIGNING_TIME) + d(0x31, d_time(when, gen)))
    attrs += d(0x30, d_oid("1.2.840.113549.1.9.4") + d(0x31, d(0x04, digest)))
    si = d(0x30, d(0x02, b"\x01") + d(0x30, d_name(issuer) + d(0x02, serial)) + d(0x30, d_oid(OID_SHA256))
           + d(0xA0, attrs) + d(0x30, d_oid(enc)) + d(0x04, sig))
    sd = d(0x30, d(0x02, b"\x01") + d(0x31, d(0x30, d_oid(OID_SHA256))) + d(0x30, d_oid(OID_SPC_INDIRECT_DATA))
           + d(0x31, si))
    return d(0x30, d_oid(OID_SIGNED_DATA) + d(0xA0, sd))


def mk_pe(cms=(), secs=((".text", b"\x90" * 64),)):
    """a PE32+ with the given sections and certificate entries"""
    oh, optsz = 0x40 + 24, 240
    tab = oh + optsz
    hdrs = (tab + 40 * len(secs) + 0x1FF) & ~0x1FF
    img = bytearray(hdrs)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x40)
    img[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HH", img, 0x44, 0x8664, len(secs))
    struct.pack_into("<H", img, 0x40 + 20, optsz)
    struct.pack_into("<H", img, oh, 0x20B)
    struct.pack_into("<I", img, oh + 60, hdrs)
    struct.pack_into("<I", img, oh + 108, 16)
    for s, (nm, data) in enumerate(secs):
        e = tab + 40 * s
        img[e:e + 8] = nm.encode().ljust(8, b"\0")
        raw = (len(data) + 0x1FF) & ~0x1FF
        struct.pack_into("<IIII", img, e + 8, len(data), 0x1000 * (s + 1), raw, len(img))
        img += data + b"\0" * (raw - len(data))
    if cms:
        addr, tab_ = len(img), bytearray()
        for c in cms:
            ent = struct.pack("<IHH", 8 + len(c), 0x0200, 2) + c
            tab_ += ent + b"\0" * (-len(ent) % 8)
        struct.pack_into("<II", img, oh + 144, addr, len(tab_))
        img += tab_
    return bytes(img)


def fixture(tmp, sde, mut=None):
    """a build's PEs: <tmp>/{out,rec,esp,usr}; mut changes one thing. Returns (ukis, esp, usr, cert path)"""
    mut = mut or {}
    for x in ("out", "rec", "esp/EFI/systemd", "esp/EFI/BOOT", "esp/EFI/Linux", "usr/usr/lib/systemd/boot/efi",
              "usr/usr/lib/modules/6.12.0-1-amd64"):
        os.makedirs(os.path.join(tmp, x), exist_ok=True)
    crt = os.path.join(tmp, "db.crt")
    with open(crt, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % base64.b64encode(mk_cert("selftest CA", b"\x05")).decode())
    deb_enc = mut.get("deb_enc", OID_RSA)
    debian = mk_cms("Debian Secure Boot CA", b"\x07", when=sde - 999999, enc=deb_enc)

    def ours(tag):
        if mut.get("pe") == tag:
            m = mut["kind"]
            if m == "time":
                return mk_cms("selftest CA", b"\x05", when=sde + 1)
            if m == "notime":
                return mk_cms("selftest CA", b"\x05", when=None)
            if m == "pss":
                return mk_cms("selftest CA", b"\x05", when=sde, enc="1.2.840.113549.1.1.10")
            if m == "issuer":
                return mk_cms("other CA", b"\x05", when=sde)
        return mk_cms("selftest CA", b"\x05", when=sde, gen=mut.get("gen") == tag)

    kern = mk_pe((debian,), secs=((".text", b"\x55" * 80),))
    with open(os.path.join(tmp, "usr/usr/lib/modules/6.12.0-1-amd64/vmlinuz"), "wb") as f:
        f.write(kern)
    first = debian if mut.get("kind") != "cert1" else mk_cms("Debian Secure Boot CA", b"\x08", when=sde - 999999, enc=deb_enc)

    def uki(tag):
        lin = mk_pe((first, ours(tag + ".linux")), secs=((".text", b"\x55" * 80),))
        return mk_pe((ours(tag),), secs=((".text", b"\x90" * 64), (".linux", lin)))

    files = {"out/foilbird-deb_7.efi": uki("out"), "rec/foilbird-recovery.efi": uki("rec")}
    files["esp/EFI/Linux/foilbird-deb_7.efi"] = files["out/foilbird-deb_7.efi"]
    files["esp/EFI/Linux/foilbird-recovery.efi"] = files["rec/foilbird-recovery.efi"]
    files["esp/EFI/systemd/systemd-bootx64.efi"] = mk_pe((ours("boot"),))
    files["esp/EFI/BOOT/BOOTX64.EFI"] = mk_pe((ours("fallback"),)) if mut.get("kind") != "unsigned" else mk_pe(())
    files["usr/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed"] = mk_pe((ours("usr"),))
    for rel, b in files.items():
        if mut.get("kind") == "absent" and rel == "esp/EFI/BOOT/BOOTX64.EFI":
            continue
        with open(os.path.join(tmp, rel), "wb") as f:
            f.write(b)
    return ([os.path.join(tmp, "out/foilbird-deb_7.efi"), os.path.join(tmp, "rec/foilbird-recovery.efi")],
            os.path.join(tmp, "esp"), os.path.join(tmp, "usr"), crt)


def run_gate(mut, sde=1763596800):
    tmp = tempfile.mkdtemp(prefix="pe-signing-selftest.")
    try:
        ukis, esp, usr, crt = fixture(tmp, sde, mut)
        return gate(sde, crt, ukis, esp, usr)
    finally:
        shutil.rmtree(tmp)


def selftest():
    cells = []

    def cell(name, ok, got):
        cells.append((name, ok, got))

    def g(mut, want_fail, needle):
        out, f, _ = run_gate(mut)
        txt = "\n".join(out)
        return (f > 0) == want_fail and needle in txt, "fails %d, [%s] %s; last [%s]" % (f, needle, needle in txt, out[-1])

    cell("gate-1 ok: every PE signingTime == SDE, rsaEncryption", *g({}, False, "PE-SIGNING GATE PASS 9 PE(s)"))
    cell("gate-2 signingTime != SDE", *g({"pe": "boot", "kind": "time"}, True, "FAIL pe esp:EFI/systemd/systemd-bootx64.efi: signingTime="))
    cell("gate-3 no signingTime", *g({"pe": "usr", "kind": "notime"}, True, "0 signingTime value(s)"))
    cell("gate-4 RSASSA-PSS", *g({"pe": "boot", "kind": "pss"}, True, "digestEncryptionAlgorithm RSASSA-PSS"))
    cell("gate-5 unsigned PE", *g({"kind": "unsigned"}, True, "FAIL pe esp:EFI/BOOT/BOOTX64.EFI: 0 certificate entries"))
    out, f, _ = run_gate({})
    nl = sum(1 for l in out if re.fullmatch(r"pe (out|recovery):\S+:\.linux signer=db .*", l))
    ne = sum(1 for l in out if ":.linux entry 1 == vmlinuz entry" in l)
    cell("gate-6 .linux two entries ok", f == 0 and nl == 2 and ne == 2, "fails %d, .linux lines %d, entry-1 lines %d (want 0, 2, 2)" % (f, nl, ne))
    cell("gate-7 .linux ours missing", *g({"pe": "out.linux", "kind": "issuer"}, True, "FAIL pe out:foilbird-deb_7.efi:.linux: entry 2 is not one SignerInfo"))
    cell("gate-8 .linux entry 1 != vmlinuz", *g({"kind": "cert1"}, True, "entry 1 is not the certificate entry of the image's vmlinuz"))
    cell("gate-9 GeneralizedTime == SDE ok", *g({"gen": "boot"}, False, "PE-SIGNING GATE PASS"))
    ok, _, _ = run_gate({})
    a = "\n".join(ok)
    cmp_ok, f = compare(a, a)
    cell("compare-10 equal", f == 0 and cmp_ok[-1] == "signed-pe A==B: 9 file(s)", "last [%s]" % cmp_ok[-1])
    b = re.sub(r"(pe esp:EFI/BOOT/BOOTX64.EFI .* sha256 )([0-9a-f])", lambda m: m.group(1) + ("0" if m.group(2) != "0" else "1"), a)
    o, f = compare(a, b)
    cell("compare-11 one sha differs", f == 1 and any(l.startswith("esp:EFI/BOOT/BOOTX64.EFI A ") and l.endswith(" DIFF") for l in o), "fails %d last [%s]" % (f, o[-1]))
    b = a.replace("PE-SIGNING GATE PASS", "pe extra:x.efi signer=db x sha256 %s\nPE-SIGNING GATE PASS" % ("ab" * 32))
    o, f = compare(a, b)
    cell("compare-12 name only in B", f == 1 and "extra:x.efi only in B" in o, "fails %d last [%s]" % (f, o[-1]))
    pre = "build\tImage cp 2026-12-04T16:56:54.9621822Z "
    base = [pre + "== build-all: slot initrd (root)", pre + "== build-all: recovery UKI (root)",
            pre + "+ systemd-sbsign sign --private-key /x/k --certificate /x/c --output /t/a /t/b",
            pre + "+ systemd-sbsign sign --private-key /x/k --certificate /x/c --output /t/c /t/d",
            pre + "== build-all: boot package foilbird-boot-efi_1_amd64.deb 0123", pre + "== build-all: image (root): build-image.sh",
            pre + "+ systemd-sbsign sign --private-key /x/k --certificate /x/c --output /t/e /t/f",
            pre + "+ systemd-sbsign sign --private-key /x/k --certificate /x/c --output /t/g /t/h", pre + "== build-all: manifest"]

    def u(lines, want_fail, needle):
        o, f = ukify_log("\n".join(lines))
        return (f > 0) == want_fail and needle in "\n".join(o), "fails %d last [%s]" % (f, o[-1])

    cell("ukify-13 2+2 ok", *u(base, False, "UKIFY-LOG PASS recovery UKI (root) got=2 want=2, image (root) got=2 want=2"))
    m = list(base)
    m[2] = pre + "+ /usr/lib/systemd/systemd-sbsign sign --private-key /x/k --certificate /x/c --output /t/a /t/b"
    cell("ukify-14 /usr/lib/systemd/systemd-sbsign line", *u(m, True, "FAIL line 3: "))
    m = list(base)
    m.insert(7, pre + "+ sbsign --key /x/k --cert /x/c --output /t/x /t/y")
    cell("ukify-15 sbsign line", *u(m, True, "FAIL line 8: "))
    m = [l for i, l in enumerate(base) if i not in (6, 7)]
    cell("ukify-16 section with 0", *u(m, True, "image (root) got=0 want=2"))
    m = list(base)
    m.insert(3, base[2])
    cell("ukify-17 section with 3", *u(m, True, "recovery UKI (root) got=3 want=2"))
    # control on synthetic signed copies of one PE: x twice, y, unpatched
    sx, sy = 1763596800, 1763683200

    def signed(when, sig=b"\x22" * 32, extra=b""):
        return mk_pe((mk_cms("selftest CA", b"\x05", when=when, sig=sig),), secs=((".text", b"\x90" * 64 + extra),))
    x1, y1, u1 = signed(sx), signed(sy, sig=b"\x33" * 32), signed(sx + 777, sig=b"\x44" * 32)
    o, f = control_verdict(x1, x1, y1, u1, sx, sy)
    okc = f == 0 and o[-1].endswith(": PASS")
    o, f = control_verdict(x1, x1, signed(sy, sig=b"\x33" * 32, extra=b"\x01"), u1, sx, sy)
    cell("control-18 x,y differing outside signingTime", okc and f > 0 and "differ outside them" in "\n".join(o),
         "positive %s; mutant fails %d [%s]" % (okc, f, o[-1]))
    o, f = control_verdict(x1, signed(sx, sig=b"\x55" * 32), y1, u1, sx, sy)
    cell("control-19 x,x not equal", f > 0 and "x,x not equal" in o[-1], "fails %d [%s]" % (f, o[-1]))
    o, f = control_verdict(x1, x1, y1, signed(sx, sig=b"\x44" * 32), sx, sy)
    cell("control-20 unpatched signingTime == x", f > 0 and "unpatched signingTime %d" % sx in o[-1], "fails %d [%s]" % (f, o[-1]))
    cell("gate-21 a PE of the list absent", *g({"kind": "absent"}, True, "FAIL pe esp:EFI/BOOT/BOOTX64.EFI: missing"))
    m = list(base)
    m[6] = pre + "+ /work/src/images/debian/systemd-stub/out/sbsign/systemd-sbsign sign --private-key /x/k --output /t/e /t/f"
    cell("ukify-22 absolute out/sbsign path", *u(m, True, "FAIL line 7: "))
    cell("gate-23 Debian SignerInfo sha256WithRSAEncryption", *g({"deb_enc": "1.2.840.113549.1.1.11"}, True,
                                                                "digestEncryptionAlgorithm sha256WithRSAEncryption"))
    # the pin file of this tree as control reads it (the same line rule as tools/sbsign-check.sh), and three files without it

    def pin_of(text):
        try:
            return read_pin(text), ""
        except Bad as x:
            return None, str(x)
    pf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "patches", "systemd", "SBSIGN_SHA256")
    try:
        tree = open(pf).read()
        v, why = pin_of(tree)
        cell("control-24 pin file of the tree", v is not None and tree.startswith("#") and v in tree,
             "comment first %s, pin %s %s" % (tree.startswith("#"), v, why))
    except OSError as x:
        cell("control-24 pin file of the tree", False, "unreadable %s: %s" % (pf, x))
    h = "ab" * 32
    v, why = pin_of("# a comment\n%s  other-tool\n" % h)
    cell("control-25 pin file without the systemd-sbsign line", v is None and "found 0" in why, "pin %s [%s]" % (v, why))
    v, why = pin_of("%s  systemd-sbsign\n%s  systemd-sbsign\n" % (h, "cd" * 32))
    cell("control-26 pin file with two lines", v is None and "found 2" in why, "pin %s [%s]" % (v, why))
    v, why = pin_of("# a comment\n%s systemd-sbsign\n" % h)
    cell("control-27 pin line with one space", v is None and "found 0" in why, "pin %s [%s]" % (v, why))
    n = sum(1 for c in cells if c[1])
    for name, ok_, got in cells:
        print("  %s %s: %s" % ("ok  " if ok_ else "FAIL", name, got))
    print("PE-SIGNING SELFTEST %s %d/%d" % ("PASS" if n == len(cells) else "FAIL", n, len(cells)))
    return 0 if n == len(cells) else 1


# ---- command line ------------------------------------------------------------------------------------------------------
def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    p = argparse.ArgumentParser(prog="pe-signing-gate.py")
    sp = p.add_subparsers(dest="mode", required=True)
    g = sp.add_parser("gate")
    g.add_argument("--sde", type=int, required=True)
    g.add_argument("--sb-cert", required=True)
    g.add_argument("--uki", action="append", required=True)
    g.add_argument("--esp", required=True)
    gu = g.add_mutually_exclusive_group(required=True)
    gu.add_argument("--usr-image")
    gu.add_argument("--usr-root")
    c = sp.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    u = sp.add_parser("ukify-log")
    u.add_argument("log")
    k = sp.add_parser("control")
    for o in ("--deb", "--key", "--cert", "--patched", "--pin-file", "--unpatched", "--tools-tree"):
        k.add_argument(o, required=True)
    k.add_argument("--sde-x", type=int, required=True)
    k.add_argument("--sde-y", type=int, required=True)
    a = p.parse_args(argv)
    try:
        if a.mode == "gate":
            if len(a.uki) != 2:
                p.error("gate: want --uki twice (slot UKI, recovery UKI)")
            tmp = None
            try:
                root = a.usr_root
                if a.usr_image:
                    tmp = tempfile.mkdtemp(prefix="pe-signing-gate.")
                    root = unpack_usr(a.usr_image, tmp)
                out, f, _ = gate(a.sde, a.sb_cert, a.uki, a.esp, root)
            finally:
                if tmp:
                    shutil.rmtree(tmp)
        elif a.mode == "compare":
            out, f = compare(open(a.a).read(), open(a.b).read())
        elif a.mode == "ukify-log":
            out, f = ukify_log(open(a.log, errors="replace").read())
        else:
            out, f = control(a)
    except (Bad, OSError, ValueError, subprocess.CalledProcessError) as x:
        print("PE-SIGNING %s ERROR: %s" % (a.mode.upper(), x))
        return 1
    print("\n".join(out))
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
