#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The dbx history of the harness releases: the one place that writes it (ci/run-stage.sh calls it for releases 1-4).

  dbx_history.py first --keys KEYS --version V --out DIR
      a new directory DIR with history and dbx/<sha256>.auth of one TEST payload, row "dbx <sha256> since=V": a dbx
      append of one EFI_CERT_SHA256 entry, the sha256 of 32 zero bytes (no PE of any build), which the update scenario
      90-dbx posts and applies. No EFI_CERT_X509 payload: an X509 entry equal to the db certificate of the build
      revokes the boot chain, a release history never carries one (lab history: tests/lib/lab-dbx-history.sh).
      No boot-images: build-all.sh --secureboot-boot-rows writes it with sb-history-gate.py rows before the image.
  dbx_history.py next --prev PREV --out DIR
      a new directory DIR = history and dbx/ of PREV byte for byte (no new row: releases 2-4 carry the same payloads);
      boot-images again from build-all.sh.
  dbx_history.py --selftest
      a throwaway key and certificate (openssl), then the checks below; last line "DBX-HISTORY SELFTEST PASS|FAIL n/m".

Each payload is an EFI_VARIABLE_AUTHENTICATION_2 for SetVariable("dbx", EFI_IMAGE_SECURITY_DATABASE_GUID) with the
attributes foil-var-epoch writes (NV|BS|RT|TIME_BASED_AUTHENTICATED_WRITE_ACCESS|APPEND_WRITE, foil-efivar.h): EFI_TIME
all zero (an append is not ordered by time), then WIN_CERTIFICATE_UEFI_GUID of type PKCS7 whose data is a PKCS#7
SignedData (no ContentInfo around it, as sbvarsign writes) over name (UTF-16LE, no NUL) || vendor GUID || attributes ||
EFI_TIME || the signature list, signed by sb/db.key (Secure Boot auto-enrollment puts the db certificate in KEK too:
bootctl --secure-boot-auto-enroll), owner GUID sb/owner.guid. openssl cms -sign -binary -noattr -md sha256.
No third-party modules (python3 -I); openssl on PATH.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid

ATTRS = 0x00000067
IMAGE_SECURITY_GUID = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f").bytes_le
CERT_SHA256_GUID = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le
CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
PKCS7_GUID = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7").bytes_le
SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")
NEUTRAL = bytes(32)
TOP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GATE = os.path.join(TOP, "images", "debian", "tools", "sb-history-gate.py")


def die(msg):
    print("dbx_history: %s" % msg, file=sys.stderr)
    raise SystemExit(2)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def der_len(b, off):
    """(length, offset of the content) of the DER element whose length octets start at off"""
    n = b[off]
    if n < 0x80:
        return n, off + 1
    k = n & 0x7F
    if not 1 <= k <= 4 or off + 1 + k > len(b):
        raise ValueError("DER length")
    return int.from_bytes(b[off + 1:off + 1 + k], "big"), off + 1 + k


def signed_data(content_info):
    """the SignedData element of a DER ContentInfo { signedData OID, [0] EXPLICIT SignedData }"""
    if content_info[:1] != b"\x30":
        raise ValueError("ContentInfo: not a SEQUENCE")
    n, o = der_len(content_info, 1)
    if o + n != len(content_info):
        raise ValueError("ContentInfo: length")
    if content_info[o:o + len(SIGNED_DATA_OID)] != SIGNED_DATA_OID:
        raise ValueError("ContentInfo: not signedData")
    o += len(SIGNED_DATA_OID)
    if content_info[o:o + 1] != b"\xa0":
        raise ValueError("ContentInfo: no [0]")
    n, o = der_len(content_info, o + 1)
    inner = content_info[o:o + n]
    if inner[:1] != b"\x30" or o + n != len(content_info):
        raise ValueError("ContentInfo: SignedData")
    return inner


def content_info(sd):
    """the DER ContentInfo around a SignedData (for openssl cms -verify in the selftest)"""
    def tlv(tag, v):
        n = len(v)
        ln = bytes([n]) if n < 0x80 else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, "big"))]) + \
            n.to_bytes((n.bit_length() + 7) // 8, "big")
        return tag + ln + v
    return tlv(b"\x30", SIGNED_DATA_OID + tlv(b"\xa0", sd))


def esl(guid, owner, data):
    return guid + struct.pack("<III", 28 + 16 + len(data), 0, 16 + len(data)) + owner + data


def signed_buffer(lst, time=bytes(16)):
    return "dbx".encode("utf-16-le") + IMAGE_SECURITY_GUID + struct.pack("<I", ATTRS) + time + lst


def sign(key, cert, data, tmp):
    p = os.path.join(tmp, "signed-buffer")
    with open(p, "wb") as f:
        f.write(data)
    r = subprocess.run(["openssl", "cms", "-sign", "-binary", "-noattr", "-md", "sha256", "-outform", "DER",
                        "-signer", cert, "-inkey", key, "-in", p], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode or not r.stdout:
        die("openssl cms -sign: %s" % r.stderr.decode(errors="replace").strip())
    return signed_data(r.stdout)


def payload(key, cert, lst, tmp):
    sd = sign(key, cert, signed_buffer(lst), tmp)
    return bytes(16) + struct.pack("<IHH", 24 + len(sd), 0x0200, 0x0EF1) + PKCS7_GUID + sd + lst


def lists(keys):
    """the signature lists of the history: (EFI_CERT_SHA256 list,)"""
    try:
        owner = uuid.UUID(read(os.path.join(keys, "sb", "owner.guid")).decode().strip()).bytes_le
    except (OSError, ValueError) as x:
        die("%s/sb/owner.guid: %s" % (keys, x))
    return (esl(CERT_SHA256_GUID, owner, hashlib.sha256(NEUTRAL).digest()),)


def new_dir(out):
    if os.path.lexists(out):
        die("%s exists" % out)
    os.mkdir(out, 0o755)
    os.chmod(out, 0o755)
    os.mkdir(os.path.join(out, "dbx"), 0o755)
    os.chmod(os.path.join(out, "dbx"), 0o755)


def put(path, data):
    with open(path, "xb") as f:
        f.write(data)
    os.chmod(path, 0o644)


def first(keys, version, out):
    key, cert = os.path.join(keys, "sb", "db.key"), os.path.join(keys, "sb", "db.crt")
    with tempfile.TemporaryDirectory(prefix="dbx-history-") as tmp:
        ps = [payload(key, cert, l, tmp) for l in lists(keys)]
    new_dir(out)
    rows = []
    for p in ps:
        h = hashlib.sha256(p).hexdigest()
        put(os.path.join(out, "dbx", h + ".auth"), p)
        rows.append("dbx %s since=%s\n" % (h, version))
    put(os.path.join(out, "history"), "".join(sorted(rows)).encode())
    for r in sorted(rows):
        print("row %s" % r.strip())
    print(out)


def next_(prev, out):
    hist = read(os.path.join(prev, "history"))
    names = sorted(os.listdir(os.path.join(prev, "dbx")))
    new_dir(out)
    for n in names:
        src = os.path.join(prev, "dbx", n)
        if not os.path.isfile(src) or os.path.islink(src):
            die("%s: not a regular file" % src)
        put(os.path.join(out, "dbx", n), read(src))
    put(os.path.join(out, "history"), hist)
    print("rows %d, payloads %d, from %s" % (hist.count(b"\n"), len(names), prev))
    print(out)


def selftest():
    cells = []

    def cell(name, good, detail=""):
        cells.append(bool(good))
        print("%s %-55s %s" % ("ok  " if good else "FAIL", name, detail))
    t = tempfile.mkdtemp(prefix="dbx-history-selftest-")
    try:
        k = os.path.join(t, "keys")
        os.makedirs(os.path.join(k, "sb"))
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=selftest db",
                            "-keyout", os.path.join(k, "sb", "db.key"), "-out", os.path.join(k, "sb", "db.crt")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(os.path.join(k, "sb", "owner.guid"), "w") as f:
            f.write(str(uuid.uuid4()) + "\n")
        cell("throwaway key made", r.returncode == 0)
        d1 = os.path.join(t, "h1")
        out = subprocess.run([sys.executable, "-I", __file__, "first", "--keys", k, "--version", "1", "--out", d1],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cell("first: exit 0, its directory on the last line", out.returncode == 0 and out.stdout.decode().splitlines()[-1:] == [d1],
             out.stderr.decode(errors="replace").strip())
        names = sorted(os.listdir(os.path.join(d1, "dbx"))) if os.path.isdir(os.path.join(d1, "dbx")) else []
        hist = read(os.path.join(d1, "history")) if os.path.isfile(os.path.join(d1, "history")) else b""
        cell("first: 1 payload, named by its sha256, one row since=1",
             len(names) == 1 and all(hashlib.sha256(read(os.path.join(d1, "dbx", n))).hexdigest() + ".auth" == n for n in names)
             and hist == "".join(sorted("dbx %s since=1\n" % n[:-5] for n in names)).encode())
        cell("first: no boot-images (build-all.sh writes it)", not os.path.exists(os.path.join(d1, "boot-images")))
        got = {}
        for n in names:
            a = read(os.path.join(d1, "dbx", n))
            dw = struct.unpack_from("<I", a, 16)[0]
            got[n] = (a[:16], a[16 + 8:16 + 24], a[16 + 24:16 + dw], a[16 + dw:])
        kinds = sorted(v[3][:16] for v in got.values())
        cell("payloads: exactly one EFI_CERT_SHA256 list, no EFI_CERT_X509 list", kinds == [CERT_SHA256_GUID]
             and not any(v[3][:16] == CERT_X509_GUID for v in got.values()))
        sha_l = [v for v in got.values() if v[3][:16] == CERT_SHA256_GUID]
        cell("sha256 entry = sha256 of 32 zero bytes", sha_l and sha_l[0][3][28 + 16:] == hashlib.sha256(NEUTRAL).digest())
        cell("EFI_TIME zero, certificate type PKCS7", all(v[0] == bytes(16) and v[1] == PKCS7_GUID for v in got.values()))
        ok = bad = True
        for v in got.values():
            ci = os.path.join(t, "ci.der")
            with open(ci, "wb") as f:
                f.write(content_info(v[2]))
            for buf, want in ((signed_buffer(v[3]), True), (signed_buffer(v[3])[:-1] + b"\x00", False)):
                c = os.path.join(t, "content")
                with open(c, "wb") as f:
                    f.write(buf)
                r = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", ci, "-content", c,
                                    "-certfile", os.path.join(k, "sb", "db.crt"), "-CAfile", os.path.join(k, "sb", "db.crt"),
                                    "-purpose", "any", "-out", os.devnull], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if want:
                    ok = ok and r.returncode == 0
                else:
                    bad = bad and r.returncode != 0
        cell("signature verifies over name||guid||attributes||time||list", ok)
        cell("control: one changed byte of the list does not verify", bad)
        g = os.path.join(t, "g1")
        shutil.copytree(d1, g)
        put(os.path.join(g, "boot-images"), b"")
        r = subprocess.run([sys.executable, "-I", GATE, "input", "--dir", g, "--version", "1", "--prev", "none", "--first-history"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        last = r.stdout.decode(errors="replace").strip().splitlines()[-1:]
        cell("the input gate passes it (with an empty boot-images)", r.returncode == 0 and last and last[0].startswith(
            "SB-HISTORY-GATE PASS mode=input rows=1 new=1 prev=none payloads=1"), " ".join(last))
        d2 = os.path.join(t, "h2")
        r = subprocess.run([sys.executable, "-I", __file__, "next", "--prev", d1, "--out", d2], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cell("next: history and dbx/ byte for byte, no boot-images", r.returncode == 0 and read(os.path.join(d2, "history")) == hist
             and sorted(os.listdir(os.path.join(d2, "dbx"))) == names
             and all(read(os.path.join(d2, "dbx", n)) == read(os.path.join(d1, "dbx", n)) for n in names)
             and not os.path.exists(os.path.join(d2, "boot-images")))
        r = subprocess.run([sys.executable, "-I", __file__, "next", "--prev", d1, "--out", d2], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cell("an existing output directory is refused", r.returncode == 2)
    finally:
        shutil.rmtree(t)
    n, p = len(cells), sum(cells)
    res = "PASS" if n and p == n else "FAIL"
    print("DBX-HISTORY SELFTEST %s %d/%d" % (res, p, n))
    return 0 if res == "PASS" else 1


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    if argv[:1] == ["first"] and len(argv) == 7 and argv[1::2] == ["--keys", "--version", "--out"]:
        v = argv[4]
        if not v or not all(c.isalnum() or c in ".~^_+-" for c in v):
            die("--version %s is not a version" % v)
        first(argv[2], v, argv[6])
        return 0
    if argv[:1] == ["next"] and len(argv) == 5 and argv[1::2] == ["--prev", "--out"]:
        next_(argv[2], argv[4])
        return 0
    die("usage: dbx_history.py first --keys KEYS --version V --out DIR | next --prev PREV --out DIR | --selftest")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
