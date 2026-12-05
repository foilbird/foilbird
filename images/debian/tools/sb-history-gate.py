#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Secure Boot history gate: the dbx history and payloads that a build puts into /usr, before and after the build.

  sb-history-gate.py input --dir DIR --version V --prev PREV|none [--first-history] [--prev-manifest FILE] [--gen GEN]
  sb-history-gate.py image --version V (--usr-image FILE | --root ROOT) --esp ESPD --uki EFI --recovery-uki EFI
                           [--dir DIR] [--lab] [--boot-deb DEB] [--sb-cert PEM]
  sb-history-gate.py rows --version V --boot-deb DEB --recovery-uki EFI --prev PREV|none --out FILE
  sb-history-gate.py --selftest

The history directory (build-image.sh --secureboot-history DIR) is a deployment input: the dbx payloads are signed with
the KEK of one deployment, so they are not files of this tree. It holds exactly:
  history      one row per payload, "<var> <sha256> since=<version>" (the format foil-var-epoch reads at post and at
               unlock: the same line form, var, lower-case sha256, since=<version>, no sha256 twice, at most 4096 rows).
               Only var dbx is accepted here: db is not updated by this release, so a db row is refused (the runtime
               parser accepts the form, the build does not).
  boot-images  one row per boot PE ever installed on the ESP by a release of this deployment,
               "<authenticode-sha256> <role> since=<version>", role systemd-boot, fallback or recovery. The ESP copies
               of systemd-boot, the fallback loader and the recovery UKI are not updated after install, so a node keeps
               those of the release it was installed with: a payload is checked against all of them, not only against
               this build's.
  dbx/         <sha256>.auth per dbx row: an EFI_VARIABLE_AUTHENTICATION_2 buffer, sha256 of the file == its name.
Both files may be empty; dbx/ may be absent when history has no row.

input (before mkosi), each check one or more lines "  ok|FAIL <check> <text>":
  history-format   history parses (the rules above); boot-image-list: boot-images parses
  history-files    DIR holds only history, boot-images and dbx/ with regular files; every file has exactly one dbx row
                   and every dbx row its file; no db/ and no db row
  payload-name     every dbx/ name is <sha256>.auth and the sha256 of the file is that name
  payload-shape    every payload has the shape the firmware and the unlock reader parse: EFI_TIME, a
                   WIN_CERTIFICATE_UEFI_GUID of type PKCS7 (revision 0x0200, type 0x0EF1, length within the file), then at
                   least one EFI_SIGNATURE_LIST, the chain exact to the end of the file; an EFI_CERT_SHA256 list has
                   entries of 16 + 32 bytes. At most 64 payloads of at most 1 MiB (what unlock reads).
  append-only      PREV = the history directory of the previous release of this deployment: its history rows and its
                   boot-images rows are the first rows of DIR's, byte for byte, and each of its payloads is in DIR with
                   the same sha256. With --prev-manifest (the previous release's build-manifest.txt) the PREV files must
                   be the ones that release recorded: "input file <sha256> secureboot-history", "... boot-images" (a
                   release build records it as "keyed input <sha256> boot-images": either line is read) and
                   one "... sb-dbx:<sha256>" per payload, no more, no fewer. none = no previous history: allowed only
                   with --first-history (the first release of a deployment that carries a history; the build says so
                   explicitly, no version is compared here).
  since-version    every row that PREV does not have (both files) has since=V
  --gen GEN: on PASS, DIR is copied to GEN/usr/share/foilbird/secureboot (files 0644, directories 0755); that path must
  not exist before.

image (after the build, on the /usr partition and the ESP tree):
  location             the history directory of /usr is DIR: the same files, same sha256, files 0644, directories 0755,
                       nothing else; without --dir it is absent. No *.auth anywhere else in /usr, none on the ESP but
                       the three auto-enrollment files below.
  esp-content          ESPD is the whole ESP. Every regular file is read: a file with the shape of an
                       EFI_VARIABLE_AUTHENTICATION_2 with signature lists (whatever its name) is allowed only as
                       loader/keys/auto/PK.auth, KEK.auth and db.auth (what bootctl writes for Secure Boot
                       auto-enrollment), each with exactly one EFI_CERT_X509 list of one entry, that entry the build's
                       signing certificate (--sb-cert, the certificate build-image.sh signs the UKIs with, compared as
                       DER), so the same certificate in all three; all three present (esp-enroll=3). Refused: any other
                       file of that shape, anything of that shape elsewhere under loader/keys/ (systemd-boot enrolls
                       loader/keys/auto/dbx.auth too), a lab tag file (a path under loader/ starting with
                       foilbird-lab: a host writes it into a lab VM's ESP, never into a build), a file whose sha256
                       is a payload of the history, two paths that
                       are the same on vfat (case-insensitive), a case variant of an auto-enrollment path.
  boot-image-list      the rows of this build's boot PE (systemd-boot = ESP EFI/systemd/systemd-bootx64.efi, fallback =
                       ESP EFI/BOOT/BOOTX64.EFI, recovery = --recovery-uki) are in the boot-images of /usr. Missing rows
                       are printed as a block to append to the deployment's boot-images ("  append <row>"), and the
                       build fails: the tool never writes the input, the rerun with the block appended passes. With
                       --lab (build-image.sh passes it only for its own --lab) the missing rows are printed and not
                       required: a lab image is never published.
                       --boot-deb DEB (the foilbird-boot-efi .deb the image installed): the systemd-boot of its data
                       archive (unsigned) has the Authenticode of both signed copies on the ESP, so a row taken from
                       the package (its sha256 listed in the tree) is the row of the signed file a node boots.
  boot-image-collision every EFI_CERT_SHA256 entry of every payload in /usr differs from the Authenticode SHA-256 of
                       every PE this build ships (--uki, --recovery-uki, both systemd-boot copies on the ESP, every
                       ESP EFI/Linux/*.efi) and from every boot-images row. A dbx entry equal to one of them would make
                       the firmware refuse to boot it after the update.
  collision-control    a payload made here whose one entry is the Authenticode of --uki must be found as a collision;
                       anything else means the check above does not work.
  db-cert-revocation   every list of every payload in /usr that parses (one that does not fails payload-shape): an
                       EFI_CERT_X509 entry whose certificate is the build's db certificate (--sb-cert, compared as DER,
                       whatever the owner GUID) would revoke the boot chain the node booted with; a list of a type other
                       than EFI_CERT_SHA256 and EFI_CERT_X509 is one the node's check does not compare and refuses
                       (revokes-boot-chain-unchecked). Both fail a product build; with --lab each is printed as reported
                       (lab build). Payloads without --sb-cert fail. The certificate is printed by the sha256 of its DER
                       (it is not parsed).
  db-cert-control      a payload made here with one EFI_CERT_X509 entry equal to --sb-cert must be found by the same
                       matcher, in product and lab builds alike; without --sb-cert the control cannot fire and fails.
rows (before build-image.sh, once the recovery UKI is built): the boot-images of this release, so that a build with a
history needs one pass. FILE (a new file) = the boot-images of PREV (a previous history directory, byte for byte; none =
empty) and, after them, the rows of this release's boot PE that PREV does not list, each "<sha256> <role> since=V":
systemd-boot and fallback = the Authenticode of the systemd-boot in --boot-deb (the signed ESP copies have the same
hash, which mode image checks on the finished image), recovery = the Authenticode of --recovery-uki (the file the build
copies to the ESP). The same Authenticode code as mode image, so its boot-image-list check finds these rows. A PREV
boot-images whose last row has no newline is refused: appending to it would change its bytes.
Authenticode (PE/COFF): the image without the CheckSum field and the certificate-table directory entry, the headers,
the sections in file order (PointerToRawData), then the bytes after the last section up to the certificate table, which
must be the end of the file. Signing adds the table and changes the excluded fields only, so a signed file has the hash
of the file before signing when that file's size is a multiple of 8; a signer that pads a shorter file to 8 bytes
before the table changes the hashed tail. The gate hashes the files the build ships (signed), which is what firmware
compares; --boot-deb requires the unsigned package file to have the same hash, as it is.

Last line "SB-HISTORY-GATE PASS mode=<mode> ..." or "SB-HISTORY-GATE FAIL mode=<mode> <checks>"; exit 0 on PASS, 1 on
FAIL, 2 on a usage error or an input that cannot be read. --selftest: synthetic directories, payloads and PE images, and
the shared history fixtures (images/debian/mkosi/tools/fixtures/sb-history: good-*.txt parse, bad-*.txt do not; the
runtime parser's test reads the same files and must give the same verdict; good-db-row.txt parses, and history-files
refuses it in a directory); last line "SB-HISTORY-GATE SELFTEST PASS|FAIL n/m".
No shell, no third-party modules (python3 -I); fsck.erofs (erofs-utils) for --usr-image.
"""
import base64
import hashlib
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

SB_DIR = "usr/share/foilbird/secureboot"
ROWS_MAX = 4096
PAYLOADS_MAX = 64
PAYLOAD_MAX = 1 << 20
ROLES = ("systemd-boot", "fallback", "recovery")
ESP_BOOT = "EFI/systemd/systemd-bootx64.efi"
ESP_FALLBACK = "EFI/BOOT/BOOTX64.EFI"
ESP_LINUX = "EFI/Linux"
ESP_KEYS = "loader/keys/"
ESP_ENROLL = ("loader/keys/auto/PK.auth", "loader/keys/auto/KEK.auth", "loader/keys/auto/db.auth")
# EFI_CERT_TYPE_PKCS7_GUID 4aafd29d-68df-49ee-8aa9-347d375665a7 and EFI_CERT_SHA256_GUID
# c1c41626-504c-4092-aca9-41f936934328, little-endian bytes
PKCS7_GUID = bytes.fromhex("9dd2af4adf68ee498aa9347d375665a7")
CERT_SHA256_GUID = bytes.fromhex("2616c4c14c509240aca941f936934328")
# EFI_CERT_X509_GUID a5c059a1-94e4-4aa7-87b5-ab155c2bf072, little-endian bytes
CERT_X509_GUID = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
# EFI_CERT_X509_SHA256_GUID 3bd2a492-96c0-4079-b420-fcf98ef103ed, little-endian bytes (as foil-var-epoch-test.c has them)
CERT_X509_SHA256_GUID = bytes.fromhex("92a4d23bc0967940b420fcf98ef103ed")
# names of list types in the lines of db-cert-revocation; any other type is printed as unknown with its GUID
LIST_NAMES = {CERT_SHA256_GUID: "SHA256", CERT_X509_GUID: "X509", CERT_X509_SHA256_GUID: "X509_SHA256"}
VER_EXTRA = b".~^_+-"
HEX = b"0123456789abcdef"
TOP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
FIXTURES = os.path.join(TOP, "images", "debian", "mkosi", "tools", "fixtures", "sb-history")


class Unreadable(Exception):
    """an input that cannot be read or unpacked: exit 2, never a PASS"""


class Report:
    def __init__(self, quiet=False):
        self.bad, self.lines, self.quiet = [], [], quiet

    def _out(self, s):
        self.lines.append(s)
        if not self.quiet:
            print(s)

    def ok(self, check, text):
        self._out("  ok   %-20s %s" % (check, text))

    def fail(self, check, text):
        self.bad.append(check)
        self._out("  FAIL %-20s %s" % (check, text))

    def note(self, text):
        self._out("  info %s" % text)

    def failed(self):
        return sorted(set(self.bad))


# ---- the row files ----------------------------------------------------------------------------------------------------
def is_hex64(s):
    return len(s) == 64 and all(c in HEX for c in s)


def valid_ver(v):
    return 0 < len(v) < 64 and all((c < 128 and chr(c).isalnum()) or c in VER_EXTRA for c in v)


def split_rows(data):
    """the lines of data as the runtime reader splits them: on '\\n', no line after a final '\\n'"""
    out, pos = [], 0
    while pos < len(data):
        e = data.find(b"\n", pos)
        out.append(data[pos:e] if e >= 0 else data[pos:])
        pos = e + 1 if e >= 0 else len(data)
    return out


def parse_rows(data, kinds, what):
    """(rows, None) or (None, why); a row = (kind, sha, since, line bytes). kinds: the accepted middle/first field.
    history: "<var> <sha256> since=<version>" (key = sha); boot-images: "<sha256> <role> since=<version>" (key = sha+role)"""
    if b"\0" in data:
        return None, "a NUL byte"
    rows, seen = [], set()
    for ln, line in enumerate(split_rows(data), 1):
        f = line.split(b" ")
        if len(f) != 3:
            return None, "line %d: not %s" % (ln, what)
        if what.startswith("<var>"):
            kind, sha, since = f
            if kind not in kinds:
                return None, "line %d: unknown variable" % ln
        else:
            sha, kind, since = f
        if not is_hex64(sha):
            return None, "line %d: not a sha256" % ln
        if what.startswith("<sha256>") and kind not in kinds:
            return None, "line %d: unknown role" % ln
        if not since.startswith(b"since=") or not valid_ver(since[6:]):
            return None, "line %d: no since=<version>" % ln
        key = sha if what.startswith("<var>") else (sha, kind)
        if key in seen:
            return None, "line %d: sha256 listed twice" % ln
        if len(seen) == ROWS_MAX:
            return None, "more than %d lines" % ROWS_MAX
        seen.add(key)
        rows.append((kind.decode(), sha.decode(), since[6:].decode(), line))
    return rows, None


def parse_history(data):
    return parse_rows(data, (b"dbx", b"db"), "<var> <sha256> since=<version>")


def parse_boot_images(data):
    return parse_rows(data, tuple(r.encode() for r in ROLES), "<sha256> <role> since=<version>")


# ---- payloads ---------------------------------------------------------------------------------------------------------
def esl_parse(b):
    """[(type guid, signature size, [entries])] of an EFI_SIGNATURE_LIST chain, or raise ValueError (the reader's rules)"""
    out, off = [], 0
    while off < len(b):
        k = len(out) + 1
        if len(b) - off < 28:
            raise ValueError("signature list %d: header cut" % k)
        lsz, hsz, ssz = struct.unpack_from("<III", b, off + 16)
        if lsz < 28 + hsz:
            raise ValueError("signature list %d: size %d below its header" % (k, lsz))
        if ssz < 16:
            raise ValueError("signature list %d: signature size %d" % (k, ssz))
        if lsz > len(b) - off:
            raise ValueError("signature list %d: size %d past the data" % (k, lsz))
        body = lsz - 28 - hsz
        if body % ssz:
            raise ValueError("signature list %d: %d bytes are not whole entries of %d" % (k, body, ssz))
        if not body:
            raise ValueError("signature list %d: no entries" % k)
        start = off + 28 + hsz
        out.append((b[off:off + 16], ssz, [b[start + i * ssz:start + (i + 1) * ssz] for i in range(body // ssz)]))
        off += lsz
    return out


def auth2_payload(a):
    """the signature-list bytes of an EFI_VARIABLE_AUTHENTICATION_2 buffer, or raise ValueError (the reader's rules)"""
    if len(a) < 16 + 24:
        raise ValueError("authenticated variable: %d bytes, cut" % len(a))
    dw, rev, typ = struct.unpack_from("<IHH", a, 16)
    if dw < 24 or dw > len(a) - 16:
        raise ValueError("authenticated variable: certificate length %d" % dw)
    if rev != 0x0200:
        raise ValueError("authenticated variable: certificate revision 0x%04x" % rev)
    if typ != 0x0EF1:
        raise ValueError("authenticated variable: certificate type 0x%04x" % typ)
    if a[24:40] != PKCS7_GUID:
        raise ValueError("authenticated variable: certificate is not PKCS7")
    return a[16 + dw:]


def payload_lists(a):
    """the lists of a payload with this build's extra rules: at least one list, EFI_CERT_SHA256 entries of 48 bytes"""
    lists = esl_parse(auth2_payload(a))
    if not lists:
        raise ValueError("no signature list")
    for i, (t, ssz, _) in enumerate(lists, 1):
        if t == CERT_SHA256_GUID and ssz != 48:
            raise ValueError("signature list %d: EFI_CERT_SHA256 with signature size %d" % (i, ssz))
    return lists


def sha256_entries(lists):
    """[(list number, entry number, hex)] of every EFI_CERT_SHA256 entry"""
    return [(i, j, e[16:48].hex()) for i, (t, _, es) in enumerate(lists, 1) if t == CERT_SHA256_GUID
            for j, e in enumerate(es, 1)]


def make_payload(hashes, owner=bytes(16)):
    """an EFI_VARIABLE_AUTHENTICATION_2 buffer with an empty PKCS7 certificate and one EFI_CERT_SHA256 list"""
    body = b"".join(owner + bytes.fromhex(h) for h in hashes)
    esl = CERT_SHA256_GUID + struct.pack("<III", 28 + len(body), 0, 48) + body
    return bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + PKCS7_GUID + esl


def guid_str(b):
    """the text form of a little-endian GUID"""
    return "%08x-%04x-%04x-%s-%s" % (struct.unpack("<IHH", b[:8]) + (b[8:10].hex(), b[10:16].hex()))


def db_cert_hits(payloads, cert):
    """(EFI_CERT_X509 entries equal to cert [(payload, list, entry)], lists of a type the node does not compare
    [(payload, list, name, guid)], X509 entries, lists of other types) of every list of every payload; cert None: no hit"""
    hits, other, nx, no = [], [], 0, 0
    for name, lists in payloads:
        for i, (t, _, es) in enumerate(lists, 1):
            if t == CERT_X509_GUID:
                for j, e in enumerate(es, 1):
                    nx += 1
                    if cert is not None and e[16:] == cert:
                        hits.append((name, i, j))
            elif t != CERT_SHA256_GUID:
                no += 1
                other.append((name, i, LIST_NAMES.get(t, "unknown"), guid_str(t)))
    return hits, other, nx, no


def x509_payload(certs, owner=bytes(16)):
    """an EFI_VARIABLE_AUTHENTICATION_2 buffer with an empty PKCS7 certificate and one EFI_CERT_X509 list (same-size certs)"""
    body = b"".join(owner + c for c in certs)
    esl = CERT_X509_GUID + struct.pack("<III", 28 + len(body), 0, 16 + len(certs[0])) + body
    return bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + PKCS7_GUID + esl


# ---- Authenticode -----------------------------------------------------------------------------------------------------
def authenticode(img):
    """the Authenticode SHA-256 of a PE32 / PE32+ image (hex), or raise ValueError"""
    n = len(img)
    if n < 0x40 or img[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe, = struct.unpack_from("<I", img, 0x3C)
    if pe + 24 > n or img[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    nsec, = struct.unpack_from("<H", img, pe + 6)
    optsz, = struct.unpack_from("<H", img, pe + 20)
    oh = pe + 24
    if optsz < 2 or oh + optsz > n:
        raise ValueError("optional header cut")
    magic, = struct.unpack_from("<H", img, oh)
    if magic == 0x10B:
        dd, nrva_at = oh + 96, oh + 92
    elif magic == 0x20B:
        dd, nrva_at = oh + 112, oh + 108
    else:
        raise ValueError("optional header magic 0x%04x" % magic)
    if nrva_at + 4 > oh + optsz:
        raise ValueError("optional header cut")
    nrva, = struct.unpack_from("<I", img, nrva_at)
    if nrva < 5 or dd + 40 > oh + optsz:
        raise ValueError("no certificate table entry")
    cks, cdir = oh + 64, dd + 32
    hdrs, = struct.unpack_from("<I", img, oh + 60)
    tab = oh + optsz
    if tab + 40 * nsec > n or hdrs > n or hdrs < tab + 40 * nsec:
        raise ValueError("SizeOfHeaders %d does not cover the section table" % hdrs)
    caddr, csize = struct.unpack_from("<II", img, cdir)
    h = hashlib.sha256()
    h.update(img[:cks])
    h.update(img[cks + 4:cdir])
    h.update(img[cdir + 8:hdrs])
    secs = []
    for s in range(nsec):
        rsize, ptr = struct.unpack_from("<II", img, tab + 40 * s + 16)
        if rsize:
            if ptr + rsize > n:
                raise ValueError("section %d runs past the end of the file" % (s + 1))
            secs.append((ptr, rsize))
    total = hdrs
    for ptr, rsize in sorted(secs):
        h.update(img[ptr:ptr + rsize])
        total += rsize
    end = n
    if csize:
        if caddr + csize != n:
            raise ValueError("the certificate table is not at the end of the file")
        if caddr < total:
            raise ValueError("the certificate table overlaps the hashed data")
        end = caddr
    if end > total:
        h.update(img[total:end])
    return h.hexdigest()


# ---- the directory ----------------------------------------------------------------------------------------------------
def sha256(b):
    return hashlib.sha256(b).hexdigest()


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def _open_dir(name, dir_fd=None):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)


def _read_at(dfd, name, limit):
    """the bytes of a regular file in the directory dfd, opened without following a symlink and checked on its open
    descriptor (so what is checked is what was read); None if it is not a regular file, "big" if over limit bytes"""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > limit:
            return "big"
        chunks, n = [], 0
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            chunks.append(b)
            n += len(b)
            if n > limit:
                return "big"
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_dir(rep, d, label):
    """{'history': bytes, 'boot-images': bytes, 'dbx': {name: bytes}} of a history directory, read once through
    directory descriptors without following any symlink (a symlink, fifo or device is refused, never read); every
    rule of history-files on its shape reported; None when it cannot be used at all. The checks and the copy into the
    image both use these bytes, never the directory again."""
    try:
        dfd = _open_dir(d)
    except OSError as x:
        rep.fail("history-files", "%s %s: not a directory (%s)" % (label, d, x.strerror))
        return None
    out, good = {"dbx": {}}, True
    try:
        for name in sorted(os.listdir(dfd)):
            m = os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode
            if name in ("history", "boot-images"):
                data = _read_at(dfd, name, PAYLOAD_MAX)
                if not isinstance(data, bytes):
                    rep.fail("history-files", "%s %s: %s" % (label, name, "more than %d bytes" % PAYLOAD_MAX if data == "big" else "not a regular file"))
                    good = False
                    continue
                out[name] = data
            elif name == "dbx" and stat.S_ISDIR(m):
                try:
                    xfd = _open_dir(name, dir_fd=dfd)
                except OSError as x:
                    rep.fail("history-files", "%s dbx/: not a directory (%s)" % (label, x.strerror))
                    good = False
                    continue
                try:
                    for f in sorted(os.listdir(xfd)):
                        data = _read_at(xfd, f, PAYLOAD_MAX)
                        if data is None:
                            rep.fail("history-files", "%s dbx/%s: not a regular file" % (label, f))
                            good = False
                        elif data == "big":
                            rep.fail("payload-shape", "%s dbx/%s: more than %d bytes" % (label, f, PAYLOAD_MAX))
                            good = False
                        else:
                            out["dbx"][f] = data
                finally:
                    os.close(xfd)
                if len(out["dbx"]) > PAYLOADS_MAX:
                    rep.fail("payload-shape", "%s dbx/: %d payloads, at most %d" % (label, len(out["dbx"]), PAYLOADS_MAX))
                    good = False
            elif name == "db":
                rep.fail("history-files", "%s db/: db is not updated by this release" % label)
                good = False
            else:
                rep.fail("history-files", "%s %s: not part of a history directory" % (label, name))
                good = False
    finally:
        os.close(dfd)
    for name in ("history", "boot-images"):
        if name not in out and good:
            rep.fail("history-files", "%s: no %s" % (label, name))
            good = False
    return out if good else None


def check_dir(rep, d, label):
    """the checks of one directory alone; (files, history rows, boot-images rows) or None"""
    files = read_dir(rep, d, label)
    if files is None:
        return None
    hist, why = parse_history(files["history"])
    if why:
        rep.fail("history-format", "%s history: %s" % (label, why))
    boot, bwhy = parse_boot_images(files["boot-images"])
    if bwhy:
        rep.fail("boot-image-list", "%s boot-images: %s" % (label, bwhy))
    bad = len(rep.bad)
    for name, data in files["dbx"].items():
        if not (name.endswith(".auth") and is_hex64(name[:-5].encode())):
            rep.fail("payload-name", "%s dbx/%s: not <sha256>.auth" % (label, name))
        elif sha256(data) != name[:-5]:
            rep.fail("payload-name", "%s dbx/%s: sha256 of the file is %s" % (label, name, sha256(data)))
        try:
            payload_lists(data)
        except ValueError as x:
            rep.fail("payload-shape", "%s dbx/%s: %s" % (label, name, x))
    if hist is not None:
        db = [r for r in hist if r[0] == "db"]
        for r in db:
            rep.fail("history-files", "%s history: db row %s: db is not updated by this release" % (label, r[1]))
        rows = {r[1] + ".auth" for r in hist if r[0] == "dbx"}
        names = set(files["dbx"])
        for n in sorted(names - rows):
            rep.fail("history-files", "%s dbx/%s: no dbx row in history" % (label, n))
        for n in sorted(rows - names):
            rep.fail("history-files", "%s history: dbx row %s has no file dbx/%s" % (label, n[:-5], n))
    if len(rep.bad) == bad and hist is not None:
        rep.ok("payload-name", "%s: %d payload(s), each named by its sha256, %d history row(s)" % (label, len(files["dbx"]), len(hist)))
    if hist is None or boot is None:
        return None
    return files, hist, boot


def manifest_inputs(path):
    """{name: sha256} of the "input file <sha256> <name>" and "keyed input <sha256> <name>" lines of a build-manifest.txt
    (build-manifest.py writes an input of its KEYED_INPUTS, boot-images, as keyed input)"""
    out = {}
    for line in read_file(path).decode("utf-8", "replace").splitlines():
        f = line.split(" ")
        if len(f) == 4 and (f[0], f[1]) in (("input", "file"), ("keyed", "input")):
            out[f[3]] = f[2]
    return out


def check_input(rep, d, version, prev, first, prev_manifest=None):
    """the input checks; a summary dict on PASS, None otherwise"""
    cur = check_dir(rep, d, "DIR")
    if prev == "none":
        if not first:
            rep.fail("append-only", "--prev none without --first-history: a later release must name the previous history")
        else:
            rep.ok("append-only", "first history of this deployment (--prev none --first-history)")
        p = ({"history": b"", "boot-images": b"", "dbx": {}}, [], [])
        prev_sha = None
    else:
        p = check_dir(rep, prev, "PREV")
        prev_sha = sha256(p[0]["history"]) if p else None
        if p and prev_manifest:
            want = manifest_inputs(prev_manifest)
            got = {"secureboot-history": sha256(p[0]["history"]), "boot-images": sha256(p[0]["boot-images"])}
            got.update({"sb-dbx:" + n[:-5]: sha256(b) for n, b in p[0]["dbx"].items()})
            names = set(got) | {k for k in want if k.startswith("sb-dbx:")} | {"secureboot-history", "boot-images"}
            for k in sorted(names):
                if want.get(k) != got.get(k):
                    rep.fail("append-only", "PREV %s: sha256 %s, the previous manifest records %s" % (k, got.get(k, "-"), want.get(k, "-")))
            if all(want.get(k) == got.get(k) for k in names):
                rep.ok("append-only", "PREV = the previous manifest (%d input lines)" % len(names))
    if cur is None or p is None:
        return None
    (cf, ch, cb), (pf, ph, pb) = cur, p
    bad = len(rep.bad)
    for what, crow, prow in (("history", ch, ph), ("boot-images", cb, pb)):
        if [r[3] for r in crow[:len(prow)]] != [r[3] for r in prow]:
            i = next((k for k in range(len(prow)) if k >= len(crow) or crow[k][3] != prow[k][3]), len(prow))
            rep.fail("append-only", "%s: row %d of the previous release is %s here" % (
                what, i + 1, "missing" if i >= len(crow) else "changed"))
    for n, b in sorted(pf["dbx"].items()):
        if n not in cf["dbx"]:
            rep.fail("append-only", "dbx/%s of the previous release is missing" % n)
        elif sha256(cf["dbx"][n]) != sha256(b):
            rep.fail("append-only", "dbx/%s differs from the previous release's (sha256 %s, was %s)" % (
                n, sha256(cf["dbx"][n]), sha256(b)))
    if len(rep.bad) == bad and prev != "none":
        rep.ok("append-only", "previous rows are the first rows: history %d of %d, boot-images %d of %d, payloads %d kept" % (
            len(ph), len(ch), len(pb), len(cb), len(pf["dbx"])))
    newrows = [("history", r) for r in ch[len(ph):]] + [("boot-images", r) for r in cb[len(pb):]]
    wrong = [(w, r) for w, r in newrows if r[2] != version]
    for w, r in wrong:
        rep.fail("since-version", "%s: new row %s has since=%s, this build is %s" % (w, r[3].decode(), r[2], version))
    if not wrong:
        rep.ok("since-version", "%d new row(s), each since=%s" % (len(newrows), version))
    rep.note("history-sha256 %s" % sha256(cf["history"]))
    rep.note("boot-images-sha256 %s" % sha256(cf["boot-images"]))
    rep.note("prev-history-sha256 %s" % (prev_sha or "none"))
    rep.note("prev-boot-images-sha256 %s" % (sha256(pf["boot-images"]) if prev != "none" else "none"))
    if rep.bad:
        return None
    return {"rows": len(ch), "new": len(ch) - len(ph), "prev": prev_sha[:16] if prev_sha else "none",
            "payloads": len(cf["dbx"]), "boot-images": len(cb), "_files": cf}


def write_files(files, gen):
    """the checked bytes into GEN/usr/share/foilbird/secureboot: files 0644, directories 0755, dbx/ only with payloads"""
    dst = os.path.join(gen, SB_DIR)
    if os.path.lexists(dst):
        raise Unreadable("%s exists already" % dst)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    os.mkdir(dst)
    os.chmod(dst, 0o755)

    def put(path, data):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(path, 0o644)
    for name in ("history", "boot-images"):
        put(os.path.join(dst, name), files[name])
    if files["dbx"]:
        os.mkdir(os.path.join(dst, "dbx"))
        os.chmod(os.path.join(dst, "dbx"), 0o755)
        for f, data in sorted(files["dbx"].items()):
            put(os.path.join(dst, "dbx", f), data)


def copy_dir(d, gen):
    """a history directory into GEN as the input mode writes it (selftest trees)"""
    files = read_dir(Report(quiet=True), d, "DIR")
    if files is None:
        raise Unreadable("%s: not a history directory" % d)
    write_files(files, gen)


# ---- image ------------------------------------------------------------------------------------------------------------
def tree(top):
    """{relative path: ('d', mode) | ('f', mode, sha256) | ('l', target)} of a directory, top itself excluded"""
    out = {}
    for base, dirs, files in os.walk(top):
        for n in dirs + files:
            p = os.path.join(base, n)
            r, st = os.path.relpath(p, top), os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[r] = ("l", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[r] = ("d", stat.S_IMODE(st.st_mode))
            else:
                out[r] = ("f", stat.S_IMODE(st.st_mode), sha256(read_file(p)))
    return out


def auth_files(top):
    return sorted(os.path.relpath(os.path.join(b, f), top) for b, _, fs in os.walk(top) for f in fs if f.lower().endswith(".auth"))


def collisions(payloads, targets):
    """[(payload, list, entry, hex, [target names])] of every EFI_CERT_SHA256 entry equal to a target"""
    out = []
    for name, lists in payloads:
        for i, j, hx in sha256_entries(lists):
            if hx in targets:
                out.append((name, i, j, hx, targets[hx]))
    return out


def boot_deb_pe(deb):
    """the systemd-boot of a foilbird-boot-efi .deb (its data archive), read with the reader of tools/stub-gate.py"""
    import importlib.util
    spec = importlib.util.spec_from_file_location("stub_gate", os.path.join(os.path.dirname(os.path.abspath(__file__)), "stub-gate.py"))
    sg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sg)
    return sg.tar_file(sg.member(sg.ar_members(read_file(deb)), "data.tar"), sg.BOOT_PATH)


def boot_rows(rep, version, boot_deb, recuki, prev):
    """(the bytes of the new boot-images, summary) or (None, None): PREV's boot-images first, then this release's rows
    that PREV does not list (systemd-boot, fallback, recovery, in that order)"""
    old = b""
    if prev != "none":
        old = read_file(os.path.join(prev, "boot-images"))
    rows, why = parse_boot_images(old)
    if not why and old and not old.endswith(b"\n"):
        why = "no newline after the last row (the new rows would change it)"
    if why:
        rep.fail("boot-image-list", "previous boot-images: %s" % why)
        return None, None
    try:
        raw = boot_deb_pe(boot_deb) if isinstance(boot_deb, str) else boot_deb
        sd = authenticode(raw)
        rec = authenticode(read_file(recuki) if isinstance(recuki, str) else recuki)
    except (OSError, ValueError, KeyError, struct.error) as x:
        rep.fail("boot-image-list", "cannot hash this release's boot PE: %s" % x)
        return None, None
    have = {(r[1], r[0]) for r in rows}
    new = [(h, role) for role, h in (("systemd-boot", sd), ("fallback", sd), ("recovery", rec)) if (h, role) not in have]
    out = old + "".join("%s %s since=%s\n" % (h, role, version) for h, role in new).encode()
    allrows, why = parse_boot_images(out)
    if why:
        rep.fail("boot-image-list", "new boot-images: %s" % why)
        return None, None
    for h, role in new:
        rep.note("row %s %s since=%s" % (h, role, version))
    rep.ok("boot-image-list", "%d row(s): %d of the previous release, %d new (systemd-boot %s, recovery %s)" % (
        len(allrows), len(rows), len(new), sd[:16], rec[:16]))
    return out, {"rows": len(allrows), "new": len(new), "prev": len(rows)}


def pem_cert_der(path):
    """the DER bytes of the one certificate of a PEM file"""
    lines = read_file(path).decode("ascii", "replace").splitlines()
    try:
        a, b = lines.index("-----BEGIN CERTIFICATE-----"), lines.index("-----END CERTIFICATE-----")
    except ValueError:
        raise Unreadable("%s: no PEM certificate" % path)
    if lines.count("-----BEGIN CERTIFICATE-----") != 1 or b < a:
        raise Unreadable("%s: want exactly one PEM certificate" % path)
    try:
        return base64.b64decode("".join(lines[a + 1:b]), validate=True)
    except ValueError as x:
        raise Unreadable("%s: the PEM certificate does not decode: %s" % (path, x))


def check_esp(rep, espd, payload_names, sb_cert):
    """the whole ESP by content (esp-content); returns (files, auth2-shaped files outside the enroll paths, enroll files)"""
    files = sorted(os.path.relpath(os.path.join(b, f), espd).replace(os.sep, "/") for b, _, fs in os.walk(espd) for f in fs)
    bad = len(rep.bad)
    folded = {}
    for r in files:
        folded.setdefault(r.lower(), []).append(r)
    for k, v in sorted(folded.items()):
        if len(v) > 1:
            rep.fail("esp-content", "ESP %s: %d files are one path on vfat" % (" ".join(v), len(v)))
    for r in files:
        if r.lower().startswith("loader/foilbird-lab"):
            rep.fail("esp-content", "ESP %s: a lab tag file (written into a lab VM's ESP, never part of a build)" % r)
    enroll_low = {e.lower(): e for e in ESP_ENROLL}
    outside, enroll, certs = [], 0, set()
    for r in files:
        data = read_file(os.path.join(espd, r))
        if sha256(data) in payload_names:
            rep.fail("esp-content", "ESP %s: a payload of the history" % r)
        try:
            lists = payload_lists(data)
        except (ValueError, struct.error):
            lists = None
        low = r.lower()
        if low in enroll_low:
            if r != enroll_low[low]:
                rep.fail("esp-content", "ESP %s: a case variant of %s" % (r, enroll_low[low]))
            elif lists is None:
                rep.fail("esp-content", "ESP %s: not an authenticated variable with signature lists" % r)
            elif len(lists) != 1 or lists[0][0] != CERT_X509_GUID or len(lists[0][2]) != 1:
                rep.fail("esp-content", "ESP %s: want one EFI_CERT_X509 list of one entry" % r)
            elif sb_cert is None:
                rep.fail("esp-content", "ESP %s: no --sb-cert to compare the enrolled certificate with" % r)
            elif lists[0][2][0][16:] != sb_cert:
                rep.fail("esp-content", "ESP %s: the certificate is not the build's signing certificate" % r)
            else:
                enroll += 1
                certs.add(lists[0][2][0][16:])
            continue
        if lists is None:
            continue
        outside.append(r)
        if low.startswith(ESP_KEYS):
            rep.fail("esp-content", "ESP %s: an authenticated variable under %s (systemd-boot enrolls from there)" % (r, ESP_KEYS))
        else:
            rep.fail("esp-content", "ESP %s: an authenticated variable with signature lists" % r)
    if enroll != len(ESP_ENROLL):
        rep.fail("esp-content", "auto-enrollment files with the build's certificate: %d, want %d" % (enroll, len(ESP_ENROLL)))
    if len(rep.bad) == bad:
        rep.ok("esp-content", "%d file(s) read; auto-enrollment %d with the build's certificate (%d distinct); other "
               "authenticated variables 0; payloads of the history 0" % (len(files), enroll, len(certs)))
    return len(files), outside, enroll


def check_image(rep, root, espd, uki, recuki, d, version, lab, boot_deb=None, sb_cert=None):
    sbd = os.path.join(root, SB_DIR)
    usr = os.path.join(root, "usr")
    if not os.path.isdir(usr):
        raise Unreadable("%s: no usr/" % root)
    if not os.path.isdir(os.path.join(espd, "EFI")):
        raise Unreadable("%s: no EFI/" % espd)
    present = os.path.lexists(sbd)
    # location
    bad = len(rep.bad)
    if d is None:
        if present:
            rep.fail("location", "%s is in the image, the build gave no history" % SB_DIR)
    else:
        if not present or not stat.S_ISDIR(os.lstat(sbd).st_mode):
            rep.fail("location", "%s is not a directory in the image" % SB_DIR)
        else:
            if stat.S_IMODE(os.lstat(sbd).st_mode) != 0o755:
                rep.fail("location", "%s: mode %o, want 755" % (SB_DIR, stat.S_IMODE(os.lstat(sbd).st_mode)))
            want = {r: (v[0], 0o755) if v[0] == "d" else ("f", 0o644, v[2]) if v[0] == "f" else v for r, v in tree(d).items()}
            got = tree(sbd)
            for r in sorted(set(want) | set(got)):
                if want.get(r) != got.get(r):
                    rep.fail("location", "%s/%s: in the image %s, the input %s" % (SB_DIR, r, got.get(r, "absent"), want.get(r, "absent")))
    inside = os.path.relpath(os.path.join(sbd, "dbx"), root)
    elsewhere = [a for a in auth_files(root) if d is None or os.path.dirname(a) != inside]
    for a in elsewhere:
        rep.fail("location", "/%s: a .auth outside the history directory" % a)
    esp_auth = [a for a in auth_files(espd) if a.replace(os.sep, "/") not in ESP_ENROLL]
    for a in esp_auth:
        rep.fail("location", "ESP %s: a .auth on the ESP" % a)
    if len(rep.bad) == bad:
        rep.ok("location", "%s %s; .auth elsewhere in /usr 0, on the ESP 0 but the auto-enrollment files" % (
            SB_DIR, "== the input" if d else "absent"))
    names = set()
    if d is not None and os.path.isdir(os.path.join(sbd, "dbx")):
        names = {f[:-5] for f in os.listdir(os.path.join(sbd, "dbx")) if f.endswith(".auth")}
    esp_files, esp_other, esp_enroll = check_esp(rep, espd, names, sb_cert)
    # the PE of this build
    pes = [("slot UKI", uki), ("recovery UKI", recuki), ("ESP " + ESP_BOOT, os.path.join(espd, ESP_BOOT)),
           ("ESP " + ESP_FALLBACK, os.path.join(espd, ESP_FALLBACK))]
    linux = os.path.join(espd, ESP_LINUX)
    pes += [("ESP %s/%s" % (ESP_LINUX, f), os.path.join(linux, f)) for f in sorted(os.listdir(linux)) if f.lower().endswith(".efi")] \
        if os.path.isdir(linux) else []
    ac, targets = {}, {}
    for name, path in pes:
        try:
            ac[name] = authenticode(read_file(path))
        except (OSError, ValueError, struct.error) as x:
            rep.fail("boot-image-collision", "%s (%s): %s" % (name, path, x))
            continue
        targets.setdefault(ac[name], []).append(name)
    if boot_deb is not None:
        # the unsigned file as it is: a signed copy must have its hash. A signer that pads a file whose size is not a
        # multiple of 8 before the certificate table gives another hash, and that is a FAIL here too
        try:
            raw = boot_deb_pe(boot_deb) if isinstance(boot_deb, str) else boot_deb
            forms = {"as-is": authenticode(raw)}
        except (OSError, ValueError, KeyError, struct.error) as x:
            forms = None
            rep.fail("boot-image-list", "--boot-deb %s: %s" % (boot_deb if isinstance(boot_deb, str) else "(bytes)", x))
        if forms is not None:
            esp = [n for n in ("ESP " + ESP_BOOT, "ESP " + ESP_FALLBACK) if n in ac]
            how = {n: [k for k, v in forms.items() if v == ac[n]] for n in esp}
            if len(esp) != 2 or not all(how.values()):
                rep.fail("boot-image-list", "systemd-boot of the package %s, %s" % (
                    " ".join("%s %s" % (k, v[:16]) for k, v in forms.items()),
                    ", ".join("%s %s" % (n, ac[n][:16]) for n in esp) or "no ESP copy read"))
            else:
                rep.ok("boot-image-list", "systemd-boot of the package (unsigned) = both ESP copies (signed): %s" % ", ".join(
                    "%s %s %s" % (n, how[n][0], ac[n][:16]) for n in esp))
    # boot-images rows of this build
    roles = (("systemd-boot", "ESP " + ESP_BOOT), ("fallback", "ESP " + ESP_FALLBACK), ("recovery", "recovery UKI"))
    boot = []
    nboot = 0
    if d is not None and present:
        try:
            boot, why = parse_boot_images(read_file(os.path.join(sbd, "boot-images")))
        except OSError as x:
            boot, why = None, str(x)
        if why:
            rep.fail("boot-image-list", "image boot-images: %s" % why)
            boot = []
        nboot = len(boot)
        have = {(r[1], r[0]) for r in boot}
        missing = [(ac[n], role) for role, n in roles if n in ac and (ac[n], role) not in have]
        for sha, role in missing:
            rep.note("append %s %s since=%s" % (sha, role, version))
        if missing and not lab:
            rep.fail("boot-image-list", "missing=%d: this build's boot PE are not in boot-images; append the block above to "
                     "the deployment's boot-images and build again" % len(missing))
        elif missing:
            rep.ok("boot-image-list", "missing=%d (%s) lab build: reported, not required" % (len(missing), " ".join(r for _, r in missing)))
        else:
            rep.ok("boot-image-list", "missing=0 (%d row(s), this build's systemd-boot, fallback and recovery listed)" % len(boot))
        for r in boot:
            targets.setdefault(r[1], []).append("boot-images row %s since=%s" % (r[0], r[2]))
    # payloads in /usr
    payloads = []
    dbx = os.path.join(sbd, "dbx")
    if d is not None and os.path.isdir(dbx):
        for f in sorted(os.listdir(dbx)):
            try:
                payloads.append((f, payload_lists(read_file(os.path.join(dbx, f)))))
            except (OSError, ValueError, struct.error) as x:
                rep.fail("payload-shape", "image dbx/%s: %s" % (f, x))
    entries = sum(len(sha256_entries(l)) for _, l in payloads)
    hits = collisions(payloads, targets)
    for name, i, j, hx, who in hits:
        rep.fail("boot-image-collision", "dbx/%s list %d entry %d %s = the Authenticode of %s" % (name, i, j, hx, ", ".join(who)))
    if not hits:
        rep.ok("boot-image-collision", "%d entr(y/ies) of %d payload(s) against %d PE and %d boot-images row(s): 0" % (
            entries, len(payloads), len(ac), len(boot)))
    # the control
    fired = False
    if "slot UKI" in ac:
        ctl = collisions([("control", payload_lists(make_payload([ac["slot UKI"]])))], targets)
        fired = any("slot UKI" in who for *_, who in ctl)
    if fired:
        rep.ok("collision-control", "a payload with the Authenticode of the slot UKI is found as a collision")
    else:
        rep.fail("collision-control", "a payload with the Authenticode of the slot UKI was not found: control did not fire")
    # the db certificate of this build and the list types the node compares
    bad = len(rep.bad)
    dh = sha256(sb_cert) if sb_cert is not None else "none"
    chits, other, nx, no = db_cert_hits(payloads, sb_cert)
    if payloads and sb_cert is None:
        rep.fail("db-cert-revocation", "%d payload(s) and no --sb-cert to compare their X509 entries with" % len(payloads))
    for name, i, j in chits:
        t = "dbx/%s list %d entry %d revokes the db certificate of this build (sha256 %s)" % (name, i, j, dh)
        if lab:
            rep.ok("db-cert-revocation", t + ": reported (lab build)")
        else:
            rep.fail("db-cert-revocation", t)
    for name, i, tn, g in other:
        t = "dbx/%s list %d type %s %s: an entry type the node's check does not compare (refused there as " \
            "revokes-boot-chain-unchecked)" % (name, i, tn, g)
        if lab:
            rep.ok("db-cert-revocation", t + ": reported (lab build)")
        else:
            rep.fail("db-cert-revocation", t)
    if len(rep.bad) == bad:
        rep.ok("db-cert-revocation", "%d X509 entr(y/ies), %d list(s) of other types in %d payload(s) against sha256 %s: %d" % (
            nx, no, len(payloads), dh, len(chits) + len(other)))
    # its control: the same matcher on a payload made here
    dfired = False
    if sb_cert is not None:
        h = db_cert_hits([("control", payload_lists(x509_payload([sb_cert])))], sb_cert)[0]
        dfired = h == [("control", 1, 1)]
    if dfired:
        rep.ok("db-cert-control", "a payload with the db certificate of this build (sha256 %s) is found" % dh)
    elif sb_cert is None:
        rep.fail("db-cert-control", "no --sb-cert: control did not fire")
    else:
        rep.fail("db-cert-control", "a payload with the db certificate of this build was not found: control did not fire")
    return {"db-cert": len(chits) + len(other), "db-cert-control": "fired" if dfired else "silent",
            "dir": "present" if present else "absent", "payloads": len(payloads), "boot-images": nboot,
            "pe": len(ac), "entries": entries, "collisions": len(hits), "control": "fired" if fired else "silent",
            "auth-elsewhere": len(elsewhere), "esp-auth": len(set(esp_auth) | set(esp_other)), "esp-files": esp_files,
            "esp-enroll": esp_enroll}


def unpack_usr(img, tmp):
    root = os.path.join(tmp, "root")
    os.mkdir(root)
    try:
        subprocess.run(["fsck.erofs", "--extract=" + os.path.join(root, "usr"), img], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError) as x:
        raise Unreadable("%s: fsck.erofs --extract failed: %s" % (img, x))
    return root


# ---- command line -----------------------------------------------------------------------------------------------------
def usage(msg):
    print("sb-history-gate: %s" % msg, file=sys.stderr)
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


def options(argv, flags, values, repeat=()):
    o, i = {}, 0
    while i < len(argv):
        a = argv[i]
        if a in flags:
            o[a] = True
            i += 1
        elif a in values and i + 1 < len(argv):
            if a in o and a not in repeat:
                raise SystemExit(usage("%s given twice" % a))
            o[a] = argv[i + 1]
            i += 2
        else:
            raise SystemExit(usage("unknown or incomplete option %s" % a))
    return o


def last_line(mode, rep, s, keys):
    if rep.bad or s is None:
        print("SB-HISTORY-GATE FAIL mode=%s %s" % (mode, ",".join(rep.failed()) or "unreadable"))
        return 1
    print("SB-HISTORY-GATE PASS mode=%s %s" % (mode, " ".join("%s=%s" % (k, s[k]) for k in keys)))
    return 0


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    if not argv or argv[0] not in ("input", "image", "rows"):
        return usage("want input, image, rows or --selftest")
    mode, rep = argv[0], Report()
    try:
        if mode == "input":
            o = options(argv[1:], ("--first-history",), ("--dir", "--version", "--prev", "--prev-manifest", "--gen"))
            if not all(k in o for k in ("--dir", "--version", "--prev")):
                return usage("input needs --dir, --version and --prev")
            if not valid_ver(o["--version"].encode()):
                return usage("--version %s is not a version" % o["--version"])
            if o.get("--first-history") and o["--prev"] != "none":
                return usage("--first-history goes with --prev none only")
            if o.get("--prev-manifest") and o["--prev"] == "none":
                return usage("--prev-manifest goes with a previous history directory only")
            s = check_input(rep, o["--dir"], o["--version"], o["--prev"], o.get("--first-history", False), o.get("--prev-manifest"))
            if s is not None and not rep.bad and o.get("--gen"):
                write_files(s["_files"], o["--gen"])
                rep.ok("location", "copied to %s/%s" % (o["--gen"], SB_DIR))
            return last_line(mode, rep, s, ("rows", "new", "prev", "payloads", "boot-images"))
        if mode == "rows":
            o = options(argv[1:], (), ("--version", "--boot-deb", "--recovery-uki", "--prev", "--out"))
            if not all(k in o for k in ("--version", "--boot-deb", "--recovery-uki", "--prev", "--out")):
                return usage("rows needs --version, --boot-deb, --recovery-uki, --prev and --out")
            if not valid_ver(o["--version"].encode()):
                return usage("--version %s is not a version" % o["--version"])
            if os.path.lexists(o["--out"]):
                return usage("--out %s exists" % o["--out"])
            data, s = boot_rows(rep, o["--version"], o["--boot-deb"], o["--recovery-uki"], o["--prev"])
            if data is not None and not rep.bad:
                with open(o["--out"], "xb") as f:
                    f.write(data)
            return last_line(mode, rep, s, ("rows", "new", "prev"))
        o = options(argv[1:], ("--lab",), ("--version", "--usr-image", "--root", "--esp", "--uki", "--recovery-uki", "--dir", "--boot-deb",
                                           "--sb-cert"))
        if not all(k in o for k in ("--version", "--esp", "--uki", "--recovery-uki")) or ("--usr-image" in o) == ("--root" in o):
            return usage("image needs --version, --esp, --uki, --recovery-uki and one of --usr-image, --root")
        if not valid_ver(o["--version"].encode()):
            return usage("--version %s is not a version" % o["--version"])
        with tempfile.TemporaryDirectory(prefix="sb-history-gate-") as tmp:
            root = unpack_usr(o["--usr-image"], tmp) if "--usr-image" in o else o["--root"]
            cert = pem_cert_der(o["--sb-cert"]) if "--sb-cert" in o else None
            s = check_image(rep, root, o["--esp"], o["--uki"], o["--recovery-uki"], o.get("--dir"), o["--version"], o.get("--lab", False),
                            o.get("--boot-deb"), cert)
        return last_line(mode, rep, s, ("dir", "payloads", "boot-images", "pe", "entries", "collisions", "control",
                                        "auth-elsewhere", "esp-auth", "esp-files", "esp-enroll"))
    except (Unreadable, OSError) as x:
        print("sb-history-gate: cannot check: %s" % x, file=sys.stderr)
        print("SB-HISTORY-GATE FAIL mode=%s unreadable" % mode)
        return 2


# ---- selftest ---------------------------------------------------------------------------------------------------------
def make_pe(plus=True, data=(b"\x01" * 0x200, b"\x02" * 0x200), trailer=b"\x03" * 8, checksum=0, cert=None):
    """a synthetic PE: two sections whose table order is the reverse of their file order, a trailer after the last
    section, optionally a certificate table at the end (8-aligned); returns (image, the Authenticode composed by hand)"""
    optsz = 240 if plus else 224
    oh, tab, hdrs = 0x40 + 24, 0x40 + 24 + optsz, 0x200
    img = bytearray(hdrs)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x40)
    img[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HH", img, 0x44, 0x8664 if plus else 0x14C, 2)
    struct.pack_into("<H", img, 0x40 + 20, optsz)
    struct.pack_into("<H", img, oh, 0x20B if plus else 0x10B)
    struct.pack_into("<II", img, oh + 60, hdrs, checksum)
    struct.pack_into("<I", img, oh + (108 if plus else 92), 16)
    ptrs = (hdrs + len(data[1]), hdrs)  # table entry 1 lies after entry 2 in the file
    for s, (name, d, ptr) in enumerate(((b".data", data[0], ptrs[0]), (b".text", data[1], ptrs[1]))):
        e = tab + 40 * s
        img[e:e + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", img, e + 8, len(d), 0x1000 * (s + 1), len(d), ptr)
    img += data[1] + data[0] + trailer
    cdir = oh + (144 if plus else 128)
    ref = hashlib.sha256(bytes(img[:oh + 64]) + bytes(img[oh + 68:cdir]) + bytes(img[cdir + 8:hdrs]) + data[1] + data[0] + trailer).hexdigest()
    if cert is not None:
        struct.pack_into("<II", img, cdir, len(img), len(cert))
        img += cert
    return bytes(img), ref


def write_dir(d, history=b"", boot=b"", dbx=None):
    os.makedirs(d)
    with open(os.path.join(d, "history"), "wb") as f:
        f.write(history)
    with open(os.path.join(d, "boot-images"), "wb") as f:
        f.write(boot)
    if dbx is not None:
        os.mkdir(os.path.join(d, "dbx"))
        for n, b in dbx.items():
            with open(os.path.join(d, "dbx", n), "wb") as f:
                f.write(b)
    return d


def selftest():
    cells = []

    def cell(name, good, detail=""):
        cells.append(good)
        print("%s %-40s %s" % ("ok  " if good else "FAIL", name, detail))

    # shared fixtures: the runtime parser's test reads the same files
    names = sorted(os.listdir(FIXTURES)) if os.path.isdir(FIXTURES) else []
    cell("fixtures present", len([n for n in names if n.startswith("good-")]) >= 3 and len([n for n in names if n.startswith("bad-")]) >= 10,
         "%d files in %s" % (len(names), FIXTURES))
    for n in names:
        rows, why = parse_history(read_file(os.path.join(FIXTURES, n)))
        want = n.startswith("good-")
        cell("fixture " + n, (why is None) == want and (n.startswith(("good-", "bad-")) and n.endswith(".txt")), why or "%d row(s)" % len(rows))
    # parser cells outside the shared set (the runtime reader differs or the case is generated)
    a = sha256(b"a")
    many = "".join("dbx %s since=1\n" % sha256(b"%d" % i) for i in range(ROWS_MAX)).encode()
    cell("4096 rows parse", parse_history(many)[1] is None)
    cell("4097 rows refused", parse_history(many + ("dbx %s since=1\n" % a).encode())[1] == "more than 4096 lines")
    cell("NUL byte refused", parse_history(("dbx %s since=1\n\0" % a).encode())[1] == "a NUL byte")
    cell("non-ASCII version refused", parse_history(("dbx %s since=1\xe9\n" % a).encode("latin-1"))[1] is not None)
    cell("boot-images good", parse_boot_images(("%s systemd-boot since=1\n%s fallback since=1\n" % (a, a)).encode())[1] is None)
    cell("boot-images unknown role", parse_boot_images(("%s shim since=1\n" % a).encode())[1] == "line 1: unknown role")
    cell("boot-images row twice", parse_boot_images(("%s recovery since=1\n%s recovery since=2\n" % (a, a)).encode())[1] == "line 2: sha256 listed twice")

    # payload shape
    good = make_payload([sha256(b"x"), sha256(b"y")])
    lists = payload_lists(good)
    cell("payload good", len(lists) == 1 and [e[2] for e in sha256_entries(lists)] == [sha256(b"x"), sha256(b"y")])

    def shape(b, want):
        try:
            payload_lists(b)
            return False
        except ValueError as x:
            return want in str(x)
    hdr = bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + PKCS7_GUID
    cell("payload cut", shape(good[:39], "cut"))
    cell("payload certificate length", shape(bytes(16) + struct.pack("<IHH", 23, 0x0200, 0x0EF1) + PKCS7_GUID + good[40:], "certificate length"))
    cell("payload certificate past the end", shape(bytes(16) + struct.pack("<IHH", 4096, 0x0200, 0x0EF1) + PKCS7_GUID, "certificate length"))
    cell("payload revision", shape(bytes(16) + struct.pack("<IHH", 24, 0x0100, 0x0EF1) + PKCS7_GUID, "revision"))
    cell("payload type", shape(bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0002) + PKCS7_GUID, "certificate type"))
    cell("payload not PKCS7", shape(bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + bytes(16), "not PKCS7"))
    cell("payload no list", shape(hdr, "no signature list"))
    cell("list header cut", shape(hdr + bytes(27), "header cut"))
    cell("list size below header", shape(hdr + CERT_SHA256_GUID + struct.pack("<III", 20, 0, 48), "below its header"))
    cell("list signature size", shape(hdr + CERT_SHA256_GUID + struct.pack("<III", 28 + 15, 0, 15) + bytes(15), "signature size 15"))
    cell("list past the data", shape(hdr + CERT_SHA256_GUID + struct.pack("<III", 28 + 96, 0, 48) + bytes(48), "past the data"))
    cell("list not whole entries", shape(hdr + CERT_SHA256_GUID + struct.pack("<III", 28 + 50, 0, 48) + bytes(50), "not whole entries"))
    cell("list no entries", shape(hdr + CERT_SHA256_GUID + struct.pack("<III", 28, 0, 48), "no entries"))
    cell("sha256 list entry size", shape(hdr + CERT_SHA256_GUID + struct.pack("<III", 28 + 40, 0, 40) + bytes(40), "EFI_CERT_SHA256"))

    # Authenticode
    cert = struct.pack("<IHH", 16, 0x0200, 0x0002) + bytes(8)
    for plus in (True, False):
        k = "PE32+" if plus else "PE32"
        u, ref = make_pe(plus)
        s, _ = make_pe(plus, checksum=0x1234, cert=cert)
        cell("%s = composed by hand (sections by file order)" % k, authenticode(u) == ref)
        cell("%s signed = unsigned" % k, authenticode(s) == authenticode(u))
        cell("%s checksum not hashed" % k, authenticode(make_pe(plus, checksum=7)[0]) == authenticode(u))
        cell("%s section data hashed" % k, authenticode(make_pe(plus, data=(b"\x01" * 0x200, b"\x04" * 0x200))[0]) != authenticode(u))
        cell("%s bytes after the last section hashed" % k, authenticode(make_pe(plus, trailer=b"\x05" * 8)[0]) != authenticode(u))
        try:
            authenticode(s + b"\0" * 8)
            cell("%s certificate table not last refused" % k, False)
        except ValueError as x:
            cell("%s certificate table not last refused" % k, "not at the end" in str(x))
    # a signer that pads an unsigned file of a size not a multiple of 8 before the table: the hash changes (as it is)
    un, _ = make_pe(True, trailer=b"\x03" * 5)
    padded, _ = make_pe(True, trailer=b"\x03" * 5 + bytes(3), cert=cert)
    cell("unaligned unsigned != padded signed", authenticode(un) != authenticode(padded))
    try:
        authenticode(b"MZ" + bytes(100))
        cell("not a PE refused", False)
    except ValueError:
        cell("not a PE refused", True)

    tmp = tempfile.mkdtemp(prefix="sb-history-gate-selftest-")
    try:
        _selftest_dirs(tmp, cell)
        _selftest_image(tmp, cell)
    finally:
        shutil.rmtree(tmp)
    n, passed = len(cells), sum(cells)
    r = "PASS" if passed == n else "FAIL"
    print("SB-HISTORY-GATE SELFTEST %s %d/%d" % (r, passed, n))
    return 0 if r == "PASS" else 1


def _run_input(d, version="2.0", prev="none", first=True, manifest=None):
    rep = Report(quiet=True)
    s = check_input(rep, d, version, prev, first, manifest)
    return rep, s


def _selftest_dirs(tmp, cell):
    pay_a, pay_b = make_payload([sha256(b"one")]), make_payload([sha256(b"two")])
    name_a, name_b = sha256(pay_a), sha256(pay_b)
    b = sha256(b"boot")
    k = [0]

    def nd(**kw):
        k[0] += 1
        return write_dir(os.path.join(tmp, "d%d" % k[0]), **kw)

    def want(name, d, fail=None, **kw):
        rep, s = _run_input(d, **kw)
        good = (s is not None and not rep.bad) if fail is None else (s is None and fail in rep.bad)
        cell(name, good, "PASS" if s is not None else "FAIL " + ",".join(rep.failed()))

    hist_a = ("dbx %s since=1.0\n" % name_a).encode()
    boot_a = ("%s systemd-boot since=1.0\n" % b).encode()
    prev = nd(history=hist_a, boot=boot_a, dbx={name_a + ".auth": pay_a})
    want("first history good", nd(history=("dbx %s since=2.0\n" % name_a).encode(), dbx={name_a + ".auth": pay_a}))
    want("empty history, prev none", nd())
    want("prev none without --first-history", nd(), "append-only", first=False)
    want("db row refused", nd(history=("db %s since=2.0\n" % name_a).encode()), "history-files")
    dbdir = nd()
    os.mkdir(os.path.join(dbdir, "db"))
    want("db/ refused", dbdir, "history-files")
    want("bad history line", nd(history=("dbx %s\n" % name_a).encode()), "history-format")
    want("file sha != name", nd(history=("dbx %s since=2.0\n" % name_b).encode(), dbx={name_b + ".auth": pay_a}), "payload-name")
    want("name not a sha256", nd(history=("dbx %s since=2.0\n" % name_a).encode(), dbx={name_a.upper() + ".auth": pay_a}), "payload-name")
    want("file without row", nd(dbx={name_a + ".auth": pay_a}), "history-files")
    want("row without file", nd(history=("dbx %s since=2.0\n" % name_a).encode()), "history-files")
    extra = nd()
    open(os.path.join(extra, "README"), "w").close()
    want("extra file", extra, "history-files")
    link = os.path.join(tmp, "link")
    os.makedirs(link)
    os.symlink(os.path.join(prev, "history"), os.path.join(link, "history"))
    open(os.path.join(link, "boot-images"), "w").close()
    want("history a symlink", link, "history-files")
    fifo = nd(history=("dbx %s since=2.0\n" % name_a).encode(), dbx={name_a + ".auth": pay_a})
    os.mkfifo(os.path.join(fifo, "dbx", "pipe.auth"))
    want("fifo in dbx/ refused, never opened for reading", fifo, "history-files")
    lnkdir = os.path.join(tmp, "lnkdir")
    os.symlink(prev, lnkdir)
    want("the directory itself a symlink", lnkdir, "history-files")
    bp = bytearray(pay_a)
    bp[21] = 0x01  # wRevision 0x0100
    want("payload revision", nd(history=("dbx %s since=2.0\n" % sha256(bytes(bp))).encode(), dbx={sha256(bytes(bp)) + ".auth": bytes(bp)}),
         "payload-shape")
    # append-only
    hist_ab = hist_a + ("dbx %s since=2.0\n" % name_b).encode()
    both = {name_a + ".auth": pay_a, name_b + ".auth": pay_b}
    want("prev prefix good", nd(history=hist_ab, boot=boot_a, dbx=both), prev=prev, first=False)
    want("prev row changed", nd(history=hist_ab.replace(b"since=1.0", b"since=1.1"), boot=boot_a, dbx=both), "append-only", prev=prev, first=False)
    want("prev row removed", nd(history=("dbx %s since=2.0\n" % name_b).encode(), boot=boot_a, dbx={name_b + ".auth": pay_b}), "append-only", prev=prev, first=False)
    want("prev boot-images row removed", nd(history=hist_ab, boot=b"", dbx=both), "append-only", prev=prev, first=False)
    want("new row since != version", nd(history=hist_ab.replace(b"since=2.0", b"since=1.5"), boot=boot_a, dbx=both), "since-version", prev=prev, first=False)
    want("new boot-images row since != version", nd(history=hist_ab, boot=boot_a + ("%s recovery since=1.9\n" % b).encode(), dbx=both),
         "since-version", prev=prev, first=False)
    other = make_payload([sha256(b"other")])
    want("prev payload same name, other sha", nd(history=hist_ab, boot=boot_a, dbx={name_a + ".auth": other, name_b + ".auth": pay_b}), "append-only",
         prev=prev, first=False)
    # the previous manifest
    man = os.path.join(tmp, "manifest.txt")
    with open(man, "w") as f:
        f.write("input file %s secureboot-history\ninput file %s boot-images\ninput file %s sb-dbx:%s\nusr file %s 0644 x\n" % (
            sha256(hist_a), sha256(boot_a), sha256(pay_a), name_a, "0" * 64))
    want("prev manifest good", nd(history=hist_ab, boot=boot_a, dbx=both), prev=prev, first=False, manifest=man)
    man_bad = os.path.join(tmp, "manifest2.txt")
    with open(man_bad, "w") as f:
        f.write("input file %s secureboot-history\ninput file %s boot-images\n" % (sha256(hist_a + b"x"), sha256(boot_a)))
    want("prev manifest mismatch", nd(history=hist_ab, boot=boot_a, dbx=both), "append-only", prev=prev, first=False, manifest=man_bad)
    man_short = os.path.join(tmp, "manifest3.txt")
    with open(man_short, "w") as f:
        f.write("input file %s secureboot-history\ninput file %s boot-images\n" % (sha256(hist_a), sha256(boot_a)))
    want("prev manifest without the payload line", nd(history=hist_ab, boot=boot_a, dbx=both), "append-only", prev=prev, first=False, manifest=man_short)
    man_extra = os.path.join(tmp, "manifest-extra.txt")
    with open(man_extra, "w") as f:
        f.write(read_file(man).decode() + "input file %s sb-dbx:%s\n" % (sha256(pay_b), name_b))
    want("prev manifest with an extra payload line", nd(history=hist_ab, boot=boot_a, dbx=both), "append-only", prev=prev, first=False,
         manifest=man_extra)
    # a release build's manifest records boot-images as `keyed input` (build-manifest.py KEYED_INPUTS): read the same way
    man_keyed = os.path.join(tmp, "manifest-keyed.txt")
    with open(man_keyed, "w") as f:
        f.write(read_file(man).decode().replace("input file %s boot-images" % sha256(boot_a), "keyed input %s boot-images" % sha256(boot_a)))
    want("prev manifest, boot-images as keyed input", nd(history=hist_ab, boot=boot_a, dbx=both), prev=prev, first=False, manifest=man_keyed)
    man_keyed_bad = os.path.join(tmp, "manifest-keyed2.txt")
    with open(man_keyed_bad, "w") as f:
        f.write(read_file(man).decode().replace("input file %s boot-images" % sha256(boot_a), "keyed input %s boot-images" % sha256(boot_a + b"x")))
    want("prev manifest, keyed input boot-images of another file", nd(history=hist_ab, boot=boot_a, dbx=both), "append-only", prev=prev,
         first=False, manifest=man_keyed_bad)
    dbrow = nd(history=read_file(os.path.join(FIXTURES, "good-db-row.txt")))
    want("fixture good-db-row.txt in a directory", dbrow, "history-files")
    # usage and the copy
    cell("--first-history with a prev dir is a usage error",
         _main_quiet(["input", "--dir", prev, "--version", "2.0", "--prev", prev, "--first-history"]) == 2)
    gen = os.path.join(tmp, "gen")
    src = nd(history=("dbx %s since=2.0\n" % name_a).encode(), dbx={name_a + ".auth": pay_a})
    rc = _main_quiet(["input", "--dir", src, "--version", "2.0", "--prev", "none", "--first-history", "--gen", gen])
    t = tree(os.path.join(gen, SB_DIR)) if os.path.isdir(os.path.join(gen, SB_DIR)) else {}
    cell("--gen copies 0644/0755", rc == 0 and t == {"history": ("f", 0o644, sha256(read_file(os.path.join(src, "history")))),
                                                     "boot-images": ("f", 0o644, sha256(b"")), "dbx": ("d", 0o755),
                                                     "dbx/" + name_a + ".auth": ("f", 0o644, name_a)}, str(t))


def _main_quiet(argv):
    """main() with its output and usage text thrown away; its exit code (a SystemExit code too)"""
    out, err = sys.stdout, sys.stderr
    with open(os.devnull, "w") as null:
        sys.stdout = sys.stderr = null
        try:
            return main(argv)
        except SystemExit as x:
            return x.code
        finally:
            sys.stdout, sys.stderr = out, err


def _selftest_image(tmp, cell):
    sd_u, _ = make_pe(True, data=(b"\x11" * 0x200, b"\x12" * 0x200))
    cert = struct.pack("<IHH", 16, 0x0200, 0x0002) + bytes(8)
    sd_s, _ = make_pe(True, data=(b"\x11" * 0x200, b"\x12" * 0x200), checksum=9, cert=cert)
    uki, _ = make_pe(True, data=(b"\x21" * 0x200, b"\x22" * 0x200), cert=cert)
    rec, _ = make_pe(True, data=(b"\x31" * 0x200, b"\x32" * 0x200), cert=cert)
    a_sd, a_uki, a_rec = authenticode(sd_s), authenticode(uki), authenticode(rec)
    sbc = b"\x30\x82\x01\x0a" + b"\x5a" * 0x10a   # the build's signing certificate (as DER bytes; not parsed)
    other_c = b"\x30\x82\x01\x0a" + b"\x6b" * 0x10a

    def x509_var(c):
        esl = CERT_X509_GUID + struct.pack("<III", 28 + 16 + len(c), 0, 16 + len(c)) + bytes(16) + c
        return bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + PKCS7_GUID + esl
    enroll = {e: x509_var(sbc) for e in ESP_ENROLL}
    k = [0]

    def layout(sb=None, usr_extra=None, esp_extra=None, boot=sd_s, esp_files=None):
        k[0] += 1
        base = os.path.join(tmp, "img%d" % k[0])
        root, esp = os.path.join(base, "root"), os.path.join(base, "esp")
        os.makedirs(os.path.join(root, "usr", "lib"))
        for p, b in ((ESP_BOOT, boot), (ESP_FALLBACK, boot), (ESP_LINUX + "/slot.efi", uki), (ESP_LINUX + "/recovery.efi", rec)):
            os.makedirs(os.path.dirname(os.path.join(esp, p)), exist_ok=True)
            with open(os.path.join(esp, p), "wb") as f:
                f.write(b)
        for p, b in (("uki.efi", uki), ("rec.efi", rec)):
            with open(os.path.join(base, p), "wb") as f:
                f.write(b)
        if sb is not None:
            copy_dir(sb, root)
        for top, extra in ((root, usr_extra), (esp, esp_extra)):
            if extra:
                with open(os.path.join(top, extra), "wb") as f:
                    f.write(b"x")
        files = dict(enroll)
        files.update(esp_files or {})
        for p, b in files.items():
            if b is None:
                continue
            os.makedirs(os.path.dirname(os.path.join(esp, p)), exist_ok=True)
            with open(os.path.join(esp, p), "wb") as f:
                f.write(b)
        return base, root, esp

    def want(name, base_root_esp, d, fail=None, lab=False, line=None, nocert=False):
        base, root, esp = base_root_esp
        rep = Report(quiet=True)
        s = check_image(rep, root, esp, os.path.join(base, "uki.efi"), os.path.join(base, "rec.efi"), d, "2.0", lab, None,
                        None if nocert else sbc)
        good = (not rep.bad) if fail is None else (fail in rep.bad)
        if line is not None:
            good = good and any(line in l for l in rep.lines)
        cell(name, good, "%s %s" % ("FAIL " + ",".join(rep.failed()) if rep.bad else "PASS", s))
        return s

    s = want("image product: no history", layout(), None)
    cell("image product: pe=6 entries=0 control fired", s["pe"] == 6 and s["entries"] == 0 and s["control"] == "fired"
         and s["dir"] == "absent", str(s))
    want("image product: .auth in /usr", layout(usr_extra="usr/lib/x.auth"), None, "location")
    want("image product: .auth on the ESP", layout(esp_extra="EFI/x.AUTH"), None, "location")
    rows = ("%s systemd-boot since=2.0\n%s fallback since=2.0\n%s recovery since=2.0\n" % (a_sd, a_sd, a_rec)).encode()
    p = make_payload([sha256(b"neutral")])
    full = write_dir(os.path.join(tmp, "full"), history=("dbx %s since=2.0\n" % sha256(p)).encode(), boot=rows, dbx={sha256(p) + ".auth": p})
    want("image product: history dir without --dir", layout(sb=full), None, "location")
    s = want("image with history == input", layout(sb=full), full)
    cell("image with history: payloads=1 entries=1 boot-images=3", s["payloads"] == 1 and s["entries"] == 1 and s["boot-images"] == 3, str(s))
    lay = layout(sb=full)
    with open(os.path.join(lay[1], SB_DIR, "history"), "ab") as f:
        f.write(b" ")
    want("image history differs from the input by one byte", lay, full, "location")
    want("image .auth outside the history dir", layout(sb=full, usr_extra="usr/lib/y.auth"), full, "location")
    norows = write_dir(os.path.join(tmp, "norows"), history=("dbx %s since=2.0\n" % sha256(p)).encode(), boot=b"", dbx={sha256(p) + ".auth": p})
    want("image product: boot rows missing", layout(sb=norows), norows, "boot-image-list", line="append %s recovery since=2.0" % a_rec)
    want("image lab: boot rows missing reported", layout(sb=norows), norows, None, lab=True, line="missing=3 (systemd-boot fallback recovery) lab build: reported, not required")
    hit = make_payload([a_sd])
    hitdir = write_dir(os.path.join(tmp, "hit"), history=("dbx %s since=2.0\n" % sha256(hit)).encode(), boot=rows, dbx={sha256(hit) + ".auth": hit})
    want("image collision with systemd-boot", layout(sb=hitdir), hitdir, "boot-image-collision")
    hitl = write_dir(os.path.join(tmp, "hitl"), history=("dbx %s since=2.0\n" % sha256(hit)).encode(), boot=b"", dbx={sha256(hit) + ".auth": hit})
    want("image lab: collision not relaxed", layout(sb=hitl), hitl, "boot-image-collision", lab=True)
    old = sha256(b"an old recovery UKI")
    hold = make_payload([old])
    olddir = write_dir(os.path.join(tmp, "old"), history=("dbx %s since=2.0\n" % sha256(hold)).encode(),
                       boot=rows + ("%s recovery since=2.0\n" % old).encode(), dbx={sha256(hold) + ".auth": hold})
    want("image collision with a boot-images row only", layout(sb=olddir), olddir, "boot-image-collision")
    lay = layout()
    os.remove(os.path.join(lay[0], "uki.efi"))
    want("image slot UKI unreadable: control does not fire", lay, None, "collision-control")
    cell("signed and unsigned systemd-boot share a row", authenticode(sd_u) == a_sd)
    # a package file of a size not a multiple of 8, signed by a padding signer
    sd5_u, _ = make_pe(True, data=(b"\x11" * 0x200, b"\x12" * 0x200), trailer=b"\x03" * 5)
    sd5_s, _ = make_pe(True, data=(b"\x11" * 0x200, b"\x12" * 0x200), trailer=b"\x03" * 5 + bytes(3), checksum=9, cert=cert)
    for name, pkg, esp_pe, fail, how in (
            ("image package systemd-boot = ESP copies", sd_u, sd_s, None, "as-is"),
            ("image package systemd-boot unaligned, padded when signed", sd5_u, sd5_s, "boot-image-list", None),
            ("image package systemd-boot != ESP copies", uki, sd_s, "boot-image-list", None)):
        base, root, esp = layout(boot=esp_pe)
        rep = Report(quiet=True)
        check_image(rep, root, esp, os.path.join(base, "uki.efi"), os.path.join(base, "rec.efi"), None, "2.0", False, pkg, sbc)
        good = (not rep.bad and any(" %s " % how in l for l in rep.lines)) if fail is None else (fail in rep.bad)
        cell(name, good, ",".join(rep.failed()))
    # mode rows: the boot-images of a release, from the package's systemd-boot and the recovery UKI, in one pass
    def rows_of(version, recovery, prev):
        rep = Report(quiet=True)
        out, s = boot_rows(rep, version, sd_u, recovery, prev)
        return rep, out, s
    rep, out, s = rows_of("2.0", rec, "none")
    cell("rows first release: 3 rows, same text as composed", out == rows and s == {"rows": 3, "new": 3, "prev": 0}, str(s))
    first = write_dir(os.path.join(tmp, "rows1"), history=("dbx %s since=2.0\n" % sha256(p)).encode(), boot=out, dbx={sha256(p) + ".auth": p})
    want("rows first release: the image passes boot-image-list", layout(sb=first), first, None, line="missing=0 (3 row(s)")
    rec3, _ = make_pe(True, data=(b"\x41" * 0x200, b"\x42" * 0x200), cert=cert)
    rep, out3, s = rows_of("3.0", rec3, first)
    cell("rows next release: previous rows first, one new recovery row", out3 is not None and out3.startswith(rows)
         and out3[len(rows):] == ("%s recovery since=3.0\n" % authenticode(rec3)).encode() and s["new"] == 1, str(s))
    rep, same, s = rows_of("3.0", rec, first)
    cell("rows same boot PE again: nothing new", same == rows and s["new"] == 0, str(s))
    bad = write_dir(os.path.join(tmp, "rowsbad"), boot=b"x\n")
    rep, none_, s = rows_of("3.0", rec, bad)
    cell("rows previous boot-images that do not parse refused", none_ is None and "boot-image-list" in rep.bad, ",".join(rep.failed()))
    nonl = write_dir(os.path.join(tmp, "rowsnonl"), boot=rows[:-1])
    rep, none_, s = rows_of("3.0", rec3, nonl)
    cell("rows previous boot-images without a final newline refused", none_ is None and "boot-image-list" in rep.bad
         and any("no newline after the last row" in l for l in rep.lines), ",".join(rep.failed()))
    # the whole ESP by content
    base, root, esp = layout()
    rep = Report(quiet=True)
    s = check_image(rep, root, esp, os.path.join(base, "uki.efi"), os.path.join(base, "rec.efi"), None, "2.0", False, None, sbc)
    cell("esp: auto-enrollment set with the build's certificate", not rep.bad and s["esp-enroll"] == 3 and s["esp-auth"] == 0
         and s["esp-files"] == 7, str(s))
    want("esp: a history payload renamed to EFI/x.bin", layout(sb=full, esp_files={"EFI/x.bin": p}), full, "esp-content")
    want("esp: an unrelated file", layout(esp_files={"EFI/notes.txt": b"not a variable"}), None, None)
    want("esp: an enrollment file under EFI/", layout(esp_files={"EFI/keys/db.bin": enroll[ESP_ENROLL[2]]}), None, "esp-content")
    want("esp: an EFI_CERT_SHA256 list as auto/db.auth", layout(esp_files={ESP_ENROLL[2]: make_payload([sha256(b"z")])}), None, "esp-content")
    want("esp: a foreign certificate as auto/PK.auth", layout(esp_files={ESP_ENROLL[0]: x509_var(other_c)}), None, "esp-content")
    want("esp: loader/keys/auto/dbx.auth", layout(esp_files={"loader/keys/auto/dbx.auth": make_payload([sha256(b"z")])}), None, "esp-content")
    want("esp: a variable under loader/keys/other/", layout(esp_files={"loader/keys/other/x.bin": x509_var(sbc)}), None, "esp-content")
    want("esp: LOADER/keys/auto/db.auth next to the real one", layout(esp_files={"LOADER/keys/auto/db.auth": x509_var(sbc)}), None, "esp-content")
    want("esp: a lab tag file loader/foilbird-lab.crash", layout(esp_files={"loader/foilbird-lab.crash": b"dbx-before-write\n"}), None, "esp-content", line="a lab tag file")
    # the db certificate of this build in the history (db-cert-revocation, db-cert-control)
    dh = sha256(sbc)

    def hist(tag, pl):
        return write_dir(os.path.join(tmp, tag), history=("dbx %s since=2.0\n" % sha256(pl)).encode(), boot=rows, dbx={sha256(pl) + ".auth": pl})

    def lists_var(*ls):
        return bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + PKCS7_GUID + b"".join(ls)

    def esl_of(guid, datas, owner=bytes(16)):
        body = b"".join(owner + x for x in datas)
        return guid + struct.pack("<III", 28 + len(body), 0, 16 + len(datas[0])) + body
    unk = bytes.fromhex("3c2d1e0f5a4b78699687a5b4c3d2e1f0")   # a type GUID of no table: 0f1e2d3c-4b5a-6978-9687-a5b4c3d2e1f0
    pdb = x509_payload([sbc], owner=b"\x01" * 16)   # not byte-equal to the auto-enrollment files (owner zero): esp-content
    dbd = hist("dbc", pdb)
    t = "dbx/%s.auth list 1 entry 1 revokes the db certificate of this build (sha256 %s)" % (sha256(pdb), dh)
    want("db-cert: product, X509 entry = the db certificate", layout(sb=dbd), dbd, "db-cert-revocation", line="FAIL db-cert-revocation   " + t)
    want("db-cert: lab, X509 entry = the db certificate", layout(sb=dbd), dbd, None, lab=True,
         line="ok   db-cert-revocation   " + t + ": reported (lab build)")
    po = x509_payload([sbc], owner=b"\x77" * 16)
    od = hist("dbco", po)
    want("db-cert: product, the db certificate under another owner", layout(sb=od), od, "db-cert-revocation",
         line="dbx/%s.auth list 1 entry 1 revokes the db certificate of this build (sha256 %s)" % (sha256(po), dh))
    p2 = x509_payload([other_c, sbc])
    d2 = hist("dbc2", p2)
    want("db-cert: product, the second entry of an X509 list", layout(sb=d2), d2, "db-cert-revocation",
         line="dbx/%s.auth list 1 entry 2 revokes the db certificate of this build (sha256 %s)" % (sha256(p2), dh))
    pm = lists_var(esl_of(CERT_SHA256_GUID, [bytes.fromhex(sha256(b"neutral"))]), esl_of(CERT_X509_GUID, [sbc]))
    dm = hist("dbcm", pm)
    want("db-cert: product, an SHA256 list then X509 = the db certificate", layout(sb=dm), dm, "db-cert-revocation",
         line="dbx/%s.auth list 2 entry 1 revokes the db certificate of this build (sha256 %s)" % (sha256(pm), dh))
    pa = x509_payload([other_c])
    da = hist("dbca", pa)
    want("db-cert: product, X509 of another certificate", layout(sb=da), da, None,
         line="ok   db-cert-revocation   1 X509 entr(y/ies), 0 list(s) of other types in 1 payload(s) against sha256 %s: 0" % dh)
    for mode, lab, fail, tail in (("product", False, "db-cert-revocation", ""), ("lab", True, None, ": reported (lab build)")):
        for tag, guid, data, txt in (("xs", CERT_X509_SHA256_GUID, bytes(48), "X509_SHA256 3bd2a492-96c0-4079-b420-fcf98ef103ed"),
                                     ("un", unk, bytes(32), "unknown 0f1e2d3c-4b5a-6978-9687-a5b4c3d2e1f0")):
            pt = lists_var(esl_of(guid, [data]))
            dt = hist("dbc%s%s" % (tag, mode), pt)
            want("db-cert: %s, a list of type %s" % (mode, txt.split()[0]), layout(sb=dt), dt, fail, lab=lab,
                 line="dbx/%s.auth list 1 type %s: an entry type the node's check does not compare (refused there as "
                 "revokes-boot-chain-unchecked)%s" % (sha256(pt), txt, tail))
    pc = lists_var(esl_of(CERT_X509_GUID, [other_c, sbc]), esl_of(CERT_X509_SHA256_GUID, [bytes(48)]))
    dc = hist("dbcc", pc)
    want("db-cert: lab, counts of a mixed payload", layout(sb=dc), dc, None, lab=True,
         line="ok   db-cert-revocation   2 X509 entr(y/ies), 1 list(s) of other types in 1 payload(s) against sha256 %s: 2" % dh)
    want("db-cert: a history without --sb-cert", layout(sb=dbd), dbd, "db-cert-revocation", nocert=True,
         line="1 payload(s) and no --sb-cert to compare their X509 entries with")
    want("db-cert-control: no history, no --sb-cert", layout(), None, "db-cert-control", nocert=True, line="no --sb-cert: control did not fire")
    g = globals()
    real = g["db_cert_hits"]
    g["db_cert_hits"] = lambda payloads, cert: ([], [], 0, 0)
    try:
        want("db-cert-control: a matcher that finds nothing", layout(), None, "db-cert-control",
             line="a payload with the db certificate of this build was not found: control did not fire")
    finally:
        g["db_cert_hits"] = real
    s = want("db-cert-control: fires again with the real matcher", layout(), None,
             line="ok   db-cert-control      a payload with the db certificate of this build (sha256 %s) is found" % dh)
    cell("db-cert: no history, 0 found, control fired", s["db-cert"] == 0 and s["db-cert-control"] == "fired", str(s))
    _ = a_uki


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
