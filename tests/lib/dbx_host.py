#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-side reads of a powered-off guest for scenarios/90-dbx.sh: the LUKS2 header of /var from disk.raw and the
Secure Boot variables from the guest's own vars.fd. Read-only, except nothist-file, which writes a new file the caller
names (never vars.fd itself). No third-party modules (python3 -I).

  dbx_host.py luks <disk.raw>
      the GPT partition named "var" (exactly one, else exit 1), both binary LUKS2 headers (offset 0 and hdr_size):
      magic and version 2 of each, equal hdr_size and seqid, equal JSON areas (bytes 4096 .. hdr_size), else exit 1.
      Prints one line: uuid= seqid= hdr_size= tpm2=<n> tpm2_ids=<ids> tokens=<id:type,...> tpm2_pcrs=<id:pcrs,...>
      keyslots=<id:type,...> slot_tokens=<slot:token,...> untokened=<slot ids in no token> recovery=<slot ids>
  dbx_host.py vars <vars.fd>
      PK KEK db dbx of the edk2 authenticated variable store: "<name> <guid> attr=0x.. len=<n> sha256=<hex>" per
      variable, then "dbx_entries=<n>" (entries of all its signature lists) or "dbx_entries=absent"; PK, KEK or db
      absent: exit 1 ("setup: ...")
  dbx_host.py has <vars.fd> <sha256|x509> <entry-hex>
      1 when dbx holds a signature list of that type with exactly that entry (whole entry data), else 0
  dbx_host.py auth-type <file.auth>
      every signature list inside an EFI_VARIABLE_AUTHENTICATION_2 file, one line each, in order:
      "<sha256|x509|x509_sha256|unknown> <type guid> <entries> <first entry hex|->"; no list: no line
  dbx_host.py nothist-file <vars.fd> <hash-hex> <owner-guid> <out>
      <out> = what virt-fw-vars --set-dbx reads (its efivar.py parse_authdata): EFI_TIME all zero, an empty
      WIN_CERTIFICATE_UEFI_GUID of type PKCS7 (dwLength 24; the tool does not verify a signature), then the dbx data of
      <vars.fd> (nothing when there is no dbx) and one EFI_CERT_SHA256 list with the one entry <owner-guid, hash>
  dbx_host.py nothist-check <before.fd> <after.fd> <hash-hex>
      after: dbx = dbx of before + exactly that one list (dbx absent before: exactly that one list), same attributes
      and GUID; PK KEK db byte-equal. Prints "dbx_before=absent|<n> entries, dbx_after=<m> entries"; else
      "setup: <what>" and exit 1
"""
import hashlib
import struct
import sys
import uuid

GLOBAL = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
IMAGE_SECURITY = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
AUTH_STORE = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792")
CERT_SHA256 = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")
CERT_X509 = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
CERT_X509_SHA256 = uuid.UUID("3bd2a492-96c0-4079-b420-fcf98ef103ed")
CERT_PKCS7 = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7")
WANT = (("PK", GLOBAL), ("KEK", GLOBAL), ("db", IMAGE_SECURITY), ("dbx", IMAGE_SECURITY))
TYPES = {CERT_SHA256: "sha256", CERT_X509: "x509", CERT_X509_SHA256: "x509_sha256"}


def fail(msg):
    print("setup: " + msg)
    sys.exit(1)


# ---- LUKS2 ----
def gpt_var(f):
    f.seek(512)
    hdr = f.read(92)
    if hdr[:8] != b"EFI PART":
        fail("no GPT header at LBA 1")
    lba, count, size = struct.unpack_from("<QII", hdr, 72)
    f.seek(lba * 512)
    table = f.read(count * size)
    found = []
    for i in range(count):
        e = table[i * size:(i + 1) * size]
        if e[:16] == b"\0" * 16:
            continue
        if e[56:128].decode("utf-16-le", "replace").rstrip("\0") == "var":
            found.append(struct.unpack_from("<Q", e, 32)[0] * 512)
    if len(found) != 1:
        fail("%d GPT partitions named var (want exactly 1)" % len(found))
    return found[0]


def luks_header(f, off, magic):
    f.seek(off)
    b = f.read(4096)
    if len(b) < 4096 or b[:6] != magic:
        fail("no LUKS2 header magic %r at byte %d" % (magic, off))
    ver, hsz, seq = struct.unpack_from(">HQQ", b, 6)
    if ver != 2:
        fail("LUKS version %d at byte %d (want 2)" % (ver, off))
    if hsz < 16384 or hsz > 4 << 20 or hsz % 4096:
        fail("hdr_size %d at byte %d" % (hsz, off))
    f.seek(off + 4096)
    js = f.read(hsz - 4096)
    return hsz, seq, b[168:208].rstrip(b"\0").decode("ascii", "replace"), js


def cmd_luks(path):
    import json
    with open(path, "rb") as f:
        off = gpt_var(f)
        h1, s1, u1, j1 = luks_header(f, off, b"LUKS\xba\xbe")
        h2, s2, u2, j2 = luks_header(f, off + h1, b"SKUL\xba\xbe")
    if h1 != h2:
        fail("hdr_size primary %d, secondary %d" % (h1, h2))
    if s1 != s2:
        fail("seqid primary %d, secondary %d" % (s1, s2))
    if j1 != j2 or u1 != u2:
        fail("the JSON areas (or UUIDs) of the two header copies differ")
    try:
        meta = json.loads(j1.rstrip(b"\0").decode("utf-8"))
    except ValueError as e:
        fail("JSON area: %s" % e)
    tokens = meta.get("tokens", {})
    slots = meta.get("keyslots", {})
    ids = sorted(int(k) for k in tokens)
    tpm2 = [i for i in ids if tokens[str(i)].get("type") == "systemd-tpm2"]
    st, rec = {}, []
    for i in ids:
        for s in tokens[str(i)].get("keyslots", []):
            st.setdefault(int(s), []).append(i)
            if tokens[str(i)].get("type") == "systemd-recovery":
                rec.append(int(s))
    sl = sorted(int(k) for k in slots)
    j = lambda xs: ",".join(str(x) for x in xs) or "-"
    print("uuid=%s seqid=%d hdr_size=%d tpm2=%d tpm2_ids=%s tokens=%s tpm2_pcrs=%s keyslots=%s slot_tokens=%s untokened=%s recovery=%s" % (
        u1, s1, h1, len(tpm2), j(tpm2),
        j("%d:%s" % (i, tokens[str(i)].get("type", "?")) for i in ids),
        j("%d:%s" % (i, "+".join(str(p) for p in tokens[str(i)].get("tpm2-pcrs", [])) or "none") for i in tpm2),
        j("%d:%s" % (s, slots[str(s)].get("type", "?")) for s in sl),
        j("%d:%s" % (s, "+".join(str(t) for t in st[s])) for s in sl if s in st),
        j(s for s in sl if s not in st), j(sorted(rec))))


# ---- edk2 variable store ----
def varstore(path):
    with open(path, "rb") as f:
        b = f.read()
    if len(b) < 128 or b[40:44] != b"_FVH":
        fail("%s: no firmware volume header" % path)
    hl = struct.unpack_from("<H", b, 48)[0]
    if uuid.UUID(bytes_le=b[hl:hl + 16]) != AUTH_STORE:
        fail("%s: not an authenticated variable store" % path)
    size = struct.unpack_from("<I", b, hl + 16)[0]
    end = min(len(b), hl + size)
    pos = (hl + 28 + 3) & ~3
    out = {}
    while pos + 60 <= end:
        start, state = struct.unpack_from("<HB", b, pos)
        if start != 0x55AA:
            break
        attr = struct.unpack_from("<I", b, pos + 4)[0]
        ns, ds = struct.unpack_from("<II", b, pos + 36)
        guid = uuid.UUID(bytes_le=b[pos + 44:pos + 60])
        if pos + 60 + ns + ds > end:
            fail("%s: variable at %d runs past the store" % (path, pos))
        name = b[pos + 60:pos + 60 + ns].decode("utf-16-le", "replace").rstrip("\0")
        data = b[pos + 60 + ns:pos + 60 + ns + ds]
        # 0x3F = added; 0x3E = added, in deleted transition (used only when no 0x3F copy exists)
        if state in (0x3F, 0x3E):
            k = (name, guid)
            if state == 0x3F or k not in out or out[k][0] != 0x3F:
                out[k] = (state, attr, data)
        pos = (pos + 60 + ns + ds + 3) & ~3
    return {k: (a, d) for k, (s, a, d) in out.items()}


def esl(data):
    """signature lists of a variable: [(type uuid, [entry data...], [whole entries...])]; exit on a bad chain"""
    res, p = [], 0
    while p < len(data):
        if p + 28 > len(data):
            fail("signature list header past the data at %d" % p)
        t = uuid.UUID(bytes_le=data[p:p + 16])
        ls, hs, ss = struct.unpack_from("<III", data, p + 16)
        if ls < 28 + hs or ss < 16 or (ls - 28 - hs) % ss or p + ls > len(data):
            fail("bad signature list at %d (size %d, header %d, entry %d)" % (p, ls, hs, ss))
        q, ents, whole = p + 28 + hs, [], []
        while q < p + ls:
            whole.append(data[q:q + ss])
            ents.append(data[q + 16:q + ss])
            q += ss
        res.append((t, ents, whole))
        p += ls
    return res


def cmd_vars(path):
    v = varstore(path)
    for n, g in WANT[:3]:
        if (n, g) not in v:
            fail("%s: %s absent" % (path, n))
    for n, g in WANT:
        if (n, g) in v:
            a, d = v[(n, g)]
            print("%s %s attr=0x%08x len=%d sha256=%s" % (n, g, a, len(d), hashlib.sha256(d).hexdigest()))
    dbx = v.get(("dbx", IMAGE_SECURITY))
    print("dbx_entries=%s" % ("absent" if dbx is None else sum(len(e) for _, e, _ in esl(dbx[1]))))


def cmd_has(path, typ, hexe):
    want = {"sha256": CERT_SHA256, "x509": CERT_X509}.get(typ)
    if want is None:
        fail("type %s (sha256|x509)" % typ)
    ent = bytes.fromhex(hexe)
    dbx = varstore(path).get(("dbx", IMAGE_SECURITY))
    hit = dbx is not None and any(t == want and ent in ents for t, ents, _ in esl(dbx[1]))
    print(1 if hit else 0)


def auth_esl(b):
    if len(b) < 40:
        fail("auth file shorter than its header")
    dl = struct.unpack_from("<I", b, 16)[0]
    if uuid.UUID(bytes_le=b[24:40]) != CERT_PKCS7 or dl < 24 or 16 + dl > len(b):
        fail("not an EFI_VARIABLE_AUTHENTICATION_2 with a PKCS7 certificate")
    return b[16 + dl:]


def cmd_auth_type(path):
    with open(path, "rb") as f:
        lists = esl(auth_esl(f.read()))
    for t, ents, _ in lists:
        print("%s %s %d %s" % (TYPES.get(t, "unknown"), t, len(ents), ents[0].hex() if ents else "-"))


def one_list(hexe, owner):
    h = bytes.fromhex(hexe)
    if len(h) != 32:
        fail("hash must be 32 bytes")
    return CERT_SHA256.bytes_le + struct.pack("<III", 28 + 48, 0, 48) + uuid.UUID(owner).bytes_le + h


def cmd_nothist_file(path, hexe, owner, out):
    dbx = varstore(path).get(("dbx", IMAGE_SECURITY))
    cur = b"" if dbx is None else dbx[1]
    esl(cur)
    hdr = b"\0" * 16 + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + CERT_PKCS7.bytes_le
    with open(out, "wb") as f:
        f.write(hdr + cur + one_list(hexe, owner))


def cmd_nothist_check(before, after, hexe):
    a, b = varstore(before), varstore(after)
    for n, g in WANT[:3]:
        if a.get((n, g)) != b.get((n, g)):
            fail("%s differs before/after" % n)
    k = ("dbx", IMAGE_SECURITY)
    if k not in b:
        fail("no dbx after")
    la = [] if k not in a else esl(a[k][1])
    lb = esl(b[k][1])
    if k in a and a[k][0] != b[k][0]:
        fail("dbx attributes 0x%08x before, 0x%08x after" % (a[k][0], b[k][0]))
    want_tail = one_list(hexe, "00000000-0000-0000-0000-000000000000")
    if len(lb) != len(la) + 1 or (k in a and not b[k][1].startswith(a[k][1])):
        fail("dbx after is not dbx before + one list (%d lists before, %d after)" % (len(la), len(lb)))
    t, ents, _ = lb[-1]
    if t != CERT_SHA256 or ents != [bytes.fromhex(hexe)] or len(b[k][1]) - (len(a[k][1]) if k in a else 0) != len(want_tail):
        fail("the added list is not one EFI_CERT_SHA256 entry with the hash")
    print("dbx_before=%s, dbx_after=%d entries" % ("absent" if k not in a else "%d entries" % sum(len(e) for _, e, _ in la),
                                                   sum(len(e) for _, e, _ in lb)))


def main():
    a = sys.argv[1:]
    cmds = {"luks": (cmd_luks, 1), "vars": (cmd_vars, 1), "has": (cmd_has, 3), "auth-type": (cmd_auth_type, 1),
            "nothist-file": (cmd_nothist_file, 4), "nothist-check": (cmd_nothist_check, 3)}
    if not a or a[0] not in cmds or len(a) != cmds[a[0]][1] + 1:
        sys.exit(__doc__)
    cmds[a[0]][0](*a[1:])


if __name__ == "__main__":
    main()
