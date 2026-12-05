#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PCR epoch gate of one release (docs/disk-encryption.md "Epochs"): run by build-image.sh before mkosi (the key list
and the PCR key) and after it (the UKI). It protects an honest builder from a mistake, not from a malicious one: the
protection against an old release is the node's raise.

  uki-epoch-gate.py --epoch-keys FILE --pcr-pubkey PEM --epoch N --version V
                    [--release-epochs-file FILE | --release-epochs E:F[:prev],...] [--prev-pubkey PEM]
                    [--uki EFI [--phases all|early]]
  uki-epoch-gate.py --recovery-uki EFI

  --epoch-keys  public PCR keys of the deployment's epochs, append-only, kept by the deployment next to its keys (the
                public keys up to the release's epoch also go into the image, build-image.sh): one line "<epoch> <base64 of the DER SubjectPublicKeyInfo>" per epoch, epochs 1, 2, 3 ... in
                order without gaps, at most 64 lines; '#' comments and empty lines allowed. A CI key set has its own TEST
                list (tests/lib/keys.sh). Must list every epoch below N.
  --pcr-pubkey  public key of --pcr-cert (PEM), the key the release signs its PCR 11 policy with
  --epoch/--version  FOILBIRD_PCR_EPOCH and IMAGE_VERSION of the release
  --uki         the built UKI: .pcrpkey is the PCR key, every signature in .pcrsig names it (pkfp) or, in a transition
                release, the --prev-pubkey (pkfp) and no other key of the list; the line ".pcrsig keys: N (...)" names
                the keys found (1: own; 2: own and the previous epoch's); .osrel has the epoch, the version and FOILBIRD_RAISE_ON_COMMIT=1 exactly when the epoch is >= 2
  --phases      the boot phases the PCR 11 policy is signed for (build-image.sh --pcr-phases). The .pcrsig entries name
                no phase, only the policy digest (pol): the gate recomputes PCR 11 of each phase from the UKI's sections
                (as systemd-stub measures them) and the policy digest of each. early: the sha256 bank holds exactly the
                policies of enter-initrd and enter-initrd:leave-initrd, no other bank, no policy of a later phase (FAIL
                names the phase). all (default): a report line of the phases found, no verdict. The phases are
                checked for the signatures of the PCR key; in a transition release (early only) the previous key
                signs exactly the early phases as well and never replaces the PCR key's own signatures
  --release-epochs-file / --release-epochs
                the epoch table of the build (images/debian/mkosi/release-epochs, or the lab form of build-image.sh
                --release-epochs): "<epoch> <first release> [prev]" per line. "prev" marks the first release of that epoch as
                a transition release: signed by the key of this epoch and by the key of the epoch before it (early phases
                only), so a node bound to the older key opens /var with it in the first boot and enrolls the new key there.
                Strict: the third column is empty or the word prev, nothing else and no fourth column; prev only on a
                row whose epoch is the one of the row before it plus one; epochs and first releases both increase
  --prev-pubkey public key of build-image.sh --pcr-prev-cert (PEM). Given exactly when the release is a transition
                release: its row of the table is marked prev and --version is the first release of the row; and it must
                be the key of epoch N-1 in --epoch-keys. Either side without the other is refused (before mkosi and on
                the UKI)
  --recovery-uki  the recovery UKI: it must carry no .pcrsig (it opens no /var and has no PCR key). Used alone,
                without the epoch arguments

Refused: the PCR key is the key of another epoch in the list, the list names another key for epoch N, the list is
shorter than N-1 epochs or malformed; the epoch table is malformed or has no row for epoch N; a previous key without a
transition row, a transition row without a previous key, or a previous key that is not the key of epoch N-1. Prints one line per check, last line "result=PASS" or "result=FAIL ..."; exit 0
on PASS, 1 on FAIL, 2 on a usage error. No shell, no third-party modules (python3 -I).
"""
import argparse
import base64
import binascii
import hashlib
import json
import re
import struct
import sys

MAX_LINES = 64


def der_len(b, i):
    """length of the DER element whose length octets start at b[i]: (length, index of the content)"""
    if i >= len(b):
        raise ValueError("truncated")
    n = b[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    if k == 0 or k > 4 or i + 1 + k > len(b):
        raise ValueError("bad length")
    return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k


def check_spki(der):
    """SEQUENCE { SEQUENCE AlgorithmIdentifier, BIT STRING } covering the whole buffer; returns the key bits (the BIT
    STRING content without its unused-bits octet: for RSA the DER RSAPublicKey, for EC the point)"""
    if not der or der[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    n, i = der_len(der, 1)
    if i + n != len(der):
        raise ValueError("trailing or missing bytes")
    if der[i] != 0x30:
        raise ValueError("no AlgorithmIdentifier")
    a, j = der_len(der, i + 1)
    k = j + a
    if k >= len(der) or der[k] != 0x03:
        raise ValueError("no subjectPublicKey BIT STRING")
    bl, m = der_len(der, k + 1)
    if m + bl != len(der):
        raise ValueError("bytes after the BIT STRING")
    if bl < 2 or der[m] != 0:
        raise ValueError("empty BIT STRING or unused bits")
    return der[m + 1:m + bl]


def pkfp(der):
    """the "pkfp" of a .pcrsig entry: systemd-measure hashes the key as i2d_PublicKey writes it (the key bits of the
    SubjectPublicKeyInfo, not the whole SPKI)"""
    return hashlib.sha256(check_spki(der)).hexdigest()


def fp(der):
    return hashlib.sha256(der).hexdigest()


def pem_der(text, what):
    m = re.search(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", text, re.S)
    if not m:
        raise ValueError("%s: no PUBLIC KEY block" % what)
    der = base64.b64decode("".join(m.group(1).split()), validate=True)
    check_spki(der)
    return der


def read_list(path):
    """[(epoch, sha256 of the SPKI, pkfp)] in file order, checked"""
    out, keys = [], {}
    n = 0
    with open(path, "r", encoding="ascii") as f:
        for ln, line in enumerate(f, 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            n += 1
            if n > MAX_LINES:
                raise ValueError("more than %d epochs" % MAX_LINES)
            w = s.split()
            if len(w) != 2 or not re.fullmatch(r"[1-9][0-9]{0,5}", w[0]):
                raise ValueError("line %d: expected '<epoch> <base64 SPKI>'" % ln)
            e = int(w[0])
            if e != len(out) + 1:
                raise ValueError("line %d: epoch %d, expected %d (epochs 1, 2, ... in order, no gaps)" % (ln, e, len(out) + 1))
            try:
                der = base64.b64decode(w[1], validate=True)
                check_spki(der)
            except (binascii.Error, ValueError) as x:
                raise ValueError("line %d: epoch %d: not a base64 DER SubjectPublicKeyInfo (%s)" % (ln, e, x))
            k = fp(der)
            if k in keys:
                raise ValueError("line %d: epoch %d has the key of epoch %d" % (ln, e, keys[k]))
            keys[k] = e
            out.append((e, k, pkfp(der)))
    return out


def read_epochs(rows, what):
    """[(epoch, first release, prev)] of an epoch table, checked; rows: the lines (the file form; '#' comments and empty
    lines allowed) or, for the lab form, the comma-separated items with ':' between the columns"""
    out = []
    for ln, raw in enumerate(rows, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        w = s.split()
        if len(w) not in (2, 3) or not re.fullmatch(r"[1-9][0-9]{0,5}", w[0]) or not re.fullmatch(r"[0-9A-Za-z.~^+_-]+", w[1]):
            raise ValueError("%s line %d: expected '<epoch> <first release> [prev]', got %r" % (what, ln, s))
        if len(w) == 3 and w[2] != "prev":
            raise ValueError("%s line %d: the third column is the word prev or nothing, got %r" % (what, ln, w[2]))
        e, f, p = int(w[0]), w[1], len(w) == 3
        if out:
            pe, pf, _ = out[-1]
            if e <= pe or vkey(f) <= vkey(pf):
                raise ValueError("%s line %d: epochs and first releases must both increase (%d %s, %d %s)" % (what, ln, pe, pf, e, f))
        if p and (not out or out[-1][0] != e - 1):
            raise ValueError("%s line %d: epoch %d: prev needs the row of epoch %d right before it" % (what, ln, e, e - 1))
        out.append((e, f, p))
    if not out:
        raise ValueError("%s: no epoch" % what)
    return out


def vkey(v):
    """version sort key (sort -V on the release numbers the table uses: digits compare as numbers)"""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.findall(r"[0-9]+|[^0-9]+", v)]


def sections(img):
    """{name: bytes} of a PE image"""
    if img[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe = struct.unpack_from("<I", img, 0x3C)[0]
    if img[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    nsec, = struct.unpack_from("<H", img, pe + 6)
    opt, = struct.unpack_from("<H", img, pe + 20)
    t = pe + 24 + opt
    out = {}
    for s in range(nsec):
        h = img[t + 40 * s:t + 40 * s + 40]
        if len(h) < 40:
            raise ValueError("truncated section table")
        name = h[:8].rstrip(b"\0").decode("ascii", "replace")
        vsize, _, rsize, ptr = struct.unpack_from("<IIII", h, 8)
        if name in out:
            raise ValueError("section %s twice" % name)
        out[name] = img[ptr:ptr + min(vsize, rsize) if vsize else rsize]
    return out


# systemd 257 (src/fundamental/uki.c unified_sections): the sections systemd-stub measures into PCR 11, in this order;
# .pcrsig is never measured (it holds the signatures of the result). Each present section: extend(sha256(name + NUL)),
# then extend(sha256(content)), content = VirtualSize bytes. Then each boot phase is one more extend per word of its path
# (systemd-pcrextend: sha256 of the word, no NUL).
MEASURED = (".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat", ".pcrpkey",
            ".profile", ".dtbauto", ".hwids")
PHASES = ("enter-initrd", "enter-initrd:leave-initrd", "enter-initrd:leave-initrd:sysinit",
          "enter-initrd:leave-initrd:sysinit:ready")
EARLY = PHASES[:2]
TPM2_CC_POLICY_PCR = 0x17F
TPM2_ALG_SHA256 = 0x000B


def pcr11_policies(sec):
    """{phase: hex policy digest} of the sha256 bank: TPM2_PolicyPCR over PCR 11 from an empty policy, as
    systemd-measure signs it: H(0^32 || TPM_CC_PolicyPCR || TPML_PCR_SELECTION{sha256, PCR 11} || H(PCR 11))"""
    pcr = bytes(32)

    def ext(p, data):
        return hashlib.sha256(p + hashlib.sha256(data).digest()).digest()

    for name in MEASURED:
        if name in sec:
            pcr = ext(pcr, name.encode("ascii") + b"\0")
            pcr = ext(pcr, sec[name])
    sel = struct.pack(">IHB", 1, TPM2_ALG_SHA256, 3) + bytes((0x00, 0x08, 0x00))   # one selection: sha256, PCR 11
    out = {}
    for ph in PHASES:
        p = pcr
        for w in ph.split(":"):
            p = ext(p, w.encode("ascii"))
        pol = hashlib.sha256(bytes(32) + struct.pack(">I", TPM2_CC_POLICY_PCR) + sel + hashlib.sha256(p).digest()).hexdigest()
        out[ph] = pol
    return out


def recovery_main(path):
    try:
        sec = sections(open(path, "rb").read())
    except (OSError, ValueError, struct.error) as x:
        print("  FAIL recovery UKI %s: %s" % (path, x))
        print("result=FAIL recovery-uki")
        return 1
    names = " ".join(sorted(sec))
    if ".pcrsig" in sec:
        print("  FAIL recovery UKI %s: has a .pcrsig section (a signed PCR 11 policy); sections: %s" % (path, names))
        print("result=FAIL recovery-pcrsig")
        return 1
    print("  ok   recovery UKI: no .pcrsig (sections: %s)" % names)
    print("result=PASS")
    return 0


def osrel(b):
    d = {}
    for line in b.rstrip(b"\0").decode("utf-8", "replace").splitlines():
        m = re.match(r"^([A-Z0-9_]+)=(.*)$", line)
        if m:
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            d[m.group(1)] = v
    return d


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--epoch-keys")
    ap.add_argument("--pcr-pubkey")
    ap.add_argument("--epoch")
    ap.add_argument("--version")
    ap.add_argument("--uki")
    ap.add_argument("--phases", choices=("all", "early"))
    ap.add_argument("--release-epochs-file")
    ap.add_argument("--release-epochs")
    ap.add_argument("--prev-pubkey")
    ap.add_argument("--recovery-uki")
    o = ap.parse_args()
    if o.recovery_uki is not None:
        if any(v is not None for v in (o.epoch_keys, o.pcr_pubkey, o.epoch, o.version, o.uki, o.phases,
                                       o.release_epochs_file, o.release_epochs, o.prev_pubkey)):
            print("uki-epoch-gate: --recovery-uki is used alone", file=sys.stderr)
            return 2
        return recovery_main(o.recovery_uki)
    for k in ("epoch_keys", "pcr_pubkey", "epoch", "version"):
        if getattr(o, k) is None:
            print("uki-epoch-gate: --%s is required" % k.replace("_", "-"), file=sys.stderr)
            return 2
    if o.phases is not None and o.uki is None:
        print("uki-epoch-gate: --phases needs --uki", file=sys.stderr)
        return 2
    if o.release_epochs_file is not None and o.release_epochs is not None:
        print("uki-epoch-gate: --release-epochs-file or --release-epochs, not both", file=sys.stderr)
        return 2
    if o.prev_pubkey is not None and o.release_epochs_file is None and o.release_epochs is None:
        print("uki-epoch-gate: --prev-pubkey needs the epoch table", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[1-9][0-9]{0,5}", o.epoch):
        print("uki-epoch-gate: --epoch: a number >= 1", file=sys.stderr)
        return 2
    n = int(o.epoch)
    bad = []

    def ok(msg):
        print("  ok   " + msg)

    def fail(msg):
        print("  FAIL " + msg)
        bad.append(msg)

    try:
        lst = read_list(o.epoch_keys)
        ok("epoch keys: %d epoch(s), format checked" % len(lst))
    except (OSError, UnicodeDecodeError, ValueError) as x:
        print("  FAIL epoch keys %s: %s" % (o.epoch_keys, x))
        print("result=FAIL epoch-keys")
        return 1
    try:
        ownder = pem_der(open(o.pcr_pubkey, encoding="ascii").read(), "--pcr-pubkey")
        own, ownpk = fp(ownder), pkfp(ownder)
    except (OSError, UnicodeDecodeError, binascii.Error, ValueError) as x:
        print("  FAIL --pcr-pubkey: %s" % x)
        print("result=FAIL pcr-pubkey")
        return 1
    old = {k for e, k, _ in lst if e != n}
    oldpk = {q for e, _, q in lst if e != n}
    if len(lst) < n - 1:
        fail("epoch %d needs the keys of epochs 1..%d, the list has %d" % (n, n - 1, len(lst)))
    for e, k, _ in lst:
        if k == own and e != n:
            fail("the PCR key (--pcr-cert) is the key of epoch %d, the release is epoch %d: build it with the key of epoch %d" % (e, n, n))
        if e == n and k != own:
            fail("the list names another key for epoch %d than --pcr-cert" % n)
    if not bad:
        ok("PCR key %s: no key of another epoch" % own[:16])

    # transition release: the table says it, the builder gives the previous key; both or neither
    prevpk = None
    if o.release_epochs_file is not None or o.release_epochs is not None:
        try:
            if o.release_epochs is not None:
                tab = read_epochs([x.replace(":", " ") for x in o.release_epochs.split(",")], "--release-epochs")
            else:
                tab = read_epochs(open(o.release_epochs_file, encoding="ascii").read().splitlines(), o.release_epochs_file)
        except (OSError, UnicodeDecodeError, ValueError) as x:
            print("  FAIL epoch table: %s" % x)
            print("result=FAIL epoch-table")
            return 1
        row = [r for r in tab if r[0] == n]
        if not row:
            fail("epoch table: no row for epoch %d" % n)
            trans = False
        else:
            _, first, marked = row[0]
            trans = marked and o.version == first
            ok("epoch table: %d row(s); epoch %d starts at %s%s" % (len(tab), n, first, " (transition: prev)" if marked else ""))
        if o.prev_pubkey is not None:
            try:
                pder = pem_der(open(o.prev_pubkey, encoding="ascii").read(), "--prev-pubkey")
                pk_prev = fp(pder)
            except (OSError, UnicodeDecodeError, binascii.Error, ValueError) as x:
                fail("--prev-pubkey: %s" % x)
                pk_prev = None
            if not row:
                pass
            elif not marked:
                fail("--prev-pubkey given, but the row of epoch %d in the epoch table is not marked prev: not a transition release" % n)
            elif o.version != first:
                fail("--prev-pubkey given, but release %s is not the first release %s of epoch %d" % (o.version, first, n))
            want = [k for e, k, _ in lst if e == n - 1]
            if pk_prev is not None and (not want or pk_prev != want[0]):
                fail("--prev-pubkey %s is not the key of epoch %d in --epoch-keys" % (pk_prev[:16], n - 1))
            elif pk_prev is not None and trans:
                prevpk = pkfp(pder)
                ok("previous key %s = the key of epoch %d (transition release %s)" % (pk_prev[:16], n - 1, o.version))
        elif trans:
            fail("release %s is the first release of epoch %d and its row is marked prev: it needs the previous key (--pcr-prev-key/--pcr-prev-cert)" % (o.version, n))

    if o.uki:
        try:
            sec = sections(open(o.uki, "rb").read())
        except (OSError, ValueError, struct.error) as x:
            fail("UKI %s: %s" % (o.uki, x))
            sec = None
        if sec is not None:
            pk = sec.get(".pcrpkey")
            try:
                if pk is None:
                    raise ValueError("no .pcrpkey section")
                kfp = fp(pem_der(pk.rstrip(b"\0").decode("ascii"), ".pcrpkey"))
                if kfp == own:
                    ok(".pcrpkey = the PCR key")
                else:
                    fail(".pcrpkey %s is not the PCR key %s%s" % (kfp[:16], own[:16], " (key of another epoch)" if kfp in old else ""))
            except (UnicodeDecodeError, binascii.Error, ValueError) as x:
                fail(".pcrpkey: %s" % x)
            ps = sec.get(".pcrsig")
            try:
                if ps is None:
                    raise ValueError("no .pcrsig section")
                j = json.loads(ps.rstrip(b"\0").decode("utf-8"))
                if not isinstance(j, dict) or not j:
                    raise ValueError("not a JSON object of banks")
                cnt, seen = 0, set()
                for bank, ents in sorted(j.items()):
                    if not isinstance(ents, list) or not ents:
                        raise ValueError("bank %s: no signatures" % bank)
                    for x in ents:
                        f = str(x.get("pkfp", "")).lower() if isinstance(x, dict) else ""
                        cnt += 1
                        if f == ownpk or (prevpk is not None and f == prevpk):
                            seen.add(f)
                        elif f in oldpk:
                            fail(".pcrsig %s: a signature by the key of another epoch (%s)" % (bank, f[:16]))
                        else:
                            fail(".pcrsig %s: a signature by a key that is not the PCR key (%s)" % (bank, f[:16] or "no pkfp"))
                if ownpk not in seen:
                    fail(".pcrsig: no signature by the own key (the PCR key %s)" % ownpk[:16])
                if prevpk is not None and prevpk not in seen:
                    fail(".pcrsig: no signature by the previous key %s (transition release)" % prevpk[:16])
                if not any(".pcrsig" in b for b in bad):
                    ok(".pcrsig: %d signature(s), all by the PCR key%s" % (cnt, " or the previous key" if prevpk else ""))
                    ok(".pcrsig keys: %d (own %s%s)" % (len(seen), ownpk[:16],
                                                        ", prev epoch %d %s" % (n - 1, prevpk[:16]) if prevpk else ""))
                if prevpk is not None and (o.phases or "all") != "early":
                    fail(".pcrsig: a transition release is signed for the early phases only (--phases early)")
                want = pcr11_policies(sec)
                byp = {v: k for k, v in want.items()}

                def pols(key):
                    return [str(x.get("pol", "")).lower() for x in j.get("sha256", [])
                            if isinstance(x, dict) and str(x.get("pkfp", "")).lower() == key]
                got = pols(ownpk)
                found = [byp.get(g, "unknown") for g in got]
                if prevpk is not None:
                    pf = [byp.get(g, "unknown") for g in pols(prevpk)]
                    nb = len(bad)
                    for f in pf:
                        if f not in EARLY:
                            fail(".pcrsig sha256: the previous key signed %s (it signs the early phases only)"
                                 % ("a policy of no boot phase" if f == "unknown" else "the later phase " + f))
                    if sorted(pf) != sorted(EARLY) and len(bad) == nb:
                        fail(".pcrsig sha256: the previous key signed [%s], expected exactly [%s]" % (", ".join(pf), ", ".join(EARLY)))
                    if len(bad) == nb:
                        ok(".pcrsig phases of the previous key: %s only" % ", ".join(EARLY))
                if (o.phases or "all") == "all":
                    ok(".pcrsig phases (report): %s" % (", ".join(found) or "none"))
                else:
                    nb = len(bad)
                    for b in sorted(j):
                        if b != "sha256":
                            fail(".pcrsig: bank %s in an early build (only sha256 is signed)" % b)
                    for g, f in zip(got, found):
                        if f == "unknown":
                            fail(".pcrsig sha256: policy %s is no policy of a boot phase of this UKI" % (g[:16] or "empty"))
                        elif f not in EARLY:
                            fail(".pcrsig sha256: signed for the later phase %s (early build)" % f)
                    if sorted(f for f in found if f in EARLY) != sorted(EARLY):
                        fail(".pcrsig sha256: the early phases signed are [%s], expected exactly [%s]"
                             % (", ".join(f for f in found if f in EARLY), ", ".join(EARLY)))
                    if len(bad) == nb:
                        ok(".pcrsig phases: %s only" % ", ".join(EARLY))
            except (UnicodeDecodeError, ValueError) as x:
                fail(".pcrsig: %s" % x)
            r = osrel(sec.get(".osrel", b""))
            nb = len(bad)
            if r.get("FOILBIRD_PCR_EPOCH") != str(n):
                fail(".osrel FOILBIRD_PCR_EPOCH=%s, expected %d" % (r.get("FOILBIRD_PCR_EPOCH"), n))
            if r.get("IMAGE_VERSION") != o.version:
                fail(".osrel IMAGE_VERSION=%s, expected %s" % (r.get("IMAGE_VERSION"), o.version))
            want = "1" if n >= 2 else None
            if r.get("FOILBIRD_RAISE_ON_COMMIT") != want:
                fail(".osrel FOILBIRD_RAISE_ON_COMMIT=%s, expected %s (every release of an epoch >= 2 raises after its commit)"
                     % (r.get("FOILBIRD_RAISE_ON_COMMIT"), want or "absent"))
            if len(bad) == nb:
                ok(".osrel epoch %d, version %s, FOILBIRD_RAISE_ON_COMMIT=%s" % (n, o.version, want or "absent"))
    print("result=PASS" if not bad else "result=FAIL %d check(s)" % len(bad))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
