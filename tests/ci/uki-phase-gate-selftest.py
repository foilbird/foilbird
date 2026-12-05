#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Negative probe of the phase checks of images/debian/tools/uki-epoch-gate.py without a build: small synthetic PE images
with the sections the gate reads, a PCR key made here (openssl), .pcrsig entries whose policy digests are those of chosen
boot phases. Needs python3 and openssl. Run by ci/run-stage.sh step selftest.

  tests/ci/uki-phase-gate-selftest.py     last line "UKI-PHASE-GATE SELFTEST PASS|FAIL <passed>/<cases>"; exit 0 only on PASS

The policy digests of the fixtures come from the gate's own pcr11_policies(): this probe checks which policies the gate
accepts, not the arithmetic. The arithmetic is checked on a real UKI: in a build with --pcr-phases all the report line
must name all four phases (no "unknown"), i.e. the four signatures mkosi made match the four computed policies.

Cases (UKI -> mode -> exit code -> the line that must be printed):
  early-ok        enter-initrd + enter-initrd:leave-initrd         early  0  ".pcrsig phases: ... only"
  all-in-early    the four phases                                   early  1  "later phase ...:sysinit"
  plus-sysinit    the two early ones + sysinit                      early  1  "later phase"
  one-early       enter-initrd only                                 early  1  "expected exactly"
  unknown-pol     the two early ones + a digest of no phase         early  1  "no policy of a boot phase"
  other-bank      the two early ones + a sha1 bank                  early  1  "bank sha1"
  dup-early       enter-initrd twice + leave-initrd                 early  1  "expected exactly"
  all-report      the four phases                                   all    0  "phases (report): enter-initrd, ..."
  rec-clean       recovery UKI without .pcrsig                      --recovery-uki  0  "no .pcrsig"
  rec-pcrsig      recovery UKI with a .pcrsig                       --recovery-uki  1  "has a .pcrsig"
  rec-alone       --recovery-uki together with --epoch              usage 2
Transition releases (epoch 2, keys K1 = epoch 1 and K2 = epoch 2 in the key list; release 5; early phases; the table
"1:1,2:5:prev" marks release 5 as the transition release unless said otherwise):
  one-key         K2 only, table without prev                       0  ".pcrsig keys: 1 (own ..."
  two-ok          K2 and K1, --prev-pubkey K1                       0  ".pcrsig keys: 2 (own ..., prev epoch 1 ..."
  two-undeclared  the same UKI, no --prev-pubkey                    1  "key of another epoch"
  prev-not-first  two-ok, but release 6 (not the first of epoch 2)  1  "is not the first release"
  prev-not-marked two-ok, table without prev (an epoch-2 row as release-epochs has it today)  1  "not marked prev"
  marked-no-prev  K2 only, marked table, no --prev-pubkey           1  "needs the previous key"
  prev-wrong-key  two-ok, --prev-pubkey K3 (in no epoch)            1  "is not the key of epoch 1"
  prev-epoch1     prev on the first row of the table                1  "epoch 1: prev needs"
  prev-unsigned   K2 only, --prev-pubkey K1                         1  "no signature by the previous key"
  prev-late-phase K1 signs the early phases and sysinit             1  "previous key signed the later phase"
  prev-only-early K1 signs the early phases, K2 none                1  "no signature by the own key"
  pcrpkey-prev    two-ok signatures, but .pcrpkey is K1 (the previous key)          1  ".pcrpkey ... is not the PCR key"
  prev-phases-all two-ok with --phases all                          1  "signed for the early phases only"
Epoch tables (each through read_epochs of the gate AND the epoch-table block of images/debian/mkosi/mkosi.finalize, run
with sh as the build runs it; both must give the expected verdict, a refusal with the expected reason on each side):
  table-2col, table-3col, table-word, table-4col, table-first-prev, table-gap-prev, table-lab-prev, table-lab-word
"""
import base64
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

FINALIZE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        "images", "debian", "mkosi", "mkosi.finalize")

TOP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GATE = os.path.join(TOP, "images", "debian", "tools", "uki-epoch-gate.py")


def load_gate():
    spec = importlib.util.spec_from_file_location("uki_epoch_gate", GATE)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def pe(sections):
    """a minimal PE image: MZ header, PE signature, COFF header without optional header, the section table, the data"""
    n = len(sections)
    pe_off = 0x40
    table = pe_off + 24
    data = table + 40 * n
    hdr = bytearray(data)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, pe_off)
    hdr[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HH", hdr, pe_off + 4, 0x8664, n)
    struct.pack_into("<H", hdr, pe_off + 20, 0)
    body = bytearray()
    for i, (name, content) in enumerate(sections):
        h = bytearray(40)
        h[:8] = name.encode("ascii").ljust(8, b"\0")
        struct.pack_into("<IIII", h, 8, len(content), 0x1000 * (i + 1), len(content), data + len(body))
        hdr[table + 40 * i:table + 40 * i + 40] = h
        body += content
    return bytes(hdr + body)


def newkey(work, name):
    key = os.path.join(work, name + ".key")
    pub = os.path.join(work, name + ".pem")
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)
    return pub


def finalize_block():
    """the epoch-table block of mkosi.finalize, as it is in the tree (between its markers)"""
    t = open(FINALIZE, encoding="utf-8").read()
    a, b = t.index("# >>> epoch-table\n"), t.index("# <<< epoch-table\n")
    return t[a:b]


def finalize_verdict(block, work, table, lab, epoch, version):
    """0 if the block accepts the table for (epoch, version) with the floor at version, else its exit code"""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "IMAGE_VERSION": version,
           "FOILBIRD_PCR_EPOCH": epoch, "FOILBIRD_MIN_VERSION": version}
    if lab:
        env["FOILBIRD_RELEASE_EPOCHS"] = table
    else:
        d = tempfile.mkdtemp(dir=work)
        with open(os.path.join(d, "release-epochs"), "w") as f:
            f.write(table)
        env["SRCDIR"] = d
    r = subprocess.run(["sh", "-c", "set -eu\n" + block], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, r.stdout


def main():
    g = load_gate()
    work = tempfile.mkdtemp(prefix="uki-phase-gate-")
    pub = newkey(work, "pcr")
    pem = open(pub, encoding="ascii").read()
    der = g.pem_der(pem, "test key")
    pk = g.pkfp(der)
    ekeys = os.path.join(work, "epoch-keys")
    with open(ekeys, "w") as f:
        f.write("1 %s\n" % base64.b64encode(der).decode())
    base = [(".linux", b"kernel-bytes"), (".osrel", b'ID=foilbird\nIMAGE_VERSION="5"\nFOILBIRD_PCR_EPOCH=1\n'),
            (".cmdline", b"console=ttyS0\0"), (".initrd", b"initrd-bytes"), (".uname", b"6.12.0"),
            (".sbat", b"sbat,1\n"), (".pcrpkey", pem.encode("ascii"))]
    pols = g.pcr11_policies(dict(base))
    E1, E2, S, R = (pols[p] for p in g.PHASES)

    def uki(name, banks):
        sig = {b: [{"pcrs": [11], "pkfp": pk, "pol": p, "sig": "AA=="} for p in ps] for b, ps in banks.items()}
        path = os.path.join(work, name + ".efi")
        with open(path, "wb") as f:
            f.write(pe(base + [(".pcrsig", json.dumps(sig).encode())]))
        return path

    def gate(args):
        r = subprocess.run([sys.executable, "-I", GATE] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return r.returncode, r.stdout

    common = ["--epoch-keys", ekeys, "--pcr-pubkey", pub, "--epoch", "1", "--version", "5"]
    rec_clean = os.path.join(work, "rec-clean.efi")
    with open(rec_clean, "wb") as f:
        f.write(pe(base))
    rec_sig = uki("rec-pcrsig", {"sha256": [E1, E2]})
    cases = [
        ("early-ok", common + ["--uki", uki("early-ok", {"sha256": [E1, E2]}), "--phases", "early"], 0, ".pcrsig phases: enter-initrd, enter-initrd:leave-initrd only"),
        ("all-in-early", common + ["--uki", uki("all", {"sha256": [E1, E2, S, R]}), "--phases", "early"], 1, "later phase enter-initrd:leave-initrd:sysinit "),
        ("plus-sysinit", common + ["--uki", uki("plus", {"sha256": [E1, E2, S]}), "--phases", "early"], 1, "later phase"),
        ("one-early", common + ["--uki", uki("one", {"sha256": [E1]}), "--phases", "early"], 1, "expected exactly"),
        ("unknown-pol", common + ["--uki", uki("unk", {"sha256": [E1, E2, "00" * 32]}), "--phases", "early"], 1, "no policy of a boot phase"),
        ("other-bank", common + ["--uki", uki("bank", {"sha256": [E1, E2], "sha1": [E1]}), "--phases", "early"], 1, "bank sha1"),
        ("dup-early", common + ["--uki", uki("dup", {"sha256": [E1, E1, E2]}), "--phases", "early"], 1, "expected exactly"),
        ("all-report", common + ["--uki", uki("all2", {"sha256": [E1, E2, S, R]}), "--phases", "all"], 0,
         ".pcrsig phases (report): enter-initrd, enter-initrd:leave-initrd, enter-initrd:leave-initrd:sysinit, enter-initrd:leave-initrd:sysinit:ready"),
        ("rec-clean", ["--recovery-uki", rec_clean], 0, "no .pcrsig"),
        ("rec-pcrsig", ["--recovery-uki", rec_sig], 1, "has a .pcrsig"),
        ("rec-alone", ["--recovery-uki", rec_clean, "--epoch", "1"], 2, ""),
    ]

    # transition releases: epoch 2, own key K2, the previous key K1 (epoch 1), K3 a key of no epoch
    p1, p2, p3 = newkey(work, "k1"), newkey(work, "k2"), newkey(work, "k3")
    d1, d2 = (g.pem_der(open(x, encoding="ascii").read(), "test key") for x in (p1, p2))
    k1, k2 = g.pkfp(d1), g.pkfp(d2)
    ek2 = os.path.join(work, "epoch-keys-2")
    with open(ek2, "w") as f:
        f.write("1 %s\n2 %s\n" % (base64.b64encode(d1).decode(), base64.b64encode(d2).decode()))
    base2 = [(".linux", b"kernel-bytes"),
             (".osrel", b'ID=foilbird\nIMAGE_VERSION="5"\nFOILBIRD_PCR_EPOCH=2\nFOILBIRD_RAISE_ON_COMMIT=1\n'),
             (".cmdline", b"console=ttyS0\0"), (".initrd", b"initrd-bytes"), (".uname", b"6.12.0"),
             (".sbat", b"sbat,1\n"), (".pcrpkey", open(p2, encoding="ascii").read().encode("ascii"))]
    q = g.pcr11_policies(dict(base2))
    F1, F2, FS = q[g.PHASES[0]], q[g.PHASES[1]], q[g.PHASES[2]]

    def uki2(name, signed, sections=base2):
        sig = {"sha256": [{"pcrs": [11], "pkfp": k, "pol": p, "sig": "AA=="} for k, ps in signed for p in ps]}
        path = os.path.join(work, name + ".efi")
        with open(path, "wb") as f:
            f.write(pe(sections + [(".pcrsig", json.dumps(sig).encode())]))
        return path

    # the same UKI with the previous key in .pcrpkey (the policies follow the measured .pcrpkey)
    base2p = [(n, open(p1, encoding="ascii").read().encode("ascii") if n == ".pcrpkey" else c) for n, c in base2]
    qp = g.pcr11_policies(dict(base2p))
    G1, G2 = qp[g.PHASES[0]], qp[g.PHASES[1]]

    one = uki2("one-key", [(k2, [F1, F2])])
    two = uki2("two-ok", [(k2, [F1, F2]), (k1, [F1, F2])])
    c2a = ["--epoch-keys", ek2, "--pcr-pubkey", p2, "--epoch", "2"]
    c2 = c2a + ["--phases", "early"]
    mark, plain = ["--release-epochs", "1:1,2:5:prev"], ["--release-epochs", "1:1,2:5"]
    v5, v6 = ["--version", "5"], ["--version", "6"]
    cases += [
        ("one-key", c2 + v5 + plain + ["--uki", one], 0, ".pcrsig keys: 1 (own %s)" % k2[:16]),
        ("two-ok", c2 + v5 + mark + ["--prev-pubkey", p1, "--uki", two], 0,
         ".pcrsig keys: 2 (own %s, prev epoch 1 %s)" % (k2[:16], k1[:16])),
        ("two-undeclared", c2 + v5 + plain + ["--uki", two], 1, "key of another epoch"),
        ("prev-not-first", c2 + v6 + mark + ["--prev-pubkey", p1, "--uki", two], 1, "is not the first release"),
        ("prev-not-marked", c2 + v5 + plain + ["--prev-pubkey", p1, "--uki", two], 1, "not marked prev"),
        ("marked-no-prev", c2 + v5 + mark + ["--uki", one], 1, "needs the previous key"),
        ("prev-wrong-key", c2 + v5 + mark + ["--prev-pubkey", p3, "--uki", two], 1, "is not the key of epoch 1"),
        ("prev-epoch1", c2 + v5 + ["--release-epochs", "1:1:prev,2:5", "--uki", one], 1, "epoch 1: prev needs"),
        ("prev-unsigned", c2 + v5 + mark + ["--prev-pubkey", p1, "--uki", one], 1, "no signature by the previous key"),
        ("prev-late-phase", c2 + v5 + mark + ["--prev-pubkey", p1, "--uki", uki2("late", [(k2, [F1, F2]), (k1, [F1, F2, FS])])], 1,
         "previous key signed the later phase"),
        ("prev-only-early", c2 + v5 + mark + ["--prev-pubkey", p1, "--uki", uki2("only", [(k1, [F1, F2])])], 1,
         "no signature by the own key"),
        ("pcrpkey-prev", c2 + v5 + mark + ["--prev-pubkey", p1, "--uki", uki2("pk-prev", [(k2, [G1, G2]), (k1, [G1, G2])], base2p)], 1,
         "is not the PCR key"),
        ("prev-phases-all", c2a + ["--phases", "all"] + v5 + mark + ["--prev-pubkey", p1, "--uki", two], 1,
         "signed for the early phases only"),
    ]
    passed = 0
    for name, args, rc, line in cases:
        got, out = gate(args)
        ok = got == rc and (line in out)
        passed += ok
        print("%s %-15s rc=%d (want %d)%s" % ("ok  " if ok else "FAIL", name, got, rc, "" if ok else " missing: %r" % line))
        if not ok:
            print("     " + out.replace("\n", "\n     "))

    # epoch tables: the gate's read_epochs and the finalize block must agree with the expected verdict
    block = finalize_block()
    tables = [  # name, table, lab form, epoch, version, accepted; refused: the reason of the gate, of finalize
        ("table-2col", "1 0\n2 5\n", False, "2", "5", True, None, None),
        ("table-3col", "1 0\n2 5\n3 9 prev\n", False, "3", "9", True, None, None),
        ("table-word", "1 0\n2 5 next\n", False, "2", "5", False, "third column", "third column"),
        ("table-4col", "1 0\n2 5\n3 9 prev x\n", False, "3", "9", False, "expected", "more than three"),
        ("table-first-prev", "1 0 prev\n2 5\n", False, "2", "5", False, "prev needs", "prev needs"),
        ("table-gap-prev", "1 0\n3 9 prev\n", False, "3", "9", False, "prev needs", "prev needs"),
        ("table-lab-prev", "1:1,2:4:prev", True, "2", "4", True, None, None),
        ("table-lab-word", "1:1,2:4:pre", True, "2", "4", False, "third column", "third column"),
    ]
    for name, table, lab, e, v, want, gwhy, fwhy in tables:
        try:
            g.read_epochs([x.replace(":", " ") for x in table.split(",")] if lab else table.splitlines(), name)
            py, pyout = True, ""
        except ValueError as x:
            py, pyout = False, str(x)
        rc, out = finalize_verdict(block, work, table, lab, e, v)
        ok = py == want and (rc == 0) == want and (want or (gwhy in pyout and fwhy in out))
        passed += ok
        print("%s %-15s gate=%s finalize rc=%d (want %s)" % ("ok  " if ok else "FAIL", name,
                                                            "accept" if py else "refuse", rc, "accept" if want else "refuse"))
        if not ok:
            print("     gate: %s" % pyout)
            print("     " + out.replace("\n", "\n     "))
    total = len(cases) + len(tables)
    r = "PASS" if passed == total else "FAIL"
    print("UKI-PHASE-GATE SELFTEST %s %d/%d" % (r, passed, total))
    return 0 if r == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
