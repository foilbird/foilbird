#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Release gate of the early /var key enrollment (docs/disk-encryption.md "Epochs"): a release image is signed for the
early boot phases only and carries the unit that enrolls the new key in that phase. With the PCR 11 policy signed for
the early phases, the running system can no longer unseal /var (the TPM refuses after the sysinit phase), so an epoch
change works only through foil-var-selfenroll.service; a release signed for every phase, or an early one without that
unit, must not be published.

  selfenroll-gate.py --out-dir DIR     DIR: one build-all.sh output directory (build-manifest.txt, uki-epoch-gate.txt)
  selfenroll-gate.py --selftest        fixtures, no build

Checks of DIR (each failure names its rule):
  phases    exactly one manifest line "input param early pcr_phases" (build-params.txt pcr_phases=early)
  uki       uki-epoch-gate.txt of the same build: last line result=PASS and the line ".pcrsig phases: enter-initrd,
            enter-initrd:leave-initrd only" (the PCR epoch gate read the phases off the built UKI; the manifest line above is
            only the echo of the build parameter)
  unit      "usr file ... usr/lib/systemd/system/foil-var-selfenroll.service" (a file, not a link: a link to /dev/null is a mask)
  wants     "usr link ../foil-var-selfenroll.service usr/lib/systemd/system/sysinit.target.wants/foil-var-selfenroll.service",
            this target exactly (another target, /dev/null included: masked or wrong target)
  other     no other manifest line naming a path that ends in /foil-var-selfenroll.service or lies in or is a
            foil-var-selfenroll.service.d directory (a mask elsewhere, a drop-in that empties ExecStart=)
  exec      "usr file ... usr/libexec/foil-var-epoch" (the program of the unit's ExecStart=; a file, not a link)
What the manifest cannot show is checked by tools/cred-gate.py (selfenroll-off) on the same build: a tmpfiles.d line, a
factory file or a preset naming the unit, a drop-in directory in the initrd, and the UKI command line (systemd.mask=,
systemd.unit=, rescue words). A mask as a file in /etc cannot ship: root is tmpfs, /etc is filled from usr/share/factory,
and mkosi.finalize copies no etc/systemd/ there.
Last line "SELFENROLL-GATE PASS" or "SELFENROLL-GATE FAIL <rules>" (selftest: "SELFENROLL-GATE SELFTEST PASS|FAIL n/m");
exit 0 only on PASS, 2 on a usage error. No shell, no third-party modules (python3 -I).
"""
import os
import sys
import tempfile

UNIT = "usr/lib/systemd/system/foil-var-selfenroll.service"
WANTS = "usr/lib/systemd/system/sysinit.target.wants/foil-var-selfenroll.service"
TARGET = "../foil-var-selfenroll.service"
EXEC = "usr/libexec/foil-var-epoch"
EARLY_LINE = ".pcrsig phases: enter-initrd, enter-initrd:leave-initrd only"


def check(manifest, gate):
    """[(rule, reason)] of a manifest text and an uki-epoch-gate.txt text (None: missing)"""
    bad = []
    lines = [ln for ln in manifest.splitlines() if ln.strip() and not ln.startswith("#")]
    ph = [ln for ln in lines if ln.split()[:2] == ["input", "param"] and ln.split()[-1] == "pcr_phases"]
    if len(ph) != 1:
        bad.append(("phases", "%d pcr_phases lines in the manifest, expected one" % len(ph)))
    elif ph[0].split() != ["input", "param", "early", "pcr_phases"]:
        bad.append(("phases", "the build is %r, expected 'input param early pcr_phases'" % ph[0]))
    if gate is None:
        bad.append(("uki", "no uki-epoch-gate.txt next to the manifest"))
    else:
        g = [x.strip() for x in gate.splitlines() if x.strip()]
        if not g or g[-1] != "result=PASS":
            bad.append(("uki", "uki-epoch-gate.txt does not end in result=PASS (%r)" % (g[-1] if g else "empty")))
        if not any(x == "ok   " + EARLY_LINE or x.endswith(EARLY_LINE) for x in g):
            bad.append(("uki", "uki-epoch-gate.txt has no line %r: the UKI is not signed for the early phases only" % EARLY_LINE))
    unit = wants = exe = 0
    for ln in lines:
        w = ln.split()
        path = w[-1]
        name = path.rstrip("/").rsplit("/", 1)[-1]
        if w[:2] == ["usr", "file"] and path == UNIT:
            unit += 1
            continue
        if w[:2] == ["usr", "link"] and path == WANTS:
            if len(w) == 4 and w[2] == TARGET:
                wants += 1
            else:
                bad.append(("wants", "masked or wrong target: %r" % ln))
            continue
        if w[:2] == ["usr", "file"] and path == EXEC:
            exe += 1
            continue
        if path == UNIT:
            bad.append(("unit", "%s is not a regular file: %r" % (UNIT, ln)))
        elif path == EXEC:
            bad.append(("exec", "%s is not a regular file: %r" % (EXEC, ln)))
        elif name == "foil-var-selfenroll.service" or name == "foil-var-selfenroll.service.d" \
                or "/foil-var-selfenroll.service.d/" in path:
            bad.append(("other", "another line names the unit: %r" % ln))
    if unit != 1 and not any(r == "unit" for r, _ in bad):
        bad.append(("unit", "%d regular-file lines of %s, expected one" % (unit, UNIT)))
    if wants != 1 and not any(r == "wants" for r, _ in bad):
        bad.append(("wants", "no link %s -> %s" % (WANTS, TARGET)))
    if exe != 1 and not any(r == "exec" for r, _ in bad):
        bad.append(("exec", "%d regular-file lines of %s, expected one" % (exe, EXEC)))
    return bad


def run(out):
    try:
        manifest = open(os.path.join(out, "build-manifest.txt"), encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as x:
        print("  FAIL manifest: %s" % x)
        print("SELFENROLL-GATE FAIL manifest")
        return 1
    try:
        gate = open(os.path.join(out, "uki-epoch-gate.txt"), encoding="utf-8").read()
    except FileNotFoundError:
        gate = None
    except (OSError, UnicodeDecodeError) as x:
        gate = "unreadable: %s" % x
    bad = check(manifest, gate)
    for r, why in bad:
        print("  FAIL %-6s %s" % (r, why))
    if not bad:
        print("  ok   early phases (manifest and UKI), %s, %s -> %s, %s, no other line naming the unit" % (UNIT, WANTS, TARGET, EXEC))
    print("SELFENROLL-GATE PASS" if not bad else "SELFENROLL-GATE FAIL %s" % " ".join(sorted({r for r, _ in bad})))
    return 0 if not bad else 1


def selftest():
    good = ["input param early pcr_phases",
            "usr file %s 0644 %s" % ("a" * 64, UNIT),
            "usr link %s %s" % (TARGET, WANTS),
            "usr file %s 0755 %s" % ("b" * 64, EXEC),
            "usr dir 0755 usr/lib/systemd/system"]
    gate = "  ok   .pcrsig keys: 1 (own 0123456789abcdef)\n  ok   %s\nresult=PASS\n" % EARLY_LINE

    def without(*drop):
        return [x for x in good if x not in drop]

    cases = [  # name, manifest lines, uki-epoch-gate.txt (None: missing), want PASS, rule expected to fail
        ("ok", good, gate, True, None),
        ("all", [x.replace("early", "all") if x.endswith("pcr_phases") else x for x in good], gate, False, "phases"),
        ("no-phases", without(good[0]), gate, False, "phases"),
        ("two-phases", good + ["input param early pcr_phases"], gate, False, "phases"),
        ("uki-not-early", good, gate.replace(EARLY_LINE, ".pcrsig phases (report): enter-initrd"), False, "uki"),
        ("uki-fail", good, gate.replace("result=PASS", "result=FAIL 1 check(s)"), False, "uki"),
        ("uki-missing", good, None, False, "uki"),
        ("no-unit", without(good[1]), gate, False, "unit"),
        ("unit-masked", without(good[1]) + ["usr link /dev/null %s" % UNIT], gate, False, "unit"),
        ("no-wants", without(good[2]), gate, False, "wants"),
        ("wants-masked", without(good[2]) + ["usr link /dev/null %s" % WANTS], gate, False, "wants"),
        ("dropin", good + ["usr file %s 0644 %s.d/override.conf" % ("c" * 64, UNIT)], gate, False, "other"),
        ("mask-elsewhere", good + ["usr link /dev/null usr/lib/systemd/system/multi-user.target.wants/foil-var-selfenroll.service"],
         gate, False, "other"),
        ("no-exec", without(good[3]), gate, False, "exec"),
    ]
    passed = 0
    for name, man, g, want, rule in cases:
        bad = check("\n".join(man) + "\n", g)
        ok = (not bad) == want and (want or any(r == rule for r, _ in bad))
        passed += ok
        print("%s %-15s %s (want %s)%s" % ("ok  " if ok else "FAIL", name, "PASS" if not bad else "FAIL " + ",".join(sorted({r for r, _ in bad})),
                                         "PASS" if want else "FAIL " + rule, "" if ok else " %r" % bad))
    # the file interface on a directory
    d = tempfile.mkdtemp(prefix="selfenroll-gate-")
    with open(os.path.join(d, "build-manifest.txt"), "w") as f:
        f.write("\n".join(good) + "\n")
    with open(os.path.join(d, "uki-epoch-gate.txt"), "w") as f:
        f.write(gate)
    ok = run(d) == 0
    passed += ok
    print("%s %-15s" % ("ok  " if ok else "FAIL", "out-dir"))
    n = len(cases) + 1
    r = "PASS" if passed == n else "FAIL"
    print("SELFENROLL-GATE SELFTEST %s %d/%d" % (r, passed, n))
    return 0 if r == "PASS" else 1


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    if len(argv) == 2 and argv[0] == "--out-dir":
        return run(argv[1])
    print("usage: selfenroll-gate.py --out-dir DIR | --selftest", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
