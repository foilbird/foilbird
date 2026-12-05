#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""The release summary of one image build: the verdicts that the build's rc alone only implies, read back from its
output directory and printed, so a job log shows them per release (ci/run-stage.sh step_image, ci/offline.sh compare).

  release-summary.py --out-dir <dir> --cargo-toml <agent/Cargo.toml>   7 lines, exit 0 only when all five checks pass
  release-summary.py --compare <A file> <B file>                        two summaries (the online and the offline build)
  release-summary.py --selftest                                         fixture out dirs; last line "RELEASE-SUMMARY SELFTEST PASS n/n"

Summary lines, in this order:
  release-summary: release <v> out <dir>     <v>: version= of build-params.txt (images/debian/build-image.sh), else "missing"
  uki-epoch-gate: <last line>                uki-epoch-gate.txt of build-image.sh; ok only for "result=PASS"
  osrel: <5 fields>                          the .osrel section of the UKI <id>_<v>.efi: FOILBIRD_PCR_EPOCH, FOILBIRD_MIN_VERSION,
                                             IMAGE_VERSION, FOILBIRD_PROFILE, FOILBIRD_RAISE_ON_COMMIT (1 when the epoch is >= 2,
                                             else absent), each against build-params.txt as tests/ci/release-channel.sh checks them
  artifacts: <names>                         the regular files <id>_<v>.* and the image SBOM files; the five image files and the
                                             two SBOM files are required
  cred-gate: <last line>                     cred-gate.txt; ok only for "CRED-GATE checked=N fail=0 result=PASS", N > 0
  sbom agent: foil-agent <v> sha256 <h> cargo <c>   the foil-agent component of foilbird-sbom.cdx.json; ok when it is the only
                                             one, has one SHA-256 of 64 hex digits and its version is the [package] version of
                                             the Cargo.toml given (that the hash is the shipped binary's is image-sbom.py's own
                                             fail-closed check inside the build)
  RELEASE-SUMMARY release <v> PASS|FAIL <ok>/5
A file that is not a regular file (absent, a link) reads "missing"; a file without a non-empty line reads "empty".
The compare mode refuses a missing summary, one that is not exactly 7 lines or not PASS 5/5, and compares the release
of line 1 (its out dir differs) and lines 2-7 as they are.
"""
import json
import os
import re
import shutil
import struct
import sys
import tempfile

IMAGE_SUFFIXES = (".raw", ".efi", ".usr-x86-64.raw", ".usr-x86-64-verity.raw", ".usr-x86-64-verity-sig.raw")
SBOM_FILES = ("foilbird-sbom.cdx.json", "THIRD-PARTY-NOTICES.txt")
OSREL_KEYS = ("FOILBIRD_PCR_EPOCH", "FOILBIRD_MIN_VERSION", "IMAGE_VERSION", "FOILBIRD_PROFILE", "FOILBIRD_RAISE_ON_COMMIT")
CRED_OK = re.compile(r"CRED-GATE checked=[1-9][0-9]* fail=0 result=PASS")
SUMMARY_PASS = re.compile(r"RELEASE-SUMMARY release \S+ PASS 5/5")


def regular(path):
    return os.path.isfile(path) and not os.path.islink(path)


def last_line(path):
    """the last non-empty line of a regular file, else "missing" or "empty" """
    if not regular(path):
        return "missing"
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [l.strip() for l in f.read().splitlines() if l.strip()]
    return lines[-1] if lines else "empty"


def read_params(path):
    """version, profile, epoch, min_version of build-params.txt (other keys are ignored); None if not a regular file"""
    if not regular(path):
        return None
    p = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f.read().splitlines():
            m = re.match(r"^(version|profile)=(.*)$", line)
            if m:
                p[m.group(1)] = m.group(2)
            m = re.match(r"^epoch=(\S*) min_version=(\S*)", line)
            if m:
                p["epoch"], p["min_version"] = m.group(1), m.group(2)
    return p


def sections(img):
    """{name: bytes} of a PE image (the reader of images/debian/tools/uki-epoch-gate.py)"""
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


def cargo_version(path):
    """version of the [package] section, else "missing" """
    if not regular(path):
        return "missing"
    sec = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f.read().splitlines():
            m = re.match(r"^\s*\[([^\]]*)\]\s*$", line)
            if m:
                sec = m.group(1).strip()
                continue
            m = re.match(r'^\s*version\s*=\s*"([^"]+)"\s*$', line)
            if sec == "package" and m:
                return m.group(1)
    return "missing"


def image_id(out, v):
    """<id> of the only regular file <id>_<v>.usr-x86-64.raw (build-image.sh), else None"""
    suf = "_%s.usr-x86-64.raw" % v
    ids = [n[:-len(suf)] for n in os.listdir(out) if n.endswith(suf) and regular(os.path.join(out, n))]
    return ids[0] if len(ids) == 1 else None


def osrel_line(out, iid, v, params):
    if iid is None or not regular(os.path.join(out, "%s_%s.efi" % (iid, v))):
        return "osrel: missing", False
    with open(os.path.join(out, "%s_%s.efi" % (iid, v)), "rb") as f:
        img = f.read()
    try:
        sec = sections(img)
    except (ValueError, struct.error) as e:
        return "osrel: FAIL %s" % e, False
    if ".osrel" not in sec:
        return "osrel: FAIL no .osrel section", False
    r = osrel(sec[".osrel"])
    got = [r.get(k, "absent") for k in OSREL_KEYS]
    line = "osrel: " + " ".join("%s=%s" % kv for kv in zip(OSREL_KEYS, got))
    e = params.get("epoch", "")
    want = [e, params.get("min_version", ""), v, os.path.basename(params.get("profile", "")),
            ("1" if int(e) >= 2 else "absent") if e.isdigit() else "?"]
    bad = ["%s want %s" % (k, w) for k, g, w in zip(OSREL_KEYS, got, want) if g != w]
    return (line + " FAIL " + ", ".join(bad), False) if bad else (line, True)


def agent_line(out, cargo):
    p = os.path.join(out, "foilbird-sbom.cdx.json")
    if not regular(p):
        return "sbom agent: missing", False
    try:
        with open(p, encoding="utf-8") as f:
            bom = json.load(f)
        comps = [c for c in bom.get("components", []) if isinstance(c, dict) and c.get("name") == "foil-agent"]
    except (ValueError, AttributeError) as e:
        return "sbom agent: FAIL foilbird-sbom.cdx.json unreadable: %s" % e, False
    cv = cargo_version(cargo)
    if len(comps) != 1:
        return "sbom agent: FAIL %d foil-agent components, want 1 (cargo %s)" % (len(comps), cv), False
    c = comps[0]
    hl = c.get("hashes") if isinstance(c.get("hashes"), list) else []   # absent or null (an SBOM before the agent hash): none
    hs = [h.get("content") for h in hl if isinstance(h, dict) and h.get("alg") == "SHA-256"]
    h = hs[0] if len(hs) == 1 and isinstance(hs[0], str) and re.fullmatch(r"[0-9a-f]{64}", hs[0]) else None
    ver = c.get("version") or "missing"
    line = "sbom agent: foil-agent %s sha256 %s cargo %s" % (ver, h or "missing", cv)
    return line, bool(h) and cv != "missing" and ver == cv


def summary(out, cargo):
    """(lines, number of checks passed)"""
    params = read_params(os.path.join(out, "build-params.txt"))
    v = (params or {}).get("version") or None
    lines = ["release-summary: release %s out %s" % (v or "missing", out)]
    oks = []
    l = last_line(os.path.join(out, "uki-epoch-gate.txt"))
    lines.append("uki-epoch-gate: " + l)
    oks.append(l == "result=PASS")
    iid = image_id(out, v) if v else None
    l, ok = osrel_line(out, iid, v, params) if v else ("osrel: missing", False)
    lines.append(l)
    oks.append(ok)
    if v is None:
        lines.append("artifacts: missing build-params.txt version")
        oks.append(False)
    elif iid is None:
        lines.append("artifacts: missing <id>_%s.usr-x86-64.raw" % v)
        oks.append(False)
    else:
        pre = "%s_%s." % (iid, v)
        names = sorted(n for n in os.listdir(out) if (n.startswith(pre) or n in SBOM_FILES) and regular(os.path.join(out, n)))
        miss = [n for n in ["%s_%s%s" % (iid, v, s) for s in IMAGE_SUFFIXES] + list(SBOM_FILES) if n not in names]
        lines.append("artifacts: " + " ".join(names) + ("; missing " + " ".join(miss) if miss else ""))
        oks.append(not miss)
    l = last_line(os.path.join(out, "cred-gate.txt"))
    lines.append("cred-gate: " + l)
    oks.append(bool(CRED_OK.fullmatch(l)))
    l, ok = agent_line(out, cargo)
    lines.append(l)
    oks.append(ok)
    n = sum(oks)
    lines.append("RELEASE-SUMMARY release %s %s %d/5" % (v or "missing", "PASS" if n == 5 else "FAIL", n))
    return lines, n


def compare(a, b):
    """(line, rc) of the compare of two summary files"""
    fl = "RELEASE-SUMMARY-COMPARE FAIL: "
    got = {}
    for tag, p in (("A", a), ("B", b)):
        if not regular(p):
            return fl + "no %s summary %s" % (tag, p), 1
        with open(p, encoding="utf-8", errors="replace") as f:
            got[tag] = f.read().splitlines()
    for tag, p in (("A", a), ("B", b)):
        if len(got[tag]) != 7:
            return fl + "%s %s %d lines, want 7" % ("short" if len(got[tag]) < 7 else "long", p, len(got[tag])), 1
    for tag in ("A", "B"):
        if not SUMMARY_PASS.fullmatch(got[tag][6]):
            return fl + "%s not PASS: %s" % (tag, got[tag][6]), 1
    rel = {}
    for tag in ("A", "B"):
        m = re.match(r"^release-summary: (release \S+) out ", got[tag][0])
        rel[tag] = m.group(1) if m else "none"
    if rel["A"] != rel["B"] or rel["A"] == "none":
        return fl + "line 1: A %s | B %s" % (rel["A"], rel["B"]), 1
    for k in range(1, 7):
        if got["A"][k] != got["B"][k]:
            return fl + "line %d: A %s | B %s" % (k + 1, got["A"][k], got["B"][k]), 1
    return "RELEASE-SUMMARY-COMPARE PASS %s: 7 lines" % rel["A"], 0


def mkpe(secs):
    """a minimal PE image with the given (name, bytes) sections"""
    pe = 0x40
    t = pe + 24
    out = bytearray(t + 40 * len(secs))
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe)
    out[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", out, pe + 4, 0x8664, len(secs))
    for i, (name, data) in enumerate(secs):
        h = t + 40 * i
        out[h:h + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", out, h + 8, len(data), 0x1000 * (i + 1), len(data), len(out))
        out += data
    return bytes(out)


def selftest():
    tmp = tempfile.mkdtemp(prefix="release-summary-selftest.")
    res = []
    h = "ab" * 32

    def write(p, s):
        with open(p, "wb" if isinstance(s, bytes) else "w") as f:
            f.write(s)

    def osr(e=2, m=5, v='"5"', prof="k8s-worker", raise_=True):
        s = "ID=foilbird\nIMAGE_VERSION=%s\nFOILBIRD_PCR_EPOCH=%s\nFOILBIRD_MIN_VERSION=%s\nFOILBIRD_PROFILE=%s\n" % (v, e, m, prof)
        return mkpe([(".linux", b"\0" * 16), (".osrel", (s + ("FOILBIRD_RAISE_ON_COMMIT=1\n" if raise_ else "")).encode())])

    def fixture(name):
        d = os.path.join(tmp, name)
        os.makedirs(d)
        write(os.path.join(d, "build-params.txt"), "version=5\nprofile=profiles/k8s-worker\nchannel=none\n"
              "epoch=2 min_version=5\npcr_phases=early\nlab_build=no\nagent_features=\n")
        write(os.path.join(d, "uki-epoch-gate.txt"), "  ok   .osrel epoch 2\nresult=PASS\n")
        write(os.path.join(d, "foilbird-deb_5.efi"), osr())
        for s in (".raw", ".usr-x86-64.raw", ".usr-x86-64-verity.raw", ".usr-x86-64-verity-sig.raw", ".esp.raw"):
            write(os.path.join(d, "foilbird-deb_5" + s), "")
        write(os.path.join(d, "cred-gate.txt"), "ok unit\nCRED-GATE checked=3 fail=0 result=PASS\n")
        write(os.path.join(d, "foilbird-sbom.cdx.json"), json.dumps({"components": [
            {"type": "application", "name": "foil-agent", "version": "0.1.0", "hashes": [{"alg": "SHA-256", "content": h}]},
            {"type": "library", "name": "serde", "version": "1.0.0"}]}))
        write(os.path.join(d, "THIRD-PARTY-NOTICES.txt"), "notices\n")
        write(os.path.join(d, "build-manifest.txt"), "")
        c = os.path.join(tmp, name + ".Cargo.toml")
        write(c, '[package]\nname = "foil-agent"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nx = { version = "9.9.9" }\n')
        return d, c

    def cell(name, got, want):
        ok = got == want
        res.append(ok)
        print("cell %s: %s got=%r want=%r" % (name, "ok" if ok else "FAIL", got, want))

    def run(name, mutate, want_rc, want_lines):
        d, c = fixture(name)
        c = mutate(d, c) or c
        lines, n = summary(d, c)
        rc = 0 if n == 5 else 1
        cell(name, (rc, [l for l in want_lines if l.replace("<d>", d) in lines]), (want_rc, want_lines))

    def rm(*names):
        return lambda d, c: [os.unlink(os.path.join(d, n)) for n in names] and None

    def put(n, s):
        return lambda d, c: write(os.path.join(d, n), s)

    def params(e, m):
        return put("build-params.txt", "version=5\nprofile=profiles/k8s-worker\nepoch=%s min_version=%s\n" % (e, m))

    def both(*fs):
        return lambda d, c: [f(d, c) for f in fs] and None

    def symlink(d, c):
        write(os.path.join(tmp, "real-gate.txt"), "result=PASS\n")
        os.unlink(os.path.join(d, "uki-epoch-gate.txt"))
        os.symlink(os.path.join(tmp, "real-gate.txt"), os.path.join(d, "uki-epoch-gate.txt"))

    def sbom_ver(d, c):
        write(os.path.join(d, "foilbird-sbom.cdx.json"), json.dumps({"components": [
            {"type": "application", "name": "foil-agent", "version": "0.2.0", "hashes": [{"alg": "SHA-256", "content": h}]}]}))

    def no_cargo(d, c):
        os.unlink(c)

    def no_hash(d, c):
        write(os.path.join(d, "foilbird-sbom.cdx.json"), json.dumps({"components": [
            {"type": "application", "name": "foil-agent", "version": "0.1.0", "hashes": None}]}))

    osr_ok = "osrel: FOILBIRD_PCR_EPOCH=2 FOILBIRD_MIN_VERSION=5 IMAGE_VERSION=5 FOILBIRD_PROFILE=k8s-worker FOILBIRD_RAISE_ON_COMMIT=1"
    art_ok = ("artifacts: THIRD-PARTY-NOTICES.txt foilbird-deb_5.efi foilbird-deb_5.esp.raw foilbird-deb_5.raw "
              "foilbird-deb_5.usr-x86-64-verity-sig.raw foilbird-deb_5.usr-x86-64-verity.raw foilbird-deb_5.usr-x86-64.raw "
              "foilbird-sbom.cdx.json")
    agent_ok = "sbom agent: foil-agent 0.1.0 sha256 %s cargo 0.1.0" % h
    try:
        run("ok", lambda d, c: None, 0, ["release-summary: release 5 out <d>", "uki-epoch-gate: result=PASS", osr_ok, art_ok,
                                          "cred-gate: CRED-GATE checked=3 fail=0 result=PASS", agent_ok,
                                          "RELEASE-SUMMARY release 5 PASS 5/5"])
        run("ok-epoch1", both(params(1, 1), put("foilbird-deb_5.efi", osr(1, 1, "5", raise_=False))), 0,
            ["osrel: FOILBIRD_PCR_EPOCH=1 FOILBIRD_MIN_VERSION=1 IMAGE_VERSION=5 FOILBIRD_PROFILE=k8s-worker "
             "FOILBIRD_RAISE_ON_COMMIT=absent", "RELEASE-SUMMARY release 5 PASS 5/5"])
        run("no-epoch-gate", rm("uki-epoch-gate.txt"), 1, ["uki-epoch-gate: missing", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("epoch-gate-empty", put("uki-epoch-gate.txt", "\n  \n"), 1, ["uki-epoch-gate: empty", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("epoch-gate-symlink", symlink, 1, ["uki-epoch-gate: missing", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("epoch-gate-fail", put("uki-epoch-gate.txt", "  FAIL .osrel\nresult=FAIL 1 check(s)\n"), 1,
            ["uki-epoch-gate: result=FAIL 1 check(s)", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("no-efi", rm("foilbird-deb_5.efi"), 1, ["osrel: missing", "RELEASE-SUMMARY release 5 FAIL 3/5"])
        run("efi-not-pe", put("foilbird-deb_5.efi", b"not a PE file"), 1, ["osrel: FAIL not a PE image", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("osrel-version", put("foilbird-deb_5.efi", osr(v="4")), 1,
            [osr_ok.replace("IMAGE_VERSION=5", "IMAGE_VERSION=4") + " FAIL IMAGE_VERSION want 5", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("osrel-raise-absent", put("foilbird-deb_5.efi", osr(raise_=False)), 1,
            [osr_ok.replace("COMMIT=1", "COMMIT=absent") + " FAIL FOILBIRD_RAISE_ON_COMMIT want 1", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("osrel-raise-present", both(params(1, 1), put("foilbird-deb_5.efi", osr(1, 1))), 1,
            ["osrel: FOILBIRD_PCR_EPOCH=1 FOILBIRD_MIN_VERSION=1 IMAGE_VERSION=5 FOILBIRD_PROFILE=k8s-worker "
             "FOILBIRD_RAISE_ON_COMMIT=1 FAIL FOILBIRD_RAISE_ON_COMMIT want absent", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("osrel-profile", put("foilbird-deb_5.efi", osr(prof="other")), 1,
            [osr_ok.replace("PROFILE=k8s-worker", "PROFILE=other") + " FAIL FOILBIRD_PROFILE want k8s-worker",
             "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("no-params", rm("build-params.txt"), 1, ["release-summary: release missing out <d>", "osrel: missing",
                                                      "artifacts: missing build-params.txt version",
                                                      "RELEASE-SUMMARY release missing FAIL 3/5"])
        run("no-cred-gate", rm("cred-gate.txt"), 1, ["cred-gate: missing", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("cred-gate-empty", put("cred-gate.txt", ""), 1, ["cred-gate: empty", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("cred-gate-fail", put("cred-gate.txt", "FAIL unit\nCRED-GATE checked=3 fail=1 result=FAIL\n"), 1,
            ["cred-gate: CRED-GATE checked=3 fail=1 result=FAIL", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("cred-gate-zero", put("cred-gate.txt", "CRED-GATE checked=0 fail=0 result=PASS\n"), 1,
            ["cred-gate: CRED-GATE checked=0 fail=0 result=PASS", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("artifacts-missing", rm("foilbird-deb_5.usr-x86-64-verity-sig.raw"), 1,
            [art_ok.replace(" foilbird-deb_5.usr-x86-64-verity-sig.raw", "") + "; missing foilbird-deb_5.usr-x86-64-verity-sig.raw",
             "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("no-sbom", rm("foilbird-sbom.cdx.json"), 1, ["sbom agent: missing", "RELEASE-SUMMARY release 5 FAIL 3/5"])
        run("sbom-version", sbom_ver, 1, [agent_ok.replace("foil-agent 0.1.0", "foil-agent 0.2.0"), "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("sbom-no-hash", no_hash, 1, ["sbom agent: foil-agent 0.1.0 sha256 missing cargo 0.1.0", "RELEASE-SUMMARY release 5 FAIL 4/5"])
        run("no-cargo-toml", no_cargo, 1, [agent_ok.replace("cargo 0.1.0", "cargo missing"), "RELEASE-SUMMARY release 5 FAIL 4/5"])

        d, c = fixture("cmp")
        a_lines, _ = summary(d, c)
        b_lines = [a_lines[0].replace(d, d + "-offline")] + a_lines[1:]
        pa, pb = os.path.join(tmp, "a.txt"), os.path.join(tmp, "b.txt")

        def cmpcell(name, a, b, want):
            for p, ls in ((pa, a), (pb, b)):
                if os.path.lexists(p):
                    os.unlink(p)
                if ls is not None:
                    write(p, "\n".join(ls) + "\n")
            cell(name, compare(pa, pb), want)

        fl = "RELEASE-SUMMARY-COMPARE FAIL: "
        cmpcell("cmp-ok", a_lines, b_lines, ("RELEASE-SUMMARY-COMPARE PASS release 5: 7 lines", 0))
        cmpcell("cmp-no-a", None, b_lines, (fl + "no A summary " + pa, 1))
        cmpcell("cmp-no-b", a_lines, None, (fl + "no B summary " + pb, 1))
        cmpcell("cmp-short", a_lines, b_lines[:6], (fl + "short %s 6 lines, want 7" % pb, 1))
        cmpcell("cmp-long", a_lines, b_lines + ["Traceback (most recent call last):"], (fl + "long %s 8 lines, want 7" % pb, 1))
        cmpcell("cmp-a-fail", a_lines[:6] + ["RELEASE-SUMMARY release 5 FAIL 4/5"], b_lines,
                (fl + "A not PASS: RELEASE-SUMMARY release 5 FAIL 4/5", 1))
        cmpcell("cmp-release", a_lines, [b_lines[0].replace("release 5", "release 1")] + b_lines[1:6] +
                ["RELEASE-SUMMARY release 1 PASS 5/5"], (fl + "line 1: A release 5 | B release 1", 1))
        cmpcell("cmp-line", a_lines, b_lines[:4] + [b_lines[4].replace("checked=3", "checked=4")] + b_lines[5:],
                (fl + "line 5: A cred-gate: CRED-GATE checked=3 fail=0 result=PASS | B cred-gate: CRED-GATE checked=4 fail=0 result=PASS", 1))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    n = sum(res)
    print("RELEASE-SUMMARY SELFTEST %s %d/%d" % ("PASS" if n == len(res) and res else "FAIL", n, len(res)))
    return 0 if n == len(res) and res else 1


def main():
    a = sys.argv[1:]
    if a == ["--selftest"]:
        return selftest()
    if len(a) == 3 and a[0] == "--compare":
        line, rc = compare(a[1], a[2])
        print(line)
        return rc
    if len(a) == 4 and a[0] == "--out-dir" and a[2] == "--cargo-toml":
        lines, n = summary(a[1], a[3])
        print("\n".join(lines))
        return 0 if n == 5 else 1
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
