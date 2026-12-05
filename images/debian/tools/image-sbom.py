#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""SBOM and third-party notices of one node image, written at the end of every image build (mkosi.finalize).

  image-sbom.py <image root> <out dir> [<copy dir>...]
  image-sbom.py --selftest

Reads only what is in the image root:
  usr/lib/foilbird/dpkg/status                  Debian packages (also what Trivy/Grype read on the node)
  usr/share/doc/<package>/copyright           licences: the License: fields of machine-readable (DEP-5) files;
                                              for foilbird-boot-efi also its patches and Debian source files (sha256)
  usr/share/foilbird/sbom/*.json                components that are no dpkg package (containerd, runc, the Kubernetes and
                                              toolkit packages' origin and sha256, foil-k8s-env, NVIDIA open modules,
                                              NVIDIA input provenance)
  usr/share/foil-agent/sbom.cdx.json           the agent's own CycloneDX (Rust crates, cargo-cyclonedx)
  usr/bin/foil-agent, usr/share/foil-agent/SHA256SUMS
                                              the shipped agent binary and its line of the release SHA256SUMS: the
                                              agent component carries sha256 of the binary (SHA-256 hash)
  usr/lib/os-release                          image id, version, profile
Writes into <out dir> (and every <copy dir>):
  foilbird-sbom.cdx.json                        CycloneDX 1.5, deterministic: no timestamp unless SOURCE_DATE_EPOCH is set,
                                              serial number derived from the content
  THIRD-PARTY-NOTICES.txt                     every third-party component with version, licence and where its licence
                                              text is; components NVIDIA licenses are marked (not redistributed)
Fails if a dpkg package has no copyright file or a component has no licence at all, and if the agent cannot be
identified: one of its three files missing or not a regular file inside the root (symlink, symlinked parent), its
SHA256SUMS not exactly one line "<sha256>  foil-agent", that sha256 not the binary's, or no agent version.
--selftest: fixture roots run through this script; last line "IMAGE-SBOM SELFTEST PASS|FAIL n/m".
"""
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

NVIDIA_MARK = "NVIDIA component: built into deployment images only, not redistributed by this project"


def read(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def os_release(root):
    for p in ("usr/lib/os-release", "etc/os-release"):
        f = os.path.join(root, p)
        if os.path.isfile(f) and not os.path.islink(f):
            return dict((k, v.strip('"')) for k, v in re.findall(r"^(\w+)=(.*)$", read(f), re.M))
    return {}


def dep5_licenses(text):
    """Short licence names of a machine-readable copyright file, or None when it is not DEP-5."""
    if not re.match(r"^Format:\s*\S*copyright-format", text, re.I | re.M):
        return None
    names = []
    for m in re.finditer(r"^License:[ \t]*(\S[^\n]*)$", text, re.M):
        n = m.group(1).strip()
        if n and n not in names:
            names.append(n)
    return names


def is_nvidia(fields):
    return "nvidia" in (fields.get("Maintainer", "") + fields.get("Homepage", "")).lower() or \
        fields.get("Package", "").startswith(("nvidia-", "libnvidia-", "libcuda", "libnvcuvid", "libnvoptix", "firmware-nvidia"))


def debian_components(root, problems):
    st = os.path.join(root, "usr/lib/foilbird/dpkg/status")
    comps = []
    for block in read(st).split("\n\n"):
        f = dict(re.findall(r"^([\w-]+): (.*)$", block, re.M))
        if "Package" not in f or "install ok installed" not in f.get("Status", ""):
            continue
        name, ver, arch = f["Package"], f["Version"], f.get("Architecture", "all")
        cp = os.path.join(root, "usr/share/doc", name, "copyright")
        if not os.path.isfile(cp):
            # multi-arch or renamed doc directory (dpkg's /usr/share/doc/<package> symlinked to another package)
            alt = os.path.join(root, "usr/share/doc", name.split(":")[0], "copyright")
            cp = alt if os.path.isfile(alt) else None
        if cp is None:
            lic, where = [], None
        else:
            lic = dep5_licenses(read(cp)) or []
            where = "/" + os.path.relpath(cp, root)
        c = {"type": "library" if name.startswith("lib") else "application", "name": name, "version": ver,
             "purl": "pkg:deb/debian/%s@%s?arch=%s" % (name, ver, arch),
             "properties": [{"name": "foilbird:source", "value": "dpkg"}]}
        if f.get("Source"):
            c["properties"].append({"name": "foilbird:debian-source", "value": f["Source"].split()[0]})
        if lic:
            c["licenses"] = [{"license": {"name": n}} for n in lic]
        if where:
            c["properties"].append({"name": "foilbird:license-text", "value": where})
        if is_nvidia(f):
            c["supplier"] = {"name": "NVIDIA Corporation"}
            c["properties"].append({"name": "foilbird:redistribution", "value": "not-published"})
        comps.append(c)
    return comps


def fragment_components(root, problems):
    comps, prov = [], None
    for p in sorted(glob.glob(os.path.join(root, "usr/share/foilbird/sbom/*.json"))):
        d = json.loads(read(p))
        base = os.path.basename(p)
        if base == "nvidia-inputs.json":
            prov = d
            continue
        items = d.get("components") if isinstance(d.get("components"), list) else [d]
        for it in items:
            name = it.get("name") or it.get("component")
            if not name:
                continue
            if it.get("origin", "").startswith("pkgs.k8s.io") or it.get("origin", "").startswith("nvidia.github.io"):
                continue  # dpkg packages: listed from dpkg status, origin recorded as a property below
            c = {"type": "application", "name": name, "version": str(it.get("version", "")),
                 "properties": [{"name": "foilbird:source", "value": "/usr/share/foilbird/sbom/" + base}]}
            if it.get("license"):
                c["licenses"] = [{"license": {"name": it["license"]}}]
            else:
                problems.append("%s in %s: no licence" % (name, base))
            h = it.get("sha256") or (it.get("source") or {}).get("sha256")
            if h:
                c["hashes"] = [{"alg": "SHA-256", "content": h}]
            u = it.get("url") or (it.get("source") or {}).get("origin")
            if u:
                c["externalReferences"] = [{"type": "distribution", "url": u}]
            if name.startswith("nvidia"):
                c["supplier"] = {"name": "NVIDIA Corporation"}
                c["properties"].append({"name": "foilbird:redistribution", "value": "not-published"})
            comps.append(c)
    return comps, prov


BOOT_EFI = "foilbird-boot-efi"
BOOT_EFI_DIVERTS = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub /usr/lib/systemd/boot/efi/systemd-bootx64.efi"


def boot_efi(root, deb, problems):
    """foilbird-boot-efi: our build of two files of Debian's systemd-boot-efi from the patched Debian systemd source.
    Its copyright file (package.sh) names the patches and the three Debian source files with sha256: they become
    properties, the purl is ours, and systemd-boot-efi records that the two files are not Debian's."""
    c = next((x for x in deb if x["name"] == BOOT_EFI), None)
    if c is None:
        return
    text = read(os.path.join(root, "usr/share/doc", BOOT_EFI, "copyright"))
    patches = re.findall(r"^  (\S+\.patch) ([0-9a-f]{64})$", text, re.M)
    src = re.findall(r"^  (systemd_\S+) ([0-9a-f]{64})$", text, re.M)
    if not patches or len(src) != 3:
        problems.append("%s: copyright names %d patches and %d Debian source files (want >= 1 and 3)" % (
            BOOT_EFI, len(patches), len(src)))
        return
    base = c["version"].rsplit("+foil", 1)[0]
    c["purl"] = "pkg:deb/foilbird/%s@%s?arch=amd64" % (BOOT_EFI, c["version"])
    c["supplier"] = {"name": "The Foilbird Authors"}
    c["properties"].append({"name": "foilbird:modified-from", "value": "Debian systemd %s" % base})
    c["properties"] += [{"name": "foilbird:patch", "value": "%s %s" % p} for p in patches]
    c["properties"] += [{"name": "foilbird:debian-source-file", "value": "%s %s" % f} for f in src]
    c["properties"].append({"name": "foilbird:diverts", "value": BOOT_EFI_DIVERTS})
    for x in deb:
        if x["name"] == "systemd-boot-efi":
            x["properties"].append({"name": "foilbird:diverted-by", "value": "%s: %s are ours, Debian's removed" % (
                BOOT_EFI, BOOT_EFI_DIVERTS)})


def upstream_origins(root):
    """dpkg packages installed from third-party APT repositories: name -> (origin, sha256 of the .deb)."""
    o = {}
    p = os.path.join(root, "usr/share/foilbird/sbom/k8s-worker-upstream.json")
    if os.path.isfile(p):
        for it in json.loads(read(p)).get("components", []):
            if it.get("origin"):
                o[it["name"]] = (it["origin"], it.get("sha256"), it.get("license"))
    p = os.path.join(root, "usr/share/foilbird/sbom/nvidia-inputs.json")
    if os.path.isfile(p):
        d = json.loads(read(p))
        for e in d.get("files", []):
            o[e["package"]] = (d["repository"], e["sha256"], None)
    return o


def agent_components(root):
    p = os.path.join(root, "usr/share/foil-agent/sbom.cdx.json")
    if not os.path.isfile(p):
        return [], None
    d = json.loads(read(p))
    top = (d.get("metadata") or {}).get("component")
    out = []
    for c in d.get("components", []):
        c = {k: v for k, v in c.items() if k in ("type", "name", "version", "purl", "licenses", "hashes", "description")}
        c.setdefault("properties", []).append({"name": "foilbird:source", "value": "/usr/share/foil-agent/sbom.cdx.json"})
        out.append(c)
    return out, top


AGENT_BIN = "usr/bin/foil-agent"
AGENT_SUMS = "usr/share/foil-agent/SHA256SUMS"
AGENT_CDX = "usr/share/foil-agent/sbom.cdx.json"
SUMS_LINE = re.compile(r"([0-9a-f]{64})  foil-agent")   # sha256sum text mode, as agent/build-release.sh writes it


def regular_in_root(root, rel):
    """rel is a regular file of the root itself: not a symlink, no symlinked parent (it would resolve on the build host)"""
    p = os.path.join(root, rel)
    return os.path.isfile(p) and not os.path.islink(p) and \
        os.path.realpath(p) == os.path.join(os.path.realpath(root), rel)


def agent_binary(root, top, problems):
    """sha256 of the shipped agent binary, checked against its SHA256SUMS line and the agent's own SBOM; None and a
    problem when the agent cannot be identified. The agent is part of every image (staged by agent/stage-image-tree.sh)."""
    bad = [rel for rel in (AGENT_BIN, AGENT_SUMS, AGENT_CDX) if not regular_in_root(root, rel)]
    for rel in bad:
        problems.append("foil-agent: /%s missing or not a regular file" % rel)
    if bad:
        return None
    with open(os.path.join(root, AGENT_SUMS), "rb") as f:   # bytes: a CR must stay visible
        lines = f.read().decode("utf-8", errors="replace").split("\n")
    if lines[-1] == "":
        lines.pop()
    good = [m.group(1) for m in (SUMS_LINE.fullmatch(l) for l in lines) if m]
    if len(good) != 1 or len(lines) != 1:
        problems.append('foil-agent: /%s has %d line(s) "<hex>  foil-agent" and %d other line(s) (want 1 and 0)' % (
            AGENT_SUMS, len(good), len(lines) - len(good)))
        return None
    with open(os.path.join(root, AGENT_BIN), "rb") as f:
        h = hashlib.sha256(f.read()).hexdigest()
    if good[0] != h:
        problems.append("foil-agent: SHA256SUMS %s != sha256(/%s) %s" % (good[0], AGENT_BIN, h))
        return None
    v = (top or {}).get("version")
    if (top or {}).get("name") != "foil-agent" or not isinstance(v, str) or not v:
        problems.append("foil-agent: sbom.cdx.json has no metadata.component foil-agent with a version")
        return None
    return h


def license_names(c):
    n = []
    for l in c.get("licenses", []):
        x = l.get("expression") or (l.get("license") or {}).get("id") or (l.get("license") or {}).get("name")
        if x:
            n.append(x)
    return n


def main():
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(selftest())
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    root, outs = sys.argv[1], sys.argv[2:]
    problems = []
    osr = os_release(root)
    deb = debian_components(root, problems)
    boot_efi(root, deb, problems)
    origins = upstream_origins(root)
    for c in deb:
        props = {p["name"] for p in c["properties"]}
        org, h, lic = origins.get(c["name"], (None, None, None))
        if org:
            c["properties"].append({"name": "foilbird:apt-origin", "value": org})
            if h:
                c["hashes"] = [{"alg": "SHA-256", "content": h}]
        if "foilbird:license-text" not in props:
            # third-party .debs without a copyright file (pkgs.k8s.io): the licence recorded by fetch-upstream.py
            common = "usr/share/common-licenses/%s" % lic if lic else None
            if lic and os.path.isfile(os.path.join(root, common)):
                c["licenses"] = [{"license": {"id": lic}}]
                c["properties"].append({"name": "foilbird:license-text", "value": "/" + common})
            else:
                problems.append("dpkg %s %s: no copyright file and no recorded licence" % (c["name"], c["version"]))
    frag, prov = fragment_components(root, problems)
    agent, agent_top = agent_components(root)
    agent_hash = agent_binary(root, agent_top, problems)
    comps = deb + frag
    if agent_top:
        t = {k: v for k, v in agent_top.items() if k in ("type", "name", "version", "purl", "licenses")}
        if agent_hash:   # before the serial number is derived from the components
            t["hashes"] = [{"alg": "SHA-256", "content": agent_hash}]
        t.setdefault("properties", []).append({"name": "foilbird:source", "value": "/usr/share/foil-agent/sbom.cdx.json"})
        comps.append(t)
    comps += agent
    for c in comps:
        c["bom-ref"] = c.get("purl") or "%s@%s" % (c["name"], c.get("version", ""))
    # de-duplicate by bom-ref (a crate can appear once per dependency path in some generators)
    seen, uniq = set(), []
    for c in sorted(comps, key=lambda c: (c["bom-ref"], c["name"])):
        if c["bom-ref"] not in seen:
            seen.add(c["bom-ref"])
            uniq.append(c)
    unlicensed = [c["bom-ref"] for c in uniq if not license_names(c)]
    base = ((osr.get("ID_LIKE") or osr.get("ID") or "").split() or [""])[0]   # the base distribution (ID_LIKE=debian)
    image = {"type": "operating-system", "name": osr.get("IMAGE_ID", "foilbird"), "version": osr.get("IMAGE_VERSION", ""),
             "bom-ref": "image", "properties": [{"name": "foilbird:profile", "value": osr.get("FOILBIRD_PROFILE", "base")},
                                                {"name": "foilbird:base", "value": "%s %s" % (base, osr.get("VERSION_ID", ""))}]}
    if prov:
        image["properties"].append({"name": "foilbird:nvidia-inputs", "value": "/usr/share/foilbird/sbom/nvidia-inputs.json"})
        # stable: the repository and the signing key, never the InRelease of one fetch (re-signed upstream; the build's
        # own InRelease is in its build manifest)
        image["properties"].append({"name": "foilbird:nvidia-repository", "value": "%s %s key %s" % (
            prov["repository"], prov["version"], prov["key"]["fingerprint"])})
    body = json.dumps(uniq, sort_keys=True).encode()
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "serialNumber": "urn:uuid:%s" % uuid.uuid5(uuid.NAMESPACE_URL, "foilbird-sbom:" + hashlib.sha256(body).hexdigest()),
           "version": 1, "metadata": {"component": image, "tools": {"components": [{"type": "application", "name": "image-sbom.py"}]}},
           "components": uniq}
    if os.environ.get("SOURCE_DATE_EPOCH"):
        bom["metadata"]["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(os.environ["SOURCE_DATE_EPOCH"])))

    lines = ["Third-party software in %s %s (profile %s)" % (image["name"], image["version"], osr.get("FOILBIRD_PROFILE", "base")),
             "Generated by images/debian/tools/image-sbom.py from the image itself; the CycloneDX SBOM foilbird-sbom.cdx.json lists",
             "the same components with package URLs and hashes. Licence texts: the path given per component, inside the image.",
             "Components marked NVIDIA are built into images by each deployment from NVIDIA's repository under NVIDIA's licence",
             "terms; this project does not redistribute them.", ""]
    for c in uniq:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        lines.append("%s %s" % (c["name"], c.get("version", "")))
        lines.append("  licence: %s" % (" AND ".join(license_names(c)) or "not machine-readable: see the licence text"))
        if props.get("foilbird:license-text"):
            lines.append("  licence text: %s" % props["foilbird:license-text"])
        if props.get("foilbird:apt-origin"):
            lines.append("  from: %s" % props["foilbird:apt-origin"])
        for r in c.get("externalReferences", []):
            lines.append("  from: %s" % r["url"])
        if props.get("foilbird:redistribution") == "not-published":
            lines.append("  " + NVIDIA_MARK)
        if props.get("foilbird:modified-from"):
            pl = c.get("properties", [])
            lines.append("  modified: %s with the patches %s (LGPL-2.1-or-later: the patches and the Debian source are"
                         " the source of the modified files)" % (props["foilbird:modified-from"],
                         ", ".join(p["value"] for p in pl if p["name"] == "foilbird:patch")))
            lines.append("  Debian source: %s (snapshot.debian.org)" % ", ".join(
                p["value"].split()[0] for p in pl if p["name"] == "foilbird:debian-source-file"))
        if props.get("foilbird:diverted-by"):
            lines.append("  not shipped from this package: %s" % props["foilbird:diverted-by"])
    notices = "\n".join(lines) + "\n"

    for d in outs:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "foilbird-sbom.cdx.json"), "w") as f:
            json.dump(bom, f, indent=1, sort_keys=True)
            f.write("\n")
        with open(os.path.join(d, "THIRD-PARTY-NOTICES.txt"), "w") as f:
            f.write(notices)
    nv = sum(1 for c in uniq if any(p["value"] == "not-published" for p in c.get("properties", [])))
    print("image-sbom: %d components (dpkg %d, other %d, agent crates %d), NVIDIA-marked %d, without machine-readable licence %d"
          % (len(uniq), len(deb), len(frag), len(agent), nv, len(unlicensed)))
    if agent_hash:
        print("image-sbom: foil-agent %s sha256 %s" % (agent_top["version"], agent_hash))
    for p in problems:
        print("image-sbom: ERROR " + p)
    if problems:
        sys.exit(1)


# ---- selftest ---------------------------------------------------------------------------------------------------------
def _write(root, rel, data):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def _fixture(tmp, name, binary=b"foil-agent build 1\n", sums="ok", cdx=True, version="0.1.0"):
    """a minimal image root: one dpkg package with a DEP-5 copyright, os-release, and the agent as the build stages it"""
    r = os.path.join(tmp, name)
    _write(r, "usr/lib/os-release", "ID=foilbird\nID_LIKE=debian\nIMAGE_ID=foilbird\nIMAGE_VERSION=1\n")
    _write(r, "usr/lib/foilbird/dpkg/status", "Package: base-files\nStatus: install ok installed\nVersion: 13\n"
           "Architecture: amd64\n\n")
    _write(r, "usr/share/doc/base-files/copyright", "Format: copyright-format/1.0\n"
           "\nFiles: *\nLicense: GPL-2+\n")
    h = hashlib.sha256(binary or b"").hexdigest()
    if binary is not None:
        _write(r, AGENT_BIN, binary)
    if sums == "ok":
        sums = "%s  foil-agent\n" % h
    if sums is not None:
        _write(r, AGENT_SUMS, sums)
    if cdx:
        top = {"type": "application", "name": "foil-agent", "purl": "pkg:cargo/foil-agent@0.1.0",
               "licenses": [{"expression": "Apache-2.0"}]}
        if version is not None:
            top["version"] = version
        _write(r, AGENT_CDX, json.dumps({"metadata": {"component": top}, "components": []}))
    return r, h


def selftest():
    me = os.path.abspath(__file__)
    env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}   # no timestamp: the same root, the same SBOM
    res = []

    def run(tmp, root, out):
        p = subprocess.run([sys.executable, "-I", me, root, os.path.join(tmp, out)], cwd=tmp, env=env,
                           capture_output=True, text=True)
        so = p.stdout.splitlines()
        errs = [l[len("image-sbom: ERROR "):] for l in so if l.startswith("image-sbom: ERROR ")]
        lines = [l for l in so if l.startswith("image-sbom: foil-agent ")]
        bom = {}
        f = os.path.join(tmp, out, "foilbird-sbom.cdx.json")
        if os.path.isfile(f):
            with open(f) as fh:
                bom = json.load(fh)
        agents = [c for c in bom.get("components", []) if c.get("name") == "foil-agent"]
        return p.returncode, errs, agents, lines, bom.get("serialNumber")

    def cell(name, got, want):
        res.append(got == want)
        print("cell %s: %s got=%r want=%r" % (name, "ok" if got == want else "FAIL", got, want))

    def fail_cell(tmp, name, root, want):
        rc, errs, agents, lines, _ = run(tmp, root, name + ".out")
        cell(name, (rc, errs, any("hashes" in a for a in agents), lines), (1, want, False, []))

    B = "foil-agent: /usr/bin/foil-agent missing or not a regular file"
    S = "foil-agent: /usr/share/foil-agent/SHA256SUMS missing or not a regular file"
    C = "foil-agent: /usr/share/foil-agent/sbom.cdx.json missing or not a regular file"

    def lines_msg(n, m):
        return 'foil-agent: /usr/share/foil-agent/SHA256SUMS has %d line(s) "<hex>  foil-agent" and %d other line(s) ' \
               '(want 1 and 0)' % (n, m)

    tmp = tempfile.mkdtemp(prefix="image-sbom-selftest-")
    try:
        r, h = _fixture(tmp, "ok")
        a = run(tmp, r, "ok.out1")
        b = run(tmp, r, "ok.out2")
        cell("ok", (a[0], a[1], [(c.get("version"), c.get("hashes")) for c in a[2]], a[3], b[4] == a[4] and a[4] is not None),
             (0, [], [("0.1.0", [{"alg": "SHA-256", "content": h}])], ["image-sbom: foil-agent 0.1.0 sha256 " + h], True))

        hx = hashlib.sha256(b"another binary\n").hexdigest()
        r, h = _fixture(tmp, "sums-mismatch", sums="%s  foil-agent\n" % hx)
        fail_cell(tmp, "sums-mismatch", r, ["foil-agent: SHA256SUMS %s != sha256(/usr/bin/foil-agent) %s" % (hx, h)])

        r, _ = _fixture(tmp, "sums-missing", sums=None)
        fail_cell(tmp, "sums-missing", r, [S])

        h = hashlib.sha256(b"foil-agent build 1\n").hexdigest()
        r, _ = _fixture(tmp, "sums-two-lines", sums="%s  foil-agent\n%s  foil-agent\n" % (h, h))
        fail_cell(tmp, "sums-two-lines", r, [lines_msg(2, 0)])

        r, _ = _fixture(tmp, "sums-extra-line", sums="%s  foil-agent\n%s  foilctl\n" % (h, hx))
        fail_cell(tmp, "sums-extra-line", r, [lines_msg(1, 1)])

        r, _ = _fixture(tmp, "sums-binary-mode", sums="%s *foil-agent\n" % h)
        fail_cell(tmp, "sums-binary-mode", r, [lines_msg(0, 1)])

        r, _ = _fixture(tmp, "bin-symlink")   # the link's target is a regular file with the right sha256
        os.rename(os.path.join(r, AGENT_BIN), os.path.join(r, AGENT_BIN + ".real"))
        os.symlink("foil-agent.real", os.path.join(r, AGENT_BIN))
        fail_cell(tmp, "bin-symlink", r, [B])

        r, _ = _fixture(tmp, "sums-symlink")
        os.rename(os.path.join(r, AGENT_SUMS), os.path.join(r, AGENT_SUMS + ".real"))
        os.symlink("SHA256SUMS.real", os.path.join(r, AGENT_SUMS))
        fail_cell(tmp, "sums-symlink", r, [S])

        r, _ = _fixture(tmp, "sums-parent-link")   # usr/share/foil-agent -> a directory outside the root, files correct
        d = os.path.join(r, "usr/share/foil-agent")
        os.rename(d, os.path.join(tmp, "outside-foil-agent"))
        os.symlink(os.path.join(tmp, "outside-foil-agent"), d)
        fail_cell(tmp, "sums-parent-link", r, [S, C])

        r, _ = _fixture(tmp, "sums-crlf", sums="%s  foil-agent\r\n" % h)
        fail_cell(tmp, "sums-crlf", r, [lines_msg(0, 1)])

        r, _ = _fixture(tmp, "bin-missing", binary=None)
        fail_cell(tmp, "bin-missing", r, [B])

        r, _ = _fixture(tmp, "cdx-missing", cdx=False)
        fail_cell(tmp, "cdx-missing", r, [C])

        r, _ = _fixture(tmp, "no-version", version=None)
        fail_cell(tmp, "no-version", r, ["foil-agent: sbom.cdx.json has no metadata.component foil-agent with a version"])

        ra, ha = _fixture(tmp, "two-a", binary=b"foil-agent build A\n")
        rb, hb = _fixture(tmp, "two-b", binary=b"foil-agent build B\n")
        a, b = run(tmp, ra, "two-a.out"), run(tmp, rb, "two-b.out")
        ga = [c.get("hashes") for c in a[2]]
        gb = [c.get("hashes") for c in b[2]]
        cell("two-binaries", (a[0], a[1], ga, b[0], b[1], gb, ga != gb, a[4] != b[4] and None not in (a[4], b[4])),
             (0, [], [[{"alg": "SHA-256", "content": ha}]], 0, [], [[{"alg": "SHA-256", "content": hb}]], True, True))

        r, _ = _fixture(tmp, "no-agent", binary=None, sums=None, cdx=False)
        fail_cell(tmp, "no-agent", r, [B, S, C])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    n = sum(res)
    print("IMAGE-SBOM SELFTEST %s %d/%d" % ("PASS" if n == len(res) and res else "FAIL", n, len(res)))
    return 0 if n == len(res) and res else 1


if __name__ == "__main__":
    main()
