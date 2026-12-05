#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Credential gate of a finished build: run by build-image.sh after mkosi on the
/usr image and on the UKI (its embedded initrd). Check only, never changes anything.

  cred-gate.py [--root DIR]... [--usr-image FILE]... [--uki EFI]... [--policy-header H]

  --root       an image tree: an unpacked /usr (with or without the factory /etc), $BUILDROOT, or an unpacked initrd
  --usr-image  the /usr partition image of a build (EROFS): unpacked with fsck.erofs (erofs-utils), then checked as --root
  --uki        a UKI: its .initrd section (concatenated cpio archives, plain or zstd) is unpacked (zstd), then checked as
               --root; its .cmdline section is checked by import-credentials
  --policy-header  the TPM2 policy of /var (default: ../mkosi/tools/foil-tpm-policy.h next to this script)

Checks (one line each, "ok" or "FAIL"):
  consumers  credential settings of the unit files: the effective ImportCredential=, LoadCredential=,
             LoadCredentialEncrypted=, SetCredential=, SetCredentialEncrypted= of every unit file (the unit, then its
             drop-ins <unit>.d/*.conf and the type drop-ins <type>.d/*.conf in name order; an empty assignment resets
             the list) is empty, the agent's units too (the first-boot bridge replaced their credentials)
  removed    no generator or unit of REMOVED (they read credentials themselves, or exist only for that)
  cryptsetup systemd-cryptsetup@var.service is a link to /dev/null (masked) in every tree that ships any of
             CRYPTSETUP_SIGNS (the binary in either place, the template unit, the generator; the generator is also in
             REMOVED); a tree with none of them gets an explicit ok line "no systemd-cryptsetup in <tree>";
             etc/crypttab and usr/share/factory/etc/crypttab absent or without entries
  var-path   a file naming the /var partition (VAR_REFS, any file) or opening a LUKS device (OPEN_REFS, any file but ELF
             binaries and gettext catalogs: cryptsetup and systemd name these commands themselves) is one of VAR_USERS,
             each with its reason, or a file of VAR_TOKENS naming exactly its allowed tokens and nothing else (any other
             /var or open token in it is a FAIL); any other file is a FAIL. systemd's own binaries know the GPT type of /var
             (gpt-auto-generator, repart): they can only attach it through systemd-cryptsetup@var.service, masked above
  tpm-policy the TPM2 policy of /var is defined once (foil-tpm-policy.h, read from the source tree): it binds PCR 7 and
             PCR 12 = "nothing measured" in the sha256 bank; no unit file passes --tpm2-pcrs; foil-var-bind and
             foil-var-epoch, where shipped, carry the policy string of the header (and foil-var-bind the NV handle);
             nothing but foil-var-bind can write the NV binding: no other foil* file and no unit file or script (#!)
             names an NV define/write/write-lock/undefine/set-bits/extend/increment command (NV_REFS: tpm2-tools,
             ESYS, SAPI); tpm2-tools and the tss2 libraries
             themselves are not foil* files
  import-credentials  (G1, per --uki) the UKI has exactly one .cmdline section, and in it the key
             systemd.import_credentials occurs exactly once in any spelling (rd. prefix, '-' for '_', quoted), as the
             literal systemd.import_credentials=no; anything else (missing, a later =yes, rd.…=yes, =0, twice =no, a
             bare key, another value) is a FAIL. Not covered: command line from outside the UKI (addons, the loader):
             the patched stub accepts none under Secure Boot (patches/systemd/0001-*)
  selfenroll-off  (per tree) nothing turns the early /var key enrollment unit (foil-var-selfenroll.service) off
             without a mask in /etc (root is tmpfs, /etc is filled from /usr/share/factory by tmpfiles, and mkosi.finalize
             copies no etc/systemd/ there): no drop-in directory foil-var-selfenroll.service.d in a unit directory (the tree
             has none of its own), no tmpfiles.d line, no path, symlink target or file content under usr/share/factory and
             no preset line that names the unit. (per --uki) the .cmdline names no foil-var-selfenroll in any word
             (systemd.mask=, rd.systemd.mask=, lists), has no systemd.unit= / rd.systemd.unit= (the default target only)
             and no bare rescue word (emergency, rescue, single, s, S, 1, -b). The unit itself, its wants link and its
             program are checked on the build manifest by selfenroll-gate.py
  var-cache  (per --uki, the unpacked initrd) no path under var/cache/: package caches of the build (ldconfig aux-cache,
             debconf databases) are build-host state in a signed image. var/cache absent or an empty directory is ok;
             var/cache as a symlink or a file is a FAIL naming var/cache; every path under it (files, directories,
             symlinks; a symlink to a directory is listed, not followed) is a FAIL line of its own
Output: one line per check, then "readers outside unit files: not checked here", the last one
"CRED-GATE checked=N fail=N result=PASS|FAIL".
Fail-closed: an input that cannot be read or unpacked (missing file, fsck.erofs, PE section, zstd frame, cpio, unknown
compression, an empty .initrd, a tree without usr/) is a FAIL line "<input> parse: <reason>", never a pass or a skip.
Exit: 0 PASS, 1 FAIL, 2 usage (nothing to check). No shell, no third-party modules
(python3 -I); fsck.erofs and zstd are run as programs.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

UNIT_DIRS = ("usr/lib/systemd/system", "etc/systemd/system", "usr/share/factory/etc/systemd/system")
CRED_KEYS = ("ImportCredential", "LoadCredential", "LoadCredentialEncrypted", "SetCredential", "SetCredentialEncrypted")
REMOVED = (
    ("usr/lib/systemd/system-generators/systemd-debug-generator", "units and drop-ins from credentials, debug shell"),
    ("usr/lib/systemd/system-generators/systemd-ssh-generator", "ssh.listen credentials; no sshd"),
    ("usr/lib/tmpfiles.d/20-systemd-ssh-generator.conf", "belongs to systemd-ssh-generator"),
    ("usr/lib/systemd/system-generators/systemd-import-generator", "import.pull credentials; images are not pulled at boot"),
    ("usr/lib/systemd/systemd-network-generator", "network.* credentials; the network is rendered by the agent"),
    ("usr/lib/systemd/system/systemd-network-generator.service", "runs systemd-network-generator"),
    ("usr/bin/systemd-firstboot", "firstboot.*, passwd.* credentials; /etc comes from the factory"),
    ("usr/lib/systemd/system/systemd-firstboot.service", "runs systemd-firstboot"),
    ("usr/lib/systemd/system/systemd-udev-load-credentials.service", "udev.rules.*, udev.conf.* credentials"),
    ("usr/lib/systemd/system-generators/systemd-cryptsetup-generator", "cryptsetup.* credentials, crypttab"),
)
MASKED = "usr/lib/systemd/system/systemd-cryptsetup@var.service"
# any one of these means the tree can attach a LUKS device through systemd-cryptsetup: the mask is then required
CRYPTSETUP_SIGNS = (
    "usr/bin/systemd-cryptsetup",
    "usr/lib/systemd/systemd-cryptsetup",
    "usr/lib/systemd/system/systemd-cryptsetup@.service",
    "usr/lib/systemd/system-generators/systemd-cryptsetup-generator",
)
VAR_REFS = (b"by-partlabel/var", b"by\\x2dpartlabel-var", b"PARTLABEL=var", b"PARTNAME=var", b"foilbird/var-fs",
            b"foilbird-var\\x2dfs")
OPEN_REFS = (b"cryptsetup open", b"luksOpen", b"cryptsetup attach", b"systemd-cryptsetup attach")
# every file allowed to name the /var partition or to open a LUKS device, and why
VAR_USERS = {
    "usr/libexec/foil-var-bind": "the only opener of /var (cryptsetup open --token-only after the TPM binding check) "
                                 "and its creator on the first boot (systemd-repart)",
    "usr/lib/systemd/system/foil-var-unlock.service": "runs foil-var-bind unlock (device dependency on the var partition)",
    "usr/lib/systemd/system/foil-repart.service": "runs foil-var-bind create on the first boot (no var partition yet)",
    "usr/lib/systemd/system/var.mount": "mounts the opened /var",
    "usr/lib/systemd/system/foil-var-plain-refused.service": "refuses a plain /var (echo + false), opens nothing",
    "usr/lib/systemd/system/dev-disk-by\\x2dpartlabel-var.device.d/50-foil-repart-timeout.conf": "job timeout of the device",
    "usr/lib/systemd/system/dev-disk-foilbird-var\\x2dfs.device.d/50-foil-unlock-timeout.conf": "job timeout of the device",
    "usr/lib/udev/rules.d/61-foil-var.rules": "names the var devices (symlinks), opens nothing",
    "usr/libexec/foil-var-epoch": "TPM2 token enroll/raise: luksDump, token export/remove/unassign, open --test-passphrase "
                                   "(no mapping), systemd-cryptenroll",
}
# files allowed to name ONLY these tokens (a subset of VAR_REFS + OPEN_REFS), and why; another token in them is a FAIL
VAR_TOKENS = {
    "usr/bin/foil-agent": ({"by\\x2dpartlabel-var", "foilbird-var\\x2dfs"},
                           "var-absent: the two device units whose pending jobs it cancels after the mask, opens nothing"),
    "usr/lib/systemd/system/foil-var-absent.service": ({"by\\x2dpartlabel-var", "foilbird-var\\x2dfs"},
                                                      "runs foil-agent var-absent (mask, reload, cancel of the var device "
                                                      "jobs when create found no var partition), opens nothing"),
}
SCAN_DIRS = ("usr", "etc")
# OPEN_REFS are looked for in every file but ELF binaries and gettext catalogs (by their magic, not by directory):
# cryptsetup's and systemd's own binaries and translations name "luksOpen"/"attach" themselves. VAR_REFS: every file
ELF = b"\x7fELF"
# commands that define, write, write-lock or remove an NV index (tpm2-tools names and the ESYS functions)
NV_REFS = (b"tpm2_nvdefine", b"tpm2_nvwrite", b"tpm2_nvundefine", b"tpm2_nvsetbits", b"tpm2_nvextend", b"tpm2_nvincrement",
           b"Esys_NV_DefineSpace", b"Esys_NV_Write", b"Esys_NV_UndefineSpace", b"Esys_NV_SetBits", b"Esys_NV_Extend",
           b"Esys_NV_Increment", b"Tss2_Sys_NV_")
NV_WRITER = "usr/libexec/foil-var-bind"
POLICY_BINS = {"usr/libexec/foil-var-bind": ("FOIL_TPM2_PCRS_ARG", "FOIL_VAR_NV_INDEX_STR"),
               "usr/libexec/foil-var-epoch": ("FOIL_TPM2_PCRS_ARG", "FOIL_TOKEN_PCRS_JSON")}
MO = (b"\xde\x12\x04\x95", b"\x95\x04\x12\xde")


class Gate:
    def __init__(self):
        self.checked = 0
        self.failed = 0

    def ok(self, msg):
        print("ok   " + msg)

    def fail(self, msg):
        self.failed += 1
        print("FAIL " + msg)


class ParseError(Exception):
    """An input that cannot be read or unpacked: a FAIL of the input ("parse"), never a pass or a silent skip."""


def die(msg):
    raise ParseError(msg)


def usage(msg):
    print("cred-gate: " + msg, file=sys.stderr)
    sys.exit(2)


def unit_values(path, key_values):
    """Apply the credential assignments of one unit file or drop-in to key_values (a dict of lists)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().replace("\\\n", " ").splitlines()
    except OSError as e:
        die("%s: %s" % (path, e))
    section = None
    for raw in lines:
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section not in ("Service", "Socket", "Mount", "Swap") or "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        if k in CRED_KEYS:
            if v == "":
                key_values[k] = []
            else:
                key_values.setdefault(k, []).append(v)


def unit_files(root):
    """name -> path of every real unit file (not a link) in the unit directories of root."""
    out = {}
    for d in UNIT_DIRS:
        base = os.path.join(root, d)
        if not os.path.isdir(base):
            continue
        for n in sorted(os.listdir(base)):
            p = os.path.join(base, n)
            if os.path.islink(p) or not os.path.isfile(p) or "." not in n:
                continue
            if n.rsplit(".", 1)[1] in ("service", "socket", "mount", "swap"):
                out.setdefault(n, p)
    return out


def dropins(root, name):
    t = name.rsplit(".", 1)[1]
    dirs = [name + ".d", t + ".d"]
    if "@" in name:
        dirs.insert(1, name.split("@", 1)[0] + "@." + t + ".d")
    found = {}
    for d in UNIT_DIRS:
        for sub in dirs:
            p = os.path.join(root, d, sub)
            if os.path.isdir(p):
                for n in os.listdir(p):
                    if n.endswith(".conf"):
                        found.setdefault(n, os.path.join(p, n))
    return [found[n] for n in sorted(found)]


def check_consumers(g, root, tag):
    units = unit_files(root)
    g.checked += 1
    bad = 0
    for name, path in sorted(units.items()):
        kv = {}
        unit_values(path, kv)
        for dp in dropins(root, name):
            unit_values(dp, kv)
        eff = {k: v for k, v in kv.items() if v}
        if not eff:
            continue
        desc = "; ".join("%s=%s" % (k, " ".join(v)) for k, v in sorted(eff.items()))
        g.fail("%s consumers: %s has credential settings: %s" % (tag, name, desc))
        bad += 1
    if bad == 0:
        g.ok("%s consumers: %d unit files, no credential settings" % (tag, len(units)))


def check_removed(g, root, tag):
    g.checked += 1
    bad = 0
    for rel, why in REMOVED:
        p = os.path.join(root, rel)
        if os.path.lexists(p):
            g.fail("%s removed: %s is shipped (%s)" % (tag, rel, why))
            bad += 1
    if bad == 0:
        g.ok("%s removed: none of %d credential readers shipped" % (tag, len(REMOVED)))


def check_cryptsetup(g, root, tag):
    g.checked += 1
    p = os.path.join(root, MASKED)
    tool = [b for b in CRYPTSETUP_SIGNS if os.path.lexists(os.path.join(root, b))]
    masked = os.path.islink(p) and os.readlink(p) == "/dev/null"
    if tool and masked:
        g.ok("%s cryptsetup: %s -> /dev/null (shipped: %s)" % (tag, MASKED, ", ".join(tool)))
    elif tool:
        g.fail("%s cryptsetup: %s is not masked (a link to /dev/null), and %s is shipped" % (tag, MASKED, ", ".join(tool)))
    else:
        g.ok("%s cryptsetup: no systemd-cryptsetup in %s (none of %d paths), %s %s" % (
            tag, tag, len(CRYPTSETUP_SIGNS), MASKED, "masked" if masked else "not needed"))
    for rel in ("etc/crypttab", "usr/share/factory/etc/crypttab"):
        p = os.path.join(root, rel)
        if not os.path.lexists(p):
            g.ok("%s cryptsetup: no %s" % (tag, rel))
            continue
        if not os.path.isfile(p):
            g.fail("%s cryptsetup: %s is not a regular file" % (tag, rel))
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            rows = [x for x in f.read().splitlines() if x.strip() and not x.lstrip().startswith("#")]
        if rows:
            g.fail("%s cryptsetup: %s has %d entries" % (tag, rel, len(rows)))
        else:
            g.ok("%s cryptsetup: %s has no entries" % (tag, rel))


def check_var_path(g, root, tag):
    g.checked += 1
    seen = set()
    bad = 0
    for top in SCAN_DIRS:
        base = os.path.join(root, top)
        for dp, dns, fns in os.walk(base):
            dns.sort()
            for n in sorted(fns):
                p = os.path.join(dp, n)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                try:
                    with open(p, "rb") as f:
                        data = f.read()
                except OSError as e:
                    die("%s: %s" % (p, e))
                rel = os.path.relpath(p, root)
                binary = data[:4] == ELF or data[:4] in MO
                hits = [r.decode() for r in VAR_REFS + (() if binary else OPEN_REFS) if r in data]
                if not hits:
                    continue
                seen.add(rel)
                if rel in VAR_USERS:
                    g.ok("%s var-path: %s (%s): %s" % (tag, rel, ", ".join(hits), VAR_USERS[rel]))
                elif rel in VAR_TOKENS and set(hits) <= VAR_TOKENS[rel][0]:
                    g.ok("%s var-path: %s (%s, allowed tokens only): %s" % (tag, rel, ", ".join(hits), VAR_TOKENS[rel][1]))
                elif rel in VAR_TOKENS:
                    g.fail("%s var-path: %s names %s beyond its allowed tokens (%s)"
                           % (tag, rel, ", ".join(sorted(set(hits) - VAR_TOKENS[rel][0])), ", ".join(sorted(VAR_TOKENS[rel][0]))))
                    bad += 1
                else:
                    g.fail("%s var-path: %s names the /var partition or opens a LUKS device (%s), not in VAR_USERS"
                           % (tag, rel, ", ".join(hits)))
                    bad += 1
    if bad == 0:
        g.ok("%s var-path: %d files name /var or open a LUKS device, each in VAR_USERS or VAR_TOKENS" % (tag, len(seen)))


def read_policy(path):
    """The string macros of foil-tpm-policy.h: #define NAME "literal" or a sequence of literals and earlier names."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        die("policy header %s: %s" % (path, e))
    out = {}
    for line in text.splitlines():
        w = line.split(None, 2)
        if len(w) < 3 or w[0] != "#define":
            continue
        body = w[2].split("/*", 1)[0].strip()
        val, pos, ok = "", 0, True
        while pos < len(body):
            c = body[pos]
            if c.isspace():
                pos += 1
            elif c == '"':
                end = pos + 1
                while end < len(body) and body[end] != '"':
                    end += 2 if body[end] == "\\" else 1
                if end >= len(body):
                    die("policy header %s: unterminated string in %s" % (path, w[1]))
                val += body[pos + 1:end].replace('\\"', '"')
                pos = end + 1
            else:
                end = pos
                while end < len(body) and (body[end].isalnum() or body[end] == "_"):
                    end += 1
                name = body[pos:end]
                if not name or name not in out:
                    ok = False
                    break
                val += out[name]
                pos = end
        if ok and body:
            out[w[1]] = val
    for k in ("FOIL_TPM2_PCRS_ARG", "FOIL_TOKEN_PCRS_JSON", "FOIL_VAR_NV_INDEX_STR"):
        if not out.get(k):
            die("policy header %s: no string macro %s" % (path, k))
    return out


def check_tpm_policy(g, root, tag, pol):
    g.checked += 1
    bad = 0
    arg = pol["FOIL_TPM2_PCRS_ARG"]
    if arg != "7:sha256+12:sha256=" + "0" * 64:
        g.fail("%s tpm-policy: FOIL_TPM2_PCRS_ARG is %r, not PCR 7 + PCR 12 nothing measured (sha256)" % (tag, arg))
        bad += 1
    for d in UNIT_DIRS:
        base = os.path.join(root, d)
        for dp, dns, fns in os.walk(base):
            dns.sort()
            for n in sorted(fns):
                p = os.path.join(dp, n)
                if os.path.isfile(p) and not os.path.islink(p):
                    with open(p, "rb") as f:
                        if b"--tpm2-pcrs" in f.read():
                            g.fail("%s tpm-policy: %s passes --tpm2-pcrs (the policy belongs to foil-tpm-policy.h)"
                                   % (tag, os.path.relpath(p, root)))
                            bad += 1
    for rel, keys in sorted(POLICY_BINS.items()):
        p = os.path.join(root, rel)
        if not os.path.lexists(p):
            g.ok("%s tpm-policy: %s not shipped" % (tag, rel))
            continue
        with open(p, "rb") as f:
            data = f.read()
        miss = [k for k in keys if pol[k].encode() not in data]
        if miss:
            g.fail("%s tpm-policy: %s lacks %s of the policy header" % (tag, rel, ", ".join(miss)))
            bad += 1
        else:
            g.ok("%s tpm-policy: %s carries %s" % (tag, rel, ", ".join(keys)))
    writers = 0
    for top in SCAN_DIRS:
        for dp, dns, fns in os.walk(os.path.join(root, top)):
            dns.sort()
            for n in sorted(fns):
                p = os.path.join(dp, n)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                rel = os.path.relpath(p, root)
                in_units = any(rel.startswith(d + "/") for d in UNIT_DIRS)
                with open(p, "rb") as f:
                    data = f.read()
                if not (n.startswith("foil") or in_units or data[:2] == b"#!"):
                    continue
                hits = [r.decode() for r in NV_REFS if r in data]
                if not hits:
                    continue
                if rel == NV_WRITER:
                    writers += 1
                    continue
                g.fail("%s tpm-policy: %s names an NV write command (%s); only %s writes the binding" % (
                    tag, rel, ", ".join(hits), NV_WRITER))
                bad += 1
    if bad == 0:
        g.ok("%s tpm-policy: PCR 7 + 12 (sha256) in one header, no unit passes --tpm2-pcrs, NV writes only in %s%s" % (
            tag, NV_WRITER, "" if writers else " (not shipped here)"))


SELFENROLL = "foil-var-selfenroll"
TMPFILES_DIRS = ("usr/lib/tmpfiles.d", "etc/tmpfiles.d", "usr/share/factory/etc/tmpfiles.d")
PRESET_DIRS = ("usr/lib/systemd/system-preset", "usr/lib/systemd/initrd-preset", "etc/systemd/system-preset",
               "usr/share/factory/etc/systemd/system-preset")
RESCUE_WORDS = ("emergency", "rescue", "single", "s", "S", "1", "-b")


def check_selfenroll(g, root, tag):
    g.checked += 1
    bad = []
    for d in UNIT_DIRS:
        p = os.path.join(root, d, SELFENROLL + ".service.d")
        if os.path.lexists(p):
            bad.append("%s/%s.service.d (a drop-in directory of the unit)" % (d, SELFENROLL))
    for d in TMPFILES_DIRS + PRESET_DIRS:
        p = os.path.join(root, d)
        if not os.path.isdir(p):
            continue
        for n in sorted(os.listdir(p)):
            f = os.path.join(p, n)
            if SELFENROLL in n or (os.path.islink(f) and SELFENROLL in os.readlink(f)):
                bad.append("%s/%s" % (d, n))
            elif os.path.isfile(f):
                for i, ln in enumerate(open(f, "rb").read().decode("utf-8", "replace").splitlines(), 1):
                    if SELFENROLL in ln:
                        bad.append("%s/%s:%d %r" % (d, n, i, ln.strip()))
    fac = os.path.join(root, "usr/share/factory")
    for d, dirs, files in os.walk(fac):
        dirs.sort()
        for n in sorted(dirs + files):
            f = os.path.join(d, n)
            rel = os.path.relpath(f, root)
            if SELFENROLL in n:
                bad.append(rel)
            elif os.path.islink(f):
                if SELFENROLL in os.readlink(f):
                    bad.append("%s -> %s" % (rel, os.readlink(f)))
            elif os.path.isfile(f) and SELFENROLL.encode() in open(f, "rb").read():
                bad.append("%s (content)" % rel)
    for b in bad:
        g.fail("%s selfenroll-off: %s names %s" % (tag, b, SELFENROLL))
    if not bad:
        g.ok("%s selfenroll-off: no drop-in, tmpfiles line, factory file or preset names %s" % (tag, SELFENROLL))


def check_root(g, root, tag, pol):
    if not os.path.isdir(os.path.join(root, "usr")):
        die("%s: no usr/ (not an image tree)" % root)
    check_consumers(g, root, tag)
    check_removed(g, root, tag)
    check_cryptsetup(g, root, tag)
    check_var_path(g, root, tag)
    check_tpm_policy(g, root, tag, pol)
    check_selfenroll(g, root, tag)


def check_var_cache(g, root, tag):
    """An initrd tree: nothing under var/cache/ (absent or an empty directory is ok)."""
    g.checked += 1
    base = os.path.join(root, "var", "cache")
    if not os.path.lexists(base):
        found = []
    elif os.path.islink(base) or not os.path.isdir(base):
        found = ["var/cache"]
    else:
        found = []
        def unreadable(e):
            raise ParseError("var-cache: cannot read %s: %s" % (os.path.relpath(e.filename or base, root), e.strerror))
        # followlinks=False: a symlink to a directory comes in dns, it is listed and not descended into; a directory
        # that cannot be read is a parse FAIL (os.walk skips it silently otherwise)
        for dp, dns, fns in os.walk(base, onerror=unreadable):
            for n in dns + fns:
                found.append(os.path.relpath(os.path.join(dp, n), root))
    for rel in sorted(found):
        g.fail("%s var-cache: %s shipped (build-host state)" % (tag, rel))
    if not found:
        g.ok("%s var-cache: no path under var/cache/" % tag)


def run(cmd, **kw):
    try:
        return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    except FileNotFoundError:
        die("%s not found" % cmd[0])
    except subprocess.CalledProcessError as e:
        die("%s: rc=%d %s" % (" ".join(cmd), e.returncode, e.stderr.decode(errors="replace")[-400:]))


def unpack_usr(img, tmp):
    root = os.path.join(tmp, "root")
    os.makedirs(root)
    run(["fsck.erofs", "--extract=" + os.path.join(root, "usr"), img])
    return root


def pe_sections(path, want):
    """The contents of every section named want, in section-table order (an empty list when there is none)."""
    with open(path, "rb") as f:
        d = f.read()
    if len(d) < 0x40 or d[:2] != b"MZ":
        die("%s: not a PE file" % path)
    pe = int.from_bytes(d[0x3C:0x40], "little")
    if d[pe:pe + 4] != b"PE\0\0":
        die("%s: no PE header" % path)
    nsec = int.from_bytes(d[pe + 6:pe + 8], "little")
    opt = int.from_bytes(d[pe + 20:pe + 22], "little")
    s = pe + 24 + opt
    out = []
    for i in range(nsec):
        h = d[s + 40 * i:s + 40 * i + 40]
        if len(h) < 40:
            die("%s: section table beyond the end of the file" % path)
        name = h[:8].rstrip(b"\0").decode(errors="replace")
        vsize = int.from_bytes(h[8:12], "little")
        rsize = int.from_bytes(h[16:20], "little")
        raw = int.from_bytes(h[20:24], "little")
        if name == want:
            if raw + rsize > len(d):
                die("%s: %s section beyond the end of the file" % (path, want))
            out.append(d[raw:raw + min(vsize, rsize) if vsize else rsize])
    return out


def pe_section(path, want):
    found = pe_sections(path, want)
    if not found:
        die("%s: no %s section" % (path, want))
    return found[0]


# G1: the signed command line of every UKI turns the import of systemd credentials off. systemd reads the key
# with and without the rd. prefix (the initrd honours both, the system the plain one), '-' and '_' in a key are the same
# character to it, and a later occurrence overrides an earlier one. So the rule is strict and literal: exactly one
# occurrence of the key in any spelling, and it is "systemd.import_credentials=no" (not =0/false/off, which systemd would
# also read as false: one literal is what the build writes and what a reader greps for).
IMPORT_KEY = "systemd.import_credentials"
IMPORT_WANT = IMPORT_KEY + "=no"


def cmdline_words(text):
    """Words of a kernel command line as systemd reads them: split on whitespace outside quotes, the quotes removed."""
    words, cur, quote, inword = [], [], None, False
    for c in text:
        if quote:
            if c == quote:
                quote = None
            else:
                cur.append(c)
        elif c in "\"'":
            quote, inword = c, True
        elif c.isspace():
            if inword:
                words.append("".join(cur))
            cur, inword = [], False
        else:
            cur.append(c)
            inword = True
    if inword:
        words.append("".join(cur))
    return words


def import_key(word):
    k = word.split("=", 1)[0].replace("-", "_")
    return k[3:] if k.startswith("rd.") else k


def check_cmdline(g, uki, tag):
    secs = pe_sections(uki, ".cmdline")
    if not secs:
        die("%s: no .cmdline section" % uki)
    g.checked += 1
    if len(secs) != 1:
        g.fail("%s import-credentials: %d .cmdline sections, want exactly one (no UKI profiles)" % (tag, len(secs)))
        return
    text = secs[0].rstrip(b"\0").decode("utf-8", errors="replace")
    hits = [w for w in cmdline_words(text) if import_key(w) == IMPORT_KEY]
    # every spelling of the key in the raw text must be one of the words above (no word the split above did not see)
    raw = text.replace("-", "_").count("import_credentials")
    if raw != len(hits):
        g.fail("%s import-credentials: the key occurs %d times in the text, %d as a word: %r" % (tag, raw, len(hits), text))
    elif hits == [IMPORT_WANT]:
        g.ok("%s import-credentials: %s, the only occurrence of the key" % (tag, IMPORT_WANT))
    elif not hits:
        g.fail("%s import-credentials: no %s in the command line (systemd imports credentials by default): %r"
               % (tag, IMPORT_WANT, text))
    else:
        g.fail("%s import-credentials: want exactly one occurrence %s, found: %s" % (tag, IMPORT_WANT, " ".join(hits)))


def check_cmdline_selfenroll(g, uki, tag):
    secs = pe_sections(uki, ".cmdline")
    if not secs:
        die("%s: no .cmdline section" % uki)
    g.checked += 1
    bad = []
    for s in secs:
        text = s.rstrip(b"\0").decode("utf-8", errors="replace")
        if SELFENROLL in text.replace("\\x2d", "-"):
            bad.append("names %s: %r" % (SELFENROLL, text))
        for w in cmdline_words(text):
            k = import_key(w)
            if k == "systemd.unit":
                bad.append("%s (only the default target boots)" % w)
            elif w in RESCUE_WORDS:
                bad.append("%s (a rescue or emergency boot)" % w)
    for b in bad:
        g.fail("%s selfenroll-off: the command line %s" % (tag, b))
    if not bad:
        g.ok("%s selfenroll-off: no %s, no systemd.unit=, no rescue word in the command line" % (tag, SELFENROLL))


def cpio_extract(data, root):
    """Extract newc cpio archives (concatenated, with zero padding) of data into root; return the bytes after them."""
    pos = 0
    while pos < len(data):
        while pos < len(data) and data[pos] == 0:
            pos += 1
        if data[pos:pos + 6] not in (b"070701", b"070702"):
            return data[pos:]
        while True:
            h = data[pos:pos + 110]
            if len(h) < 110 or h[:6] not in (b"070701", b"070702"):
                die("cpio: bad header at %d" % pos)
            mode = int(h[14:22], 16)
            fsize = int(h[54:62], 16)
            nsize = int(h[94:102], 16)
            name = data[pos + 110:pos + 110 + nsize - 1].decode(errors="replace")
            pos = (pos + 110 + nsize + 3) & ~3
            body = data[pos:pos + fsize]
            pos = (pos + fsize + 3) & ~3
            if name == "TRAILER!!!":
                break
            rel = os.path.normpath(name).lstrip("/")
            if rel.startswith("..") or rel in ("", "."):
                continue
            dst = os.path.join(root, rel)
            t = mode & 0o170000
            if t == 0o040000:
                os.makedirs(dst, exist_ok=True)
            elif t == 0o120000:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.lexists(dst):
                    os.unlink(dst)
                os.symlink(body.decode(errors="replace"), dst)
            elif t == 0o100000:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "wb") as f:
                    f.write(body)
    return b""


ZSTD = b"\x28\xb5\x2f\xfd"


def zstd_frame_end(d, pos):
    """End offset of the zstd frame (or skippable frame) at pos (RFC 8878 frame and block headers)."""
    magic = int.from_bytes(d[pos:pos + 4], "little")
    if 0x184D2A50 <= magic <= 0x184D2A5F:
        return pos + 8 + int.from_bytes(d[pos + 4:pos + 8], "little")
    fhd = d[pos + 4]
    single = (fhd >> 5) & 1
    fcs = (fhd >> 6) & 3
    q = pos + 5 + (0 if single else 1) + (0, 1, 2, 4)[fhd & 3] + ((1 if single else 0), 2, 4, 8)[fcs]
    while True:
        if q + 3 > len(d):
            die("zstd: truncated frame at %d" % pos)
        h = int.from_bytes(d[q:q + 3], "little")
        last, btype, bsize = h & 1, (h >> 1) & 3, h >> 3
        if btype == 3:
            die("zstd: reserved block type at %d" % q)
        q += 3 + (1 if btype == 1 else bsize)
        if last:
            break
    return q + (4 if (fhd >> 2) & 1 else 0)


def unpack_initrd(uki, tmp):
    """The .initrd section: zstd frames and plain cpio archives one after another, with zero padding between them."""
    root = os.path.join(tmp, "initrd")
    os.makedirs(root)
    d = pe_section(uki, ".initrd")
    pos = parts = 0
    while pos < len(d):
        if d[pos] == 0:
            pos += 1
            continue
        if d[pos:pos + 4] == ZSTD or 0x184D2A50 <= int.from_bytes(d[pos:pos + 4], "little") <= 0x184D2A5F:
            e = zstd_frame_end(d, pos)
            if d[pos:pos + 4] == ZSTD:
                rest = cpio_extract(run(["zstd", "-dc"], input=d[pos:e]).stdout, root)
                if rest.strip(b"\0"):
                    die("%s: a zstd part of .initrd holds data after its cpio archives" % uki)
                parts += 1
            pos = e
        elif d[pos:pos + 6] in (b"070701", b"070702"):
            rest = cpio_extract(d[pos:], root)
            pos = len(d) - len(rest)
            parts += 1
        else:
            die("%s: .initrd at %d is neither cpio nor zstd" % (uki, pos))
    if parts == 0 or not os.path.isdir(os.path.join(root, "usr")):
        die("%s: .initrd has no usr/ tree" % uki)
    return root


def checked_file(path):
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        die("%s: no such file or empty" % path)
    return path


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--root", action="append", default=[])
    ap.add_argument("--usr-image", action="append", default=[])
    ap.add_argument("--uki", action="append", default=[])
    ap.add_argument("--policy-header", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                            "..", "mkosi", "tools", "foil-tpm-policy.h"))
    a = ap.parse_args()
    if not (a.root or a.usr_image or a.uki):
        usage("nothing to check (--root, --usr-image, --uki)")
    g = Gate()
    tmp = tempfile.mkdtemp(prefix="cred-gate.")
    try:
        # (tag, tree, initrd): var-cache is checked on the initrd of a UKI only (the /usr image has no /var)
        jobs = [("[root %s]" % r, lambda r=r: r, False) for r in a.root]
        jobs += [("[usr]", lambda i=i: unpack_usr(checked_file(i), tempfile.mkdtemp(dir=tmp)), False) for i in a.usr_image]
        jobs += [("[initrd %s]" % os.path.basename(u), lambda u=u: unpack_initrd(checked_file(u), tempfile.mkdtemp(dir=tmp)),
                  True) for u in a.uki]
        try:
            pol = read_policy(a.policy_header)
        except ParseError as e:
            g.checked += 1
            g.fail("[policy] parse: %s" % e)
            pol = None
        for tag, get, initrd in jobs:
            if pol is None:
                break
            try:
                root = get()
                check_root(g, root, tag, pol)
                if initrd:
                    check_var_cache(g, root, tag)
            except ParseError as e:
                g.checked += 1
                g.fail("%s parse: %s" % (tag, e))
            except (OSError, ValueError, IndexError) as e:
                g.checked += 1
                g.fail("%s parse: %s: %s" % (tag, type(e).__name__, e))
        for u in a.uki:
            tag = "[cmdline %s]" % os.path.basename(u)
            try:
                check_cmdline(g, checked_file(u), tag)
                check_cmdline_selfenroll(g, checked_file(u), tag)
            except ParseError as e:
                g.checked += 1
                g.fail("%s parse: %s" % (tag, e))
            except (OSError, ValueError, IndexError) as e:
                g.checked += 1
                g.fail("%s parse: %s: %s" % (tag, type(e).__name__, e))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res = "PASS" if g.failed == 0 else "FAIL"
    print("readers outside unit files: not checked here")
    print("CRED-GATE checked=%d fail=%d result=%s" % (g.checked, g.failed, res))
    return 0 if res == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
