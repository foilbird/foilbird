#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The epoch table images/debian/mkosi/release-epochs is append-only (docs/disk-encryption.md "Epochs"): a row once
released is never changed, removed or moved; new rows go to the end. A data row is a line that is neither empty nor a
'#' comment; rows compare byte for byte (comments may change).

  release-epochs-append-only.py [--file F]
      the anchor (ANCHOR below: the data rows of the table at the last release tag, kept here) must be a prefix of the
      data rows of F (default: the table of this tree). Prints the anchor's tag and sha256 (a change of the anchor shows
      in every run). Needs no git: the CI tree is published as one commit, its history says nothing.
  release-epochs-append-only.py --history [--repo DIR] [--rev REV]
      the check above, and with the git history of DIR (default: this tree) at REV (default HEAD): (1) the anchor = the
      data rows of the table at the last release tag, the highest v1-alpha<N> by version sort (git tag -l
      'v1-alpha[0-9]*' | sort -V; the release candidates v1-alpha-rc* are not release tags and do not match); (2) every
      version of the table in the history of REV (git log --follow, oldest first) has the data rows of the one before
      as a prefix; (3) the data rows at that tag are a prefix of those at REV. A shallow history or no release tag is a
      FAIL, not a skip: fetch the history and the tags first (git fetch --unshallow --tags).
  release-epochs-append-only.py --selftest
      fixtures: the prefix rule on tables, and small git repositories for --history (tags, version sort, shallow).

When v1 has release tags without "alpha", widen the tag pattern (TAG_GLOB) with them, or the anchor stays at the last
alpha. After a release tag the anchor is brought to that tag in a commit of its own; --history compares it with the tag.
Last line "RELEASE-EPOCHS APPEND-ONLY PASS|FAIL ..." (selftest: "... SELFTEST PASS|FAIL n/m"); exit 0 only on PASS.
No shell, no third-party modules (python3 -I); git for --history and --selftest.
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile

TABLE = "images/debian/mkosi/release-epochs"
TAG_GLOB = "v1-alpha[0-9]*"
ANCHOR_TAG = "v1-alpha4"
ANCHOR = "1 0\n"
ANCHOR_SHA256 = "f4a8ae8e74ddfb896a256de4e3099911dcaa6a9302591713898069b0bcd6e3d7"
TOP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def rows(text):
    return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def prefix(old, new, what):
    """None if the data rows of old are a prefix of those of new, else the reason"""
    a, b = rows(old), rows(new)
    for i, r in enumerate(a):
        if i >= len(b):
            return "%s: row %d %r removed (%d rows before, %d after)" % (what, i + 1, r, len(a), len(b))
        if b[i] != r:
            return "%s: row %d %r is now %r" % (what, i + 1, r, b[i])
    return None


def vkey(tag):
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.findall(r"[0-9]+|[^0-9]+", tag)]


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), r.stderr.strip() or "rc %d" % r.returncode))
    return r.stdout


def last_tag(repo):
    tags = [t for t in git(repo, "tag", "-l", TAG_GLOB).split() if re.fullmatch(r"v1-alpha[0-9]+", t)]
    return max(tags, key=vkey) if tags else None


def check_anchor(text):
    if hashlib.sha256(ANCHOR.encode()).hexdigest() != ANCHOR_SHA256:
        return "anchor: sha256 of ANCHOR is not ANCHOR_SHA256 (edit both together, in a commit of their own)"
    return prefix(ANCHOR, text, "anchor %s" % ANCHOR_TAG)


def check_history(repo, rev, anchor, anchor_tag):
    """[reasons]: anchor = table at the last release tag, every version a prefix of the next, tag a prefix of rev"""
    bad = []
    if git(repo, "rev-parse", "--is-shallow-repository").strip() != "false":
        return ["%s is a shallow clone: fetch the history (git fetch --unshallow --tags)" % repo]
    tag = last_tag(repo)
    if tag is None:
        return ["no release tag %s in %s: fetch the tags (git fetch --tags)" % (TAG_GLOB, repo)]
    try:
        at_tag = git(repo, "show", "%s:%s" % (tag, TABLE))
    except RuntimeError as x:
        return ["%s at tag %s: %s" % (TABLE, tag, x)]
    if tag != anchor_tag:
        bad.append("the last release tag is %s, the anchor is of %s: bring the anchor to %s" % (tag, anchor_tag, tag))
    if rows(at_tag) != rows(anchor):
        bad.append("the anchor %r is not the table at %s %r" % (rows(anchor), tag, rows(at_tag)))
    log = git(repo, "log", "--follow", "--reverse", "--format=C %H", "--name-only", rev, "--", TABLE).split("\n")
    vers, c = [], None
    for ln in log:
        if ln.startswith("C "):
            c = ln[2:]
        elif ln.strip() and c:
            vers.append((c, ln.strip()))
            c = None
    if not vers:
        bad.append("%s has no history at %s" % (TABLE, rev))
    prev = None
    for c, path in vers:
        try:
            t = git(repo, "show", "%s:%s" % (c, path))
        except RuntimeError:
            t = ""   # the commit that removed the table
        if prev is not None:
            r = prefix(prev[1], t, "%s -> %s" % (prev[0][:12], c[:12]))
            if r:
                bad.append(r)
        prev = (c, t)
    r = prefix(at_tag, git(repo, "show", "%s:%s" % (rev, TABLE)), "tag %s -> %s" % (tag, rev))
    if r:
        bad.append(r)
    return bad


def selftest():
    cases = []

    def t(name, ok, want):
        cases.append(ok == want)
        print("%s %-22s %s (want %s)" % ("ok  " if ok == want else "FAIL", name, "PASS" if ok else "FAIL", "PASS" if want else "FAIL"))

    hdr = "# comment\n"
    t("equal", prefix("1 0\n2 5\n", hdr + "1 0\n2 5\n", "x") is None, True)
    t("appended", prefix("1 0\n2 5\n", "1 0\n2 5\n3 9 prev\n", "x") is None, True)
    t("changed-row", prefix("1 0\n2 5\n", "1 0\n2 5 prev\n", "x") is None, False)
    t("removed-row", prefix("1 0\n2 5\n", "1 0\n", "x") is None, False)
    t("inserted-row", prefix("1 0\n2 5\n", "1 0\n1 3\n2 5\n", "x") is None, False)
    t("anchor-row-changed", prefix("1 0\n", "1 1\n2 5\n", "x") is None, False)
    t("anchor-constant", check_anchor("1 0\n2 5\n") is None, True)
    t("sort-alpha10-over-9", max(["v1-alpha9", "v1-alpha10", "v1-alpha4"], key=vkey) == "v1-alpha10", True)

    work = tempfile.mkdtemp(prefix="release-epochs-")
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)

    def repo(name, versions, tags):
        """a git repository whose table goes through versions; tags: {tag: index of the version it points at}"""
        d = os.path.join(work, name)
        subprocess.run(["git", "init", "-q", d], check=True, env=env)
        os.makedirs(os.path.join(d, os.path.dirname(TABLE)), exist_ok=True)
        for i, v in enumerate(versions):
            with open(os.path.join(d, TABLE), "w") as f:
                f.write(v)
            subprocess.run(["git", "-C", d, "add", TABLE], check=True, env=env)
            subprocess.run(["git", "-C", d, "commit", "-q", "--allow-empty", "-m", "v%d" % i], check=True, env=env)
            for tg, at in tags.items():
                if at == i:
                    subprocess.run(["git", "-C", d, "tag", tg], check=True, env=env)
        return d

    def hist(d, anchor="1 0\n", tag="v1-alpha4"):
        try:
            return not check_history(d, "HEAD", anchor, tag)
        except RuntimeError:
            return False

    def only(d, anchor, why, tag="v1-alpha4"):
        """True if the history check fails for exactly one reason, the one named (an isolating fixture)"""
        try:
            r = check_history(d, "HEAD", anchor, tag)
        except RuntimeError as x:
            r = [str(x)]
        if len(r) != 1 or why not in r[0]:
            print("     reasons: %r" % r)
            return False
        return True

    ok = repo("ok", ["1 0\n", "1 0\n2 5\n"], {"v1-alpha4": 0})
    t("history-ok", hist(ok), True)
    # one rule at a time: history and tag -> rev clean, only the anchor differs from the table at the tag
    t("anchor-not-tag-table", only(ok, "1 0\n2 5\n", "is not the table at v1-alpha4"), True)
    # a squash: the tag is on a commit outside the history of rev; that history alone is clean, only tag -> rev fails
    orph = repo("orphan", ["1 0\n", "1 0\n2 5\n"], {"v1-alpha4": 1})
    subprocess.run(["git", "-C", orph, "checkout", "-q", "--orphan", "squashed"], check=True, env=env)
    with open(os.path.join(orph, TABLE), "w") as f:
        f.write("1 0\n")
    subprocess.run(["git", "-C", orph, "add", TABLE], check=True, env=env)
    subprocess.run(["git", "-C", orph, "commit", "-q", "-m", "squashed"], check=True, env=env)
    t("tag-outside-history", only(orph, "1 0\n2 5\n", "tag v1-alpha4 -> HEAD"), True)
    t("history-middle-changed", hist(repo("mid", ["1 0\n", "1 0\n2 4\n", "1 0\n2 5\n"], {"v1-alpha4": 0})), False)
    t("squash-removed-tag-row", hist(repo("squash", ["1 0\n2 5\n", "1 0\n"], {"v1-alpha4": 0}), "1 0\n2 5\n"), False)
    t("anchor-and-table-moved", hist(repo("both", ["1 0\n", "1 1\n2 5\n"], {"v1-alpha4": 0}), "1 1\n"), False)
    t("no-release-tag", hist(repo("notag", ["1 0\n", "1 0\n2 5\n"], {"v1-alpha-rc1": 1})), False)
    t("rc-is-not-a-release-tag", hist(repo("rc", ["1 0\n", "1 0\n2 5\n"], {"v1-alpha4": 0, "v1-alpha-rc2": 1})), True)
    t("version-sort-alpha10", hist(repo("sortv", ["1 0\n", "1 0\n2 5\n", "1 0\n2 5\n3 9\n"],
                                        {"v1-alpha9": 0, "v1-alpha10": 1}), "1 0\n2 5\n", "v1-alpha10"), True)
    sh = os.path.join(work, "shallow")
    subprocess.run(["git", "clone", "-q", "--depth=1", "file://" + ok, sh], check=True, env=env)
    t("shallow-clone", hist(sh), False)
    r = "PASS" if all(cases) else "FAIL"
    print("RELEASE-EPOCHS APPEND-ONLY SELFTEST %s %d/%d" % (r, sum(cases), len(cases)))
    return 0 if r == "PASS" else 1


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    f, repo, rev, hist = os.path.join(TOP, TABLE), TOP, "HEAD", False
    a = list(argv)
    while a:
        o = a.pop(0)
        if o == "--file" and a:
            f = a.pop(0)
        elif o == "--repo" and a:
            repo = a.pop(0)
        elif o == "--rev" and a:
            rev = a.pop(0)
        elif o == "--history":
            hist = True
        else:
            print("usage: release-epochs-append-only.py [--file F] | --history [--repo DIR] [--rev REV] | --selftest", file=sys.stderr)
            return 2
    print("anchor %s sha256 %s rows %s" % (ANCHOR_TAG, ANCHOR_SHA256, rows(ANCHOR)))
    bad = []
    try:
        text = open(f, encoding="ascii").read() if not hist else git(repo, "show", "%s:%s" % (rev, TABLE))
        r = check_anchor(text)
        if r:
            bad.append(r)
        if hist:
            bad += check_history(repo, rev, ANCHOR, ANCHOR_TAG)
    except (OSError, UnicodeDecodeError, RuntimeError) as x:
        bad.append(str(x))
    for b in bad:
        print("  FAIL " + b)
    print("RELEASE-EPOCHS APPEND-ONLY %s%s" % ("PASS" if not bad else "FAIL", " (history)" if hist else " (anchor)"))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
