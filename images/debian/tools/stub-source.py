#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The Debian source of the patched systemd stub (images/debian/systemd-stub): exactly the three files named in
images/debian/patches/systemd/BASE (.dsc, orig tarball, Debian tarball), from snapshot.debian.org at the snapshot of
reproducible.conf, checked against the sha256 of BASE. BASE in the tree is the trust anchor, as the locks of apt-pin.py.

  stub-source.py fetch  --cache DIR   download what the cache lacks (or holds with a wrong hash), then verify
  stub-source.py verify --cache DIR   offline: all three in the cache with the hashes of BASE, nothing else checked out

Files land in DIR/systemd-source/<name>. A download goes to <name>.part and is renamed only after its sha256 matched
BASE, so the cache never holds an unchecked file under its name. Only https://snapshot.debian.org/archive/debian/<ts>/
is contacted (a redirect must stay on that host). verify is fail-closed: a missing file, a link, another hash, an
unparsable BASE or a version mismatch inside BASE fails.
Exit: 0 ok, 1 verification failure, 2 usage, 75 snapshot unreachable (the run did not take place).
No shell, no third-party modules (python3 -I).
"""
import hashlib
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEB = os.path.dirname(HERE)
BASE = os.path.join(DEB, "patches", "systemd", "BASE")
CONF = os.path.join(DEB, "reproducible.conf")
HOST = "snapshot.debian.org"
SUB = "systemd-source"


class Fail(Exception):
    pass


class Unreachable(Exception):
    pass


def log(msg):
    print("stub-source: " + msg, file=sys.stderr)


def read_base(path=BASE):
    """{version, foil_version, files: [(key, name, sha256)]} of BASE; any deviation from its format fails"""
    keys, files = {}, []
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        m = re.fullmatch(r"(version|foil_version)=(\S+)", line)
        if m:
            if m.group(1) in keys:
                raise Fail("BASE:%d: %s twice" % (n, m.group(1)))
            keys[m.group(1)] = m.group(2)
            continue
        m = re.fullmatch(r"(dsc|orig|debian)=([A-Za-z0-9.+~_-]+) ([0-9a-f]{64})", line)
        if not m:
            raise Fail("BASE:%d: not a BASE line: %s" % (n, line))
        if any(k == m.group(1) for k, _, _ in files):
            raise Fail("BASE:%d: %s twice" % (n, m.group(1)))
        files.append(m.groups())
    if set(keys) != {"version", "foil_version"} or sorted(k for k, _, _ in files) != ["debian", "dsc", "orig"]:
        raise Fail("BASE: needs version=, foil_version=, dsc=, orig=, debian=")
    v = keys["version"]
    up = v.split("-", 1)[0]
    want = {"dsc": "systemd_%s.dsc" % v, "orig": "systemd_%s.orig.tar.gz" % up, "debian": "systemd_%s.debian.tar.xz" % v}
    for k, name, _ in files:
        if name != want[k]:
            raise Fail("BASE: %s=%s, version %s names %s" % (k, name, v, want[k]))
    if not re.fullmatch(re.escape(v) + r"\+foil[1-9][0-9]*", keys["foil_version"]):
        raise Fail("BASE: foil_version %s is not %s+foil<N>" % (keys["foil_version"], v))
    return {"version": v, "foil_version": keys["foil_version"], "files": files}


def snapshot_ts(path=CONF):
    ts = [l.split("=", 1)[1].strip() for l in open(path, encoding="utf-8") if l.startswith("Snapshot=")]
    if len(ts) != 1 or not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", ts[0]):
        raise Fail("reproducible.conf: no single Snapshot=<YYYYMMDDTHHMMSSZ>")
    return ts[0]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def good(path, want):
    return os.path.isfile(path) and not os.path.islink(path) and sha256(path) == want


class SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if u.scheme != "https" or u.netloc != HOST:
            raise Fail("redirect off %s: %s" % (HOST, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, tmp, attempts=6, timeout=60):
    opener = urllib.request.build_opener(SameHost)
    delay = 2.0
    for n in range(1, attempts + 1):
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": "foil-build"}), timeout=timeout) as r, \
                    open(tmp, "wb") as f:
                for chunk in iter(lambda: r.read(1 << 20), b""):
                    f.write(chunk)
            return
        except urllib.error.HTTPError as e:
            if e.code not in (408, 429) and e.code < 500:
                raise Fail("%s: HTTP %d" % (url, e.code))
            err = "HTTP %d" % e.code
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            err = type(e).__name__ + ": " + str(getattr(e, "reason", e))
        if n == attempts:
            raise Unreachable("%s: giving up after %d attempts (%s)" % (url, n, err))
        log("transient error on %s (%s), retry %d/%d in %.0f s" % (url, err, n, attempts - 1, delay))
        time.sleep(delay)
        delay *= 2


def verify(cache, base):
    d = os.path.join(cache, SUB)
    bad = []
    for k, name, want in base["files"]:
        p = os.path.join(d, name)
        if not good(p, want):
            bad.append("%s %s: %s" % (k, name, "missing or not a regular file" if not os.path.isfile(p) or os.path.islink(p)
                                      else "sha256 %s, BASE %s" % (sha256(p), want)))
        else:
            print("  ok   %s %s sha256 %s" % (k, name, want[:16]))
    for b in bad:
        print("  FAIL " + b)
    if bad:
        raise Fail("%d of 3 source files do not match BASE" % len(bad))
    print("result=PASS systemd %s (+%s)" % (base["version"], base["foil_version"].rsplit("+", 1)[1]))


def fetch(cache, base):
    ts = snapshot_ts()
    d = os.path.join(cache, SUB)
    os.makedirs(d, exist_ok=True)
    for k, name, want in base["files"]:
        p = os.path.join(d, name)
        if good(p, want):
            log("%s in the cache, sha256 = BASE" % name)
            continue
        url = "https://%s/archive/debian/%s/pool/main/s/systemd/%s" % (HOST, ts, urllib.parse.quote(name))
        tmp = p + ".part"
        for q in (tmp, p):
            if os.path.lexists(q):
                os.remove(q)
        download(url, tmp)
        got = sha256(tmp)
        if got != want:
            os.remove(tmp)
            raise Fail("%s from %s: sha256 %s, BASE %s (not kept)" % (name, url, got, want))
        os.replace(tmp, p)
        log("fetched %s (%d bytes), sha256 = BASE" % (url, os.path.getsize(p)))
    verify(cache, base)


def main(argv):
    if len(argv) != 3 or argv[0] not in ("fetch", "verify") or argv[1] != "--cache" or not argv[2]:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    cache = os.path.abspath(argv[2])
    try:
        base = read_base()
        if argv[0] == "fetch":
            fetch(cache, base)
        else:
            if not os.path.isdir(cache):
                raise Fail("--cache %s: no such directory" % cache)
            verify(cache, base)
    except Unreachable as x:
        log(str(x))
        print("result=UNREACHABLE")
        return 75
    except (Fail, OSError, UnicodeDecodeError) as x:
        log(str(x))
        print("result=FAIL")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
