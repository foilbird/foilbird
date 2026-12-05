#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The dbx history of a release build (cp, gpu; ci/run-stage.sh and ci/offline.sh): the first history of a deployment,
# empty. The product side; the harness writes its own (tests/lib/dbx_history.py).
#
#   ci/release-history.sh first <dir>
#     <dir> must not exist: created (0755) with one empty file <dir>/history (0644, 0 bytes). No boot-images (build-all.sh
#     --secureboot-boot-rows writes it and refuses an existing one) and no dbx/ (no payload). One line
#     "release history: first <dir> history sha256 <sha256 of the file>"; exit 0, else 2
#   ci/release-history.sh --selftest
#     on temporary directories: a new directory holds exactly {history} of 0 bytes; an existing directory and a path that
#     is a file are each refused. Last line "RELEASE-HISTORY SELFTEST PASS|FAIL n/m"
set -euo pipefail
export LC_ALL=C
die() { echo "release-history.sh: $*" >&2; exit 2; }
first() {
  local d=$1 h
  [ ! -e "$d" ] && [ ! -L "$d" ] || die "$d exists: a release history is always new"
  mkdir -m 0755 -- "$d" || die "mkdir $d"
  : > "$d/history" && chmod 0644 "$d/history" || die "$d/history"
  h=$(sha256sum < "$d/history" | cut -c1-64)
  echo "release history: first $d history sha256 $h"
}
case ${1:-} in
  first) [ $# = 2 ] && [ -n "$2" ] || die "first takes one directory"; first "$2" ;;
  --selftest)
    [ $# = 1 ] || die "--selftest takes no argument"
    st=$(mktemp -d); : "${st:?}"; trap 'rm -rf -- "$st"' EXIT
    n=0; pass=0
    res() { n=$((n + 1)); if [ "$2" = 1 ]; then pass=$((pass + 1)); echo "ok   $1"; else echo "FAIL $1"; fi; }
    r=0; out=$(first "$st/new" 2>&1) || r=$?
    ls_=$(cd "$st/new" 2>/dev/null && find . -mindepth 1 -printf '%P %s %m\n' | sort | paste -sd' ')
    res "new directory: rc 0, exactly [history 0 644], the line [$out]" \
      "$([ "$r" = 0 ] && [ "$ls_" = "history 0 644" ] && [ "$out" = "release history: first $st/new history sha256 $(sha256sum < /dev/null | cut -c1-64)" ] && echo 1 || echo 0)"
    mkdir "$st/old"; r=0; ( first "$st/old" ) > /dev/null 2>&1 || r=$?
    res "existing directory: refused (rc $r), left empty" "$([ "$r" = 2 ] && [ -z "$(ls -A "$st/old")" ] && echo 1 || echo 0)"
    : > "$st/file"; r=0; ( first "$st/file" ) > /dev/null 2>&1 || r=$?
    res "a path that is a file: refused (rc $r), still a file" "$([ "$r" = 2 ] && [ -f "$st/file" ] && echo 1 || echo 0)"
    r=PASS; [ "$pass" = "$n" ] || r=FAIL
    echo "RELEASE-HISTORY SELFTEST $r $pass/$n"
    [ $r = PASS ] ;;
  *) die "usage: release-history.sh first <dir> | --selftest" ;;
esac
