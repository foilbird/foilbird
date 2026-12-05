#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Self-test of images/debian/tools/worktree-status.sh, the work-tree check of images/debian/systemd-stub/build.sh:
#   worktree-status-selftest.sh  (seconds, no network, throwaway repositories in a temporary directory)
# Each case makes a repository with the layout build.sh sees (systemd-stub/ with out/ and mkosi.output/ ignored), takes
# the status before, makes its change, takes the status after and compares them as build.sh does, with the same
# excluded paths. The case passes when the comparison gives what it wants: "same" (build.sh goes on) or "changed"
# (build.sh fails). Exit 0 and result=PASS only when every case passes; any other outcome fails.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ws=$here/../../images/debian/tools/worktree-status.sh
[ -f "$ws" ] || { echo "worktree-status-selftest: $ws missing" >&2; exit 1; }
d=$(mktemp -d)
: "${d:?}"
trap 'rm -rf -- "$d"' EXIT
stub=images/debian/systemd-stub
ex=("$stub/mkosi.tools" "$stub/mkosi.tools.manifest")
crt='NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt'   # the name that stopped the stand build (non-ASCII, quoted by git)
bad=0

# changes, each run in the repository root
tools_nonascii() { mkdir -p "$stub/mkosi.tools/usr/share/ca-certificates/mozilla"
  : > "$stub/mkosi.tools/usr/share/ca-certificates/mozilla/$crt"; : > "$stub/mkosi.tools.manifest"; }
tools_quote() { mkdir -p "$stub/mkosi.tools/etc"; : > "$stub/mkosi.tools/etc/a\"b.crt"; : > "$stub/mkosi.tools/\"q\""; }
tools_ignored() { mkdir -p "$stub/out" "$stub/mkosi.output"; : > "$stub/out/x.deb"; : > "$stub/mkosi.output/y"; }
stray_plain() { : > "$stub/stray"; }
stray_nonascii() { : > "$stub/$crt"; }
stray_quote() { : > "$stub/a\"b"; }
stray_sibling() { mkdir -p "$stub/mkosi.tools2"; : > "$stub/mkosi.tools2/x"; }
stray_manifest_bak() { : > "$stub/mkosi.tools.manifest.bak"; }
stray_other_dir() { mkdir -p images/debian/recovery/mkosi.tools; : > images/debian/recovery/mkosi.tools/x; }
tracked_edit() { echo y >> "$stub/build.sh"; }
tracked_delete() { rm -- "$stub/mkosi.conf"; }

case_() {  # name want(same|changed) change
  local name=$1 want=$2 change=$3 r before after got
  r=$d/$name
  git init -q "$r"
  mkdir -p "$r/$stub"
  printf 'out*/\nmkosi.output/\n' > "$r/.gitignore"
  echo x > "$r/$stub/build.sh"; echo x > "$r/$stub/mkosi.conf"
  git -C "$r" add -A
  git -C "$r" -c user.name=selftest -c user.email=selftest@foilbird.invalid commit -q -m init
  before=$(bash "$ws" "$r" "${ex[@]}")
  [ -z "$before" ] || { echo "  FAIL $name: status before the change is not empty: $before"; bad=1; return; }
  (cd "$r" && "$change")
  after=$(bash "$ws" "$r" "${ex[@]}")
  if [ "$after" = "$before" ]; then got=same; else got=changed; fi
  if [ "$got" = "$want" ]; then echo "  ok   $name got=$got want=$want"; else echo "  FAIL $name got=$got want=$want"; bad=1; fi
}

case_ tools-nonascii     same    tools_nonascii
case_ tools-quote        same    tools_quote
case_ ignored-out        same    tools_ignored
case_ stray-plain        changed stray_plain
case_ stray-nonascii     changed stray_nonascii
case_ stray-quote        changed stray_quote
case_ stray-sibling      changed stray_sibling
case_ stray-manifest-bak changed stray_manifest_bak
case_ stray-other-dir    changed stray_other_dir
case_ tracked-edit       changed tracked_edit
case_ tracked-delete     changed tracked_delete

# fail-closed: no repository, or an exclude outside TOP, is an error, not an empty status
if bash "$ws" "$d/none" "${ex[@]}" > /dev/null 2>&1; then echo "  FAIL no-repo: exit 0"; bad=1; else echo "  ok   no-repo exit!=0"; fi
if bash "$ws" "$d/tools-nonascii" ../x > /dev/null 2>&1; then echo "  FAIL exclude-outside: exit 0"; bad=1; else echo "  ok   exclude-outside exit!=0"; fi

[ "$bad" = 0 ] || { echo "result=FAIL"; exit 1; }
echo "result=PASS"
