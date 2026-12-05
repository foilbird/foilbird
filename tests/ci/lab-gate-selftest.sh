#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Negative probe of images/debian/tools/lab-gate without a build: an agent dist (--dist DIR: foil-agent and
# FEATURES) with a stand-in foil-agent, a shell script that carries the strings lab-gate looks for and answers
# "foil-agent version". A product stand-in passes; each lab-only feature, by each of its signs, is found. Needs sh only.
# Run by ci/run-stage.sh step selftest.
#
#   tests/ci/lab-gate-selftest.sh     last line "LAB-GATE SELFTEST PASS|FAIL <passed>/<cases>"; exit 0 only on PASS
#
# Cases (each: stand-in -> exit code -> a line of the output):
#   clean            usage string, the product witness of tls_dir() ("this build has no ESP fallback"), version
#                    "features: -", FEATURES "features: -"                    -> 0, ok lines "no esp-bridge-tls code",
#                    "no lab-crash-points code", "features: -"
#   esp-bridge-tls   the lab string of tls_dir() ("the bridge on /var or ") instead of the witness -> 1, "esp-bridge-tls"
#   crash-message    a lab crash point message ("lab crash point: spec")    -> 1, "lab-crash-points"
#   crash-file       the name of the spec file ("lab.crash")                  -> 1, "lab-crash-points"
#   version-esp      clean strings, version "features: esp-bridge-tls"        -> 1, the version line
#   version-crash    clean strings, version "features: lab-crash-points"      -> 1, the version line
#   dist-esp         FEATURES "features: esp-bridge-tls"                      -> 1, the FEATURES line
#   dist-crash       FEATURES "features: lab-crash-points"                    -> 1, the FEATURES line
#   esp-both         the lab string and the product witness                   -> 2 (undecidable)
#   esp-none         neither of them                                          -> 2 (undecidable)
#   not-agent        no usage string                                          -> 2
#   version-bad      version prints something else                            -> 2
#   no-exec          --no-exec, version would report lab-crash-points        -> 0, no version line (strings only)
# foil-var-epoch in an image tree (--root: a clean stand-in agent, usr/libexec/foil-var-epoch a file of strings); each
# lab case pins the whole list of strings found (the line ends there), so each string of the gate is tested on its own:
#   ve-clean         usage string only                                        -> 0, "no FOILBIRD_VAR_EPOCH_LAB code"
#   ve-run           + "/run/foilbird-lab/crash" (enroll's crash point)      -> 1, "FOILBIRD_VAR_EPOCH_LAB", found: "foilbird-lab"
#   ve-var           + "/var/lib/foilbird-lab/crash" (early's, its file only) -> 1, found: "foilbird-lab"
#   ve-self          + "selfenroll-after-keyslot" (early's tag only)         -> 1, found: "selfenroll-after-keyslot"
#   ve-esp           + "/boot/loader/foilbird-lab.crash" (the ESP tag file)  -> 1, found: "foilbird-lab"
#   ve-pass          + "lab-keyslot-without-token" (the lab password)        -> 1, found: "keyslot-without-token"
#   ve-foreign       + "lab-foreign-keyslot" (the foreign keyslot's tag)     -> 1, found: "lab-foreign-keyslot"
#   ve-fline         + "LAB: foreign keyslot added" (its line)               -> 1, found: "LAB: "
#   ve-none          no usage string                                          -> 2
# the plain /var allowance in an image tree (--root: the clean stand-in agent and foil-var-epoch):
#   pv-none          no usr/lib/foilbird/lab-plain-var                        -> 0, "no plain /var allowance"
#   pv-lab           + usr/lib/foilbird/lab-plain-var                         -> 1, "plain /var allowed"
# the dbx decoy of lab builds in an image tree (--root; the decoy is tests/overlays/lab-dbx-history/dbx of this tree):
#   dx-none          no usr/share/foilbird/secureboot/dbx                     -> 0, "no lab dbx decoy (dbx history files 0)"
#   dx-other         dbx/ with one payload that is not the decoy              -> 0, "no lab dbx decoy (dbx history files 1)"
#   dx-decoy         + the decoy under its own name                           -> 1, "lab dbx decoy payload", files 2
#   dx-renamed       the decoy's content under another name                   -> 1, "lab dbx decoy payload"
set -euo pipefail
top=$(cd "$(dirname "$0")/../.." && pwd)
gate=$top/images/debian/tools/lab-gate
T=$(mktemp -d); trap 'rm -rf -- "$T"' EXIT
: "${T:?}"
pass=0; n=0
USAGE='foil-agent serve|apply-boot|boot-check'
WITNESS='no TLS material: x on the ESP is not read here, this build has no ESP fallback (lab feature esp-bridge-tls)'
LABTLS='no TLS material: --tls-dir, the bridge on /var or /boot/loader/foilbird'

dist() { # dist <dir> <version features> <FEATURES features> <string>...: the stand-in agent dist
  local d=$1 vf=$2 ff=$3; shift 3
  mkdir -p "$d"
  { printf '#!/bin/sh\n'; for s in "$@"; do printf '# %s\n' "$s"; done
    printf '[ "$1" = version ] && { echo "foil-agent 9.9.9 features: %s"; exit 0; }\nexit 64\n' "$vf"; } > "$d/foil-agent"
  chmod 0755 "$d/foil-agent"
  printf 'features: %s\n' "$ff" > "$d/FEATURES"
}

case_() { # case_ <name> <want rc> <grep pattern|-> <lab-gate args...>
  local name=$1 want=$2 pat=$3 rc=0; shift 3
  n=$((n + 1))
  sh "$gate" "$@" > "$T/$name.out" 2>&1 || rc=$?
  if [ "$rc" != "$want" ]; then echo "FAIL $name: exit $rc, expected $want"; sed 's/^/  /' "$T/$name.out"; return; fi
  if [ "$pat" != - ] && ! grep -q -e "$pat" "$T/$name.out"; then
    echo "FAIL $name: exit $rc, but no line /$pat/"; sed 's/^/  /' "$T/$name.out"; return; fi
  pass=$((pass + 1)); echo "ok   $name: exit $rc"
}

dist "$T/clean" - - "$USAGE" "$WITNESS"
case_ clean 0 '^ok   .*/foil-agent: no esp-bridge-tls code$' --dist "$T/clean"
n=$((n + 1))
if grep -q '^ok   .*/foil-agent: no lab-crash-points code$' "$T/clean.out" \
   && grep -q '^ok   .*/foil-agent: foil-agent 9.9.9 features: -$' "$T/clean.out" \
   && grep -q '^ok   .*/FEATURES: features: -$' "$T/clean.out" \
   && [ "$(tail -n 1 "$T/clean.out")" = "LAB-GATE lab=0 checked=1 result=PASS" ]; then
  pass=$((pass + 1)); echo "ok   clean-lines: ok lines of lab-crash-points, version and FEATURES, LAB-GATE PASS"
else echo "FAIL clean-lines: an ok line or the PASS line is missing"; sed 's/^/  /' "$T/clean.out"; fi

dist "$T/esp" - - "$USAGE" "$LABTLS"
case_ esp-bridge-tls 1 '^LAB  .*/foil-agent: esp-bridge-tls (TLS from the ESP)$' --dist "$T/esp"
dist "$T/crm" - - "$USAGE" "$WITNESS" "lab crash point: spec"
case_ crash-message 1 '^LAB  .*/foil-agent: lab-crash-points (crash points in the config save)$' --dist "$T/crm"
dist "$T/crf" - - "$USAGE" "$WITNESS" "lab.crash"
case_ crash-file 1 '^LAB  .*/foil-agent: lab-crash-points (crash points in the config save)$' --dist "$T/crf"
dist "$T/ve" esp-bridge-tls - "$USAGE" "$WITNESS"
case_ version-esp 1 '^LAB  .*/foil-agent: foil-agent 9.9.9 features: esp-bridge-tls$' --dist "$T/ve"
dist "$T/vc" lab-crash-points - "$USAGE" "$WITNESS"
case_ version-crash 1 '^LAB  .*/foil-agent: foil-agent 9.9.9 features: lab-crash-points$' --dist "$T/vc"
dist "$T/de" - esp-bridge-tls "$USAGE" "$WITNESS"
case_ dist-esp 1 '^LAB  .*/FEATURES: features: esp-bridge-tls$' --dist "$T/de"
dist "$T/dc" - lab-crash-points "$USAGE" "$WITNESS"
case_ dist-crash 1 '^LAB  .*/FEATURES: features: lab-crash-points$' --dist "$T/dc"
dist "$T/both" - - "$USAGE" "$WITNESS" "$LABTLS"
case_ esp-both 2 'esp-bridge-tls undecidable (lab string 1, product witness 1)' --dist "$T/both"
dist "$T/none" - - "$USAGE"
case_ esp-none 2 'esp-bridge-tls undecidable (lab string 0, product witness 0)' --dist "$T/none"
dist "$T/na" - - "$WITNESS"
case_ not-agent 2 'not a foil-agent binary (no usage string)' --dist "$T/na"
dist "$T/vb" - - "$USAGE" "$WITNESS"; sed -i 's/echo "foil-agent 9.9.9 features: -"/echo "something else"/' "$T/vb/foil-agent"
case_ version-bad 2 'version: unexpected output: something else' --dist "$T/vb"
dist "$T/ne" lab-crash-points - "$USAGE" "$WITNESS"
case_ no-exec 0 '^LAB-GATE lab=0 checked=1 result=PASS$' --no-exec --dist "$T/ne"
n=$((n + 1))
if grep -q 'features: lab-crash-points' "$T/no-exec.out"; then
  echo "FAIL no-exec-line: the version was run under --no-exec"; sed 's/^/  /' "$T/no-exec.out"
else pass=$((pass + 1)); echo "ok   no-exec-line: no version line"; fi

vroot() { # vroot <dir> <string>...: an image tree, the clean stand-in agent and a foil-var-epoch of these strings
  local d=$1; shift
  dist "$d/usr/bin" - - "$USAGE" "$WITNESS"; rm -f "$d/usr/bin/FEATURES"
  mkdir -p "$d/usr/libexec"; : > "$d/usr/libexec/foil-var-epoch"
  for s in "$@"; do printf '%s\n' "$s" >> "$d/usr/libexec/foil-var-epoch"; done
}
VEU='usage: foil-var-epoch enroll-<version>|raise-<version>|stage-<version>|sync-booted|early'
vroot "$T/vec" "$VEU"
case_ ve-clean 0 '^ok   .*/foil-var-epoch: no FOILBIRD_VAR_EPOCH_LAB code$' --root "$T/vec"
vroot "$T/ver" "$VEU" "/run/foilbird-lab/crash"
case_ ve-run 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "foilbird-lab"$' --root "$T/ver"
vroot "$T/vev" "$VEU" "/var/lib/foilbird-lab/crash"
case_ ve-var 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "foilbird-lab"$' --root "$T/vev"
vroot "$T/ves" "$VEU" "selfenroll-after-keyslot"
case_ ve-self 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "selfenroll-after-keyslot"$' --root "$T/ves"
vroot "$T/vee" "$VEU" "/boot/loader/foilbird-lab.crash"
case_ ve-esp 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "foilbird-lab"$' --root "$T/vee"
vroot "$T/vep" "$VEU" "lab-keyslot-without-token"
case_ ve-pass 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "keyslot-without-token"$' --root "$T/vep"
vroot "$T/vef" "$VEU" "lab-foreign-keyslot"
case_ ve-foreign 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "lab-foreign-keyslot"$' --root "$T/vef"
vroot "$T/vel" "$VEU" "LAB: foreign keyslot added"
case_ ve-fline 1 '^LAB  .*/foil-var-epoch: FOILBIRD_VAR_EPOCH_LAB (crash points in enroll/raise/early): "LAB: "$' --root "$T/vel"
vroot "$T/ven" "foil-var-epoch"
case_ ve-none 2 'not a foil-var-epoch binary (no usage string)' --root "$T/ven"

vroot "$T/pvn" "$VEU"
case_ pv-none 0 '^ok   .*/pvn: no plain /var allowance$' --root "$T/pvn"
vroot "$T/pvl" "$VEU"; mkdir -p "$T/pvl/usr/lib/foilbird"; printf 'lab\n' > "$T/pvl/usr/lib/foilbird/lab-plain-var"
case_ pv-lab 1 '^LAB  .*/usr/lib/foilbird/lab-plain-var: plain /var allowed' --root "$T/pvl"

DX=usr/share/foilbird/secureboot/dbx
decoy=("$top"/tests/overlays/lab-dbx-history/dbx/*.auth)
vroot "$T/dxn" "$VEU"
case_ dx-none 0 '^ok   .*/dxn: no lab dbx decoy (dbx history files 0)$' --root "$T/dxn"
vroot "$T/dxo" "$VEU"; mkdir -p "$T/dxo/$DX"; printf 'another payload\n' > "$T/dxo/$DX/other.auth"
case_ dx-other 0 '^ok   .*/dxo: no lab dbx decoy (dbx history files 1)$' --root "$T/dxo"
vroot "$T/dxd" "$VEU"; mkdir -p "$T/dxd/$DX"; printf 'another payload\n' > "$T/dxd/$DX/other.auth"; cp "${decoy[0]}" "$T/dxd/$DX/"
case_ dx-decoy 1 '^--   .*/dxd: dbx history files 2, lab dbx decoy 1$' --root "$T/dxd"
vroot "$T/dxr" "$VEU"; mkdir -p "$T/dxr/$DX"; cp "${decoy[0]}" "$T/dxr/$DX/renamed.auth"
case_ dx-renamed 1 '^LAB  .*/renamed.auth: lab dbx decoy payload' --root "$T/dxr"

r=PASS; [ "$pass" = "$n" ] || r=FAIL
echo "LAB-GATE SELFTEST $r $pass/$n"
[ "$r" = PASS ]
