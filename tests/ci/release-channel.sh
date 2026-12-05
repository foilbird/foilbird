#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The harness releases of one build: offline checks of releases 1-4 and the update channel of releases 2 3 4 (tests/README.md
# "Releases and the channel"). Used by the harness stage of .github/workflows/build.yml (STAGE=harness); never contacts the
# network.
#
#   tests/ci/release-channel.sh --out <dir> --keys <dir> --agent-dist <dir> --channel <dir> [--t7-tree <dir>]
#     --out         one build-all.sh output directory per release: <dir>/1 .. <dir>/4 (foilbird-deb_<V>.*, build-params.txt,
#                   lab-gate.txt)
#     --keys        the TEST key set the four were built with (tests/lib/keys.sh: sb/, pcr/, release.pgp, gpg/)
#     --agent-dist  the agent dist in the images (agent/build-release.sh: SHA256SUMS, foil-agent)
#     --channel     new directory: the channel (xz partitions with their partition UUID + UKI of 2 3 4, SHA256SUMS + .gpg
#                   signed with the TEST release key). The harness serves it itself (CHANNEL=<dir>)
#     --t7-tree     the T7 overlay release 3 was built with (default tests/overlays/t7-broken-foil-config)
#   tests/ci/release-channel.sh params <build-params.txt>
#     the release lines (rel_params below) of one build: the release builds of cp and gpu (ci/run-stage.sh, ci/offline.sh)
#     check their own build with the rule of the harness channel. Last line "RELEASE-PARAMS PASS <file>" (exit 0) or
#     "RELEASE-PARAMS FAIL <file>: <refused lines>" (exit 1)
#   tests/ci/release-channel.sh --selftest
#     the release lines of build-params.txt (rel_params below) on written files, no build: a product release with
#     boot_images_missing=0 passes; boot_images_missing=- (no dbx history), lab_build=yes, no lab_build line, two lab_build
#     lines, boot_images_missing=1, no boot_images_missing line, two of them are each refused; the params mode on a good and
#     a bad file. Last line "RELEASE-CHANNEL SELFTEST PASS|FAIL n/m"
# Release parameters (the same in tests/README.md and the job):
#   1, 2  epoch 1, min 1, pcr-e1     3  epoch 1, min 1, pcr-e1 + T7 overlay     4  epoch 2, min 4, pcr-e2, prev pcr-e1
#   all four: release epochs 1:1,2:4:prev (4 is the transition release of epoch 2)
# Checks per release: rootHash of the verity signature = usrhash= of the UKI; build-params (epoch/min/table, PCR and db
# certificates of --keys, profile, exactly one lab_build=no line, exactly one boot_images_missing=0 line);
# lab-gate PASS; .osrel FOILBIRD_PCR_EPOCH/FOILBIRD_MIN_VERSION/IMAGE_VERSION and
# FOILBIRD_PROFILE; FOILBIRD_RAISE_ON_COMMIT=1 in 4 only (epoch 2); uki-epoch-gate.txt PASS; images/debian/tools/selfenroll-gate.py PASS on the output directory; .pcrpkey = the release's PCR key; the T7 overlay file only in release 3. Then lab-gate --dist on release 1, the
# channel's signature and sums, every channel file = its out file. Last line "CHANNEL PASS|FAIL"; exit 0 only on PASS.
# The signatures of each UKI (.pcrsig, read with the functions of images/debian/tools/uki-epoch-gate.py): only the sha256
# bank, PCR 11; the set of keys (pkfp) is exactly {own} for 1-3 and {pcr-e2, pcr-e1} for 4; every key signs exactly the
# early phases (enter-initrd, enter-initrd:leave-initrd), no later phase. build-params: pcr_phases=early and
# pcr_prev_cert_sha256 = pcr-e1 for 4, - for the others.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd)
die() { echo "release-channel.sh: $*" >&2; exit 2; }
# rel_params <build-params.txt>: nothing for a release build; otherwise one " name(lines)" per refused line. Not a lab
# build, said by exactly one line (no line, two lines or any other value: refused); no boot-images row missing: exactly
# one line boot_images_missing=0 (every release carries a dbx history with its boot rows; - = no history: refused;
# build-image.sh writes both lines in every build)
rel_params() {
  local bp=$1
  [ "$(grep -c '^lab_build=' "$bp")" = 1 ] && grep -qx 'lab_build=no' "$bp" ||
    printf ' lab_build(%s)' "$(grep '^lab_build=' "$bp" | tr '\n' ' ' | cut -c1-40)"
  [ "$(grep -c '^boot_images_missing=' "$bp")" = 1 ] && grep -qx 'boot_images_missing=0' "$bp" ||
    printf ' boot_images_missing(%s)' "$(grep '^boot_images_missing=' "$bp" | tr '\n' ' ' | cut -c1-40)"
  return 0
}
if [ "${1:-}" = params ]; then
  [ $# = 2 ] && [ -f "$2" ] || die "params takes one build-params.txt"
  r=$(rel_params "$2")
  if [ -z "$r" ]; then echo "RELEASE-PARAMS PASS $2"; exit 0; fi
  echo "RELEASE-PARAMS FAIL $2:$r"; exit 1
fi
if [ "${1:-}" = --selftest ]; then
  [ $# = 1 ] || die "--selftest takes no argument"
  st=$(mktemp -d); : "${st:?}"; trap 'rm -rf -- "$st"' EXIT
  n=0; pass=0
  cell() { # cell <name> <want ok|refused> <build-params lines...>
    local name=$1 want=$2 got r; shift 2
    printf '%s\n' profile=profiles/k8s-worker "$@" agent_features=- > "$st/bp"
    r=$(rel_params "$st/bp"); got=ok; [ -z "$r" ] || got=refused
    n=$((n + 1))
    if [ "$got" = "$want" ]; then pass=$((pass + 1)); echo "ok   $name: $got$r"; else echo "FAIL $name: want $want, got $got$r"; fi
  }
  pcell() { # pcell <name> <want PASS|FAIL> <lines...>: the params mode of this script on a written file, its last line
    local name=$1 want=$2 l got; shift 2
    printf '%s\n' profile=profiles/k8s-worker "$@" agent_features=- > "$st/pp"
    l=$(bash "$here/release-channel.sh" params "$st/pp" | tail -n 1); got=${l#RELEASE-PARAMS }; got=${got%% *}
    n=$((n + 1))
    if [ "$got" = "$want" ]; then pass=$((pass + 1)); echo "ok   $name: $l"; else echo "FAIL $name: want $want, got [$l]"; fi
  }
  cell "no history (boot_images_missing=-)" refused lab_build=no boot_images_missing=-
  cell "product, history complete" ok lab_build=no boot_images_missing=0
  cell "lab build" refused lab_build=yes boot_images_missing=0
  cell "no lab_build line" refused boot_images_missing=0
  cell "two lab_build lines" refused lab_build=no lab_build=no boot_images_missing=0
  cell "lab_build=no and =yes" refused lab_build=no lab_build=yes boot_images_missing=0
  cell "lab_build value with a suffix" refused lab_build=no2 boot_images_missing=0
  cell "boot_images_missing=1" refused lab_build=no boot_images_missing=1
  cell "no boot_images_missing line" refused lab_build=no
  cell "two boot_images_missing lines" refused lab_build=no boot_images_missing=0 boot_images_missing=0
  cell "boot_images_missing empty" refused lab_build=no boot_images_missing=
  pcell "params: a release build" PASS lab_build=no boot_images_missing=0
  pcell "params: no history" FAIL lab_build=no boot_images_missing=-
  r=PASS; [ "$pass" = "$n" ] || r=FAIL
  echo "RELEASE-CHANNEL SELFTEST $r $pass/$n"
  [ $r = PASS ]; exit
fi
out=; keys=; dist=; chan=; t7=$repo/tests/overlays/t7-broken-foil-config
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=${2:?}; shift 2 ;; --keys) keys=${2:?}; shift 2 ;; --agent-dist) dist=${2:?}; shift 2 ;;
    --channel) chan=${2:?}; shift 2 ;; --t7-tree) t7=${2:?}; shift 2 ;;
    *) die "unknown option $1 (see the header)" ;;
  esac
done
[ -n "$out" ] && [ -n "$keys" ] && [ -n "$dist" ] && [ -n "$chan" ] || die "--out, --keys, --agent-dist and --channel are needed"
[ -e "$chan" ] && die "$chan exists: the channel is always new"
TAB=1:1,2:4:prev; PUB="2 3 4"; T7F=usr/lib/systemd/system/foil-config.service.d/99-t7-broken.conf
[ -s "$t7/$T7F" ] || die "no T7 overlay file $t7/$T7F"
spec() { case $1 in 1|2) echo "1 1 pcr-e1" ;; 3) echo "1 1 pcr-e1" ;; 4) echo "2 4 pcr-e2" ;; esac; }
fpr() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
bad=0; fail() { echo "  FAIL $*"; bad=1; }
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
# pcrsig <gate> <efi> <own pem> <prev pem|->: the keys and phases of the UKI's .pcrsig; exit 1 with a "bad" line
PCRSIG_PY='import importlib.util, json, sys
gate, efi, own, prev = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("uki_epoch_gate", gate)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
def kp(path):
    return g.pkfp(g.pem_der(open(path).read(), path))
sec = g.sections(open(efi, "rb").read())
j = json.loads(sec[".pcrsig"].rstrip(b"\0").decode("utf-8"))
want = {kp(own): "own"}
if prev != "-":
    want[kp(prev)] = "prev"
byp = {v: k for k, v in g.pcr11_policies(sec).items()}
bad, got = [], {}
if sorted(j) != ["sha256"]:
    bad.append("banks=" + ",".join(sorted(j)))
for x in j.get("sha256", []):
    f = str(x.get("pkfp", "")).lower()
    if x.get("pcrs") != [11]:
        bad.append("pcrs=%s" % x.get("pcrs"))
    got.setdefault(f, []).append(byp.get(str(x.get("pol", "")).lower(), "unknown"))
if set(got) != set(want):
    bad.append("keys=" + "+".join(want.get(f, f[:16]) for f in sorted(got)))
for f, phs in sorted(got.items()):
    if sorted(phs) != sorted(g.EARLY):
        bad.append("%s-phases=%s" % (want.get(f, f[:16]), ",".join(phs)))
print("keys=%d %s" % (len(got), " ".join("%s:%s" % (want.get(f, f[:16]), "+".join(sorted(p))) for f, p in sorted(got.items()))))
if bad:
    print("bad " + " ".join(bad))
    sys.exit(1)
'

for v in 1 2 3 4; do
  o=$out/$v; read -r e m p <<< "$(spec $v)"; bd=""
  [ -s "$o/foilbird-deb_$v.efi" ] || { fail "$v: no $o/foilbird-deb_$v.efi"; continue; }
  rh=$(tr -d '\0' < "$o/foilbird-deb_$v.usr-x86-64-verity-sig.raw" | grep -o '"rootHash":"[0-9a-f]*"' | cut -d'"' -f4)
  uh=$(grep -a -o 'usrhash=[0-9a-f]*' "$o/foilbird-deb_$v.efi" | head -1 | cut -d= -f2)
  [ -n "$rh" ] && [ "$rh" = "$uh" ] || bd="$bd rootHash/usrhash"
  bp=$o/build-params.txt
  grep -qx "epoch=$e min_version=$m release_epochs=$TAB" "$bp" || bd="$bd build-params($(grep ^epoch= "$bp"))"
  grep -qx "pcr_cert_sha256=$(fpr "$keys/pcr/$p.crt")" "$bp" || bd="$bd pcr_cert!=$p"
  grep -qx "sb_cert_sha256=$(fpr "$keys/sb/db.crt")" "$bp" || bd="$bd sb_cert"
  pp=-; pv=-; [ $v = 4 ] && { pp=$(fpr "$keys/pcr/pcr-e1.crt"); pv=$keys/pcr/pcr-e1.pem; }
  grep -qx "pcr_prev_cert_sha256=$pp" "$bp" || bd="$bd pcr_prev_cert($(grep ^pcr_prev_cert_sha256= "$bp" | cut -c1-40))"
  grep -qx 'pcr_phases=early' "$bp" || bd="$bd pcr_phases($(grep ^pcr_phases= "$bp"))"
  ks=$(python3 -I -c "$PCRSIG_PY" "$repo/images/debian/tools/uki-epoch-gate.py" "$o/foilbird-deb_$v.efi" "$keys/pcr/$p.pem" "$pv" 2>&1) ||
    bd="$bd pcrsig($(echo "$ks" | tail -n 1 | cut -c1-160))"
  grep -qE '^profile=(.*/)?profiles/k8s-worker$' "$bp" || bd="$bd profile($(grep ^profile= "$bp"))"
  bd="$bd$(rel_params "$bp")"   # lab_build=no, boot_images_missing 0 or - (rel_params above)
  tail -n 1 "$o/lab-gate.txt" | grep -q 'result=PASS' || bd="$bd lab-gate"
  tail -n 1 "$o/uki-epoch-gate.txt" 2>/dev/null | grep -qx 'result=PASS' || bd="$bd uki-epoch-gate"
  python3 -I "$repo/images/debian/tools/selfenroll-gate.py" --out-dir "$o" > "$t/selfenroll.txt" 2>&1 ||
    bd="$bd selfenroll-gate($(tail -n 1 "$t/selfenroll.txt"))"
  objcopy -O binary --only-section=.osrel "$o/foilbird-deb_$v.efi" "$t/osrel"
  objcopy -O binary --only-section=.pcrpkey "$o/foilbird-deb_$v.efi" "$t/pk"
  { grep -qx "FOILBIRD_PCR_EPOCH=$e" "$t/osrel" && grep -qx "FOILBIRD_MIN_VERSION=$m" "$t/osrel" &&
    grep -qE "^IMAGE_VERSION=\"?$v\"?\$" "$t/osrel" && grep -qx 'FOILBIRD_PROFILE=k8s-worker' "$t/osrel" &&
    if [ "$e" -ge 2 ]; then grep -qx 'FOILBIRD_RAISE_ON_COMMIT=1' "$t/osrel"; else ! grep -q '^FOILBIRD_RAISE_ON_COMMIT=' "$t/osrel"; fi; } ||
    bd="$bd osrel($(grep -E '^(FOILBIRD_|IMAGE_VERSION)' "$t/osrel" | paste -sd,))"
  cmp -s <(openssl pkey -pubin -in "$t/pk" -outform DER 2>/dev/null) <(openssl pkey -pubin -in "$keys/pcr/$p.pem" -outform DER) ||
    bd="$bd .pcrpkey!=$p"
  # the T7 overlay file in the /usr image (EROFS) of release 3 only
  rm -rf "$t/usr"; fsck.erofs --extract="$t/usr" "$o/foilbird-deb_$v.usr-x86-64.raw" > /dev/null 2>&1 || bd="$bd fsck.erofs"
  if [ -f "$t/usr/${T7F#usr/}" ]; then [ $v = 3 ] && cmp -s "$t/usr/${T7F#usr/}" "$t7/$T7F" || bd="$bd t7-overlay-in-$v"
  else [ $v = 3 ] && bd="$bd no-t7-overlay"; fi
  rm -rf "$t/usr"
  [ -z "$bd" ] && echo "  $v PASS epoch=$e min=$m $p pcrsig $(echo "$ks" | head -n 1) usrhash=${rh:0:16} raw=$(sha256sum < "$o/foilbird-deb_$v.raw" | cut -c1-16)" || fail "$v:$bd"
done
f=$(sh "$repo/images/debian/tools/lab-gate" --usr-image "$out/1/foilbird-deb_1.usr-x86-64.raw" --dist "$dist" 2>&1 | tail -n 1)
echo "$f" | grep -q 'result=PASS' && echo "  lab-gate --dist release 1: $f" || fail "lab-gate --dist release 1: $f"

mkdir -p "$chan"
for v in $PUB; do o=$out/$v; raw=$o/foilbird-deb_$v.raw
  for tp in usr-x86-64:usr_ usr-x86-64-verity:usr-verity_ usr-x86-64-verity-sig:usr-verity-sig_; do
    u=$(sfdisk -J "$raw" | python3 -I -c "import json,sys; print([p['uuid'] for p in json.load(sys.stdin)['partitiontable']['partitions'] if p['name'].startswith('${tp#*:}')][0].lower())") ||
      { fail "channel $v ${tp%%:*}: no partition"; continue; }
    xz -T0 -2 -c "$o/foilbird-deb_$v.${tp%%:*}.raw" > "$chan/foilbird-deb_$v.${tp%%:*}.$u.raw.xz" || fail "xz $v ${tp%%:*}"
  done
  cp "$o/foilbird-deb_$v.efi" "$chan/"
done
(cd "$chan" && sha256sum -- * > SHA256SUMS) && gpg --homedir "$keys/gpg" --batch --yes --detach-sign --output "$chan/SHA256SUMS.gpg" "$chan/SHA256SUMS" ||
  fail "channel signature"
gpg --homedir "$keys/gpg" --verify "$chan/SHA256SUMS.gpg" "$chan/SHA256SUMS" 2>&1 | grep -q 'Good signature' || fail "channel: no good signature"
# the signing started a gpg-agent for $keys/gpg, a directory the caller keeps: stopped explicitly (gpg starts a new one on demand)
gpgconf --homedir "$keys/gpg" --kill all 2>/dev/null || true
(cd "$chan" && sha256sum -c --quiet SHA256SUMS) || fail "channel sha256sum -c"
for v in $PUB; do o=$out/$v; cmp -s "$o/foilbird-deb_$v.efi" "$chan/foilbird-deb_$v.efi" || fail "channel $v efi"
  for tp in usr-x86-64 usr-x86-64-verity usr-x86-64-verity-sig; do f=$(ls "$chan"/foilbird-deb_$v.$tp.*.raw.xz 2>/dev/null)
    [ "$(echo "$f" | grep -c .)" = 1 ] && [ "$(xz -dc "$f" | sha256sum | cut -c1-64)" = "$(sha256sum < "$o/foilbird-deb_$v.$tp.raw" | cut -c1-64)" ] ||
      fail "channel $v $tp"; done; done
grep -q 'foilbird-deb_1\.' "$chan/SHA256SUMS" && fail "channel lists release 1"
echo "  channel [$PUB]: $(grep -c . "$chan/SHA256SUMS") files, $(du -sh "$chan" | cut -f1), SHA256SUMS $(sha256sum < "$chan/SHA256SUMS" | cut -c1-16)"
echo "CHANNEL $([ $bad = 0 ] && echo PASS || echo FAIL)"
exit $bad
