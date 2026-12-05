#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build one node image with the deployment's own parameters: the update channel, the release key and the Secure Boot
# and PCR signing keys are arguments, never part of the tree. Run after foilbird-initrd/build.sh and recovery/build.sh.
#
#   build-image.sh --version <N> --output-dir <dir> --release-keyring <file> --sb-key <key> --sb-cert <crt>
#                  --pcr-key <key> --pcr-cert <crt> --epoch-keys <file> --epoch <E> --min-version <M>
#                  [--profile <dir>] [--channel <url|/path>] [--channel-ca <pem>] [--include <file>]...
#                  [--release-epochs <E:F[:prev],...>] [--pcr-phases all|early] [--pcr-prev-key <key> --pcr-prev-cert <crt>]
#                  [--secureboot-history <dir> --secureboot-history-prev <dir|none> [--first-history]
#                   [--secureboot-history-prev-manifest <file>]]
#                  [--lab] [-- <more mkosi options>]
#
#   --profile          profile directory (e.g. profiles/k8s-worker); default: the base image images/debian/mkosi
#   --channel          default release channel of the image: https://… or a local directory; http://… only for a lab
#                      (decision 0002). Written to /usr/lib/foil-agent/channel and, for a URL, to Path= of every
#                      /usr/lib/sysupdate.d transfer. Without it the image has no default channel: the node takes one
#                      from NodeConfig.update_channel, and sysupdate.d keeps the placeholder source.
#   --channel-ca       CA bundle for an https channel (/usr/lib/foil-agent/channel-ca.pem); default: the system bundle
#   --release-keyring  public keyring holding exactly the release key (`gpg --export <fingerprint>`); sysupdate and
#                      foil-var-epoch verify SHA256SUMS.gpg against it
#   --sb-key/--sb-cert Secure Boot db key: signs the UKI, the /usr verity signature and the NVIDIA modules. mkosi and the
#                      build script read it as images/debian/mkosi/mkosi.{key,crt} (gitignored); it is copied there, and
#                      a different key already in place stops the build
#   --pcr-key/--pcr-cert  key that signs the expected PCR 11 policy in the UKI (disk encryption, docs/disk-encryption.md)
#   --epoch-keys       public PCR keys of the deployment's epochs: "<epoch> <base64 DER SubjectPublicKeyInfo>" per line,
#                      epochs 1, 2, ... (append-only, kept by the deployment next to its keys; CI: the TEST list of
#                      tests/lib/keys.sh). The keys of epochs up to --epoch go into the image as /usr/lib/foilbird/pcr-keys/<epoch>.pem
#                      (public; foil-var-bind checks the TPM binding of /var, written in any earlier epoch, against them). tools/uki-epoch-gate.py refuses the build if --pcr-cert is the key of another
#                      epoch or an epoch below --epoch is missing, and checks the UKI after mkosi (<output-dir>/uki-epoch-gate.txt)
#   --epoch/--min-version PCR epoch of this release and the anti-rollback floor (os-release FOILBIRD_PCR_EPOCH/FOILBIRD_MIN_VERSION)
#   --release-epochs   lab builds only: epoch table instead of images/debian/mkosi/release-epochs. Either table goes to
#                      tools/uki-epoch-gate.py too: a row "<epoch> <first> prev" makes the first release of that epoch a
#                      transition release, which needs --pcr-prev-key/--pcr-prev-cert (and no other release takes them)
#   --pcr-phases       boot phases the PCR 11 policy of the UKI is signed for: early (default: the phases enter-initrd and
#                      enter-initrd:leave-initrd only; a release is built so, tools/selfenroll-gate.py refuses anything
#                      else) or all (every phase, as mkosi and ukify sign it; lab builds only, the running system can still
#                      unseal /var with it). early runs mkosi with tools/ukify-early first in its binary search path (a
#                      wrapper that adds ukify --phases=); all leaves the mkosi command as it was. uki-epoch-gate.py --phases
#                      checks the signed phases of the built UKI
#   --pcr-prev-key/--pcr-prev-cert  transition release only (above): the PCR key of the epoch before (epoch N-1 of
#                      --epoch-keys, checked before mkosi). With --pcr-phases early only: the UKI's PCR 11 policy of the
#                      early phases is signed by both keys, .pcrpkey stays the release's key. The private key goes to a
#                      directory of its own (mktemp, removed on exit) that mkosi adds to its binary search path, next to a
#                      copy of tools/ukify-early, which hands it to ukify: mkosi binds the directories of its search path
#                      into every build sandbox (mkosi.build, mkosi.finalize and mkosi.postinst see it too, and none of them
#                      reads it), and copies none of it into the image. build-params.txt gets the sha256 of the certificate only
#   --lab              a lab build: tools/lab-gate must FIND lab-only code in the result (a lab build without it is an
#                      error, use a product build). Without --lab the build fails unless lab-gate passes
#   --include          mkosi --include (repeatable): pinned.conf of tools/apt-pin.py prepare
#   --secureboot-history  the deployment's dbx history directory (history, boot-images, dbx/<sha256>.auth; the payloads
#                      are signed with the deployment's KEK, so they are an input like --epoch-keys, never part of the
#                      tree). tools/sb-history-gate.py input checks it before mkosi and copies it into the image as
#                      /usr/share/foilbird/secureboot (read by foil-var-epoch at a dbx post and by foil-var-bind at
#                      unlock). Without it the image carries no history, as before
#   --secureboot-history-prev  the history directory of the previous release of this deployment (a copy of its
#                      /usr/share/foilbird/secureboot): its rows must be the first rows of this one, its payloads kept
#                      (append-only); none for the first release with a history, which also passes --first-history.
#                      The tree cannot check this input: build-params.txt records the sha256 of both previous files
#   --secureboot-history-prev-manifest  the previous release's build-manifest.txt: the previous files must be the ones
#                      it recorded (optional; without it compare the build-params lines by hand)
#   Every build, with or without a history, runs tools/sb-history-gate.py image on the finished /usr and ESP: the history
#   in /usr is the input and nowhere else, this build's boot PE are listed in boot-images, and no dbx entry of the
#   history equals the Authenticode hash of a PE the build ships, no X509 entry is the db certificate
#   (<output-dir>/sb-history-gate-image.txt)
#
# Writes <output-dir>/build-params.txt: channel, release key fingerprint, SHA-256 fingerprints of the db and PCR
# certificates, Debian snapshot, SOURCE_DATE_EPOCH (default: commit time) and the partition seed; after lab-gate the
# cargo features of the agent in the image (agent_features=, "-" in a product build).
# mkosi.finalize checks the result (keyring, channel, epochs).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); base=$here/mkosi
die() { echo "build-image.sh: $*" >&2; exit 2; }
profile=$base; version=; out=; channel=; channel_ca=; keyring=; sbkey=; sbcert=; pcrkey=; pcrcert=; prevkey=; prevcert=; ekeys=; epoch=; minv=; epochs=; lab=0; phases=early
sbh=; sbhprev=; sbhfirst=0; sbhman=
incl=()
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$(cd "${2:?}" && pwd); shift 2 ;;
    --version) version=${2:?}; shift 2 ;;
    --output-dir) out=${2:?}; shift 2 ;;
    --channel) channel=${2:?}; shift 2 ;;
    --channel-ca) channel_ca=${2:?}; shift 2 ;;
    --release-keyring) keyring=${2:?}; shift 2 ;;
    --sb-key) sbkey=${2:?}; shift 2 ;;
    --sb-cert) sbcert=${2:?}; shift 2 ;;
    --pcr-key) pcrkey=${2:?}; shift 2 ;;
    --pcr-cert) pcrcert=${2:?}; shift 2 ;;
    --pcr-prev-key) prevkey=${2:?}; shift 2 ;;
    --pcr-prev-cert) prevcert=${2:?}; shift 2 ;;
    --epoch-keys) ekeys=${2:?}; shift 2 ;;
    --epoch) epoch=${2:?}; shift 2 ;;
    --min-version) minv=${2:?}; shift 2 ;;
    --release-epochs) epochs=${2:?}; shift 2 ;;
    --pcr-phases) phases=${2:?}; shift 2 ;;
    --lab) lab=1; shift ;;
    # absolute, never resolved: the gate opens the directory itself without following a symlink
    --secureboot-history) sbh=${2:?}; case $sbh in /*) ;; *) sbh=$PWD/$sbh ;; esac; shift 2 ;;
    --secureboot-history-prev) sbhprev=${2:?}; case $sbhprev in none|/*) ;; *) sbhprev=$PWD/$sbhprev ;; esac; shift 2 ;;
    --first-history) sbhfirst=1; shift ;;
    --secureboot-history-prev-manifest) sbhman=$(realpath -e "${2:?}") || die "--secureboot-history-prev-manifest $2: no such file"; shift 2 ;;
    --include) [ -f "${2:?}" ] || die "--include $2: no such file"; incl+=("--include=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"); shift 2 ;;
    --) shift; break ;;
    *) die "unknown option $1 (see the header of this script)" ;;
  esac
done
for v in version:--version out:--output-dir keyring:--release-keyring sbkey:--sb-key sbcert:--sb-cert pcrkey:--pcr-key \
         pcrcert:--pcr-cert ekeys:--epoch-keys epoch:--epoch minv:--min-version; do n=${v%%:*}; [ -n "${!n}" ] || die "${v#*:} missing (see the header)"; done
for f in "$keyring" "$sbkey" "$sbcert" "$pcrkey" "$pcrcert" ${channel_ca:+"$channel_ca"}; do [ -s "$f" ] || die "$f: missing or empty"; done
[ -f "$ekeys" ] || die "--epoch-keys $ekeys: not a file"; ekeys=$(realpath -e "$ekeys")   # absolute: the build changes directory
case $epoch$minv in *[!0-9]*) die "--epoch and --min-version are numbers";; esac
case $phases in all) ukx=() ;; early) ukx=(--extra-search-path="$here/tools/ukify-early") ;; *) die "--pcr-phases is all or early" ;; esac
[ "$phases" = all ] || [ -x "$here/tools/ukify-early/ukify" ] || die "tools/ukify-early/ukify missing or not executable"
{ [ -z "$prevkey" ] && [ -z "$prevcert" ]; } || { [ -n "$prevkey" ] && [ -n "$prevcert" ]; } || die "--pcr-prev-key and --pcr-prev-cert go together"
[ -z "$prevkey" ] || [ "$phases" = early ] || die "--pcr-prev-key: a transition release is signed for the early phases only (--pcr-phases early)"
{ [ -z "$sbh" ] && [ -z "$sbhprev" ]; } || { [ -n "$sbh" ] && [ -n "$sbhprev" ]; } || die "--secureboot-history and --secureboot-history-prev go together"
[ -n "$sbh" ] || { [ "$sbhfirst" = 0 ] && [ -z "$sbhman" ]; } || die "--first-history and --secureboot-history-prev-manifest need --secureboot-history"

# channel: https URL, a lab http URL or an absolute directory; a URL ends with / (sysupdate appends file names)
case $channel in
  '') ;;
  https://*/|http://*/) h=${channel#*://}; h=${h%%/*}; [ -n "$h" ] || die "--channel $channel: no host"
    case $channel in *[[:space:]\#\"\']*) die "--channel: no spaces, quotes or #";; esac ;;
  /*) [ -z "$channel_ca" ] || die "--channel-ca applies to an https channel only" ;;
  *) die "--channel must be https://host/path/, http://host/path/ (lab) or an absolute directory, with a trailing /" ;;
esac
case $channel in http://*) echo "build-image.sh: WARNING: http channel $channel (lab only, decision 0002)" >&2 ;; esac
[ -z "$channel_ca" ] || case $channel in https://*) ;; *) die "--channel-ca needs an https channel" ;; esac

# keys: certificate and private key belong together
pub() { openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | sha256sum | cut -c1-64; }
cpub() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -c1-64; }
[ "$(pub "$sbkey")" = "$(cpub "$sbcert")" ] || die "--sb-key does not match --sb-cert"
[ "$(pub "$pcrkey")" = "$(cpub "$pcrcert")" ] || die "--pcr-key does not match --pcr-cert"
if [ -n "$prevkey" ]; then
  for f in "$prevkey" "$prevcert"; do [ -s "$f" ] || die "$f: missing or empty"; done
  [ "$(pub "$prevkey")" = "$(cpub "$prevcert")" ] || die "--pcr-prev-key does not match --pcr-prev-cert"
fi
fprs=$(GNUPGHOME=$(mktemp -d) gpg --batch --show-keys --with-colons "$keyring" 2>/dev/null | awk -F: '$1=="pub"{p=1;next} $1=="fpr"&&p{print $10;p=0}')
[ "$(echo "$fprs" | grep -c .)" = 1 ] || die "--release-keyring must hold exactly one key, it holds [$(echo $fprs)]"
for n in key crt; do
  src=$sbkey; [ $n = crt ] && src=$sbcert
  if [ -e "$base/mkosi.$n" ]; then cmp -s "$src" "$base/mkosi.$n" || die "$base/mkosi.$n holds a different key; remove it first"
  else install -m 0600 "$src" "$base/mkosi.$n"; fi
done

# reproducible inputs (docs/reproducible-build.md): the Debian snapshot of reproducible.conf (must agree with the
# updates source of the build sandbox), SOURCE_DATE_EPOCH = commit time of the tree (mtimes in /usr, the initrd and the
# SBOM, the NVIDIA build date) unless the caller sets it, and a partition-UUID seed derived from profile and version
snapshot=$(sh "$here/tools/snapshot" check) || die "Debian snapshot: reproducible.conf and the updates source disagree"
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH=$(git -C "$here" log -1 --format=%ct 2>/dev/null) || die "SOURCE_DATE_EPOCH unset and $here is not a git tree"
fi
case $SOURCE_DATE_EPOCH in ''|*[!0-9]*) die "SOURCE_DATE_EPOCH must be a number";; esac
export SOURCE_DATE_EPOCH
seed=$(python3 -c 'import sys, uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, "foilbird-deb:" + sys.argv[1] + ":" + sys.argv[2]))' \
  "$(basename "$profile")" "$version")

# extra tree with the deployment's parameters
gen=$(mktemp -d); pv=; trap 'rm -rf "$gen"; [ -z "$pv" ] || rm -rf "$pv"' EXIT
mkdir -p "$gen/usr/lib/systemd" "$gen/usr/lib/foilbird"
install -m 0644 "$keyring" "$gen/usr/lib/systemd/import-pubring.gpg"
install -m 0644 "$keyring" "$gen/usr/lib/systemd/import-pubring.pgp"
openssl x509 -in "$pcrcert" -noout -pubkey > "$gen/usr/lib/foilbird/pcr-key.pem"
# a transition release: the previous PCR key, outside the image tree ($gen is copied into the image), in a directory
# of mkosi's binary search path with a copy of the ukify-early wrapper; it hands the key to ukify (tools/ukify-early).
# The directory is on tmpfs (/dev/shm): a copy of the key never reaches a disk, also when this script is killed before
# its trap runs. mkosi binds every extra search path read-only into its sandbox after its own /dev (mkosi/config.py,
# mkosi/sandbox.py: mounts sorted by depth), so ukify sees it there
if [ -n "$prevkey" ]; then
  pv=$(mktemp -d -p /dev/shm foil-prevkey.XXXXXX); : "${pv:?}"
  [ "$(stat -f -c %T -- "$pv")" = tmpfs ] || die "$pv: not on tmpfs, the previous PCR key is not copied there"
  install -m 0755 "$here/tools/ukify-early/ukify" "$pv/ukify"
  install -m 0600 "$prevkey" "$pv/prev.key"
  openssl x509 -in "$prevcert" -noout -pubkey > "$pv/prev.pub"
  cp "$gen/usr/lib/foilbird/pcr-key.pem" "$pv/own.pub"
  ukx=(--extra-search-path="$pv")
fi
# PCR epoch gate (G7) before the build: the PCR key is not the key of another epoch of this deployment; the epoch table
# and the previous key agree (a transition release has both, any other release neither)
egate=(python3 -I "$here/tools/uki-epoch-gate.py" --epoch-keys "$ekeys" --pcr-pubkey "$gen/usr/lib/foilbird/pcr-key.pem" \
  --epoch "$epoch" --version "$version")
if [ -n "$epochs" ]; then egate+=(--release-epochs "$epochs"); else egate+=(--release-epochs-file "$base/release-epochs"); fi
[ -z "$pv" ] || egate+=(--prev-pubkey "$pv/prev.pub")
"${egate[@]}" || die "PCR epoch gate: --pcr-cert/--epoch-keys refused for epoch $epoch (above)"
# the PCR keys of every epoch up to this one (the gate above checked the list): an NV binding of /var carries the PCR key
# of the epoch it was written in, and the set only grows
mkdir -p "$gen/usr/lib/foilbird/pcr-keys"; pcrkeys=
while read -r e k; do
  case $e in ''|'#'*) continue ;; esac
  [ "$e" -lt "$epoch" ] || continue
  printf '%s' "$k" | base64 -d | openssl pkey -pubin -inform DER -out "$gen/usr/lib/foilbird/pcr-keys/$e.pem" \
    || die "--epoch-keys: epoch $e: not a public key"
  pcrkeys="$pcrkeys$e,"
done < "$ekeys"
cp "$gen/usr/lib/foilbird/pcr-key.pem" "$gen/usr/lib/foilbird/pcr-keys/$epoch.pem"; pcrkeys="$pcrkeys$epoch"
if [ -n "$channel" ]; then
  mkdir -p "$gen/usr/lib/foil-agent"; echo "$channel" > "$gen/usr/lib/foil-agent/channel"
  [ -z "$channel_ca" ] || install -m 0644 "$channel_ca" "$gen/usr/lib/foil-agent/channel-ca.pem"
  case $channel in http*)
    mkdir -p "$gen/usr/lib/sysupdate.d"
    for f in "$base"/mkosi.extra/usr/lib/sysupdate.d/*.transfer; do
      sed "s#^Path=https://updates.example.invalid/foilbird-deb/\$#Path=$channel#" "$f" > "$gen/usr/lib/sysupdate.d/${f##*/}"
      grep -qxF "Path=$channel" "$gen/usr/lib/sysupdate.d/${f##*/}" || die "${f##*/}: placeholder Path= not found"
    done ;;
  esac
fi
fpr=$(echo "$fprs" | tr -d ' ')
mkdir -p "$out"
# the dbx history (tools/sb-history-gate.py input): checked, then copied into $gen (the image's /usr) by the gate itself
sbh_h=-; sbh_ph=-; sbh_b=-; sbh_pb=-
# a copy left in the output by an earlier build goes in every build (with or without a history)
: "${out:?}"; rm -rf -- "$out/secureboot-history"
if [ -n "$sbh" ]; then
  sbhi=(python3 -I "$here/tools/sb-history-gate.py" input --dir "$sbh" --version "$version" --prev "$sbhprev" --gen "$gen")
  [ "$sbhfirst" = 0 ] || sbhi+=(--first-history)
  [ -z "$sbhman" ] || sbhi+=(--prev-manifest "$sbhman")
  rc=0; "${sbhi[@]}" > "$out/sb-history-gate-input.txt" 2>&1 || rc=$?
  cat "$out/sb-history-gate-input.txt"; [ "$rc" = 0 ] || die "dbx history gate FAIL on $sbh ($out/sb-history-gate-input.txt)"
  # one "  info <name> <sha256|none>" line each, for build-params.txt
  sbhv() { local x; x=$(sed -n "s/^  info $1 //p" "$out/sb-history-gate-input.txt")
    [[ $x =~ ^([0-9a-f]{64}|none)$ ]] || die "sb-history-gate-input.txt: want one '$1' line, found: ${x:-none}"; echo "$x"; }
  sbh_h=$(sbhv history-sha256); sbh_b=$(sbhv boot-images-sha256)
  sbh_ph=$(sbhv prev-history-sha256); sbh_pb=$(sbhv prev-boot-images-sha256)
  # the checked copy as it goes into the image, also into the output (build-all.sh records it in the manifest); the
  # deployment's directory is not read again
  cp -R -- "$gen/usr/share/foilbird/secureboot" "$out/secureboot-history"
fi
# the systemd-sbsign mkosi signs with (mkosi.conf: SecureBootSignTool=systemd-sbsign, ExtraSearchPaths=
# ../systemd-stub/out/sbsign): the search path exists when mkosi parses the config (empty, it is no tool and the check
# fails), the file is the pinned one, the package directory holds only foilbird-boot-efi (tools/sbsign-check.sh)
mkdir -p "$here/systemd-stub/out/sbsign"
bash "$here/tools/sbsign-check.sh" "$here" || die "sbsign-check FAIL (above): mkosi would not sign with the pinned systemd-sbsign"
cd "$profile"
. "$here/tools/mkosi-offline.sh"   # NL_PKGCACHE / NL_OFFLINE -> mkosi options
mkosi -f "${incl[@]}" "${mkosi_offline[@]}" --image-version="$version" --output-dir="$out" --extra-tree="$gen:/" \
  --environment=FOILBIRD_RELEASE_KEY_FPR="$fpr" --environment=FOILBIRD_PCR_EPOCH="$epoch" \
  --environment=FOILBIRD_MIN_VERSION="$minv" ${epochs:+--environment=FOILBIRD_RELEASE_EPOCHS="$epochs"} \
  --sign-expected-pcr-key="$pcrkey" --sign-expected-pcr-certificate="$pcrcert" --seed="$seed" "${ukx[@]}" "$@" build
fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
{ echo "version=$version"; echo "profile=${profile#"$(cd "$here/../.." && pwd)"/}"; echo "channel=${channel:-none}"
  echo "channel_ca=${channel_ca:+$(sha256sum < "$channel_ca" | cut -c1-64)}"; echo "release_key=$fpr"
  echo "sb_cert_sha256=$(fp "$sbcert")"; echo "pcr_cert_sha256=$(fp "$pcrcert")"
  echo "epoch=$epoch min_version=$minv${epochs:+ release_epochs=$epochs}"; echo "pcr_phases=$phases"; echo "pcr_keys=$pcrkeys"
  echo "epoch_keys_sha256=$(sha256sum < "$ekeys" | cut -c1-64)"
  echo "secureboot_history_sha256=$sbh_h"; echo "secureboot_history_prev_sha256=$sbh_ph"
  echo "boot_images_sha256=$sbh_b"; echo "boot_images_prev_sha256=$sbh_pb"
  if [ -n "$prevcert" ]; then echo "pcr_prev_cert_sha256=$(fp "$prevcert")"; else echo "pcr_prev_cert_sha256=-"; fi
  echo "debian_snapshot=$snapshot source_date_epoch=$SOURCE_DATE_EPOCH seed=$seed"
  echo "mkosi=$(mkosi --version 2>/dev/null | head -n 1)"; } > "$out/build-params.txt"
cat "$out/build-params.txt"
# lab-code gate on the finished image (its /usr partition): a product build carries no lab-only code
usr=$(ls "$out"/*_"$version".usr-x86-64.raw 2>/dev/null | head -n 1); [ -n "$usr" ] || die "no /usr image *_$version.usr-x86-64.raw in $out"
# PCR epoch gate (G7) on the built UKI: .pcrpkey/.pcrsig only the PCR key, .osrel epoch and FOILBIRD_RAISE_ON_COMMIT
uki=$out/$(basename "$usr" .usr-x86-64.raw).efi; [ -s "$uki" ] || die "no UKI $uki"
rc=0; "${egate[@]}" --uki "$uki" --phases "$phases" > "$out/uki-epoch-gate.txt" 2>&1 || rc=$?
cat "$out/uki-epoch-gate.txt"; [ "$rc" = 0 ] || die "PCR epoch gate FAIL on $uki ($out/uki-epoch-gate.txt)"
rc=0; sh "$here/tools/lab-gate" --usr-image "$usr" > "$out/lab-gate.txt" 2>&1 || rc=$?
tail -n 1 "$out/lab-gate.txt"
case $lab:$rc in
  0:0) echo "lab-gate: product build, no lab code"; echo "lab_build=no" >> "$out/build-params.txt" ;;
  1:1) echo "lab-gate: lab build, lab code found as expected (never publish this image)"; echo "lab_build=yes" >> "$out/build-params.txt" ;;
  0:1) cat "$out/lab-gate.txt" >&2; die "lab-gate FAIL: lab-only code in a product build ($out/lab-gate.txt)" ;;
  1:0) die "--lab, but lab-gate found no lab code: build it as a product image" ;;
  *) cat "$out/lab-gate.txt" >&2; die "lab-gate could not check the image (rc=$rc)" ;;
esac
# the cargo features of the agent in the image, as its own "foil-agent version" reports them through lab-gate ("-" in a
# product build): into the build log and build-params.txt (agent_features=). No such line = lab-gate did not run the agent
af=$(sed -n 's|^[A-Za-z]*  */.*/usr/bin/foil-agent: foil-agent [^ ]* features: \([^ ]*\)$|\1|p' "$out/lab-gate.txt")
case $af in
  "" | *$'\n'*) cat "$out/lab-gate.txt" >&2; die "lab-gate.txt: want one 'foil-agent <v> features: <list>' line of usr/bin/foil-agent, found: ${af:-none}" ;;
esac
echo "agent features: $af"; echo "agent_features=$af" >> "$out/build-params.txt"
# credential gate on the finished image (its /usr partition and the initrd in the UKI): the credential settings of the
# unit files, the removed generators and units, the mask of the var cryptsetup unit, the files that open /var
# (tools/cred-gate.py); the same on the recovery UKI of this tree (the whole recovery system is its initrd)
recuki=$here/recovery/out/EFI/Linux/foilbird-recovery.efi; [ -s "$recuki" ] || die "no recovery UKI $recuki"
# the recovery UKI carries no signed PCR 11 policy (recovery/mkosi.conf sets no PCR key) and opens no /var: a .pcrsig
# in it is not expected, the build stops if one shows up
rc=0; python3 -I "$here/tools/uki-epoch-gate.py" --recovery-uki "$recuki" > "$out/recovery-pcrsig-gate.txt" 2>&1 || rc=$?
cat "$out/recovery-pcrsig-gate.txt"; [ "$rc" = 0 ] || die "recovery UKI gate FAIL on $recuki ($out/recovery-pcrsig-gate.txt)"
rc=0; python3 -I "$here/tools/cred-gate.py" --usr-image "$usr" --uki "$uki" --uki "$recuki" > "$out/cred-gate.txt" 2>&1 || rc=$?
tail -n 1 "$out/cred-gate.txt"
[ "$rc" = 0 ] || { grep -E '^FAIL' "$out/cred-gate.txt" >&2 || cat "$out/cred-gate.txt" >&2; die "cred-gate FAIL on $usr / $uki / $recuki ($out/cred-gate.txt)"; }
# stub gate (tools/stub-gate.py): every UKI of this build, in out/ and on the ESP, carries the stub of foilbird-boot-efi
# section by section, both systemd-boot copies on the ESP are the package's, and the package is the one of
# patches/systemd/BASE with the sha256 listed in patches/systemd/DEB_SHA256 (the .deb that the images installed)
debs=("$here"/systemd-stub/out/foilbird-boot-efi_*_amd64.deb)
[ "${#debs[@]}" = 1 ] && [ -s "${debs[0]}" ] || die "want exactly one foilbird-boot-efi .deb in $here/systemd-stub/out, found: ${debs[*]}"
esp=$out/$(basename "$usr" .usr-x86-64.raw).esp.raw; [ -s "$esp" ] || die "no ESP image $esp"
command -v mcopy > /dev/null || die "mcopy (mtools) missing: the stub gate reads the ESP image with it"
espd=$gen/.stub-gate-esp; mkdir "$espd"
# the whole ESP (EFI/ and loader/ with the auto-enrollment files): the image gate reads every file of it by content
MTOOLS_SKIP_CHECK=1 mcopy -n -s -i "$esp" '::/*' "$espd/" || die "cannot copy the ESP out of $esp"
# the copy holds every file of the ESP image: mdir -a lists hidden and system files too, which firmware reads like any
# other; a file it lists that the copy lacks (or one more in the copy) stops the build. Names compared without case (FAT)
espls=$(MTOOLS_SKIP_CHECK=1 mdir -/ -a -b -i "$esp" ::/) || die "cannot list the ESP image $esp"
espimg=$(while IFS= read -r p; do p=${p#::}; p=${p#/}; p=${p%/}
  case $p in ''|.|..|*/.|*/..) continue ;; esac
  [ -d "$espd/$p" ] || printf '%s\n' "$p"
done <<< "$espls" | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort)
espcp=$(cd "$espd" && find . -type f | sed 's|^\./||' | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort)
nimg=$(printf '%s\n' "$espimg" | grep -c . || true); ncp=$(printf '%s\n' "$espcp" | grep -c . || true)
[ "$nimg" -gt 0 ] && [ "$espimg" = "$espcp" ] ||
  die "the ESP copy is not the ESP image: files in the image (mdir -a) $nimg, in the copy $ncp; $(diff <(printf '%s\n' "$espimg") <(printf '%s\n' "$espcp") | grep '^[<>]' | head -n 5 | tr '\n' ' ')"
echo "ESP files: image $nimg (mdir -a), copy $ncp, the same paths"
espuki=("$espd"/EFI/Linux/*.efi)
[ "${#espuki[@]}" = 2 ] && [ -s "${espuki[0]}" ] || die "want the slot and the recovery UKI on the ESP, found: ${espuki[*]}"
# the gates above (cred-gate with G1, the epoch gates) read $uki and $recuki: the two UKIs on the ESP, the ones that boot,
# must be exactly these two files, byte for byte, or those gates did not see what boots
h() { sha256sum < "$1" | cut -c1-64; }
su=$(h "$uki"); sr=$(h "$recuki"); e0=$(h "${espuki[0]}"); e1=$(h "${espuki[1]}")
{ [ "$su" != "$sr" ] && { [ "$e0 $e1" = "$su $sr" ] || [ "$e0 $e1" = "$sr $su" ]; }; } \
  || die "the UKIs on the ESP are not the gated ones: ESP ${espuki[0]##*/} $e0, ${espuki[1]##*/} $e1; slot $su, recovery $sr"
echo "ESP UKIs = the gated slot and recovery UKIs (sha256 ${su:0:16}, ${sr:0:16})"
rc=0; python3 -I "$here/tools/stub-gate.py" --deb "${debs[0]}" --base "$here/patches/systemd/BASE" \
  --deb-sha256 "$here/patches/systemd/DEB_SHA256" --uki "$uki" --uki "$recuki" --uki "${espuki[0]}" --uki "${espuki[1]}" \
  --esp-boot "$espd/EFI/systemd/systemd-bootx64.efi" --esp-boot "$espd/EFI/BOOT/BOOTX64.EFI" > "$out/stub-gate.txt" 2>&1 || rc=$?
cat "$out/stub-gate.txt"; [ "$rc" = 0 ] || die "stub gate FAIL ($out/stub-gate.txt)"
# PE signing gate (tools/pe-signing-gate.py gate), every build: each PE this build signs (the slot and recovery UKI, the
# kernel in each, systemd-boot and the fallback on the ESP, the two ESP UKIs, the signed systemd-boot in /usr) carries
# one signature of --sb-cert with signingTime == the SOURCE_DATE_EPOCH this script exported to mkosi (the same variable,
# not read back from build-params.txt); Debian's tool, sbsigntool or a time of the run fails the build
rc=0; python3 -I "$here/tools/pe-signing-gate.py" gate --sde "$SOURCE_DATE_EPOCH" --sb-cert "$sbcert" --uki "$uki" \
  --uki "$recuki" --esp "$espd" --usr-image "$usr" > "$out/pe-signing-gate.txt" 2>&1 || rc=$?
grep -E '^(pe |FAIL|PE-SIGNING)' "$out/pe-signing-gate.txt" || true
[ "$rc" = 0 ] || die "PE signing gate FAIL ($out/pe-signing-gate.txt)"
# dbx history gate on the finished image (tools/sb-history-gate.py image), every build: the history in /usr is the input
# and nowhere else (none without --secureboot-history), the whole ESP read by content (an authenticated variable only as
# the three auto-enrollment files with the build's db certificate), this build's systemd-boot, fallback and
# recovery UKI are rows of boot-images, no dbx entry equals the Authenticode hash of a PE this build ships or of a
# boot-images row, a control payload with the slot UKI's hash is found; no X509 entry of a payload is the db
# certificate (--sb-cert) and no list is of a type other than SHA256 and X509, a control payload with that certificate is
# found; the package's unsigned systemd-boot has the hash of the signed ESP copies. --lab only from this script's own
# --lab: a lab image reports its missing boot-images rows and those X509 entries and list types, a product image fails
# on them
sbhg=(python3 -I "$here/tools/sb-history-gate.py" image --version "$version" --usr-image "$usr" --esp "$espd" --uki "$uki" \
  --recovery-uki "$recuki" --boot-deb "${debs[0]}" --sb-cert "$sbcert")   # the certificate of the auto-enrollment files
[ -z "$sbh" ] || sbhg+=(--dir "$gen/usr/share/foilbird/secureboot")   # the copy the image got, not the input again
[ "$lab" = 0 ] || sbhg+=(--lab)
rc=0; "${sbhg[@]}" > "$out/sb-history-gate-image.txt" 2>&1 || rc=$?
cat "$out/sb-history-gate-image.txt"; [ "$rc" = 0 ] || die "dbx history gate FAIL on the image ($out/sb-history-gate-image.txt)"
# the boot-images rows a lab build reported missing ("-": no history given); a release needs 0 or "-" and lab_build=no
miss=$(sed -n 's/^  ok   boot-image-list *missing=\([0-9][0-9]*\) .*/\1/p' "$out/sb-history-gate-image.txt")
[ -n "$sbh" ] || miss=-
[[ $miss =~ ^([0-9]+|-)$ ]] || die "sb-history-gate-image.txt: want one 'boot-image-list missing=<n>' line, found: ${miss:-none}"
echo "boot_images_missing=$miss" >> "$out/build-params.txt"
