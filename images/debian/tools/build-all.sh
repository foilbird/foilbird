#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# One build of a node image from a filled, verified cache (docs/reproducible-build.md): the same call on a build host
# and in CI. It never contacts a third-party repository: the cache is filled before (apt-pin.py fetch for every set file,
# profiles/k8s-worker/tools/fetch-upstream.py fetch) and everything below re-verifies it offline.
#
#   build-all.sh --version <N> --variant <cp|gpu> --keys <dir> --agent-dist <dir> --cache <dir> --output-dir <dir>
#                --epoch <E> --min-version <M> [--profile <dir>] [--channel <url|/path>] [--channel-ca <pem>]
#                [--release-epochs <E:F[:prev],...>] [--lab] [--pcr <name>] [--pcr-prev <name>] [--pcr-phases all|early]
#                [--extra-tree <dir>] [--image-only]
#                [--secureboot-history <dir> --secureboot-history-prev <dir|none> [--first-history]
#                 [--secureboot-history-prev-manifest <file>] [--secureboot-boot-rows]]
#                [--check-inputs]
#
#   --check-inputs every check of the inputs (options, keys, agent dist, SOURCE_DATE_EPOCH, the staged Debian source of
#                  the boot package (not with --image-only), with NL_OFFLINE=1 the bundle
#                  verify), then exit 0 before the first step: nothing staged, no root entry, no mkosi
#
#   --variant      cp   no NVIDIA package installed: every NVIDIA set of the set files (nvidia_sets below: nvidia-driver,
#                       nvidia-container-toolkit) is verified in full and installs nothing (apt-pin.py prepare
#                       --source-only; nvidia-driver keeps its module source for the provenance), so no userspace, no
#                       kernel module, no toolkit, no nvidia-persistenced or CDI wiring (mkosi.build and mkosi.finalize
#                       decide by the userspace; mkosi.finalize of k8s-worker refuses an NVIDIA package in dpkg status)
#                  gpu  every pinned set installed: NVIDIA userspace, the open NVIDIA modules built from nvsrc/ and signed
#   --keys         a key set in the layout of tests/lib/keys.sh (sb/db.{key,crt}, pcr/pcr-e1.{key,crt}, pcr/epoch-keys,
#                  release.pgp; pcr/epoch-keys goes to build-image.sh --epoch-keys); in
#                  CI the ephemeral TEST set of `keys.sh gen`, never a deployment key
#   --agent-dist   agent dist of agent/build-release.sh (SHA256SUMS checked by agent/stage-image-tree.sh)
#   --cache        the cache of apt-pin.py / fetch-upstream.py (filled and verified before)
#   --output-dir   build-image.sh output; build-all.sh adds build-manifest.txt (tools/build-manifest.py make)
#   --pcr          PCR signing key of the release in --keys: pcr/<name>.{key,crt} (default pcr-e1; a release of epoch 2,
#                  the release build of CI (ci/run-stage.sh) and release 4 of the test harness: pcr-e2). It selects the
#                  key only
#   --pcr-prev     the PCR key of the epoch before, pcr/<name>.{key,crt} in --keys, for a transition release (the first
#                  release of an epoch whose row in the epoch table is marked prev): build-image.sh --pcr-prev-key/--pcr-prev-cert
#   --pcr-phases   build-image.sh --pcr-phases: the boot phases the PCR 11 policy of the UKI is signed for (default early;
#                  all for a lab build only: the CI and the release check every build with tools/selfenroll-gate.py)
#   --extra-tree   one more mkosi extra tree for this image only (mkosi --extra-tree=<dir>:/), e.g. the T7 overlay of
#                  tests/overlays; not with NL_BUILD (the build host wrapper fixes the mkosi call). Its file list with
#                  sha256 goes to <output-dir>/extra-tree.sha256 and into the manifest (input file ... extra-tree.sha256)
#   --secureboot-history, --secureboot-history-prev, --first-history, --secureboot-history-prev-manifest
#                  build-image.sh options (the dbx history of the deployment, see there). The manifest records
#                  history, boot-images and each dbx/<sha256>.auth as checked and put into the image (input file ...
#                  secureboot-history, sb-dbx:<sha256>; keyed input ... boot-images: its recovery row depends on the db
#                  key, build-manifest.py KEYED_INPUTS); the previous files by sha256 in build-params.txt
#   --secureboot-boot-rows
#                  write <history>/boot-images before the image (tools/sb-history-gate.py rows): the rows of
#                  --secureboot-history-prev (none: no row), then this release's systemd-boot (the boot package's), fallback
#                  and recovery UKI rows, so that a build with a history needs one pass. <history>/boot-images must not exist
#                  yet (the harness history of tests/lib/dbx_history.py has none); a deployment keeps its own list instead
#   --image-only   skip the boot package, the slot initrd and the recovery UKI and reuse those of the previous build of this tree (the
#                  harness releases 2-4 of one job): both outputs must exist, the db key in place must be the same
#   other options  passed to build-image.sh as they are
#   Without --extra-tree and --image-only the build is the reproducible one, unchanged (with or without --pcr).
# Environment:
#   TOOLS_EXEC     command prefix for apt-pin.py and fetch-upstream.py, which need Debian 13's sqv (--cleartext): in CI a
#                  Debian 13 container that sees the tree and the cache at the same paths (`docker exec -w <tree> NAME`);
#                  empty = the host (a Debian 13 build host)
#   SOURCE_DATE_EPOCH  default: commit time of the tree
#   NL_PKGCACHE    mkosi's package cache directory (absolute; tools/mkosi-offline.sh), filled online, carried in the bundle
#   NL_OFFLINE     1: no network (mkosi cache-only; apt-pin.py and fetch-upstream.py refuse fetch); docs/ci-gitlab.md.
#                  Starts only from a verified bundle: NL_BUNDLE (ci/bundle.sh verify with NL_BUNDLE_FPR, NL_BUNDLE_KEYRING)
#                  before the first step, NL_PKGCACHE = <bundle>/pkgcache, --cache = <bundle>/apt-cache; a refusal stops
#                  the build before any root entry or mkosi
#   NL_BUILD       a build host's root wrapper (/usr/local/sbin/nl-build, the only command its user may sudo): the four
#                  mkosi entries go through `sudo -n $NL_BUILD --tree <tree> --sde <epoch> stub-efi|initrd|recovery|image ...`,
#                  which fixes the environment and mkosi itself; NL_PKGCACHE / NL_OFFLINE go as its --pkgcache / --offline.
#                  Unset (CI): `sudo env PATH=... SOURCE_DATE_EPOCH=... NL_PKGCACHE=... NL_OFFLINE=...`
#
# Steps: agent staged -> apt-pin.py prepare (both set files) -> fetch-upstream.py prepare (profile k8s-worker) ->
# systemd-stub/build.sh --efi (foilbird-boot-efi into systemd-stub/out; its Debian source staged in systemd-stub/in before) ->
# foilbird-initrd/build.sh -> recovery/build.sh -> build-image.sh --include mkosi/pinned.conf (lab-gate, stub gate inside) -> manifest.
# mkosi runs as root (as an unprivileged user mkosi v26 maps one uid and every
# file of the image ends up 0:0, setgid bits of /usr lost). Only the three mkosi entries run as root, through
# `sudo env PATH=... SOURCE_DATE_EPOCH=...` (an explicit environment, never sudo -E); everything else runs as the caller.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd); top=$(cd "$here/../.." && pwd)
die() { echo "build-all.sh: $*" >&2; exit 2; }
step() { echo "== build-all: $*"; }
profile=; version=; variant=; keys=; dist=; cache=; out=; epoch=; minv=; pass=(); pcr=pcr-e1; pcrprev=; xtree=; imgonly=0; checkonly=0
sbh=; sbhprev=; sbrows=0
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$(cd "${2:?}" && pwd); shift 2 ;;
    --version) version=${2:?}; shift 2 ;;
    --variant) variant=${2:?}; shift 2 ;;
    --keys) keys=$(cd "${2:?}" && pwd); shift 2 ;;
    --agent-dist) dist=$(cd "${2:?}" && pwd); shift 2 ;;
    --cache) cache=$(cd "${2:?}" && pwd); shift 2 ;;
    --output-dir) out=${2:?}; shift 2 ;;
    --epoch) epoch=${2:?}; shift 2 ;;
    --min-version) minv=${2:?}; shift 2 ;;
    --channel|--channel-ca|--release-epochs|--pcr-phases) pass+=("$1" "${2:?}"); shift 2 ;;
    --lab) pass+=(--lab); shift ;;
    --secureboot-history) sbh=${2:?}; case $sbh in /*) ;; *) sbh=$PWD/$sbh ;; esac; pass+=("$1" "$sbh"); shift 2 ;;
    --secureboot-history-prev) sbhprev=${2:?}; case $sbhprev in none|/*) ;; *) sbhprev=$PWD/$sbhprev ;; esac; pass+=("$1" "$sbhprev"); shift 2 ;;
    --first-history) pass+=("$1"); shift ;;
    --secureboot-boot-rows) sbrows=1; shift ;;
    --secureboot-history-prev-manifest) [ -f "${2:?}" ] || die "$1 $2: no such file"; pass+=("$1" "$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"); shift 2 ;;
    --pcr) pcr=${2:?}; shift 2 ;;
    --pcr-prev) pcrprev=${2:?}; shift 2 ;;
    --extra-tree) xtree=$(cd "${2:?}" && pwd); shift 2 ;;
    --image-only) imgonly=1; shift ;;
    --check-inputs) checkonly=1; shift ;;
    *) die "unknown option $1 (see the header of this script)" ;;
  esac
done
[ $sbrows = 0 ] || { [ -n "$sbh" ] && [ -n "$sbhprev" ]; } || die "--secureboot-boot-rows needs --secureboot-history and --secureboot-history-prev"
[ $sbrows = 0 ] || [ ! -e "$sbh/boot-images" ] || die "--secureboot-boot-rows: $sbh/boot-images exists (the rows are written here)"
for v in version:--version variant:--variant keys:--keys dist:--agent-dist cache:--cache out:--output-dir epoch:--epoch \
         minv:--min-version; do n=${v%%:*}; [ -n "${!n}" ] || die "${v#*:} missing (see the header)"; done
case $variant in cp|gpu) ;; *) die "--variant is cp or gpu" ;; esac
case $pcr in ''|*[!a-z0-9-]*) die "--pcr: a key name such as pcr-e2";; esac
case $pcrprev in *[!a-z0-9-]*) die "--pcr-prev: a key name such as pcr-e1";; esac
[ -z "$pcrprev" ] || [ "$pcrprev" != "$pcr" ] || die "--pcr-prev is the key of the release itself ($pcr)"
for f in ${pcrprev:+pcr/$pcrprev.key pcr/$pcrprev.crt}; do [ -s "$keys/$f" ] || die "--keys: $keys/$f missing"; done
[ -z "$xtree" ] || [ -z "${NL_BUILD:-}" ] || die "--extra-tree is not supported through NL_BUILD"
for f in sb/db.key sb/db.crt pcr/$pcr.key pcr/$pcr.crt pcr/epoch-keys release.pgp; do [ -s "$keys/$f" ] || die "--keys: $keys/$f missing"; done
[ -s "$dist/SHA256SUMS" ] || die "--agent-dist: $dist/SHA256SUMS missing"
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then SOURCE_DATE_EPOCH=$(git -C "$top" log -1 --format=%ct); fi
case $SOURCE_DATE_EPOCH in ''|*[!0-9]*) die "SOURCE_DATE_EPOCH must be a number";; esac
export SOURCE_DATE_EPOCH
read -r -a tx <<< "${TOOLS_EXEC:-}"

# an offline build starts only from a verified bundle, checked here before the first step (no root entry, no mkosi yet):
# its signature and every file (ci/bundle.sh verify), and the package caches are the bundle's own
if [ "${NL_OFFLINE:-0}" = 1 ]; then
  [ -n "${NL_BUNDLE:-}" ] && [ -d "$NL_BUNDLE" ] || die "NL_OFFLINE=1 needs NL_BUNDLE (the input bundle)"
  bdir=$(cd "$NL_BUNDLE" && pwd -P)
  [ -n "${NL_PKGCACHE:-}" ] && [ "$(cd "$NL_PKGCACHE" 2>/dev/null && pwd -P)" = "$bdir/pkgcache" ] ||
    die "NL_OFFLINE=1: NL_PKGCACHE must be the bundle's $bdir/pkgcache (got ${NL_PKGCACHE:-unset})"
  [ "$(cd "$cache" && pwd -P)" = "$bdir/apt-cache" ] || die "NL_OFFLINE=1: --cache must be the bundle's $bdir/apt-cache (got $cache)"
  "$top/ci/bundle.sh" verify "$bdir" --tree "$top" || die "bundle refused: no offline build"
  # the tools tree of an offline build is the bundle's, restored into every build directory before (ci/offline.sh, or
  # nl-build restore-tools on a build host): an offline build never builds one (it would have no repository metadata)
  want=$(sha256sum < "$bdir/tools/mkosi.tools.manifest" | cut -c1-64)
  for d in "$here/systemd-stub" "$here/foilbird-initrd" "$here/recovery" "${profile:-$here/mkosi}"; do
    [ -d "$d/mkosi.tools" ] && [ -f "$d/mkosi.tools.manifest" ] ||
      die "NL_OFFLINE=1: no restored tools tree in $d (restore the bundle's tools/mkosi.tools.tar first; an offline build never builds one)"
    [ "$(sha256sum < "$d/mkosi.tools.manifest" | cut -c1-64)" = "$want" ] || die "NL_OFFLINE=1: the tools tree in $d is not the bundle's (mkosi.tools.manifest)"
  done
  # the apt chain of the bundle against the tree: InRelease -> Packages -> .deb (ci/bundle-apt-verify.py); sqv of the
  # pinned tools (TOOLS_EXEC: the Debian 13 container of the snapshot) or else of the restored tools tree, never the host's
  if [ ${#tx[@]} -gt 0 ]; then sqv=(sqv)
  else tt=${profile:-$here/mkosi}/mkosi.tools; sqv=("$tt/usr/lib64/ld-linux-x86-64.so.2" --library-path "$tt/usr/lib/x86_64-linux-gnu" "$tt/usr/bin/sqv"); fi
  "${tx[@]}" python3 "$top/ci/bundle-apt-verify.py" --bundle "$bdir" --tree "$top" -- "${sqv[@]}" || die "bundle refused: the apt chain (bundle-apt-verify.py)"
fi
# the Debian source of the boot package, staged in systemd-stub/in before (stub-source.py fetch, or the offline bundle):
# the three files of patches/systemd/BASE with their sha256, offline; checked again by systemd-stub/build.sh
if [ $imgonly = 0 ]; then
  python3 -I "$here/tools/stub-source.py" verify --cache "$here/systemd-stub/in" ||
    die "the Debian source of the boot package is not staged in $here/systemd-stub/in (stub-source.py verify)"
fi
if [ "$checkonly" = 1 ]; then
  echo "build-all: inputs checked$([ "${NL_OFFLINE:-0}" = 1 ] && echo ', bundle verified'), no step run (--check-inputs)"; exit 0
fi

# modes of the tree as git records them, whatever umask the checkout ran with: mkosi copies the modes of the extra trees
# into /usr, and git keeps only the executable bit, so a checkout under umask 0002 gave 0664 files and 0775 directories in
# the image where a checkout under 0022 gives 0644/0755. Every tracked file gets 0644 or 0755 (its git mode), every
# directory holding one 0755; what this script and the tools it calls create afterwards follows umask 022.
umask 022
python3 -I - "$top" <<'PY'
import os, subprocess, sys
top = sys.argv[1]
out = subprocess.run(["git", "-C", top, "ls-files", "-s", "-z"], capture_output=True, check=True).stdout
want, uid = {}, os.getuid()
for e in out.split(b"\0"):
    if not e:
        continue
    meta, path = e.split(b"\t", 1)
    mode = meta.split()[0]
    if mode in (b"100644", b"100755"):
        want[path] = 0o755 if mode == b"100755" else 0o644
    d = os.path.dirname(path)
    while d:
        want.setdefault(d + b"/", 0o755)
        d = os.path.dirname(d)
n = 0
for rel, m in sorted(want.items()):
    p = os.path.join(top.encode(), rel.rstrip(b"/"))
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        continue
    # only what the caller owns (a root build's output under a tracked directory stays as it is); never through a link
    if os.path.islink(p) or st.st_uid != uid or (st.st_mode & 0o7777) == m:
        continue
    os.chmod(p, m)
    n += 1
print("build-all: tree modes as in git (umask-independent): %d paths changed" % n)
PY

# root for the mkosi entries only, with an explicit environment: entry <initrd|recovery|image> [build-image.sh options]
entry() {
  local e=$1; shift
  if [ -n "${NL_BUILD:-}" ]; then
    # the build host wrapper takes no environment: the offline inputs go as its options (it checks the path itself)
    local o=()
    [ -z "${NL_PKGCACHE:-}" ] || o+=(--pkgcache "$NL_PKGCACHE")
    [ "${NL_OFFLINE:-0}" = 0 ] || o+=(--offline)
    sudo -n "$NL_BUILD" --tree "$top" --sde "$SOURCE_DATE_EPOCH" "${o[@]}" "$e" "$@"; return; fi
  local cmd
  case $e in stub-efi) cd "$here/systemd-stub"; cmd=(./build.sh --efi) ;;
             initrd) cd "$here/foilbird-initrd"; cmd=(./build.sh) ;; recovery) cd "$here/recovery"; cmd=(./build.sh) ;;
             image) cmd=("$here/build-image.sh") ;; esac
  # the explicit environment of the root entries: the offline inputs too (docs/ci-gitlab.md), never sudo -E
  local envl=(PATH="$PATH" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" NL_PKGCACHE="${NL_PKGCACHE:-}" NL_OFFLINE="${NL_OFFLINE:-0}")
  if [ "$(id -u)" = 0 ]; then env "${envl[@]}" "${cmd[@]}" "$@"
  else sudo env "${envl[@]}" "${cmd[@]}" "$@"; fi
}

confs=(--conf "$here/apt-pin.conf"); locks=(--input "images/debian/apt-pin.lock=$here/apt-pin.lock")
pname=base
if [ -n "$profile" ]; then
  pname=$(basename "$profile")
  if [ -f "$profile/apt-pin.conf" ]; then
    confs+=(--conf "$profile/apt-pin.conf"); locks+=(--input "profiles/$pname/apt-pin.lock=$profile/apt-pin.lock")
  fi
fi
# The NVIDIA sets, one list for every variant decision: cp passes each set of the list that the set files of this build
# have as --source-only (verified, nothing installed), gpu installs every set
# (apt-pin.py for every set file; fetch-upstream.py, which lists the profile's installed packages in upstream.json -> the
# image SBOM, for the profile's set file)
nvidia_sets="nvidia-driver nvidia-container-toolkit"
only=(); only_profile=()
if [ "$variant" = cp ]; then
  for s in $nvidia_sets; do
    for ((i = 1; i < ${#confs[@]}; i += 2)); do
      if grep -qxF "[$s]" "${confs[i]}"; then only+=(--source-only "$s"); break; fi
    done
    if [ -n "$profile" ] && [ -f "$profile/apt-pin.conf" ] && grep -qxF "[$s]" "$profile/apt-pin.conf"; then only_profile+=(--source-only "$s"); fi
  done
fi
echo "build-all: profile $pname variant $variant version $version SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH snapshot $(sh "$here/tools/snapshot" check)"

step "agent staged from $dist"
"$top/agent/stage-image-tree.sh" "$dist"

step "apt-pin.py prepare ${only[*]:-(every set installed)}"
"${tx[@]}" python3 "$here/tools/apt-pin.py" prepare "${confs[@]}" --cache "$cache" --out-dir "$here/mkosi" "${only[@]}"
# apt-pin-inputs.json: a stable part (strict) and the fields of the InRelease as fetched (keyed), build-manifest.py --apt-inputs
inputs=("${locks[@]}" --apt-inputs "$here/mkosi/apt-pin-inputs.json" --input "agent-dist/SHA256SUMS=$dist/SHA256SUMS")
# the C toolchain the dist was built with (C-TOOLCHAIN: "<package> <version>", written by the CI agent step from the
# container, ci/agent-toolchain.sh record): one `input param` line per package, compared strictly; a dist without it (an
# agent built outside that container) is recorded as such
if [ -s "$dist/C-TOOLCHAIN" ]; then
  while read -r n v x; do
    [ -n "$n" ] && [ -n "$v" ] && [ -z "$x" ] || die "--agent-dist: $dist/C-TOOLCHAIN: expected '<package> <version>' lines"
    inputs+=(--param "agent-toolchain:$n=$v")
  done < "$dist/C-TOOLCHAIN"
else
  inputs+=(--param "agent-toolchain=unrecorded")
fi
if [ -n "$profile" ] && [ -f "$profile/tools/fetch-upstream.py" ]; then
  step "fetch-upstream.py prepare ${only_profile[*]:-(every set a component)}"
  "${tx[@]}" python3 "$profile/tools/fetch-upstream.py" prepare --cache "$cache" --out "$profile/upstream" "${only_profile[@]}"
  inputs+=(--input "profiles/$pname/upstream.json=$profile/upstream/upstream.json")
fi

# the db key where mkosi reads it (images/debian/mkosi/mkosi.{key,crt}, gitignored): recovery/mkosi.conf signs the
# recovery UKI with ../mkosi/mkosi.key before build-image.sh would copy it there; the same rule as
# build-image.sh: a different key already in place stops the build
for n in key crt; do
  src=$keys/sb/db.$n; dst=$here/mkosi/mkosi.$n
  if [ -e "$dst" ]; then
    [ -r "$dst" ] || die "$dst exists and is not readable (left by a root build?): remove it first"
    cmp -s "$src" "$dst" || die "$dst holds a different key; remove it first"
  else install -m 0600 "$src" "$dst"; fi
done

# the search path of systemd-sbsign in both image configs (ExtraSearchPaths=../systemd-stub/out/sbsign) must exist when
# mkosi parses them; a tree cleaned without its out/sbsign/.keep still has it. Empty, it is no tool: sbsign-check.sh fails
mkdir -p "$here/systemd-stub/out/sbsign"
if [ $imgonly = 1 ]; then
  ini=$here/foilbird-initrd/out/initrd.cpio.zst; rec=$here/recovery/out/EFI/Linux/foilbird-recovery.efi
  [ -s "$ini" ] && [ -s "$rec" ] || die "--image-only: no slot initrd or recovery UKI of a previous build ($ini, $rec)"
  step "slot initrd and recovery UKI reused (--image-only): initrd $(sha256sum < "$ini" | cut -c1-16) recovery $(sha256sum < "$rec" | cut -c1-16)"
else
  # before both images that install it; build-image.sh checks it against patches/systemd/DEB_SHA256 (stub gate)
  step "boot package foilbird-boot-efi (root): systemd-stub/build.sh --efi"
  (entry stub-efi)
  # the tool the recovery UKI and the image are signed with (build-image.sh checks it again before its mkosi call; an
  # --image-only build is checked there)
  step "systemd-sbsign of the boot package build: tools/sbsign-check.sh"
  bash "$here/tools/sbsign-check.sh" "$here" || die "sbsign-check FAIL (above): mkosi would not sign with the pinned systemd-sbsign"
  step "slot initrd (root)"
  (entry initrd)
  step "recovery UKI (root)"
  (entry recovery)
fi

debs=("$here"/systemd-stub/out/foilbird-boot-efi_*_amd64.deb)
[ "${#debs[@]}" = 1 ] && [ -s "${debs[0]}" ] || die "want exactly one foilbird-boot-efi .deb in $here/systemd-stub/out, found: ${debs[*]}"
inputs+=(--input "systemd-stub/${debs[0]##*/}=${debs[0]}")
step "boot package $(basename "${debs[0]}") $(sha256sum < "${debs[0]}" | cut -c1-16)"
if [ $sbrows = 1 ]; then
  rec=$here/recovery/out/EFI/Linux/foilbird-recovery.efi; [ -s "$rec" ] || die "no recovery UKI $rec for the boot-images rows"
  step "boot-images rows: sb-history-gate.py rows (previous: ${sbhprev##*/})"
  python3 -I "$here/tools/sb-history-gate.py" rows --version "$version" --boot-deb "${debs[0]}" --recovery-uki "$rec" \
    --prev "$sbhprev" --out "$sbh/boot-images" || die "boot-images rows FAIL"
fi
step "image (root): build-image.sh"
mkdir -p "$out"; out=$(cd "$out" && pwd)   # the caller owns the output directory; mkosi writes into it as root
entry image ${profile:+--profile "$profile"} --version "$version" --output-dir "$out" \
  --release-keyring "$keys/release.pgp" --sb-key "$keys/sb/db.key" --sb-cert "$keys/sb/db.crt" \
  --pcr-key "$keys/pcr/$pcr.key" --pcr-cert "$keys/pcr/$pcr.crt" --epoch-keys "$keys/pcr/epoch-keys" \
  ${pcrprev:+--pcr-prev-key "$keys/pcr/$pcrprev.key" --pcr-prev-cert "$keys/pcr/$pcrprev.crt"} \
  --epoch "$epoch" --min-version "$minv" --include "$here/mkosi/pinned.conf" "${pass[@]}" ${xtree:+-- "--extra-tree=$xtree:/"}

if [ -n "$xtree" ]; then
  # what the extra tree adds, wherever it lands (/usr, /etc, ESP): its file list with sha256 into the output and the manifest
  # regular files by sha256, links by their target (never followed: a link may dangle or point outside the tree)
  (cd "$xtree" && { find . -type f -print0 | xargs -0 -r sha256sum; find . -type l -printf 'l %l %p\n'; } | LC_ALL=C sort -k2) > "$out/extra-tree.sha256"
  inputs+=(--input "extra-tree.sha256=$out/extra-tree.sha256")
  step "extra tree $xtree: $(grep -c . "$out/extra-tree.sha256") files, list sha256 $(sha256sum < "$out/extra-tree.sha256" | cut -c1-16)"
fi
# the dbx history as checked and put into the image (build-image.sh: <output-dir>/secureboot-history); the previous
# release's files are in build-params.txt (secureboot_history_prev_sha256=, boot_images_prev_sha256=)
if [ -n "$sbh" ]; then
  h=$out/secureboot-history; [ -f "$h/history" ] || die "$h/history missing (build-image.sh writes it)"
  inputs+=(--input "secureboot-history=$h/history" --input "boot-images=$h/boot-images")
  for f in "$h"/dbx/*.auth; do [ -f "$f" ] || continue; n=${f##*/}; inputs+=(--input "sb-dbx:${n%.auth}=$f"); done
fi
step "manifest"
python3 "$here/tools/build-manifest.py" make --out-dir "$out" "${inputs[@]}" --output "$out/build-manifest.txt"
echo "build-all: done, $out/build-manifest.txt ($(grep -vc '^#' "$out/build-manifest.txt") lines, sha256 $(sha256sum < "$out/build-manifest.txt" | cut -c1-64))"
