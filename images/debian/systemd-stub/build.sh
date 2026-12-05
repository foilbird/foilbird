#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build the patched systemd boot packages: build.sh [--efi]  (a build host runs it as `nl-build ... stub` / `stub-efi`)
#   (no option)      full: dpkg-buildpackage of the whole source -> the two Debian packages +foil1 (the reference, stand)
#   --efi            efi: only linuxx64.efi.stub and systemd-bootx64.efi, packaged as foilbird-boot-efi (CI, the image)
#   in/systemd-source/  the three Debian source files of ../patches/systemd/BASE, staged by the caller
#                       (tools/stub-source.py fetch --cache <cache>, then copied here); verified again below
#   -> full: out/systemd-boot-efi_<foil_version>_amd64.deb, out/systemd-boot_<foil_version>_amd64.deb,
#            out/systemd-repart_<foil_version>_amd64.deb (systemd-sbsign, the reference), out/SHA256SUMS
#      efi:  out/foilbird-boot-efi_<foil_version>_amd64.deb, out/SHA256SUMS, out/sbsign/systemd-sbsign (installed form),
#            out/sbsign/SHA256SUMS
#      (out/.keep and out/sbsign/.keep are in git: out/sbsign is a search path of the image configs, it exists before
#      any build)
#      (mkosi.build writes the .deb into out/, its only writable build source; after the build the staged source
#      verifies again and the work tree has no change outside out/ and mkosi's tools tree of this directory)
# Build (--efi) before the slot initrd, the recovery UKI and the image (tools/build-all.sh); both images install
# foilbird-boot-efi next to Debian's systemd-boot and systemd-boot-efi (diverting two of the latter's files).
set -euo pipefail
case "${1:-}" in
  '') mode=full ;;
  --efi) mode=efi ;;
  *) echo "usage: build.sh [--efi]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { echo "usage: build.sh [--efi]" >&2; exit 2; }
cd "$(dirname "$0")"
# Reproducible build (docs/reproducible-build.md): the Debian snapshot must agree with the sandbox updates source
sh ../tools/snapshot check >/dev/null
# fail-closed before mkosi: every source file present with the sha256 of BASE (offline, no network)
python3 -I ../tools/stub-source.py verify --cache "$PWD/in"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
. "$(dirname "$0")/../tools/mkosi-offline.sh"   # NL_PKGCACHE / NL_OFFLINE -> mkosi options
top=$(cd ../../.. && pwd)
# the work tree as git sees it (untracked included, ignored not) without the tools tree mkosi keeps in this directory
# (left out by git, so the names in it need no quoting rules); root runs this through nl-build in a tree of the user
gst() { bash ../tools/worktree-status.sh "$top" images/debian/systemd-stub/mkosi.tools images/debian/systemd-stub/mkosi.tools.manifest; }
before=$(gst)
rm -rf mkosi.output
mkdir -p out out/sbsign
find out -mindepth 1 ! -path out/.keep ! -path out/sbsign ! -path out/sbsign/.keep -delete
mkosi -f --output-directory=mkosi.output "${mkosi_offline[@]}" -E FOIL_STUB_MODE="$mode" build
# out/: exactly the packages of the mode (and the two .keep), nothing else; the efi mode also out/sbsign/systemd-sbsign
k=(! -path out/.keep ! -path out/sbsign ! -path out/sbsign/.keep)
if [ "$mode" = full ]; then
  extra=$(find out -mindepth 1 "${k[@]}" \( ! -path 'out/*/*' \) ! -name 'systemd-boot-efi_*.deb' ! -name 'systemd-boot_*.deb' ! -name 'systemd-repart_*.deb' -print -quit)
  [ -n "$extra" ] || extra=$(find out/sbsign -mindepth 1 ! -path out/sbsign/.keep -print -quit)
  n=$(find out -maxdepth 1 -type f \( -name 'systemd-boot-efi_*.deb' -o -name 'systemd-boot_*.deb' -o -name 'systemd-repart_*.deb' \) | wc -l); want=3
else
  # the efi mode gives ONLY foilbird-boot-efi and systemd-sbsign
  extra=$(find out -mindepth 1 "${k[@]}" ! -path out/sbsign/systemd-sbsign ! -name 'foilbird-boot-efi_*.deb' -print -quit)
  n=$(find out -maxdepth 1 -type f -name 'foilbird-boot-efi_*.deb' | wc -l); want=1
  [ -f out/sbsign/systemd-sbsign ] && [ ! -L out/sbsign/systemd-sbsign ] || { echo "build.sh: FAIL no out/sbsign/systemd-sbsign" >&2; exit 1; }
fi
[ -z "$extra" ] || { echo "build.sh: FAIL unexpected file in out/: $extra" >&2; exit 1; }
[ "$n" = "$want" ] || { echo "build.sh: FAIL expected $want package(s) in out/ ($mode), got $n" >&2; exit 1; }
# the build wrote nothing else: the staged source still verifies, and git sees no change outside out/ (ignored) and
# the tools tree (left out by gst)
python3 -I ../tools/stub-source.py verify --cache "$PWD/in"
# git status into a variable (its failure stops the script)
after=$(gst)
[ "$after" = "$before" ] || { echo "build.sh: FAIL the build changed the work tree outside out/:" >&2; diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true; exit 1; }
(cd out && sha256sum -- *.deb > SHA256SUMS && cat SHA256SUMS)
[ "$mode" = full ] || (cd out/sbsign && sha256sum -- systemd-sbsign > SHA256SUMS && cat SHA256SUMS)
