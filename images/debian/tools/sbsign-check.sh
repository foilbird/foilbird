#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The systemd-sbsign mkosi signs with, checked before every mkosi call that signs (tools/build-all.sh before the
# recovery UKI, build-image.sh before the image): sbsign-check.sh <images/debian directory>
# mkosi/mkosi.conf and recovery/mkosi.conf set SecureBootSignTool=systemd-sbsign and
# ExtraSearchPaths=../systemd-stub/out/sbsign: mkosi puts that directory first on the PATH of its sandbox, ukify then
# runs the bare name and mkosi finds it there; without the file both fall back to the tools tree's
# /usr/lib/systemd/systemd-sbsign (Debian's, no signing time from SOURCE_DATE_EPOCH). Fails (exit 1) unless:
#   - systemd-stub/out/sbsign/systemd-sbsign is a regular file with the sha256 of patches/systemd/SBSIGN_SHA256 (an empty
#     directory fails), and the directory holds nothing else but .keep and SHA256SUMS (everything in it is on the PATH);
#   - systemd-stub/out holds exactly one .deb, foilbird-boot-efi's (the package directory of both images);
#   - the tools tree (systemd-stub/mkosi.tools; the four build directories hold the same one, ci/offline.sh) has no
#     systemd-sbsign in usr/bin or usr/sbin, which would come before the fallback for nobody but would hide a change;
#   - its libsystemd-shared (the library systemd-sbsign links) is the version= of patches/systemd/BASE.
# Prints what it checked: the path and sha256, the library version, the owner of the fallback, the package.
set -euo pipefail
img=$(cd "${1:?usage: sbsign-check.sh <images/debian directory>}" && pwd)
fail() { echo "sbsign-check: FAIL $*" >&2; exit 1; }
d=$img/systemd-stub/out/sbsign; f=$d/systemd-sbsign; tt=$img/systemd-stub/mkosi.tools
pin=$(sed -n 's/^\([0-9a-f]\{64\}\)  systemd-sbsign$/\1/p' "$img/patches/systemd/SBSIGN_SHA256")
[ "$(printf '%s\n' "$pin" | grep -c .)" = 1 ] || fail "patches/systemd/SBSIGN_SHA256: want one '<sha256>  systemd-sbsign' line"
[ -f "$f" ] && [ ! -L "$f" ] || fail "no regular file $f (the efi build of systemd-stub writes it; mkosi would take the fallback)"
h=$(sha256sum < "$f" | cut -c1-64)
echo "sbsign: $f sha256 $h"
[ "$h" = "$pin" ] || fail "$f sha256 $h != SBSIGN_SHA256 $pin"
extra=$(cd "$d" && find . -mindepth 1 ! -path ./.keep ! -path ./SHA256SUMS ! -path ./systemd-sbsign -print | tr '\n' ' ')
[ -z "$extra" ] || fail "$d holds more than .keep, SHA256SUMS and systemd-sbsign: $extra"
debs=$(cd "$img/systemd-stub/out" && find . -maxdepth 1 -name '*.deb' -printf '%f\n' | LC_ALL=C sort)
[ "$(printf '%s\n' "$debs" | grep -c .)" = 1 ] && case $debs in foilbird-boot-efi_*_amd64.deb) true ;; *) false ;; esac || fail "want exactly one .deb, foilbird-boot-efi's, in $img/systemd-stub/out, found: [$(echo $debs)]"
echo "sbsign: package directory $img/systemd-stub/out: $debs (the only .deb)"
[ -d "$tt/usr" ] || fail "no tools tree $tt"
for p in usr/bin usr/sbin; do [ ! -e "$tt/$p/systemd-sbsign" ] && [ ! -L "$tt/$p/systemd-sbsign" ] || fail "the tools tree has $p/systemd-sbsign"; done
want=$(sed -n 's/^version=//p' "$img/patches/systemd/BASE")
v=$(dpkg-query --admindir="$tt/var/lib/dpkg" -W -f='${Version} ${source:Version}' libsystemd-shared) || fail "dpkg-query of libsystemd-shared in $tt"
own=$(dpkg --admindir="$tt/var/lib/dpkg" -S /usr/lib/systemd/systemd-sbsign 2>/dev/null) || own="none"
echo "sbsign lib: libsystemd-shared ${v% *} (source ${v#* }) want $want; tools tree usr/bin, usr/sbin: no systemd-sbsign; fallback /usr/lib/systemd/systemd-sbsign of [$own]"
[ "${v% *}" = "$want" ] || fail "libsystemd-shared ${v% *} of the tools tree != BASE version $want"
