#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Self-test of the foilbird-boot-efi package (images/debian/systemd-stub/boot-efi/): boot-efi-selftest.sh
#   (seconds, no network, no root: dpkg on a throwaway root with --force-not-root --force-script-chrootless, so the
#   maintainer scripts run without chroot and dpkg-divert acts on that root through DPKG_ROOT)
# Stand-in EFI files (text, distinct per side) make a Debian-like systemd-boot-efi (3 files, as 257.13) and our package
# (package.sh). Cases: contents and fields of our package; both install orders (Debian then ours, ours then
# Debian): ours at the canonical paths, Debian's at <path>.distrib, addon Debian's, two diversions; removal of
# ours gives the paths back; two builds are byte for byte equal; equal at DPKG_DEB_THREADS_MAX 1, 2, 4 and on one CPU
# (the pin), plain dpkg-deb equal at 1 and 4 (the source claim); no SOURCE_DATE_EPOCH -> package.sh fails; the copyright
# file names the three Debian source files of BASE, a BASE without one of them -> package.sh fails; a patch of another
# path than src/boot/ is not named and leaves the package byte for byte as it was, a patch of src/boot/ and another
# path -> package.sh fails, a series with no patch of src/boot/ -> package.sh fails.
# result=PASS only when every case passes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pk=$here/../../images/debian/systemd-stub/boot-efi
[ -f "$pk/package.sh" ] || { echo "boot-efi-selftest: $pk/package.sh missing" >&2; exit 1; }
d=$(mktemp -d); : "${d:?}"
trap 'rm -rf -- "$d"' EXIT
deb=257.13-1~deb13u1; foil=257.13-1~deb13u1+foil1
efi=usr/lib/systemd/boot/efi
bad=0
ok() { echo "  ok   $1"; }
no() { echo "  FAIL $1"; bad=1; }
h() { sha256sum < "$1" | cut -c1-64; }

# stand-ins
mkdir -p "$d/in/patches" "$d/deb/DEBIAN" "$d/deb/$efi"
for f in linuxx64.efi.stub systemd-bootx64.efi addonx64.efi.stub; do echo "debian $f" > "$d/deb/$efi/$f"; done
echo "ours linuxx64.efi.stub" > "$d/in/stub"; echo "ours systemd-bootx64.efi" > "$d/in/sdboot"
printf 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n' > "$d/in/copyright"
printf '0001-test.patch\n' > "$d/in/patches/series"; printf -- '--- a/src/boot/stub.c\n+++ b/src/boot/stub.c\n' > "$d/in/patches/0001-test.patch"
z=0000000000000000000000000000000000000000000000000000000000000000
printf 'version=%s\ndsc=systemd_%s.dsc %s\norig=systemd_257.13.orig.tar.gz %s\ndebian=systemd_%s.debian.tar.xz %s\nfoil_version=%s\n' \
  "$deb" "$deb" "${z%0}1" "${z%0}2" "$deb" "${z%0}3" "$foil" > "$d/in/patches/BASE"
printf 'Package: systemd-boot-efi\nVersion: %s\nArchitecture: amd64\nMaintainer: t <t@t.invalid>\nDescription: stand-in\n' "$deb" > "$d/deb/DEBIAN/control"
dpkg-deb --root-owner-group --build "$d/deb" "$d/systemd-boot-efi.deb" > /dev/null
pkg() { SOURCE_DATE_EPOCH=1700000000 sh "$pk/package.sh" "$d/in/stub" "$d/in/sdboot" "$foil" "$deb" "$d/in/copyright" "$d/in/patches" "$1" > /dev/null; }
pkg "$d/ours.deb"; pkg "$d/ours2.deb"

# contents and fields
c=$(dpkg-deb -c "$d/ours.deb" | awk '{print $NF}' | sort | tr '\n' ' ')
w="./ ./usr/ ./usr/lib/ ./usr/lib/systemd/ ./usr/lib/systemd/boot/ ./usr/lib/systemd/boot/efi/ ./usr/lib/systemd/boot/efi/linuxx64.efi.stub ./usr/lib/systemd/boot/efi/systemd-bootx64.efi ./usr/share/ ./usr/share/doc/ ./usr/share/doc/foilbird-boot-efi/ ./usr/share/doc/foilbird-boot-efi/copyright "
[ "$c" = "$w" ] && ok "contents" || no "contents: $c"
[ "$(dpkg-deb -f "$d/ours.deb" Package)" = foilbird-boot-efi ] && [ "$(dpkg-deb -f "$d/ours.deb" Version)" = "$foil" ] && ok "package and version" || no "package and version"
[ "$(dpkg-deb -f "$d/ours.deb" Depends)" = "systemd-boot-efi (= $deb)" ] && ok "depends" || no "depends: $(dpkg-deb -f "$d/ours.deb" Depends)"
e=$(mktemp -d -p "$d"); dpkg-deb -e "$d/ours.deb" "$e"
[ -x "$e/preinst" ] && [ -x "$e/postrm" ] && ok "preinst and postrm" || no "preinst and postrm"
dpkg-deb --fsys-tarfile "$d/ours.deb" | tar -xO ./usr/share/doc/foilbird-boot-efi/copyright > "$d/cr"
grep -q -F "0001-test.patch $(h "$d/in/patches/0001-test.patch")" "$d/cr" && ok "copyright names the patch with sha256" || no "copyright"
[ "$(grep -c -E '^  systemd_[^ ]+ [0-9a-f]{64}$' "$d/cr")" = 3 ] && grep -q -F "systemd_$deb.dsc ${z%0}1" "$d/cr" \
  && ok "copyright names the three Debian source files of BASE with sha256" || no "copyright: Debian source files of BASE"
mkdir -p "$d/nb"; cp "$d/in/patches/series" "$d/in/patches/0001-test.patch" "$d/nb/"; grep -v '^debian=' "$d/in/patches/BASE" > "$d/nb/BASE"
if SOURCE_DATE_EPOCH=1700000000 sh "$pk/package.sh" "$d/in/stub" "$d/in/sdboot" "$foil" "$deb" "$d/in/copyright" "$d/nb" "$d/nb.deb" > /dev/null 2>&1
then no "BASE without debian= accepted"; else ok "BASE without debian= -> package.sh fails"; fi
cmp -s "$d/ours.deb" "$d/ours2.deb" && ok "two builds byte for byte equal" || no "two builds differ"
# the series with a patch of another path: not named in the copyright, the package unchanged
pset() { # pset <dir> <file>...: a patch directory of BASE, 0001-test.patch and the patches named (series in that order)
  local p=$1 f; shift; mkdir -p "$p"; cp "$d/in/patches/BASE" "$p/"; : > "$p/series"
  for f in "$@"; do echo "$f" >> "$p/series"; [ -f "$p/$f" ] || cp "$d/in/patches/$f" "$p/"; done; }
mkdir -p "$d/ob"; printf -- '--- a/src/sbsign/sbsign.c\n+++ b/src/sbsign/sbsign.c\n' > "$d/ob/0002-other.patch"
pset "$d/ob" 0001-test.patch 0002-other.patch
pp() { SOURCE_DATE_EPOCH=1700000000 sh "$pk/package.sh" "$d/in/stub" "$d/in/sdboot" "$foil" "$deb" "$d/in/copyright" "$1" "$2" > /dev/null 2>&1; }
if pp "$d/ob" "$d/ob.deb"; then
  dpkg-deb --fsys-tarfile "$d/ob.deb" | tar -xO ./usr/share/doc/foilbird-boot-efi/copyright > "$d/ob.cr"
  if ! grep -q -F 0002-other.patch "$d/ob.cr" && cmp -s "$d/ours.deb" "$d/ob.deb"
  then ok "patch of another path: not in the copyright, package byte for byte as with 0001 alone"
  else no "patch of another path: named in the copyright or package changed"; fi
else no "patch of another path: package.sh failed"; fi
mkdir -p "$d/mx"; printf -- '--- a/src/boot/stub.c\n+++ b/src/boot/stub.c\n--- a/src/sbsign/sbsign.c\n+++ b/src/sbsign/sbsign.c\n' > "$d/mx/0002-mixed.patch"
pset "$d/mx" 0001-test.patch 0002-mixed.patch
if pp "$d/mx" "$d/mx.deb"; then no "patch of src/boot/ and another path accepted"; else ok "patch of src/boot/ and another path -> package.sh fails"; fi
mkdir -p "$d/nob"; cp "$d/ob/0002-other.patch" "$d/nob/"; pset "$d/nob" 0002-other.patch
if pp "$d/nob" "$d/nob.deb"; then no "series without a patch of src/boot/ accepted"; else ok "series without a patch of src/boot/ -> package.sh fails"; fi
# xz threads. dpkg 1.22.22 lib/dpkg/compress.c:715-730 always takes
# lzma_stream_encoder_mt when built with HAVE_LZMA_MT_ENCODER (the single-threaded lzma_easy_encoder, :732, only without
# it); the thread count only comes from clamp(threads_max, 1, lzma_cputhreads()) (:647-658) and the memory loop
# (:722-728); block_size = 0 (:701) makes liblzma start a Block every max(3 * dict, 1 MiB) bytes (liblzma 5.4.5
# api/lzma/container.h:89-105), whatever the threads. So threads change no bytes. Two checks, input > one -z6 block (24 MiB):
# (1) source claim: plain dpkg-deb WITHOUT --threads-max at DPKG_DEB_THREADS_MAX 1 and 4 (here more than one thread works)
#     gives equal bytes; a difference contradicts the reading of the source -> FAIL.
# (2) pin: package.sh passes --threads-max=1, which overrides DPKG_DEB_THREADS_MAX, so its runs at 1, 2, 4 and on one CPU
#     all use one thread; the case only shows that the environment does not break the pin.
# The final check is CI: the .deb (a) of the stand == the .deb (a) of the runner.
echo "  info dpkg-deb $(dpkg-deb --version | head -n 1 | sed 's/.* version //'), $(dpkg-query -W liblzma5 2> /dev/null | tr '\t\n' '  ')"
seq 1 4000000 > "$d/in/big"
mkdir -p "$d/raw/DEBIAN"; cp -- "$d/in/big" "$d/raw/big"
printf 'Package: raw\nVersion: 1\nArchitecture: all\nMaintainer: t <t@t.invalid>\nDescription: raw\n' > "$d/raw/DEBIAN/control"
for t in 1 4; do
  DPKG_DEB_THREADS_MAX=$t SOURCE_DATE_EPOCH=1700000000 dpkg-deb --root-owner-group -Zxz -z6 --build "$d/raw" "$d/raw_$t.deb" > /dev/null
done
cmp -s "$d/raw_1.deb" "$d/raw_4.deb" && ok "xz threads: plain dpkg-deb equal at DPKG_DEB_THREADS_MAX 1 and 4 (source claim)" \
  || no "xz threads: source claim contradicted (compress.c:715-730): plain dpkg-deb differs at DPKG_DEB_THREADS_MAX 1 and 4"
bigpkg() { SOURCE_DATE_EPOCH=1700000000 "$@" sh "$pk/package.sh" "$d/in/big" "$d/in/sdboot" "$foil" "$deb" "$d/in/copyright" "$d/in/patches" "$d/big_$t.deb" > /dev/null; }
for t in 1 2 4; do bigpkg env DPKG_DEB_THREADS_MAX=$t; done
c1=$(taskset -pc $$ | sed 's/.*: *//' | cut -d, -f1 | cut -d- -f1)   # first CPU of this process's own affinity
t=cpu1; bigpkg taskset -c "$c1" env
x=ok; for t in 2 4 cpu1; do cmp -s "$d/big_1.deb" "$d/big_$t.deb" || x="differs at $t"; done
[ "$x" = ok ] && ok "xz threads: package (pinned to 1 thread) equal at DPKG_DEB_THREADS_MAX 1, 2, 4 and on CPU $c1 alone" || no "xz threads: package $x"
if env -u SOURCE_DATE_EPOCH sh "$pk/package.sh" "$d/in/stub" "$d/in/sdboot" "$foil" "$deb" "$d/in/copyright" "$d/in/patches" "$d/x.deb" > /dev/null 2>&1
then no "no SOURCE_DATE_EPOCH: exit 0"; else ok "no SOURCE_DATE_EPOCH: exit!=0"; fi

# installs on a throwaway root
newroot() { local r=$d/root-$1; mkdir -p "$r/var/lib/dpkg/info" "$r/var/lib/dpkg/updates"; : > "$r/var/lib/dpkg/status"; : > "$r/var/lib/dpkg/available"; echo "$r"; }
dp() { local r=$1; shift; DPKG_ROOT=$r dpkg --root="$r" --force-not-root --force-script-chrootless --force-bad-path --log=/dev/null "$@" > "$d/dpkg.out" 2>&1 || { cat "$d/dpkg.out"; return 1; }; }
state() {  # state <root> <case>: ours canonical, Debian's at .distrib, addon Debian's, 2 diversions by our package
  local r=$1 n
  [ "$(h "$r/$efi/linuxx64.efi.stub")" = "$(h "$d/in/stub")" ] && [ "$(h "$r/$efi/systemd-bootx64.efi")" = "$(h "$d/in/sdboot")" ] || { no "$2: canonical paths are not ours"; return; }
  [ "$(h "$r/$efi/linuxx64.efi.stub.distrib")" = "$(h "$d/deb/$efi/linuxx64.efi.stub")" ] && [ "$(h "$r/$efi/systemd-bootx64.efi.distrib")" = "$(h "$d/deb/$efi/systemd-bootx64.efi")" ] || { no "$2: .distrib are not Debian's"; return; }
  [ "$(h "$r/$efi/addonx64.efi.stub")" = "$(h "$d/deb/$efi/addonx64.efi.stub")" ] || { no "$2: addon is not Debian's"; return; }
  n=$(DPKG_ROOT=$r dpkg-divert --root="$r" --list 2> /dev/null | grep -c 'by foilbird-boot-efi' || true)
  [ "$n" = 2 ] || { no "$2: $n diversions by foilbird-boot-efi"; return; }
  ok "$2: ours canonical, Debian's .distrib, addon Debian's, 2 diversions"; }
r=$(newroot a)
if dp "$r" -i "$d/systemd-boot-efi.deb" && dp "$r" -i "$d/ours.deb"; then state "$r" "order Debian -> ours"; else no "order Debian -> ours: dpkg failed"; fi
if dp "$r" -r foilbird-boot-efi; then
  if [ "$(h "$r/$efi/linuxx64.efi.stub")" = "$(h "$d/deb/$efi/linuxx64.efi.stub")" ] && [ "$(h "$r/$efi/systemd-bootx64.efi")" = "$(h "$d/deb/$efi/systemd-bootx64.efi")" ] \
     && [ ! -e "$r/$efi/linuxx64.efi.stub.distrib" ] && [ ! -e "$r/$efi/systemd-bootx64.efi.distrib" ]
  then ok "remove ours: Debian's back, no .distrib"; else no "remove ours: paths not given back"; fi
else no "remove ours: dpkg failed"; fi
r=$(newroot b)
if dp "$r" --force-depends -i "$d/ours.deb" && dp "$r" -i "$d/systemd-boot-efi.deb"; then state "$r" "order ours -> Debian"; else no "order ours -> Debian: dpkg failed"; fi

[ "$bad" = 0 ] || { echo "result=FAIL"; exit 1; }
echo "result=PASS"
