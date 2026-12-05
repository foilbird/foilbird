#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Package foilbird-boot-efi: package.sh STUB SDBOOT FOIL_VERSION DEBIAN_VERSION COPYRIGHT PATCHES OUT.deb
#   STUB, SDBOOT     linuxx64.efi.stub and systemd-bootx64.efi built from the patched Debian source (mkosi.build, mode efi)
#   FOIL_VERSION     the package version (foil_version of patches/systemd/BASE)
#   DEBIAN_VERSION   the Debian version of systemd-boot-efi whose two files the package diverts (version of BASE)
#   COPYRIGHT        debian/copyright of the source; PATCHES the patch set (series and the files it names) and BASE, whose
#                    three Debian source files with their sha256 go into the copyright file (the image SBOM reads them);
#                    the copyright names the patches of the series that change src/boot/ (the source of the two files),
#                    not the others (they change other programs of the source, not this package); a patch that changes
#                    src/boot/ and another path is refused, and so is a series with no patch of src/boot/
#   OUT.deb          written with dpkg-deb, SOURCE_DATE_EPOCH (required) as the time of every file, root-owned
# The package carries the two files at their canonical paths; preinst diverts Debian's to <path>.distrib (dpkg-divert
# --rename), postrm takes the diversions back. It depends on exactly the systemd-boot-efi it diverts, so a newer Debian
# systemd-boot-efi cannot come in under it. addonx64.efi.stub is not carried: Debian's stays in place.
set -eu
[ $# = 7 ] || { echo "usage: package.sh STUB SDBOOT FOIL_VERSION DEBIAN_VERSION COPYRIGHT PATCHES OUT.deb" >&2; exit 2; }
stub=$1 sdboot=$2 foil=$3 deb=$4 copyright=$5 patches=$6 out=$7
: "${SOURCE_DATE_EPOCH:?package.sh: SOURCE_DATE_EPOCH is not set}"
here=$(cd "$(dirname "$0")" && pwd)
for f in "$stub" "$sdboot" "$copyright" "$patches/series" "$patches/BASE" "$here/control.in" "$here/preinst" "$here/postrm"; do
  [ -s "$f" ] || { echo "package.sh: $f missing or empty" >&2; exit 1; }
done
src=$(grep -E '^(dsc|orig|debian)=' "$patches/BASE" | cut -d= -f2-)
# the patches of the series that change src/boot/: every file header of such a patch is under src/boot/
boot=$(grep -v -e '^#' -e '^$' "$patches/series" | while read -r f; do
  n=$(grep -c '^+++ ' "$patches/$f" || true); nb=$(grep -c '^+++ b/src/boot/' "$patches/$f" || true)
  [ "$nb" = 0 ] && continue
  [ "$nb" = "$n" ] || { echo "package.sh: $f changes src/boot/ and other paths" >&2; exit 1; }
  echo "$f"
done)
[ -n "$boot" ] || { echo "package.sh: no patch of the series changes src/boot/" >&2; exit 1; }
[ "$(printf '%s\n' "$src" | grep -c -E '^systemd_[^ ]+ [0-9a-f]{64}$')" = 3 ] \
  || { echo "package.sh: $patches/BASE must list dsc=, orig= and debian= as '<file> <sha256>'" >&2; exit 1; }
umask 022
p=$(mktemp -d); : "${p:?}"
trap 'rm -rf -- "$p"' EXIT
efi=usr/lib/systemd/boot/efi
doc=usr/share/doc/foilbird-boot-efi
mkdir -p "$p/root/DEBIAN" "$p/root/$efi" "$p/root/$doc"
cp -- "$stub" "$p/root/$efi/linuxx64.efi.stub"
cp -- "$sdboot" "$p/root/$efi/systemd-bootx64.efi"
chmod 0644 "$p/root/$efi/linuxx64.efi.stub" "$p/root/$efi/systemd-bootx64.efi"
# copyright: Debian's, then what is modified and by which patches (LGPL-2.1-or-later: where the modified source is)
{ cat -- "$copyright"
  printf '\nFiles: src/boot/stub.c\nCopyright: the systemd authors (as for Files: * above)\n 2026 The Foilbird Authors\nLicense: LGPL-2.1-or-later\n'
  printf 'Comment: modified by Foilbird for foilbird-boot-efi %s (Debian systemd %s). The patches,\n' "$foil" "$deb"
  printf ' applied in this order on the Debian source package, with their sha256:\n'
  printf '%s\n' "$boot" | while read -r f; do
    printf '  %s %s\n' "$f" "$(sha256sum < "$patches/$f" | cut -c1-64)"
  done
  printf ' The Debian source package (systemd %s, snapshot.debian.org), with its sha256:\n' "$deb"
  printf '%s\n' "$src" | sed 's/^/  /'
} > "$p/root/$doc/copyright"
chmod 0644 "$p/root/$doc/copyright"
cp -- "$here/preinst" "$here/postrm" "$p/root/DEBIAN/"
chmod 0755 "$p/root/DEBIAN/preinst" "$p/root/DEBIAN/postrm"
size=$(du -s -k --apparent-size --exclude=DEBIAN "$p/root" | cut -f1)
sed -e "s/@FOIL_VERSION@/$foil/" -e "s/@DEBIAN_VERSION@/$deb/" -e "s/@INSTALLED_SIZE@/$size/" "$here/control.in" > "$p/root/DEBIAN/control"
if grep -q '@[A-Z_]*@' "$p/root/DEBIAN/control"; then echo "package.sh: unfilled field in control" >&2; exit 1; fi
chmod 0644 "$p/root/DEBIAN/control"
find "$p/root" -type d -exec chmod 0755 {} +
find "$p/root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
# one xz thread: multithreaded xz writes other bytes, and the thread count depends on the host (dpkg-deb >= 1.21)
dpkg-deb --root-owner-group -Zxz -z6 --threads-max=1 --build "$p/root" "$out" > /dev/null
echo "package.sh: $(basename "$out") $(dpkg-deb -f "$out" Package Version Depends | tr '\n' ' ')"
