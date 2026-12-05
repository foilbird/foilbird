#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Negative probe of images/debian/tools/cred-gate.py without a build: small image trees, a clean one (PASS) and one
# violation per check (FAIL naming that check), and fail-closed parsing of broken inputs. Needs python3 only. Run by ci/run-stage.sh step selftest.
#
#   tests/ci/cred-gate-selftest.sh     last line "CRED-GATE SELFTEST PASS|FAIL <passed>/<cases>"; exit 0 only on PASS
#
# Cases (each: tree -> exit code -> the FAIL line of the check):
#   clean            agent units without credentials, a system unit whose credentials a drop-in resets, the masked
#                    var cryptsetup unit, foil-var-unlock running foil-var-bind, foil-var-bind and foil-var-epoch (stand-in
#                    ELF files) with the policy strings of foil-tpm-policy.h -> exit 0
#   unit             a system unit with ImportCredential=                     -> 1, "consumers"
#   agent-tls        foil-agent.service with ImportCredential=agent.tls-*     -> 1, "consumers" (no exemption)
#   agent-novar      foil-agent-novar.service with ImportCredential=agent.tls-* -> 1, "consumers"
#   agent-config     foil-config.service with ImportCredential=node.*         -> 1, "consumers"
#   dropin-readd     a drop-in that assigns again after the reset            -> 1, "consumers"
#   type-dropin      service.d/ (every service) with ImportCredential=        -> 1, "consumers"
#   load             LoadCredential= in a system unit                         -> 1, "consumers"
#   generator        systemd-debug-generator shipped                          -> 1, "removed"
#   no-mask          the var cryptsetup unit not masked (systemd-cryptsetup shipped) -> 1, "cryptsetup"
#   no-mask-libsystemd  only usr/lib/systemd/systemd-cryptsetup, no mask      -> 1, "cryptsetup"
#   no-mask-usrbin   only usr/bin/systemd-cryptsetup, no mask                 -> 1, "cryptsetup"
#   no-mask-template only the systemd-cryptsetup@.service template, no mask   -> 1, "cryptsetup"
#   no-tool          none of the four systemd-cryptsetup paths, no mask (as the recovery UKI) -> 0 and the line
#                    "cryptsetup: no systemd-cryptsetup in"
#   crypttab         a row in the factory crypttab                            -> 1, "cryptsetup"
#   var-opener       another unit running cryptsetup open on the var partition -> 1, "var-path"
#   var-opener-elf   another foil binary naming PARTNAME=var                  -> 1, "var-path"
#   clean-tokens     the clean run has the ok lines "usr/bin/foil-agent (..., allowed tokens only)" and
#                    "usr/lib/systemd/system/foil-var-absent.service (..., allowed tokens only)" (the stand-ins were scanned)
#   var-agent-third  foil-agent naming a third /var token (PARTNAME=var)      -> 1, "var-path"
#   var-agent-open   foil-agent as a script naming "cryptsetup open"          -> 1, "var-path"
#   var-agent-other  the two allowed tokens of foil-agent in another binary   -> 1, "var-path"
#   var-agent-devpath foil-agent (ELF) naming by-partlabel/var                -> 1, "var-path" with "beyond its allowed tokens"
#   var-unit-third   foil-var-absent.service naming a third /var token (by-partlabel/var) -> 1, "var-path" with "beyond its
#                    allowed tokens"
#   tpm-unit-pcrs    a unit passing --tpm2-pcrs                               -> 1, "tpm-policy"
#   tpm-bind-no12    foil-var-bind with the policy string without PCR 12      -> 1, "tpm-policy"
#   tpm-epoch-old    foil-var-epoch with the token form [7] only              -> 1, "tpm-policy"
#   tpm-nv-epoch     foil-var-epoch naming tpm2_nvwrite                       -> 1, "tpm-policy"
#   tpm-nv-esys      another foil binary naming Esys_NV_Write                 -> 1, "tpm-policy"
#   tpm-nv-sapi      another foil binary naming Tss2_Sys_NV_Extend            -> 1, "tpm-policy"
#   tpm-nv-script    a script (#!) running tpm2_nvdefine                      -> 1, "tpm-policy"
#   tpm-header-no12  --policy-header whose FOIL_TPM2_PCRS_ARG has no PCR 12  -> 1, "tpm-policy"
#   policy-missing   --policy-header of a file that does not exist            -> 1, "parse" ([policy])
#   no-usr           a directory without usr/                                 -> 1, "parse" (fail-closed)
#   missing-image    --usr-image of a file that does not exist                -> 1, "parse"
#   uki-cpio-clean   a UKI whose .initrd is a plain cpio of the clean tree, .cmdline with one
#                    systemd.import_credentials=no                            -> 0
#   uki-cpio-dirty   the same with the debug generator in it                  -> 1, "removed"
#   uki-bad-zstd     .initrd = a zstd magic and a broken frame                -> 1, "parse"
#   uki-unknown      .initrd = an xz stream (an unknown compression)          -> 1, "parse"
#   uki-empty        .initrd of zero length                                   -> 1, "parse"
#   uki-no-section   a PE file without .initrd                                -> 1, "parse"
#   var-cache (per --uki, the initrd tree; the clean tree has no var/):
#   uki-var-cache    var/cache/ldconfig/aux-cache and var/cache/debconf/config.dat -> 1, "var-cache"
#   vc-all-paths     uki-var-cache names both files in FAIL lines of their own
#   vc-ok-line       uki-cpio-clean (no var/cache) has the ok line "var-cache: no path under var/cache/"
#   vc-empty-dir     var/cache an empty directory                             -> 0 and the same ok line
#   vc-empty-subdir  only an empty var/cache/ldconfig/                        -> 1, "var-cache" naming var/cache/ldconfig
#   vc-symlink       var/cache a symlink (to ../usr)                          -> 1, "var-cache" naming var/cache
#   vc-link-dir      var/cache/x a symlink to a directory (../../usr)         -> 1, "var-cache" naming var/cache/x, nothing
#                    under it (not followed)
#   G1, each a UKI with the clean .initrd and this .cmdline -> 1, "import-credentials" of [cmdline <uki>]:
#   cmd-missing      no systemd.import_credentials at all
#   cmd-later-yes    =no, later =yes
#   cmd-rd-yes       =no and rd.systemd.import_credentials=yes
#   cmd-rd-only      rd.systemd.import_credentials=no alone (the system after the initrd would import)
#   cmd-zero         =0 (systemd reads it as false; the gate wants the one literal)
#   cmd-two-no       =no twice
#   cmd-garbage      =nope
#   cmd-bare         the bare key (no value)
#   cmd-dash         =no and systemd.import-credentials=yes ('-' and '_' are the same to systemd)
#   cmd-quoted       =no and "systemd.import_credentials=yes" in quotes
#   cmd-two-sections two .cmdline sections, =no in each (a UKI with profiles)
#   cmd-no-section   a UKI without .cmdline                                   -> 1, "parse" of [cmdline <uki>]
#   cmd-second-uki   --uki clean --uki cmd-missing: the second UKI fails by name, the first has its ok line
#   cmd-ok-line      uki-cpio-clean has the ok line "import-credentials: systemd.import_credentials=no, the only occurrence"
#   selfenroll-off: the early /var key enrollment unit turned off without a mask in /etc -> 1, "selfenroll-off":
#   se-dropin        foil-var-selfenroll.service.d/10-off.conf (ConditionPathExists=/nonexistent)
#   se-tmpfiles      a tmpfiles.d line linking /etc/systemd/system/foil-var-selfenroll.service to /dev/null
#   se-factory-path  usr/share/factory/etc/systemd/system/foil-var-selfenroll.service -> /dev/null
#   se-factory-text  a factory file whose content names the unit
#   se-preset        a system-preset line "disable foil-var-selfenroll.service"
#   se-ok-line       the clean run has the ok line of selfenroll-off
#   and per UKI (the clean initrd, this .cmdline) -> 1, "selfenroll-off" of [cmdline <uki>]:
#   se-cmd-mask      systemd.mask=a.service,foil-var-selfenroll.service
#   se-cmd-rd-mask   rd.systemd.mask=foil-var-selfenroll.service
#   se-cmd-unit      systemd.unit=rescue.target
#   se-cmd-rd-unit   rd.systemd.unit=emergency.target
#   se-cmd-rescue    the bare word rescue
#   se-cmd-single    the bare word single
#   se-cmd-ok-line   uki-cpio-clean has the ok line of selfenroll-off for its command line
#   usage            no input at all                                          -> 2
set -euo pipefail
top=$(cd "$(dirname "$0")/../.." && pwd)
gate=$top/images/debian/tools/cred-gate.py
T=$(mktemp -d); trap 'rm -rf -- "$T"' EXIT
: "${T:?}"
pass=0; n=0
# the policy string of foil-tpm-policy.h (FOIL_TPM2_PCRS_ARG): PCR 7 + PCR 12 nothing measured, sha256
PCRS="7:sha256+12:sha256=$(printf '%064d' 0)"

clean() { # clean <dir>: the clean tree
  local u=$1/usr/lib/systemd/system
  mkdir -p "$u/systemd-tmpfiles-setup.service.d" "$1/usr/lib/systemd/system-generators" "$1/usr/share/factory/etc"
  printf '[Service]\nExecStart=/usr/bin/foil-agent serve\n' > "$u/foil-agent.service"
  printf '[Service]\nExecStart=/usr/bin/foil-agent serve --no-var\n' > "$u/foil-agent-novar.service"
  printf '[Service]\nExecStart=/usr/bin/foil-agent apply-boot\n' > "$u/foil-config.service"
  printf '[Service]\nExecStart=systemd-tmpfiles --create\nImportCredential=tmpfiles.*\nImportCredential=login.*\n' > "$u/systemd-tmpfiles-setup.service"
  printf '[Service]\nImportCredential=\n' > "$u/systemd-tmpfiles-setup.service.d/50-foil-no-credentials.conf"
  printf '[Unit]\nRequires=dev-disk-by\\x2dpartlabel-var.device\n[Service]\nExecStart=/usr/libexec/foil-var-bind unlock\n' > "$u/foil-var-unlock.service"
  mkdir -p "$1/usr/libexec"
  printf '\177ELF %s %s PARTNAME=var tpm2_nvwrite Esys_NV_Write\n' "$PCRS" 0x01B0F01B > "$1/usr/libexec/foil-var-bind"
  printf '\177ELF %s [7,12] cryptsetup\n' "$PCRS" > "$1/usr/libexec/foil-var-epoch"
  mkdir -p "$1/usr/bin"; printf '\177ELF dev-disk-by\\x2dpartlabel-var.device dev-disk-foilbird-var\\x2dfs.device\n' > "$1/usr/bin/foil-agent"
  printf '[Service]\nExecStart=/usr/bin/foil-agent var-absent\n# cancels dev-disk-by\\x2dpartlabel-var.device\n' > "$u/foil-var-absent.service"
  printf '[Unit]\nDescription=plain\n[Service]\nExecStart=/usr/bin/true\n' > "$u/plain.service"
  ln -s /dev/null "$u/systemd-cryptsetup@var.service"
  : > "$1/usr/lib/systemd/systemd-cryptsetup"
  printf '# no entries\n' > "$1/usr/share/factory/etc/crypttab"
  printf '#!/bin/sh\n' > "$1/usr/lib/systemd/system-generators/systemd-fstab-generator"
}

case_() { # case_ <name> <want rc> <want check|-> <mutation...>
  local name=$1 want=$2 chk=$3 d=$T/$1 rc=0; shift 3
  n=$((n + 1)); clean "$d"; (cd "$d" && eval "$*")
  python3 -I "$gate" --root "$d" > "$T/$name.out" 2>&1 || rc=$?
  if [ "$rc" != "$want" ]; then echo "FAIL $name: exit $rc, expected $want"; sed 's/^/  /' "$T/$name.out"; return; fi
  if [ "$chk" != - ] && ! grep -q "^FAIL \[root [^]]*\] $chk: " "$T/$name.out"; then
    echo "FAIL $name: exit $rc, but no FAIL line of $chk"; sed 's/^/  /' "$T/$name.out"; return; fi
  if [ "$want" = 0 ] && grep -q '^FAIL ' "$T/$name.out"; then echo "FAIL $name: exit 0 with a FAIL line"; return; fi
  pass=$((pass + 1)); echo "ok   $name: exit $rc${chk:+ $chk}"
}

U=usr/lib/systemd/system
case_ clean 0 - true
n=$((n + 1))   # clean-tokens: the stand-ins were scanned, not skipped: an ok line for foil-agent (allowed tokens) and the unit
if grep -q '^ok   \[root [^]]*\] var-path: usr/bin/foil-agent (.*, allowed tokens only): ' "$T/clean.out" \
   && grep -q '^ok   \[root [^]]*\] var-path: usr/lib/systemd/system/foil-var-absent.service (.*, allowed tokens only): ' "$T/clean.out"; then
  pass=$((pass + 1)); echo "ok   clean-tokens: ok lines (allowed tokens only) of foil-agent and foil-var-absent.service"
else echo "FAIL clean-tokens: no ok line (allowed tokens only) of foil-agent or of foil-var-absent.service"; sed 's/^/  /' "$T/clean.out"; fi
case_ unit 1 consumers "printf '[Service]\nImportCredential=foo.*\n' > $U/other.service"
case_ agent-tls 1 consumers "printf '[Service]\nExecStart=/usr/bin/foil-agent serve\nImportCredential=agent.tls-*\n' > $U/foil-agent.service"
case_ agent-novar 1 consumers "printf '[Service]\nExecStart=/usr/bin/foil-agent serve --no-var\nImportCredential=agent.tls-*\n' > $U/foil-agent-novar.service"
case_ agent-config 1 consumers "printf '[Service]\nExecStart=/usr/bin/foil-agent apply-boot\nImportCredential=node.*\nImportCredential=k8s.*\n' > $U/foil-config.service"
case_ dropin-readd 1 consumers "printf '[Service]\nImportCredential=tmpfiles.extra\n' > $U/systemd-tmpfiles-setup.service.d/90-again.conf"
case_ type-dropin 1 consumers "mkdir -p $U/service.d && printf '[Service]\nImportCredential=x\n' > $U/service.d/10-all.conf"
case_ load 1 consumers "printf '[Service]\nLoadCredential=k:/etc/k\n' > $U/other.service"
case_ generator 1 removed "printf '#!/bin/sh\n' > usr/lib/systemd/system-generators/systemd-debug-generator"
case_ no-mask 1 cryptsetup "rm $U/systemd-cryptsetup@var.service"
CS="usr/bin/systemd-cryptsetup usr/lib/systemd/systemd-cryptsetup $U/systemd-cryptsetup@.service usr/lib/systemd/system-generators/systemd-cryptsetup-generator"
case_ no-mask-libsystemd 1 cryptsetup "rm -f $CS $U/systemd-cryptsetup@var.service && : > usr/lib/systemd/systemd-cryptsetup"
case_ no-mask-usrbin 1 cryptsetup "rm -f $CS $U/systemd-cryptsetup@var.service && mkdir -p usr/bin && : > usr/bin/systemd-cryptsetup"
case_ no-mask-template 1 cryptsetup "rm -f $CS $U/systemd-cryptsetup@var.service && printf '[Service]\\nExecStart=/usr/bin/true\\n' > $U/systemd-cryptsetup@.service"
case_ no-tool 0 - "rm -f $CS $U/systemd-cryptsetup@var.service"
n=$((n + 1))
if grep -q '^ok   \[root [^]]*\] cryptsetup: no systemd-cryptsetup in ' "$T/no-tool.out"; then pass=$((pass + 1)); echo "ok   no-tool-line: explicit ok line"
else echo "FAIL no-tool-line: no ok line 'cryptsetup: no systemd-cryptsetup in'"; sed 's/^/  /' "$T/no-tool.out"; fi
case_ crypttab 1 cryptsetup "printf 'var /dev/disk/by-partlabel/var none luks\n' > usr/share/factory/etc/crypttab"
case_ var-opener 1 var-path "printf '[Service]\nExecStart=/usr/sbin/cryptsetup open /dev/disk/by-partlabel/var v\n' > $U/other.service"
case_ var-opener-elf 1 var-path "printf '\\177ELF PARTNAME=var\n' > usr/libexec/foil-other"
case_ var-agent-third 1 var-path "printf '\\177ELF dev-disk-by\\\\x2dpartlabel-var.device PARTNAME=var\n' > usr/bin/foil-agent"
case_ var-agent-open 1 var-path "printf '#!/bin/sh\nsystemctl stop dev-disk-foilbird-var\\\\x2dfs.device; cryptsetup open x y\n' > usr/bin/foil-agent"
case_ var-agent-other 1 var-path "cp usr/bin/foil-agent usr/libexec/foil-other"
case_ var-agent-devpath 1 var-path "printf '\\177ELF dev-disk-by\\\\x2dpartlabel-var.device /dev/disk/by-partlabel/var\n' > usr/bin/foil-agent"
if ! grep -q '^FAIL \[root [^]]*\] var-path: usr/bin/foil-agent names by-partlabel/var beyond its allowed tokens' "$T/var-agent-devpath.out"; then
  pass=$((pass - 1)); echo "FAIL var-agent-devpath: no line 'usr/bin/foil-agent names by-partlabel/var beyond its allowed tokens'"; fi
case_ var-unit-third 1 var-path "printf '[Service]\nExecStart=/usr/bin/foil-agent var-absent\n# dev-disk-by\\\\x2dpartlabel-var.device /dev/disk/by-partlabel/var\n' > $U/foil-var-absent.service"
if ! grep -q '^FAIL \[root [^]]*\] var-path: usr/lib/systemd/system/foil-var-absent.service names by-partlabel/var beyond its allowed tokens' "$T/var-unit-third.out"; then
  pass=$((pass - 1)); echo "FAIL var-unit-third: no line 'foil-var-absent.service names by-partlabel/var beyond its allowed tokens'"; fi
case_ tpm-unit-pcrs 1 tpm-policy "printf '[Service]\nExecStart=/usr/bin/systemd-repart --tpm2-pcrs=7\n' > $U/other.service"
case_ tpm-bind-no12 1 tpm-policy "printf '\\177ELF 7:sha256 PARTNAME=var 0x01B0F01B tpm2_nvwrite\n' > usr/libexec/foil-var-bind"
case_ tpm-epoch-old 1 tpm-policy "printf '\\177ELF %s [7]\n' 7 > usr/libexec/foil-var-epoch"
case_ tpm-nv-epoch 1 tpm-policy "printf '\\177ELF %s [7,12] tpm2_nvwrite\n' \"\$PCRS\" > usr/libexec/foil-var-epoch"
case_ tpm-nv-esys 1 tpm-policy "printf '\\177ELF Esys_NV_Write\n' > usr/libexec/foil-other"
case_ tpm-nv-sapi 1 tpm-policy "printf '\\177ELF Tss2_Sys_NV_Extend\n' > usr/libexec/foil-other"
case_ tpm-nv-script 1 tpm-policy "mkdir -p usr/lib/foo && printf '#!/bin/sh\ntpm2_nvdefine 0x01B0F01B\n' > usr/lib/foo/bind"
case_ se-dropin 1 selfenroll-off "mkdir -p $U/foil-var-selfenroll.service.d && printf '[Unit]\nConditionPathExists=/nonexistent\n' > $U/foil-var-selfenroll.service.d/10-off.conf"
case_ se-tmpfiles 1 selfenroll-off "mkdir -p usr/lib/tmpfiles.d && printf 'L /etc/systemd/system/foil-var-selfenroll.service - - - - /dev/null\n' > usr/lib/tmpfiles.d/90-off.conf"
case_ se-factory-path 1 selfenroll-off "mkdir -p usr/share/factory/etc/systemd/system && ln -s /dev/null usr/share/factory/etc/systemd/system/foil-var-selfenroll.service"
case_ se-factory-text 1 selfenroll-off "printf 'off: foil-var-selfenroll.service\n' > usr/share/factory/etc/units-off"
case_ se-preset 1 selfenroll-off "mkdir -p usr/lib/systemd/system-preset && printf 'disable foil-var-selfenroll.service\n' > usr/lib/systemd/system-preset/90-off.preset"
n=$((n + 1))
if grep -q '^ok   \[root [^]]*\] selfenroll-off: no drop-in, tmpfiles line, factory file or preset names foil-var-selfenroll' "$T/clean.out"; then
  pass=$((pass + 1)); echo "ok   se-ok-line: ok line of selfenroll-off"
else echo "FAIL se-ok-line: no ok line of selfenroll-off"; sed 's/^/  /' "$T/clean.out"; fi
run_() { # run_ <name> <want rc> <tag regex|-> <check|-> <cred-gate args...>
  local name=$1 want=$2 tag=$3 chk=$4 rc=0; shift 4
  n=$((n + 1)); python3 -I "$gate" "$@" > "$T/$name.out" 2>&1 || rc=$?
  if [ "$rc" != "$want" ]; then echo "FAIL $name: exit $rc, expected $want"; sed 's/^/  /' "$T/$name.out"; return; fi
  if [ "$chk" != - ] && ! grep -q "^FAIL \[$tag\] $chk: " "$T/$name.out"; then
    echo "FAIL $name: exit $rc, but no FAIL line of $chk"; sed 's/^/  /' "$T/$name.out"; return; fi
  if [ "$want" != 2 ] && ! tail -n 1 "$T/$name.out" | grep -q '^CRED-GATE checked='; then echo "FAIL $name: no CRED-GATE line"; return; fi
  pass=$((pass + 1)); echo "ok   $name: exit $rc${chk:+ $chk}"
}
uki=$top/tests/ci/cred-gate-uki.py
mkdir -p "$T/no-usr"; run_ no-usr 1 'root [^]]*' parse --root "$T/no-usr"
run_ missing-image 1 usr parse --usr-image "$T/none.raw"
CL="console=tty0 console=ttyS0 systemd.firstboot=off systemd.import_credentials=no lockdown=integrity"
clean "$T/ic"; python3 -I "$uki" --cmdline "$CL" "$T/ic.efi" cpio "$T/ic"; run_ uki-cpio-clean 0 - - --uki "$T/ic.efi"
n=$((n + 1))
if grep -q '^ok   \[cmdline ic.efi\] import-credentials: systemd.import_credentials=no, the only occurrence' "$T/uki-cpio-clean.out"; then
  pass=$((pass + 1)); echo "ok   cmd-ok-line: ok line of import-credentials"
else echo "FAIL cmd-ok-line: no ok line 'import-credentials: systemd.import_credentials=no, the only occurrence'"; sed 's/^/  /' "$T/uki-cpio-clean.out"; fi
clean "$T/id"; printf '#!/bin/sh\n' > "$T/id/usr/lib/systemd/system-generators/systemd-debug-generator"
python3 -I "$uki" --cmdline "$CL" "$T/id.efi" cpio "$T/id"; run_ uki-cpio-dirty 1 'initrd id.efi' removed --uki "$T/id.efi"
python3 -I "$uki" --cmdline "$CL" "$T/bz.efi" raw 28b52ffd04ffffff00000000; run_ uki-bad-zstd 1 'initrd bz.efi' parse --uki "$T/bz.efi"
python3 -I "$uki" --cmdline "$CL" "$T/xz.efi" raw fd377a585a000004e6d6b446; run_ uki-unknown 1 'initrd xz.efi' parse --uki "$T/xz.efi"
python3 -I "$uki" --cmdline "$CL" "$T/em.efi" raw ''; run_ uki-empty 1 'initrd em.efi' parse --uki "$T/em.efi"
python3 -I "$uki" --cmdline "$CL" "$T/ns.efi" nosection; run_ uki-no-section 1 'initrd ns.efi' parse --uki "$T/ns.efi"
# var-cache: package caches of the build in the initrd; the clean tree has no var/ (the absent case)
vc() { # vc <stem> <mutation>: the clean tree changed under var/, packed as the cpio UKI <stem>.efi
  clean "$T/$1"; (cd "$T/$1" && mkdir -p var && eval "$2")
  python3 -I "$uki" --cmdline "$CL" "$T/$1.efi" cpio "$T/$1"
}
vc vc "mkdir -p var/cache/ldconfig var/cache/debconf && : > var/cache/ldconfig/aux-cache && : > var/cache/debconf/config.dat"
run_ uki-var-cache 1 'initrd vc.efi' var-cache --uki "$T/vc.efi"
n=$((n + 1))
if grep -q '^FAIL \[initrd vc.efi\] var-cache: var/cache/ldconfig/aux-cache shipped (build-host state)$' "$T/uki-var-cache.out" \
   && grep -q '^FAIL \[initrd vc.efi\] var-cache: var/cache/debconf/config.dat shipped (build-host state)$' "$T/uki-var-cache.out"; then
  pass=$((pass + 1)); echo "ok   vc-all-paths: both files named"
else echo "FAIL vc-all-paths: aux-cache or config.dat not named"; sed 's/^/  /' "$T/uki-var-cache.out"; fi
n=$((n + 1))
if grep -q '^ok   \[initrd ic.efi\] var-cache: no path under var/cache/$' "$T/uki-cpio-clean.out"; then
  pass=$((pass + 1)); echo "ok   vc-ok-line: ok line of var-cache (no var/cache)"
else echo "FAIL vc-ok-line: no ok line 'var-cache: no path under var/cache/' for ic.efi"; sed 's/^/  /' "$T/uki-cpio-clean.out"; fi
p0=$pass; vc vd "mkdir var/cache"; run_ vc-empty-dir 0 - - --uki "$T/vd.efi"
if [ "$pass" != "$p0" ] && ! grep -q '^ok   \[initrd vd.efi\] var-cache: no path under var/cache/$' "$T/vc-empty-dir.out"; then
  pass=$((pass - 1)); echo "FAIL vc-empty-dir: no ok line 'var-cache: no path under var/cache/' for vd.efi"; fi
p0=$pass; vc ve "mkdir -p var/cache/ldconfig"; run_ vc-empty-subdir 1 'initrd ve.efi' var-cache --uki "$T/ve.efi"
if [ "$pass" != "$p0" ] && ! grep -q '^FAIL \[initrd ve.efi\] var-cache: var/cache/ldconfig shipped (build-host state)$' "$T/vc-empty-subdir.out"; then
  pass=$((pass - 1)); echo "FAIL vc-empty-subdir: var/cache/ldconfig not named"; fi
p0=$pass; vc vs "ln -s ../usr var/cache"; run_ vc-symlink 1 'initrd vs.efi' var-cache --uki "$T/vs.efi"
if [ "$pass" != "$p0" ] && ! grep -q '^FAIL \[initrd vs.efi\] var-cache: var/cache shipped (build-host state)$' "$T/vc-symlink.out"; then
  pass=$((pass - 1)); echo "FAIL vc-symlink: var/cache not named"; fi
p0=$pass; vc vl "mkdir var/cache && ln -s ../../usr var/cache/x"; run_ vc-link-dir 1 'initrd vl.efi' var-cache --uki "$T/vl.efi"
if [ "$pass" != "$p0" ] && { ! grep -q '^FAIL \[initrd vl.efi\] var-cache: var/cache/x shipped (build-host state)$' "$T/vc-link-dir.out" \
   || grep -q 'var-cache: var/cache/x/' "$T/vc-link-dir.out"; }; then
  pass=$((pass - 1)); echo "FAIL vc-link-dir: var/cache/x not named, or followed into"; fi
# G1: the clean initrd, one command line per case; each must fail import-credentials of its own UKI
g1() { # g1 <name> <.cmdline text>...
  local name=$1; shift; local a=() c
  for c in "$@"; do a+=(--cmdline "$c"); done
  python3 -I "$uki" "${a[@]}" "$T/$name.efi" cpio "$T/ic"
  run_ "$name" 1 "cmdline $name.efi" import-credentials --uki "$T/$name.efi"
}
g1 cmd-missing "console=ttyS0 systemd.firstboot=off"
g1 cmd-later-yes "systemd.import_credentials=no console=ttyS0 systemd.import_credentials=yes"
g1 cmd-rd-yes "systemd.import_credentials=no rd.systemd.import_credentials=yes"
g1 cmd-rd-only "console=ttyS0 rd.systemd.import_credentials=no"
g1 cmd-zero "console=ttyS0 systemd.import_credentials=0"
g1 cmd-two-no "systemd.import_credentials=no console=ttyS0 systemd.import_credentials=no"
g1 cmd-garbage "console=ttyS0 systemd.import_credentials=nope"
g1 cmd-bare "console=ttyS0 systemd.import_credentials"
g1 cmd-dash "systemd.import_credentials=no systemd.import-credentials=yes"
g1 cmd-quoted 'systemd.import_credentials=no "systemd.import_credentials=yes"'
g1 cmd-two-sections "$CL" "$CL"
se() { # se <name> <.cmdline text>: the clean initrd and a command line that turns the enrollment unit off
  python3 -I "$uki" --cmdline "$2" "$T/$1.efi" cpio "$T/ic"
  run_ "$1" 1 "cmdline $1.efi" selfenroll-off --uki "$T/$1.efi"
}
se se-cmd-mask "$CL systemd.mask=a.service,foil-var-selfenroll.service"
se se-cmd-rd-mask "$CL rd.systemd.mask=foil-var-selfenroll.service"
se se-cmd-unit "$CL systemd.unit=rescue.target"
se se-cmd-rd-unit "$CL rd.systemd.unit=emergency.target"
se se-cmd-rescue "$CL rescue"
se se-cmd-single "$CL single"
n=$((n + 1))
if grep -q '^ok   \[cmdline ic.efi\] selfenroll-off: ' "$T/uki-cpio-clean.out"; then
  pass=$((pass + 1)); echo "ok   se-cmd-ok-line: ok line of selfenroll-off for the command line"
else echo "FAIL se-cmd-ok-line: no ok line of selfenroll-off for ic.efi"; sed 's/^/  /' "$T/uki-cpio-clean.out"; fi
python3 -I "$uki" "$T/cmd-no-section.efi" cpio "$T/ic"; run_ cmd-no-section 1 'cmdline cmd-no-section.efi' parse --uki "$T/cmd-no-section.efi"
run_ cmd-second-uki 1 'cmdline cmd-missing.efi' import-credentials --uki "$T/ic.efi" --uki "$T/cmd-missing.efi"
if ! grep -q '^ok   \[cmdline ic.efi\] import-credentials: ' "$T/cmd-second-uki.out"; then
  pass=$((pass - 1)); echo "FAIL cmd-second-uki: no ok line of the first UKI (ic.efi)"; fi
sed 's/"+12:" FOIL_PCR_BANK "=" FOIL_PCR12_EMPTY//' "$top/images/debian/mkosi/tools/foil-tpm-policy.h" > "$T/no12.h"
clean "$T/hp"; run_ tpm-header-no12 1 'root [^]]*' tpm-policy --root "$T/hp" --policy-header "$T/no12.h"
run_ policy-missing 1 policy parse --root "$T/hp" --policy-header "$T/none.h"
run_ usage 2 - -

r=PASS; [ "$pass" = "$n" ] || r=FAIL
echo "CRED-GATE SELFTEST $r $pass/$n"
[ "$r" = PASS ]
