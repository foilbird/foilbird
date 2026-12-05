#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The dbx history directory of a lab build: the payloads of tests/overlays/lab-dbx-history/dbx, an empty boot-images
# and a history with one row per payload, "dbx <sha256> since=<version>" (each row is new in this build, so its since is
# the build's version). The one place that writes it: ci/run-stage.sh (lab builds) and the build host kits call this.
#
#   lab-dbx-history.sh <version> <parent-dir> [<db.crt>]
#       a new directory mktemp -d <parent-dir>/lab-dbx-history.XXXXXX (0755, files 0644, regular files only), its path
#       on the last line of stdout. The caller removes it (rm -rf on that path only) when the build is done; build with
#       build-image.sh --secureboot-history <it> --secureboot-history-prev none --first-history
#       <db.crt>: the db certificate of the run (PEM; the harness makes a new one per run, tests/lib/keys.sh, so it cannot
#       be a file of the overlay). With it the directory also holds one X509 payload of that certificate, its row after
#       the overlay rows: EFI_TIME zero, an empty PKCS7 WIN_CERTIFICATE_UEFI_GUID (the header of the overlay payloads), one
#       EFI_CERT_X509 list, owner GUID zero, one entry = the DER of the certificate; the line before the last one is
#       "x509 payload: <sha256 of the DER> <db.crt>". Without it that line is "x509 payload: none". A lab build reports
#       this payload (sb-history-gate.py image --lab: db-cert-revocation), a product build refuses it. The argument is
#       checked before the directory is made (rc 2, nothing written): a regular file, not a link, no PRIVATE KEY block in
#       it, a PEM certificate for openssl x509 -inform PEM (a DER file is refused).
#   lab-dbx-history.sh --selftest
#       a directory for version 9.9.9 without and one with a throwaway certificate: one row per payload, since=9.9.9,
#       sha256 of each file == its name, nothing else in it, the X509 payload field by field; tools/sb-history-gate.py
#       input on each must PASS; the refused certificate arguments. Last line "LAB-DBX-HISTORY SELFTEST PASS|FAIL n/m"
set -euo pipefail
top=$(cd "$(dirname "$0")/../.." && pwd)
ov=$top/tests/overlays/lab-dbx-history
die() { echo "lab-dbx-history: $*" >&2; exit 2; }

# EFI_CERT_TYPE_PKCS7_GUID 4aafd29d-68df-49ee-8aa9-347d375665a7 and EFI_CERT_X509_GUID a5c059a1-94e4-4aa7-87b5-ab155c2bf072
# as they are stored (the first three fields little-endian)
PKCS7_LE='\x9d\xd2\xaf\x4a\xdf\x68\xee\x49\x8a\xa9\x34\x7d\x37\x56\x65\xa7'
X509_LE='\xa1\x59\xc0\xa5\xe4\x94\xa7\x4a\x87\xb5\xab\x15\x5c\x2b\xf0\x72'
le32() { printf "$(printf '\\x%02x\\x%02x\\x%02x\\x%02x' $(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255)))"; }

# x509_payload <db.crt> <dir>: writes <dir>/dbx/<sha256>.auth (the X509 payload above); prints "<sha256 of the file>
# <sha256 of the DER>"; 1 on any failure
x509_payload() {
  local c=$1 d=$2 der=$2/x509.der tmp=$2/dbx/x509.tmp n s
  openssl x509 -inform PEM -in "$c" -outform DER -out "$der" 2>/dev/null && [ -s "$der" ] || return 1
  n=$(wc -c < "$der")
  { head -c 16 /dev/zero                          # EFI_TIME
    printf '\x18\x00\x00\x00\x00\x02\xf1\x0e'     # dwLength 24, wRevision 0x0200, wCertificateType 0x0EF1
    printf "$PKCS7_LE"                            # CertType; no certificate data
    printf "$X509_LE"                             # SignatureType
    le32 $((28 + 16 + n)); le32 0; le32 $((16 + n))   # SignatureListSize, SignatureHeaderSize, SignatureSize
    head -c 16 /dev/zero                          # SignatureOwner
    cat -- "$der"; } > "$tmp" || return 1
  s=$(sha256sum < "$tmp" | cut -c1-64) || return 1
  mv -- "$tmp" "$d/dbx/$s.auth" && chmod 0644 "$d/dbx/$s.auth" || return 1
  echo "$s $(sha256sum < "$der" | cut -c1-64)"; rm -f -- "$der"
}

make_dir() { # make_dir <version> <parent> [<db.crt>]: prints the "x509 payload:" line, then the new directory
  local v=$1 p=$2 c=${3:-} d f n s x
  case $v in ''|*[!A-Za-z0-9.~^_+-]*) die "version $v: not a version" ;; esac
  [ -d "$p" ] && [ ! -L "$p" ] || die "$p: not a directory"
  [ -d "$ov/dbx" ] || die "$ov/dbx: no such directory"
  if [ -n "$c" ]; then
    [ -f "$c" ] && [ ! -L "$c" ] || die "$c: not a regular file"
    ! grep -q 'PRIVATE KEY' -- "$c" || die "$c: holds a private key"
    openssl x509 -inform PEM -noout -in "$c" 2>/dev/null || die "$c: not a PEM certificate (openssl x509)"
  fi
  d=$(mktemp -d "$p/lab-dbx-history.XXXXXX"); : "${d:?}"
  chmod 0755 "$d"; mkdir -m 0755 "$d/dbx"
  : > "$d/boot-images"; chmod 0644 "$d/boot-images"
  : > "$d/history"
  for f in "$ov"/dbx/*.auth; do
    [ -f "$f" ] && [ ! -L "$f" ] || die "$f: not a regular file"
    n=${f##*/}; s=$(sha256sum < "$f" | cut -c1-64)
    [ "$n" = "$s.auth" ] || die "$f: not named by its sha256 ($s)"
    cp -- "$f" "$d/dbx/$n"; chmod 0644 "$d/dbx/$n"
    echo "dbx $s since=$v" >> "$d/history"
  done
  [ -s "$d/history" ] || die "$ov/dbx: no payload"
  if [ -n "$c" ]; then
    x=$(x509_payload "$c" "$d") || { rm -rf -- "$d"; die "$c: the X509 payload was not written"; }
    echo "dbx ${x%% *} since=$v" >> "$d/history"
    echo "x509 payload: ${x#* } $c"
  else
    echo "x509 payload: none"
  fi
  chmod 0644 "$d/history"
  echo "$d"
}

# the fields of an X509 payload as x509_payload writes it, one "<name> <value>" line each
fields() {
  python3 -I -c '
import hashlib, struct, sys
b = open(sys.argv[1], "rb").read()
dl, rev, ty = struct.unpack_from("<IHH", b, 16)
ls, hs, ss = struct.unpack_from("<III", b, 56)
for k, v in (("time", b[:16].hex()), ("dwlength", dl), ("wrevision", "0x%04x" % rev), ("wcerttype", "0x%04x" % ty),
             ("certtype", b[24:40].hex()), ("esltype", b[40:56].hex()), ("listsize", ls), ("hdrsize", hs),
             ("sigsize", ss), ("owner", b[68:84].hex()), ("data", hashlib.sha256(b[84:68 + ss]).hexdigest()),
             ("trailing", len(b) - (40 + ls))):
    print(k, v)' "$1"
}

st_t=   # global: the EXIT trap runs after selftest has returned
selftest() {
  local d dc n=0 pass=0 rows files bad t c der dn xs x f n0 gate=$top/images/debian/tools/sb-history-gate.py
  st_t=$(mktemp -d); t=$st_t; : "${t:?}"; trap '[ -z "$st_t" ] || rm -rf -- "$st_t"' EXIT
  mkdir "$t/a" "$t/b" "$t/r1" "$t/r2" "$t/r3" "$t/r4"
  ck() { n=$((n + 1)); if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else echo "FAIL $1"; fi; }
  fld() { awk -v k="$1" '$1 == k { print $2 }' "$t/fields.txt"; }
  refused() { local rc=0; (make_dir 9.9.9 "$1" "$2") > /dev/null 2>&1 || rc=$?; [ "$rc" = 2 ] && [ -z "$(find "$1" -mindepth 1 -print -quit)" ]; }

  # ---- without a certificate
  make_dir 9.9.9 "$t/a" > "$t/out-a"; d=$(tail -n 1 "$t/out-a")
  rows=$(grep -c . "$d/history"); files=$(find "$d/dbx" -type f | wc -l)
  ck "one row per payload ($rows rows, $files files)" '[ "$rows" = "$files" ] && [ "$files" -ge 1 ]'
  bad=0
  while read -r var sha since; do
    [ "$var" = dbx ] && [ "$since" = since=9.9.9 ] && [ -f "$d/dbx/$sha.auth" ] &&
      [ "$(sha256sum < "$d/dbx/$sha.auth" | cut -c1-64)" = "$sha" ] || bad=$((bad + 1))
  done < "$d/history"
  ck "each row: dbx, since=9.9.9, its file, sha256 of the file == the name" '[ "$bad" = 0 ]'
  ck "nothing else in the directory" '[ "$(cd "$d" && find . -mindepth 1 ! -path "./dbx/*" | sort | tr "\n" " ")" = "./boot-images ./dbx ./history " ]'
  ck "regular files only" '[ -z "$(find "$d" ! -type d ! -type f -print -quit)" ]'
  ck "the input gate passes it" 'python3 -I "$gate" input --dir "$d" --version 9.9.9 --prev none --first-history > "$t/gate.txt" 2>&1 && [ "$(tail -n 1 "$t/gate.txt")" = "SB-HISTORY-GATE PASS mode=input rows=$rows new=$rows prev=none payloads=$files boot-images=0" ]'
  ck "a bad version is refused" '! (make_dir "9 9" "$t" > /dev/null 2>&1)'
  ck "without a certificate: the line \"x509 payload: none\" once, then the directory" '[ "$(grep -c "^x509 payload:" "$t/out-a")" = 1 ] && [ "$(head -n 1 "$t/out-a")" = "x509 payload: none" ] && [ "$(grep -c . "$t/out-a")" = 2 ]'
  for f in "$ov"/dbx/*.auth; do n0=${f##*/}; echo "dbx ${n0%.auth} since=9.9.9"; done > "$t/hist-want"
  ck "without a certificate: the payloads and the rows of the overlay, nothing more" 'cmp -s "$t/hist-want" "$d/history" && [ "$(cd "$d/dbx" && ls)" = "$(cd "$ov/dbx" && ls)" ]'

  # ---- with a throwaway certificate (removed with $t)
  c=$t/db.crt
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=TEST lab-dbx-history selftest db" \
    -keyout "$t/db.key" -out "$c" 2>/dev/null
  openssl x509 -in "$c" -outform DER -out "$t/db.der"
  der=$(sha256sum < "$t/db.der" | cut -c1-64); dn=$(wc -c < "$t/db.der")
  make_dir 9.9.9 "$t/b" "$c" > "$t/out-b"; dc=$(tail -n 1 "$t/out-b")
  ck "with a certificate: one \"x509 payload:\" line, the sha256 of the DER and the path" '[ "$(grep -c "^x509 payload:" "$t/out-b")" = 1 ] && [ "$(grep "^x509 payload:" "$t/out-b")" = "x509 payload: $der $c" ] && [ "$(grep -c . "$t/out-b")" = 2 ]'
  ck "with a certificate: the last line is the new directory" '[ -d "$dc" ] && [ "${dc%/*}" = "$t/b" ]'
  xs=$(tail -n 1 "$dc/history" 2>/dev/null | cut -d" " -f2) || true; x=$dc/dbx/$xs.auth
  fields "$x" > "$t/fields.txt" 2>&1 || true
  ck "x509 payload: its first 40 bytes == those of the overlay payload (control)" 'cmp -s -n 40 "$x" "$(ls "$ov"/dbx/*.auth | head -n 1)"'
  ck "x509 payload: EFI_TIME zero" '[ "$(fld time)" = 00000000000000000000000000000000 ]'
  ck "x509 payload: dwLength 24" '[ "$(fld dwlength)" = 24 ]'
  ck "x509 payload: wRevision 0x0200" '[ "$(fld wrevision)" = 0x0200 ]'
  ck "x509 payload: wCertificateType 0x0ef1" '[ "$(fld wcerttype)" = 0x0ef1 ]'
  ck "x509 payload: CertType EFI_CERT_TYPE_PKCS7_GUID" '[ "$(fld certtype)" = 9dd2af4adf68ee498aa9347d375665a7 ]'
  ck "x509 payload: SignatureType EFI_CERT_X509_GUID" '[ "$(fld esltype)" = a159c0a5e494a74a87b5ab155c2bf072 ]'
  ck "x509 payload: SignatureHeaderSize 0" '[ "$(fld hdrsize)" = 0 ]'
  ck "x509 payload: SignatureSize 16 + DER ($((16 + dn)))" '[ "$(fld sigsize)" = $((16 + dn)) ]'
  ck "x509 payload: SignatureListSize 28 + 16 + DER ($((44 + dn)))" '[ "$(fld listsize)" = $((44 + dn)) ]'
  ck "x509 payload: owner GUID zero" '[ "$(fld owner)" = 00000000000000000000000000000000 ]'
  ck "x509 payload: the entry data == the DER of the certificate" '[ "$(fld data)" = "$der" ]'
  ck "x509 payload: nothing after the list" '[ "$(fld trailing)" = 0 ]'
  ck "x509 payload: named by its sha256" '[ -n "$xs" ] && [ "$(sha256sum < "$x" | cut -c1-64)" = "$xs" ]'
  ck "x509 payload: dbx_host.py auth-type reads one x509 list with the DER" '[ "$(python3 -I "$top/tests/lib/dbx_host.py" auth-type "$x")" = "x509 a5c059a1-94e4-4aa7-87b5-ab155c2bf072 1 $(od -An -tx1 -v "$t/db.der" | tr -d " \n")" ]'
  ck "with a certificate: the overlay rows, then the row of the X509 payload; nothing else" '[ "$(head -n -1 "$dc/history")" = "$(cat "$t/hist-want")" ] && [ "$(tail -n 1 "$dc/history")" = "dbx $xs since=9.9.9" ] && [ "$(find "$dc/dbx" -type f | wc -l)" = $((files + 1)) ] && [ "$(cd "$dc" && find . -mindepth 1 ! -path "./dbx/*" | sort | tr "\n" " ")" = "./boot-images ./dbx ./history " ]'
  ck "with a certificate: the input gate passes it" 'python3 -I "$gate" input --dir "$dc" --version 9.9.9 --prev none --first-history > "$t/gate-b.txt" 2>&1 && [ "$(tail -n 1 "$t/gate-b.txt")" = "SB-HISTORY-GATE PASS mode=input rows=2 new=2 prev=none payloads=2 boot-images=0" ]'

  # ---- refused certificate arguments: rc 2, nothing in the parent
  ln -s "$c" "$t/db-link.crt"; printf 'not a certificate\n' > "$t/text.crt"; cat "$c" "$t/db.key" > "$t/db-and-key.pem"
  ck "refused, nothing left: a symbolic link" 'refused "$t/r1" "$t/db-link.crt"'
  ck "refused, nothing left: a file that is not a certificate" 'refused "$t/r2" "$t/text.crt"'
  ck "refused, nothing left: a certificate with its private key" 'refused "$t/r3" "$t/db-and-key.pem"'
  ck "refused, nothing left: a DER certificate (PEM only)" 'refused "$t/r4" "$t/db.der"'

  local r=PASS; [ "$pass" = "$n" ] || r=FAIL
  echo "LAB-DBX-HISTORY SELFTEST $r $pass/$n"
  rm -rf -- "$t"; st_t=; trap - EXIT
  [ "$r" = PASS ]
}

case ${1:-} in
  --selftest) [ $# = 1 ] || die "--selftest takes no argument"; selftest ;;
  *) [ $# = 2 ] || [ $# = 3 ] || die "usage: lab-dbx-history.sh <version> <parent-dir> [<db.crt>] | --selftest"; make_dir "$@" ;;
esac
