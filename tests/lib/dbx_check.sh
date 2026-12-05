# SPDX-License-Identifier: Apache-2.0
# Rules of the dbx update scenario (scenarios/90-dbx.sh) on text the harness has already fetched: a serial log, a
# journal, luksDump JSON, an NV index dump; and on the payload files of the history (dbx_payloads). Sourced; each
# function prints one word or number, except dbx_payloads, which prints nothing and sets variables in the caller's
# shell. Offline samples: lib/check_selftest.sh ("PASS dbx ..." lines).
DBX_LIB=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" > /dev/null && pwd)

# dbx_matched <file>: the last unlock verdict of foil-var-bind in the file: current | history | none
dbx_matched() {
  local m
  m=$(grep -a -o -E 'matched=(current|history)' "$1" | tail -n 1 || true)
  case ${m#matched=} in current) echo current ;; history) echo history ;; *) echo none ;; esac
}

# dbx_predicted <file>: the PCR 7 the early phase predicted ("dbx: predicted PCR 7 <hex> ..."), the last one; empty if none
dbx_predicted() {
  { grep -a -o -E 'dbx: predicted PCR 7 [0-9a-fA-F]{64}' "$1" || true; } | tail -n 1 | sed 's/.* //' | tr 'A-F' 'a-f'
}

# dbx_pred_equal <hex> <hex>: 1 when both are 64 hex digits and equal (case ignored), else 0
dbx_pred_equal() {
  local a=${1,,} b=${2,,}
  if [[ $a =~ ^[0-9a-f]{64}$ ]] && [ "$a" = "$b" ]; then echo 1; else echo 0; fi
}

# dbx_tpm2_ok <luksDump --dump-json-metadata file>: 1 when the header holds 1 or 2 systemd-tpm2 tokens (T, and T' while a
# dbx update is open), else 0
dbx_tpm2_ok() {
  python3 -I -c 'import json, sys
t = json.load(open(sys.argv[1])).get("tokens", {})
n = sum(1 for v in t.values() if isinstance(v, dict) and v.get("type") == "systemd-tpm2")
print(1 if 1 <= n <= 2 else 0)' "$1" 2>/dev/null || echo 0
}

# dbx_nv_equal <before> <after>: 1 when both dumps of the binding index (public area + data) are non-empty and equal
dbx_nv_equal() {
  if [ -s "$1" ] && [ -s "$2" ] && cmp -s "$1" "$2"; then echo 1; else echo 0; fi
}

# dbx_uuid_equal <uuid> <uuid>: 1 when both are UUIDs and equal (case ignored)
dbx_uuid_equal() {
  local a=${1,,} b=${2,,}
  if [[ $a =~ ^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$ ]] && [ "$a" = "$b" ]; then echo 1; else echo 0; fi
}

# dbx_intent_order <file>: 1 when the apply lines of the early phase are all there and in order (prediction, T' enrolled,
# the append, written), else 0
# Only the T' path: after a mispredicted readback the early phase enrolls T'' instead ("T'' enrolled"), which this
# function does not accept (0, fail-closed); that path is exercised by the lab VM cells, not by the harness.
dbx_intent_order() {
  local last=0 n p
  for p in 'dbx: predicted PCR 7 ' "dbx: T' enrolled: " 'dbx: efivar_append: ' "dbx: written, T' "; do
    n=$(grep -a -n -F "$p" "$1" | head -n 1 | cut -d: -f1 || true)
    [ -n "$n" ] && [ "$n" -gt "$last" ] || { echo 0; return; }
    last=$n
  done
  echo 1
}

# dbx_prev_only <prev1 file> <unit>: 1 when the failed starts of PID 1 in the previous boot's journal (the lines
# prev_failed_starts of lib/check.sh counts, same rule) are exactly the two of the unit's own failure, "<unit>: Failed with
# result " and "Failed to start <unit>" (then " - <description>" or "."), else 0. Any other unit, a third line, a
# missing one or an empty journal is 0. For the one boot after a refusal the scenario asks for; never a general allowance.
dbx_prev_only() {
  local f=$1 u=$2 l n=0 a=0 b=0
  [ -s "$f" ] && [ -n "$u" ] || { echo 0; return; }
  while IFS= read -r l; do n=$((n + 1))
    case $l in
      *"systemd[1]: $u: Failed with result "*) a=$((a + 1)) ;;
      *"systemd[1]: Failed to start $u - "*|*"systemd[1]: Failed to start $u.") b=$((b + 1)) ;;
    esac
  done < <(awk -v re="${FAILED_START_RE:?}" '$0 ~ re { k = gsub(/\[[0-9]+\]: /, "&"); if (k != 1 || index($0, "[1]: ")) print }' "$f")
  if [ "$n" = 2 ] && [ "$a" = 1 ] && [ "$b" = 1 ] && [ "$(prev_failed_starts "$f")" = 2 ]; then echo 1; else echo 0; fi
}

# dbx_payloads <dir>: the payloads of a release history (DBX_PAYLOADS of 90-dbx, from tests/lib/dbx_history.py first):
# exactly one file <sha256 of the file>.auth whose signature lists are one EFI_CERT_SHA256 list of one entry. Every list
# is read (dbx_host.py auth-type): EFI_CERT_X509 is refused (an X509 entry equal to the db certificate of the build
# revokes the boot chain; the lab history carries it, not a release), so is any other type (EFI_CERT_X509_SHA256, an
# unknown GUID: the node refuses what it does not compare); also a missing directory, a stray file, a name that is not
# sha256(file).auth, a second payload. Runs in the caller's shell (call it without $(...)): sets PSHA (sha256 of the
# file), PSHA_E (its entry, hex) and DBX_PBAD (empty, or the whole setup line "setup: DBX_PAYLOADS: <why>"); 0 when
# DBX_PBAD is empty, else 1 with PSHA and PSHA_E empty.
dbx_payloads() {
  local dir=$1 f l t g n e ent nf=0 nl ne bad=""
  PSHA="" PSHA_E="" DBX_PBAD=""
  if [ ! -d "$dir" ]; then bad="not a directory: $dir"; fi
  if [ -z "$bad" ]; then
    for f in "$dir"/*; do
      [ -e "$f" ] || continue
      nf=$((nf + 1))
      case $f in *.auth) ;; *) bad="stray file ${f##*/}"; break ;; esac
      if [ "$(sha256sum < "$f" | cut -c1-64).auth" != "${f##*/}" ]; then bad="${f##*/}: name is not sha256(file).auth"; break; fi
      if ! l=$(python3 -I "$DBX_LIB/dbx_host.py" auth-type "$f" 2>&1); then bad="${f##*/}: $(printf '%s\n' "$l" | tail -n 1)"; break; fi
      if [ -z "$l" ]; then bad="${f##*/}: no signature list"; break; fi
      nl=0 ne=0 ent=""
      while read -r t g n e; do
        nl=$((nl + 1)); ne=$((ne + n)); ent=$e
        case $t in
          sha256) ;;
          x509) bad="${f##*/}: X509 in a product history"; break ;;
          *) bad="${f##*/}: $t $g in a product history"; break ;;
        esac
      done <<< "$l"
      if [ -n "$bad" ]; then break; fi
      if [ "$nl" != 1 ] || [ "$ne" != 1 ]; then bad="${f##*/}: $nl list(s), $ne entries, want one EFI_CERT_SHA256 list of one entry"; break; fi
      if [ -n "$PSHA" ]; then bad="two EFI_CERT_SHA256 payloads"; break; fi
      PSHA=${f##*/}; PSHA=${PSHA%.auth}; PSHA_E=$ent
    done
  fi
  if [ -z "$bad" ] && [ "$nf" != 1 ]; then bad="$nf files, want one EFI_CERT_SHA256 .auth"; fi
  if [ -n "$bad" ]; then PSHA="" PSHA_E="" DBX_PBAD="setup: DBX_PAYLOADS: $bad"; return 1; fi
  return 0
}
