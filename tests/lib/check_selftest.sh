#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Offline samples of the health rules of lib/check.sh (health_summary, health_verdict, clock_pending, health_selfenroll); no guest, no
# image. Samples are in the format of `foilctl reader health`. Run: bash tests/lib/check_selftest.sh (exit 0 = all PASS).
# Format = `foilctl -o debug` (lib/vm.sh ctl passes it explicitly). CI: the selftest step of the stage check (ci/run-stage.sh).
set -u
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "selftest: $*" >&2; exit 2; }
. "$here/check.sh"
. "$here/serial.sh"
. "$here/dbx_check.sh"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
NTP0='ntp system=[] link=[] current=-'
NTP1='ntp system=[0.debian.pool.ntp.org, 1.debian.pool.ntp.org] link=[] current=-'

# health <file> <overall> <name:status:detail>...
health() {
  local f=$1 o=$2 c n s t; shift 2
  { echo "GetHealthResponse {"; echo "    overall: $o,"; echo "    checks: ["
    for c in "$@"; do n=${c%%:*}; t=${c#*:}; s=${t%%:*}; t=${t#*:}
      echo "        HealthCheck {"; echo "            name: \"$n\","; echo "            status: $s,"
      echo "            detail: \"$t\","; echo "        },"; done
    echo "    ],"; echo "}"; } > "$f"
}
BASE=("usr-verity:Pass:/dev/mapper/usr dm-verity" "containerd:Pass:containerd.service: ActiveState=active Result=success"
      "nvidia-cdi:Skipped:foil-nvidia-cdi.service: ActiveState=inactive Result=success ConditionResult=no" "no-failed-units:Pass:0 failed units"
      "kubelet-healthy:Skipped:node not joined yet: kubelet not required")
# a k8s-worker image without the CDI unit (cp): systemd's LoadState=not-found, not applicable
BASE_CP=("${BASE[@]/#nvidia-cdi:*/nvidia-cdi:Skipped:foil-nvidia-cdi.service: not in this image (LoadState=not-found)}")
total=0 failed=0
# case <label> <file> <nontp> <want verdict: accept[:allowance]|reject> <want clock_pending: wait|nowait>
case_() {
  local lb=$1 f=$2 nt=$3 want=$4 wc=$5 hs a rc=0 cp=nowait got
  hs=$(health_summary "$f"); a=$(health_verdict "$hs" "$nt") || rc=1
  clock_pending "$f" && cp=wait
  if [ $rc = 0 ]; then got=accept${a:+:${a# allowed=}}; else got=reject; fi
  total=$((total + 1))
  if [ "$got" = "$want" ] && [ "$cp" = "$wc" ]; then echo "PASS $lb: $got $cp ($hs)"
  else failed=$((failed + 1)); echo "FAIL $lb: got $got $cp, want $want $wc ($hs)"; fi
}

health $d/pass Pass "${BASE[@]}" "time-synced:Pass:clock synchronized; $NTP1"
case_ "all Pass" $d/pass 0 accept nowait

health $d/cp Pass "${BASE_CP[@]}" "time-synced:Pass:clock synchronized; $NTP1"
grep -q 'not in this image (LoadState=not-found)' $d/cp || die "BASE_CP: the nvidia-cdi sample was not replaced"
case_ "cp image without the CDI unit (LoadState=not-found)" $d/cp 0 accept nowait

health $d/k8s_install Pending "${BASE[@]}" "time-synced:Pending:first join waits for time sync; $NTP0"
case_ "k8s-worker install, Pending ntp=[], --no-ntp-ok" $d/k8s_install 1 accept:time-synced:pending-first-join nowait
case_ "k8s-worker install, Pending ntp=[], without --no-ntp-ok" $d/k8s_install 0 reject nowait

health $d/k8s_ntp Pending "${BASE[@]}" "time-synced:Pending:first join waits for time sync; $NTP1"
case_ "Pending with NTP configured (still after the wait)" $d/k8s_ntp 0 reject wait
case_ "Pending with NTP configured, even with --no-ntp-ok" $d/k8s_ntp 1 reject wait

health $d/base_install Warn "${BASE[@]}" "time-synced:Warn:clock not synchronized; $NTP0"
case_ "base install, Warn ntp=[], --no-ntp-ok" $d/base_install 1 accept:time-synced:no-ntp-configured nowait

health $d/base_ntp Warn "${BASE[@]}" "time-synced:Warn:clock not synchronized; $NTP1"
case_ "Warn with NTP configured (still after the wait)" $d/base_ntp 0 reject wait

health $d/pend_warn Pending "${BASE[@]}" "time-synced:Pending:first join waits for time sync; $NTP0" "esp-writable:Warn:read-only"
case_ "time-synced Pending ntp=[] + another Warn" $d/pend_warn 1 reject nowait

health $d/pend_fail Pending "${BASE[@]}" "time-synced:Pending:first join waits for time sync; $NTP0" "var-key-slots:Fail:unknown LUKS key slot 3"
case_ "time-synced Pending ntp=[] + a Fail" $d/pend_fail 1 reject nowait

health $d/other_pend Pending "usr-verity:Pass:/dev/mapper/usr dm-verity" "containerd:Pending:containerd.service: ActiveState=activating" \
  "time-synced:Pass:clock synchronized; $NTP0"
case_ "another check Pending, time-synced Pass" $d/other_pend 1 reject nowait

health $d/two_pend Pending "${BASE[@]}" "time-synced:Pending:first join waits for time sync; $NTP0" "containerd:Pending:activating"
case_ "time-synced Pending ntp=[] + another Pending" $d/two_pend 1 reject nowait

health $d/blocked Fail "${BASE[@]}" "time-synced:Fail:first join blocked: clock not synchronized (180s); $NTP0"
case_ "time-synced Fail (wait timed out), --no-ntp-ok" $d/blocked 1 reject nowait

# health_selfenroll: the var-selfenroll check printed on the boot line (the details as the agent writes them)
se() { total=$((total + 1)); health $d/se Pass "${BASE[@]}" "${@:3}"; local g; g=$(health_selfenroll $d/se)
  if [ "$g" = "$2" ]; then echo "PASS selfenroll $1: $g"; else failed=$((failed + 1)); echo "FAIL selfenroll $1: $g, want $2"; fi; }
se "present" "selfenroll=Pass:present" "var-selfenroll:Pass:token of epoch 1 present"
se "added" "selfenroll=Pass:added" "var-selfenroll:Pass:token of epoch 2 added (token 3)"
se "no-var" "selfenroll=Fail:no-var" "var-selfenroll:Fail:no-var: the image declares an encrypted /var (repart.d/30-var.conf Encrypt=tpm2), /var is not mounted"
se "not-luks" "selfenroll=Fail:not-luks" "var-selfenroll:Fail:not-luks: the image declares an encrypted /var, /var from /dev/vda9 is not LUKS2"
se "lab n/a" "selfenroll=Pass:n/a" "var-selfenroll:Pass:n/a: lab plain /var (lab-plain-var)"
se "refused" "selfenroll=Fail:refused:enroll-failed" "var-selfenroll:Fail:refused:enroll-failed: no token of epoch 2 opens /var in the early boot phase"
se "no colon" "selfenroll=Warn:other" "var-selfenroll:Warn:something else"
se "a space before the colon" "selfenroll=Fail:a_b" "var-selfenroll:Fail:a b: c"
se "another check's detail is not taken" "selfenroll=Pass:present" "time-synced:Pass:no-var: x" "var-selfenroll:Pass:token of epoch 1 present"
se "no var-selfenroll check" "selfenroll=none" "time-synced:Pass:clock synchronized; $NTP1"
se "two var-selfenroll checks" "selfenroll=dup" "var-selfenroll:Pass:token of epoch 1 present" "var-selfenroll:Fail:no-record: x"

# prev_failed_starts: only PID 1 counts (_PID, printed as [N]); the agent's rollback record and any other process
# writing "Failed to start" do not; an ambiguous line (identifier forging "[1]: ") counts (fail-closed)
pc() { total=$((total + 1)); printf '%s\n' "${@:3}" > $d/$1; local g; g=$(prev_failed_starts $d/$1)
  if [ "$g" = "$2" ]; then echo "PASS prev_failed_starts $1: $g"; else failed=$((failed + 1)); echo "FAIL prev_failed_starts $1: $g, want $2"; fi; }
J1='2026-11-22T03:01:10Z <3> systemd[1]: Failed to start foil-config.service - Render node configuration (foilbird).'
JA='2026-11-22T03:17:03Z <6> foil-agent[542]:  WARN rolled back from="3" to="1" reason="3: 3 boot attempts failed; Failed to start foil-config.service - Render node configuration (foilbird). | ERROR boot-check FAIL foil-config"'
JO='2026-11-22T03:05:00Z <3> systemd[777]: Failed to start foo.service'
JF='2026-11-22T03:05:01Z <3> systemd[1]: Failed to start x[777]: forged identifier'
pc pid1 1 "$J1"
pc agent_quote 0 "$JA"
pc not_pid1 0 "$JO"
pc mixed 1 "$J1" "$JA" "$JO"
pc forged_ident 1 "$JF"
pc dep_failed 1 '2026-11-22T03:01:11Z <3> systemd[1]: Dependency failed for foil-boot-check.service - Health gate.'
JS="2026-12-04T13:12:53Z <3> systemd[1]: foil-boot-check.service: Failed with result 'signal'."
pc signal_pid1 1 "$JS"
pc signal_not_pid1 0 "${JS/systemd\[1\]/systemd[777]}"
total=$((total + 1)); g=$(prev_failed $d/mixed lines)
if [ "$g" = "$J1" ]; then echo "PASS prev_failed lines mixed: 1 line, the PID 1 one"; else failed=$((failed + 1)); echo "FAIL prev_failed lines mixed: [$g], want [$J1]"; fi
total=$((total + 1)); printf '%s\n' "$J1" "$JA" "$JO" > $d/full; g=$(prev_excluded $d/full $d/mixed)
if [ "$g" = 2 ]; then echo "PASS prev_excluded: $g"; else failed=$((failed + 1)); echo "FAIL prev_excluded: $g, want 2"; fi

# the serial console through ser_strip (lib/serial.sh) and the matchers of 80-novar on it. PID 1 colours its status
# lines; a matcher on the raw log reads a coloured line as absent (C2 46739627323: novar-unlock-once 0, console-detail
# false-green). Fixtures carry the stamp of serial_stamp.py and the escapes as the serial console has them.
E=$'\033' ST='19:34:48.722 '
UNL_C="${ST}         Starting ${E}[0;1;39mfoil-var-unlock.service${E}[0m - Unlock /var (LUKS2 bound in the TPM)..."
UNL_P="${ST}         Starting foil-var-unlock.service - Unlock /var (LUKS2 bound in the TPM)..."
FAI_C="${ST}[${E}[0;1;31mFAILED${E}[0m] Failed to start ${E}[0;1;39mfoil-var-unlock.service${E}[0m."
FAI_P="${ST}[FAILED] Failed to start foil-var-unlock.service."
FAI_X="${ST}[${E}[0;1;31mFAILED${E}[0m] Failed to start ${E}[0;1;39msystemd-logind.service${E}[0m."
FAI_M="${ST}[FAILED] Failed to mount var.mount."
# as on the C2 console (46762154396, n8): the unit name ellipsized inside the colour, the description's tail after it
FAI_E="${ST}[${E}[0;1;31mFAILED${E}[0m] Failed to start ${E}[0;1;39mfoil-var-unlock.se…${E}[0m2: PCR 7 + PCR 12 + signed PCR 11)."
FAI_EX="${ST}[${E}[0;1;31mFAILED${E}[0m] Failed to start ${E}[0;1;39mfoil-var-epo…${E}[0m - TPM /var key slots: sync/booted."
FAI_ES="${ST}[${E}[0;1;31mFAILED${E}[0m] Failed to start ${E}[0;1;39mfoil-var-…${E}[0mPCR 7 + PCR 12 + signed PCR 11)."
DEP_C="${ST}[${E}[0;1;38:5:185mDEPEND${E}[0m] Dependency failed for ${E}[0;1;39mvar.mount${E}[0m - /var."
DET_C="${ST}[   12.3] systemd[1]: ${E}[0;1;39mfoil-var-unlock.service${E}[0m: Main process exited, code=exited, status=1/FAILURE"
DET_P="${ST}[   12.3] systemd[1]: foil-var-unlock.service: Main process exited, code=exited, status=1/FAILURE"
FW="${ST}${E}[=3h${E}[=3hBdsDxe: loading Boot0001${E}[!p${E}]104"$'\a'"${E}[?7h"$'\r'
# sx <name> <line>...: the raw fixture $d/<name>.raw and its ser_from copy $d/<name>
sx() { local f=$d/$1; shift; printf '%s\n' "$@" > "$f.raw"; ser_from "$f.raw" 0 > "$f"; }
# sv <label> <got> <want>
sv() { total=$((total + 1)); if [ "$2" = "$3" ]; then echo "PASS serial $1: $2"; else failed=$((failed + 1)); echo "FAIL serial $1: $2, want $3"; fi; }

sx strip "$DEP_C" "$FW" "$UNL_C"
sv "strip: SGR with colon sub-parameters" "$(sed -n 1p $d/strip)" "${ST}[DEPEND] Dependency failed for var.mount - /var."
sv "strip: private CSI, intermediates, OSC, CR" "$(sed -n 2p $d/strip)" "${ST}BdsDxe: loading Boot0001"
sv "strip: no ESC left" "$(grep -a -c "$E" $d/strip || true)" 0
sv "ser_from <line> skips the lines before" "$(ser_from $d/strip.raw 2)" "${UNL_P}"
sv "ser_from | grep -q under pipefail: status 0 on a match" "$( (set -o pipefail; for i in $(seq 3000); do echo "$UNL_C"; done > $d/big.raw
  ser_from $d/big.raw 0 | grep -a -q -E 'Starting foil-var-unlock\.service'; echo $?) )" 0

sx unl_c "$FW" "$UNL_C"; sx unl_p "$FW" "$UNL_P"; sx clean "$FW" "$DEP_C"
sv "unlock-once: the raw coloured line is blind (why strip)" "$(novar_unlock_starts $d/unl_c.raw)" 0
sv "unlock-once: coloured line" "$(novar_unlock_starts $d/unl_c)" 1
sv "unlock-once: plain line" "$(novar_unlock_starts $d/unl_p)" 1
sv "unlock-once: clean fixture" "$(novar_unlock_starts $d/clean)" 0

# 79c: failed-units PASS <=> >= 1 failure line, every one foil-var-unlock.service's, and one Starting of the unlock;
# a unit name ellipsized by PID 1 counts by its prefix (>= NOVAR_UNIT_MIN characters, unique in the tree: below)
UNL_T="${ST}         Starting ${E}[0;1;39mfoil-var-unl…${E}[0m PCR 7 + PCR 12 + signed PCR 11)..."
UNL_S="${ST}         Starting ${E}[0;1;39mfoil-var-…${E}[0m 2: PCR 7 + PCR 12 + signed PCR 11)..."
# fo <name>: PASS|FAIL of novar_failed_ok
fo() { novar_failed_ok "$d/$1" > /dev/null && echo PASS || echo FAIL; }
sx f_c "$UNL_C" "$DEP_C" "$FAI_C"; sx f_p "$UNL_P" "$FAI_P"; sx f_two "$UNL_C" "$FAI_C" "$FAI_P"; sx f_2s "$UNL_C" "$FAI_C" "$UNL_P" "$FAI_P"
sx f_x "$UNL_C" "$FAI_C" "$FAI_X"; sx f_m "$UNL_P" "$FAI_P" "$FAI_M"; sx f_only_x "$UNL_C" "$FAI_X"; sx f_only_m "$UNL_P" "$FAI_M"
sx f_e "$UNL_C" "$DEP_C" "$FAI_E"; sx f_e2 "$UNL_C" "$FAI_E" "$DEP_C" "$FAI_E"; sx f_ex "$UNL_C" "$FAI_E" "$FAI_EX"; sx f_es "$UNL_C" "$FAI_ES"
sx f_t "$UNL_T" "$FAI_E" "$FAI_E"; sx f_t2 "$UNL_T" "$FAI_E" "$UNL_T" "$FAI_E"; sx u_t "$UNL_T"; sx u_t2 "$UNL_T" "$UNL_T"; sx u_s "$UNL_S"
sv "failed-units: the raw coloured unlock line is blind (why strip)" "$(novar_failed_ok $d/f_c.raw > /dev/null && echo PASS || echo FAIL)" FAIL
sv "failed-units: 1 [FAILED] + 1 Starting, coloured ([DEPEND] not counted)" "$(fo f_c)" PASS
sv "failed-units: 1 [FAILED] + 1 Starting, plain" "$(fo f_p)" PASS
sv "failed-units: 2 [FAILED] + 1 Starting (start limit)" "$(fo f_two)" PASS
sv "failed-units: 2 [FAILED] + 2 Starting (a second attempt)" "$(fo f_2s)" FAIL
sv "failed-units: unlock + a foreign [FAILED]" "$(fo f_x)" FAIL
sv "failed-units: unlock + Failed to mount var.mount" "$(fo f_m)" FAIL
sv "failed-units: only a foreign [FAILED]" "$(fo f_only_x)" FAIL
sv "failed-units: only Failed to mount" "$(fo f_only_m)" FAIL
sv "failed-units: clean fixture (0 failure lines)" "$(fo clean)" FAIL
sv "failed-units: the C2 line, name ellipsized" "$(fo f_e)" PASS
sv "failed-units: the C2 line twice, one Starting (C2 46762154396)" "$(fo f_e2)" PASS
sv "failed-units: C2 unlock line + an ellipsized foreign unit" "$(fo f_ex)" FAIL
sv "failed-units: a prefix too short to name the unit" "$(fo f_es)" FAIL
sv "unlock-once: an ellipsized Starting line counts" "$(novar_unlock_starts $d/u_t)" 1
sv "unlock-once: two ellipsized Starting lines" "$(novar_unlock_starts $d/u_t2)" 2
sv "unlock-once: a Starting prefix too short does not count" "$(novar_unlock_starts $d/u_s)" 0
sv "failed-units: ellipsized Starting + 2 ellipsized [FAILED]" "$(fo f_t)" PASS
sv "failed-units: two ellipsized Starting (a second attempt)" "$(fo f_t2)" FAIL

# the prefix rule rests on the unit list of this tree (79c §5): the prefix of NOVAR_UNIT_MIN characters names exactly
# foil-var-unlock.service; controls: a second unit with that start, and a list without the unit, both FAIL
novar_unit_names "$(cd "$here/../.." && pwd)" > $d/units
sv "unit list of the tree is not empty, has the unlock" "$(grep -c . $d/units) $(grep -c -x "$NOVAR_UNIT" $d/units)" "$(grep -c . $d/units) 1"
pk() { novar_prefix_check "$1" > /dev/null && echo PASS || echo FAIL; }
{ cat $d/units; echo foil-var-unlockx.service; } > $d/units_x; grep -v -x "$NOVAR_UNIT" $d/units > $d/units_no
sv "prefix unique in the tree ($(novar_prefix_check $d/units))" "$(pk $d/units)" PASS
sv "prefix check: + foil-var-unlockx.service" "$(pk $d/units_x)" FAIL
sv "prefix check: the unlock not in the list" "$(pk $d/units_no)" FAIL

sx d_c "$DET_C"; sx d_p "$DET_P"; sx d_fai "$UNL_C" "$FAI_C" "$FAI_P"
sv "console-detail: the raw coloured detail line is blind (the false-green of C2)" "$(novar_detail_lines $d/d_c.raw)" 0
sv "console-detail: coloured detail line" "$(novar_detail_lines $d/d_c)" 1
sv "console-detail: plain detail line" "$(novar_detail_lines $d/d_p)" 1
sv "console-detail: PID 1's [FAILED] unlock lines are no detail" "$(novar_detail_lines $d/d_fai)" 0
sv "console-detail: clean fixture" "$(novar_detail_lines $d/clean)" 0

# the console line of foil-var-report (novar_r5, lib/serial.sh): code 4 with its tail, exactly once; the line ends there
# or in a kernel message the console wrote between the text and its newline (C2 47352806013, boot 1 of the dbx entry in
# no history), nothing else; the text between "code 4: " and the tail is not checked. "<cl> <total> PASS|FAIL"
R5T='foilbird: /var not opened, code 4: state=unbound reason=auth-policy; no diagnostics API (no TLS material without /var)'
KP='[   11.507701] iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)'
R5L="${ST}[   10.788998] foil-agent[436]: ${R5T}${KP}"
R5C="${ST}[   12.182665] foil-agent[437]: ${R5T}"
R5N='[   12.215690] foil-agent[435]: foilbird: /var not opened, code 4: state=unbound reason=no-index; no diagnostics API (no TLS material without /var)'
R5E="${ST}[   12.850150] foil-agent[515]: ${E}[0;1;31mERROR boot-check FAIL var-mounted: ${R5T}${E}[0m"
r5() { local o; o=$(novar_r5 "$d/$1") && echo "$o PASS" || echo "$o FAIL"; }
sx r5_kp "$R5L" "$ST"; sx r5_c5 "${R5L/code 4/code 5}"; sx r5_two "$R5L" "$R5C"; sx r5_txt "$R5C trailing text"; sx r5_c "$R5C"
sx r5_glued "${R5C}[   12.2] foil-agent[437]: ${R5T}"; sx r5_echo "$R5E"; sx r5_nost "${R5L#"$ST"}"
sx r5_cr "${R5C}"$'\r'"junk"; sx r5_crkp "${R5C}"$'\r'"${KP}"; sx r5_n8 "$R5N junk"; sx r5_n8kp "${R5N}${KP}"
sx r5_fix "${R5C/no diagnostics/no diagnos${KP}tics}"; sx r5_nosp "${R5C}[   11.5]x"; sx r5_nonum "${R5C}[abc] x"
sx r5_free "${R5C/reason=/reas${KP}on=}"
sv "r5: a kernel message before the newline of the line" "$(r5 r5_kp)" "1 1 PASS"
sv "r5: the same line with code 5" "$(r5 r5_c5)" "0 1 FAIL"
sv "r5: two lines" "$(r5 r5_two)" "2 2 FAIL"
sv "r5: other text after the tail (no kernel message)" "$(r5 r5_txt)" "0 1 FAIL"
sv "r5: the clean line" "$(r5 r5_c)" "1 1 PASS"
sv "r5: a second message glued on the same line" "$(r5 r5_glued)" "0 2 FAIL"
sv "r5: only the boot-check echo (not counted)" "$(r5 r5_echo)" "0 0 FAIL"
sv "r5: the line without the stamp (as the scenarios read it)" "$(r5 r5_nost)" "1 1 PASS"
sv "r5: a CR and other text after the tail" "$(r5 r5_cr)" "0 1 FAIL"
sv "r5: a CR before the kernel message" "$(r5 r5_crkp)" "0 1 FAIL"
sv "r5: the novar line, other text after the tail" "$(r5 r5_n8)" "0 1 FAIL"
sv "r5: the novar line, a kernel message after the tail" "$(r5 r5_n8kp)" "1 1 PASS"
sv "r5: a kernel message inside the fixed tail" "$(r5 r5_fix)" "0 1 FAIL"
sv "r5: no space after the stamp" "$(r5 r5_nosp)" "0 1 FAIL"
sv "r5: no number in the brackets" "$(r5 r5_nonum)" "0 1 FAIL"
sv "r5: a kernel message inside the free text (not checked)" "$(r5 r5_free)" "1 1 PASS"

# the rules of the dbx update scenario (lib/dbx_check.sh)
sd() { total=$((total + 1)); if [ "$2" = "$3" ]; then echo "PASS dbx $1: $2"; else failed=$((failed + 1)); echo "FAIL dbx $1: $2, want $3"; fi; }
H=$(printf 'a%.0s' $(seq 64)); H2=b${H#a}
printf '%s\n' "[  3.1] foil-var-bind[312]: unlock: ok: policy of PCR key e1, matched=current candidates 1 bound 1 history-lists 0" > $d/m_cur
printf '%s\n' "[  3.1] foil-var-bind[312]: unlock: ok: policy of PCR key e1, matched=history:2 candidates 3 bound 1 history-lists 2" > $d/m_hist
printf '%s\n' "[  3.1] foil-var-bind[312]: unlock: var-unbound: no candidate matches" > $d/m_none
sd "matched: current line" "$(dbx_matched $d/m_cur)" current
sd "matched: history line" "$(dbx_matched $d/m_hist)" history
sd "matched: no matched line" "$(dbx_matched $d/m_none)" none
sd "predicted: equal hex" "$(dbx_pred_equal "$H" "${H^^}")" 1
sd "predicted: one flipped hex digit" "$(dbx_pred_equal "$H" "$H2")" 0
tok() { printf '"%d": {"type": "systemd-tpm2", "keyslots": ["%d"]}' "$1" "$1"; }
printf '{"keyslots": {}, "tokens": {%s, %s}}\n' "$(tok 0)" "$(tok 1)" > $d/t2
printf '{"keyslots": {}, "tokens": {%s, %s, %s}}\n' "$(tok 0)" "$(tok 1)" "$(tok 2)" > $d/t3
sd "slots: two TPM2 tokens within the limit" "$(dbx_tpm2_ok $d/t2)" 1
sd "slots: three TPM2 tokens over the limit" "$(dbx_tpm2_ok $d/t3)" 0
printf 'nv public 000b...; data 0102' > $d/nv1; cp $d/nv1 $d/nv2; printf 'nv public 000b...; data 0103' > $d/nv3
sd "nv: equal public and data" "$(dbx_nv_equal $d/nv1 $d/nv2)" 1
sd "nv: one changed byte" "$(dbx_nv_equal $d/nv1 $d/nv3)" 0
U=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0
sd "uuid: same LUKS UUID" "$(dbx_uuid_equal $U ${U^^})" 1
sd "uuid: changed LUKS UUID" "$(dbx_uuid_equal $U ${U%0}1)" 0
printf '%s\n' "dbx: predicted PCR 7 $H (1 list(s) appended, 0 entries already there), slot_next 1" \
  "dbx: T' enrolled: token 1, keyslot 1, PCR 7 aaaaaaaaaaaaaaaa" "dbx: efivar_append: appended (ok)" \
  "dbx: written, T' (token 1) opens after the reboot" > $d/io
{ sed -n 1p $d/io; sed -n 4p $d/io; sed -n 2,3p $d/io; } > $d/io_bad
sd "intent: steps in order" "$(dbx_intent_order $d/io)" 1
sd "intent: steps out of order" "$(dbx_intent_order $d/io_bad)" 0
# the previous boot after the refusal on release 1: exactly the refused unit's two failure lines of PID 1
PU=foil-var-epoch@dbx-$H.service
PF="2026-12-04T03:01:14Z <3> systemd[1]: $PU: Failed with result 'exit-code'."
PS="2026-12-04T03:01:14Z <3> systemd[1]: Failed to start $PU - TPM /var key slots: dbx/$H."
pp() { printf '%s\n' "${@:2}" > $d/$1; dbx_prev_only $d/$1 "$PU"; }
sd "prev: the refused unit's two lines" "$(pp p_ok "$PF" "$PS")" 1
sd "prev: the two lines, Failed to start without a description" "$(pp p_nd "$PF" "2026-12-04T03:01:14Z <3> systemd[1]: Failed to start $PU.")" 1
sd "prev: the two lines + the agent quoting another failure (not PID 1)" "$(pp p_q "$PF" "$PS" "$JA")" 1
sd "prev: + a foreign failed unit" "$(pp p_x "$PF" "$PS" "$J1")" 0
sd "prev: + a dependency failure" "$(pp p_dep "$PF" "$PS" "2026-12-04T03:01:14Z <3> systemd[1]: Dependency failed for foil-boot-check.service - Health gate.")" 0
sd "prev: the unit's lines twice (a second run)" "$(pp p_2 "$PF" "$PS" "$PF" "$PS")" 0
sd "prev: only Failed with result" "$(pp p_a "$PF")" 0
sd "prev: only Failed to start" "$(pp p_b "$PS")" 0
sd "prev: another payload's unit" "$(pp p_o "${PF//$H/$H2}" "${PS//$H/$H2}")" 0
sd "prev: a foreign unit only" "$(pp p_f "$J1")" 0
sd "prev: no failed start (empty journal)" "$(: > $d/p_e; dbx_prev_only $d/p_e "$PU")" 0
# the payloads of a release history (dbx_payloads): one EFI_CERT_SHA256 list of one entry, every other list refused
# ax <dir> short | <type guid>:<entries>...: one file <sha256>.auth in <dir> in the layout dbx_host.py auth-type reads
# (EFI_TIME zero, WIN_CERTIFICATE_UEFI_GUID of type PKCS7 and dwLength 24, no signature), one signature list per
# argument (none: the header alone), entry k (from 1) = owner GUID zero + 32 bytes of value k; "short" = 5 bytes,
# shorter than the header
ax() { mkdir -p "$1"; python3 -I -c 'import hashlib, os, struct, sys, uuid
b = bytes(16) + struct.pack("<IHH", 24, 0x0200, 0x0EF1) + uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7").bytes_le
for a in sys.argv[2:]:
    if a == "short":
        b = b"short"
        continue
    g, n = a.split(":")
    b += uuid.UUID(g).bytes_le + struct.pack("<III", 28 + 48 * int(n), 0, 48)
    b += b"".join(bytes(16) + bytes([k]) * 32 for k in range(1, int(n) + 1))
with open(os.path.join(sys.argv[1], hashlib.sha256(b).hexdigest() + ".auth"), "xb") as f:
    f.write(b)' "$@"; }
# dp <dir>: dbx_payloads in this shell, then what it set: "ok <PSHA> <PSHA_E>" or "bad <DBX_PBAD>"
dp() { if dbx_payloads "$d/$1"; then echo "ok $PSHA $PSHA_E"; else echo "bad $DBX_PBAD"; fi; }
GS=c1c41626-504c-4092-aca9-41f936934328 GX=a5c059a1-94e4-4aa7-87b5-ab155c2bf072 GXS=3bd2a492-96c0-4079-b420-fcf98ef103ed
GU=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0
ax $d/pl_ok $GS:1; ax $d/pl_x $GS:1; ax $d/pl_x $GX:1; ax $d/pl_xs $GXS:1; ax $d/pl_u $GU:1; ax $d/pl_sx $GS:1 $GX:1
ax $d/pl_2e $GS:2; ax $d/pl_2l $GS:1 $GS:1; ax $d/pl_sh short; ax $d/pl_nl
PB="bad setup: DBX_PAYLOADS:"
sd "payloads: one EFI_CERT_SHA256 list of one entry" "$(dp pl_ok)" \
  "ok 0cce7c832edd5e26f79b688ed10ac54cd25bcac28ec95548a7cfa4d7fbd0cdf6 0101010101010101010101010101010101010101010101010101010101010101"
sd "payloads: an EFI_CERT_X509 payload next to it" "$(dp pl_x)" "$PB ed4c2a4a76de7bf28c889fefa7549ce898f180282f33fb40d51c0ba584a4eecd.auth: X509 in a product history"
sd "payloads: an EFI_CERT_X509_SHA256 list" "$(dp pl_xs)" "$PB 42a17e35f6aab2eeba36de449c36e5a16dd880b7c4c1fdce388cabc2239a8afb.auth: x509_sha256 $GXS in a product history"
sd "payloads: a list of an unknown type" "$(dp pl_u)" "$PB bd4a094ff9d32ece1f136e3db32985ef58472c3e31d6ae32cb9eb355da930506.auth: unknown $GU in a product history"
sd "payloads: an EFI_CERT_X509 list after the EFI_CERT_SHA256 list" "$(dp pl_sx)" "$PB 15c41cca1d2055730c4983b1f14eff961970c957c5ce8802b6986f363441be07.auth: X509 in a product history"
sd "payloads: one list of two entries" "$(dp pl_2e)" "$PB 13bb37f492f0bd3accf897929b7792cf9653b4f698687d629d9d75ea8443115d.auth: 1 list(s), 2 entries, want one EFI_CERT_SHA256 list of one entry"
sd "payloads: two lists of one entry" "$(dp pl_2l)" "$PB b2bbe413ac386b0bd23dabde6c9c08bee5e49f838169ee3aa12557e212a7ed37.auth: 2 list(s), 2 entries, want one EFI_CERT_SHA256 list of one entry"
sd "payloads: a file shorter than the header" "$(dp pl_sh)" "$PB f9b0078b5df596d2ea19010c001bbd009e651de2c57e8fb7e355f31eb9d3f739.auth: setup: auth file shorter than its header"
sd "payloads: the header and no signature list" "$(dp pl_nl)" "$PB 8bdabdd396528af57939bd712aa7d7971e49c9ce9357e3b5c3f5bad581154f2c.auth: no signature list"

echo "CHECK SELFTEST $([ $failed = 0 ] && echo PASS || echo FAIL) $((total - failed))/$total"
[ $failed = 0 ]
