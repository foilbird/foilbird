# SPDX-License-Identifier: Apache-2.0
# Fresh install under Secure Boot and TPM: an empty machine (new disk from the image, new UEFI variables, new TPM)
# boots the image, the image enrolls its db certificate (setup mode, --enroll auto) or boots with PK/KEK/db already
# enrolled (--enroll vars), repartitions, sets up /var with LUKS2 bound to the TPM, and the agent answers.
# Checks: the API comes up within API_TIMEOUT; the kernel reports Secure Boot enabled; boot_check (Secure Boot on, TPM,
# /var LUKS2+TPM2, failed units 0, health Pass, boot Confirmed, version VERSION when given). No ApplyConfig yet, so
# no NTP servers: --no-ntp-ok allows only time-synced with "ntp system=[]": Warn (base image) or Pending
# "first join waits for time sync" (k8s-worker before the first join) (lib/check.sh).
# Inputs: IMAGE (foilbird-deb_N.raw of a product build), FOILCTL, KEYS (run.sh), VERSION (optional), ENROLL (auto|vars).

scenario_install() {
  local n=n1 t0
  vm_stop "$n" --wipe
  t0=$(date +%s.%N)
  vm_start "$n" "${IMAGE:?IMAGE=<foilbird-deb_N.raw>}" --sb on --enroll "${ENROLL:-auto}"
  if vm_wait_api "$n" "${API_TIMEOUT:-600}"; then
    res "$n" api PASS "agent answers after $(since "$t0")s"
  else
    res "$n" api FAIL "no answer in ${API_TIMEOUT:-600}s (serial: $(vm_serial "$n"))"
    tail -n 40 "$(vm_serial "$n")" > "$LOGS/install_${n}.serial_tail.txt" 2>/dev/null
    vm_stop "$n"; return
  fi
  local sbl; sbl=$(ser_from "$(vm_serial "$n")" 0 | grep -a -m1 -o -E 'secureboot: Secure boot enabled|Secure boot enabled' || true)
  if [ -n "$sbl" ]; then
    res "$n" kernel-sb PASS "kernel: $sbl"
  else
    res "$n" kernel-sb FAIL "no 'Secure boot enabled' on the serial console"
  fi
  boot_check "$n" install --sb on --no-ntp-ok ${VERSION:+--version "$VERSION"}
  # with /var: the agent is foil-agent.service, not the diagnostics-only foil-agent-novar.service (80-novar)
  local ag vm nv
  ctl "$n" reader health > "$LOGS/install_${n}.units_health.txt"
  ag=$(grep -a --after-context=2 -E 'name: "agent"' "$LOGS/install_${n}.units_health.txt" | grep -a -o 'detail: "[^"]*"' | cut -d'"' -f2)
  vm=$(grep -a --after-context=1 -E 'name: "var-mounted"' "$LOGS/install_${n}.units_health.txt" | grep -a -o 'status: [A-Za-z]*' | cut -d' ' -f2)
  # foil-agent-novar.service is loaded (wanted by multi-user.target) and skipped by its condition: inactive
  ctl "$n" reader units > "$LOGS/install_${n}.units.txt"
  # -o debug of `units` is one line per unit: NAME LOAD ACTIVE SUB DESCRIPTION (foilctl.rs), not the Debug of the reply
  nv=$(awk '$1 == "foil-agent-novar.service" { print $3; exit }' "$LOGS/install_${n}.units.txt")
  if [[ "$ag" == foil-agent.service* ]] && [ "$vm" = Pass ] && [ "$nv" = inactive ]; then
    res "$n" agent-unit PASS "agent foil-agent.service, foil-agent-novar.service inactive, var-mounted Pass (failed units 0: boot check)"
  else
    res "$n" agent-unit FAIL "agent: ${ag:-?}, foil-agent-novar.service: ${nv:-?}, var-mounted: ${vm:-?}"
  fi
  # with /var the logind mask of 80-novar is skipped by its condition: inactive, logind not masked
  local mk; mk=$(awk '$1 == "foil-novar-mask.service" { print $3; exit }' "$LOGS/install_${n}.units.txt")
  if [ "$mk" = inactive ]; then
    res "$n" novar-mask-skipped PASS "foil-novar-mask.service inactive (condition: /var mounted)"
  else
    res "$n" novar-mask-skipped FAIL "foil-novar-mask.service: ${mk:-?}"
  fi
  cp "$(vm_serial "$n")" "$LOGS/install_${n}.serial.log"
  if [ "${KEEP:-0}" = 1 ]; then vm_stop "$n"; else vm_stop "$n" --wipe; fi
}
