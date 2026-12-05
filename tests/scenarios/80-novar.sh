# SPDX-License-Identifier: Apache-2.0
# /var not opened on a committed entry: a fresh install of n8, then its
# TPM state is removed (as a TPM clear), so the NV binding of /var is gone and foil-var-bind refuses the volume before
# any token is tried (cause code 4). The agent's TLS material lives on /var (the first-boot bridge), so without /var a
# product node has none and serves no API: the node is reached through its console only. Expected, from the invariant
# (not from a run): the node does not reboot in a loop; the console has exactly one line of foil-var-report for this
# boot, "foilbird: /var not opened, code 4: ..." ending in the tail "; no diagnostics API (no TLS material without /var)"
# (agent/src/system.rs NO_TLS_TAIL, byte for byte); foil-var-unlock.service starts exactly once and is the one unit of
# PID 1's failure lines ("[FAILED] Failed to start foil-var-unlock.service", once or more: a later start by a unit that
# needs /var fails on the start limit without running it; the unlock fails by design, units that need /var fail by
# dependency, "[DEPEND]"); the serial console is read through ser_strip (lib/serial.sh: PID 1 colours the
# unit names of its status lines; the matchers and their fixtures are there and in lib/check_selftest.sh); boot-check ends with
# exit status 3 on the committed entry ("boot-check: committed entry, /var not opened (code 4): no reboot, diagnostics
# only", the line right before ExitCode::from(BOOT_CHECK_NO_VAR) in agent/src/main.rs); and :7443 does not answer.
# Positive control of the probe: the same probe (vm_wait_api) answers on the same node with /var, before the TPM is
# removed; without it "does not answer" proves nothing. All witnesses after the removal are on the serial console (no API).
# Inputs: IMAGE, FOILCTL, KEYS (run.sh), ENROLL (auto|vars); NOVAR_WATCH (seconds without a reboot, default 180),
# NOVAR_SILENT (seconds the probe tries after the boot check ended, default 60).

# the lines of a serial log after line <from> through ser_strip (lib/serial.sh: ANSI escapes and a trailing CR removed),
# the stamp ("HH:MM:SS.mmm ") removed
novar_lines() { ser_from "$1" "$2" | sed -e 's/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]\.[0-9][0-9][0-9] //'; }

scenario_novar() {
  local n=n8 d ser from o t0
  vm_stop "$n" --wipe
  vm_start "$n" "${IMAGE:?IMAGE=<foilbird-deb_N.raw>}" --sb on --enroll "${ENROLL:-auto}"
  boot_check "$n" novar_install --sb on --no-ntp-ok || { vm_stop "$n" --wipe; return; }
  o=${LOGS:?}/novar_$n
  # positive control: the probe used below for "silent" answers on this node while it has /var
  if vm_wait_api "$n" 60; then
    res "$n" novar-probe-control PASS "the probe answers on the node with /var (committed install)"
  else
    res "$n" novar-probe-control FAIL "the probe got no answer from the node with /var: 'silent' below would prove nothing"
    vm_stop "$n" --wipe; return
  fi
  vm_stop "$n"
  d=$(vm_dir "$n"); ser=$(vm_serial "$n")
  : "${d:?}"
  rm -rf -- "$d/tpm"
  from=$(wc -l < "$ser")
  t0=$(date +%s.%N)
  vm_start "$n" "$IMAGE" --sb on --enroll "${ENROLL:-auto}"

  # the boot check ends on the committed entry with exit status 3 (its line on the console)
  local ex='boot-check: committed entry, /var not opened \(code 4\): no reboot, diagnostics only'
  if vm_wait_serial "$n" "$ex" "${API_TIMEOUT:-600}" "$from"; then
    res "$n" novar-exit3 PASS "boot-check exit 3 line on the console after $(since "$t0")s"
  else
    res "$n" novar-exit3 FAIL "no boot-check exit 3 line in ${API_TIMEOUT:-600}s"
    novar_lines "$ser" "$from" > "$o.serial.log"; vm_stop "$n" --wipe; return
  fi

  # :7443 silent: the same probe as the control, for NOVAR_SILENT seconds after the boot check ended
  if vm_wait_api "$n" "${NOVAR_SILENT:-60}"; then
    res "$n" novar-api-silent FAIL "the API answered without /var (no TLS material expected)"
  else
    res "$n" novar-api-silent PASS "no answer on :7443 for ${NOVAR_SILENT:-60}s (the control answered with /var)"
  fi

  # no reboot loop: one boot in the window (one kernel start since vm_start, no restart), NOVAR_WATCH seconds in all
  local left; left=$(awk -v s="$(since "$t0")" -v w="${NOVAR_WATCH:-180}" 'BEGIN { l = w - s; print (l > 0 ? int(l) : 0) }')
  sleep "$left"
  novar_lines "$ser" "$from" > "$o.serial.log"
  local kb rs
  kb=$(grep -a -c -E 'Linux version [0-9]' "$o.serial.log" || true)
  rs=$(grep -a -c -E 'reboot: Restarting system|systemd-shutdown\[1\]: Rebooting' "$o.serial.log" || true)
  if [ "${kb:-0}" = 1 ] && [ "${rs:-0}" = 0 ]; then
    res "$n" novar-noloop PASS "1 boot in ${NOVAR_WATCH:-180}s, 0 restarts on the console"
  else
    res "$n" novar-noloop FAIL "${kb:-0} kernel starts, ${rs:-0} restarts on the console in ${NOVAR_WATCH:-180}s"
  fi

  # exactly one console line of foil-var-report, code 4 with the tail, the line ending there or in a kernel message
  # (novar_r5, lib/serial.sh; boot-check repeats the text inside its own "boot-check FAIL var-mounted: ..." line, which
  # is not counted); no detail of the cause
  local r5 c dl
  r5=$(grep -a -F 'foilbird: /var not opened, code ' "$o.serial.log" | grep -a -v -F 'boot-check FAIL var-mounted: ' || true)
  if c=$(novar_r5 "$o.serial.log"); then
    res "$n" novar-console PASS "one r5 line: ${r5##*foilbird: }"
  else
    res "$n" novar-console FAIL "r5 messages: ${c#* }, with code 4 and the tail: ${c% *}"
  fi
  dl=$(novar_detail_lines "$o.serial.log")
  if [ "${dl:-0}" = 0 ]; then
    res "$n" novar-console-detail PASS "no detail of the cause on the console"
  else
    res "$n" novar-console-detail FAIL "detail lines x$dl"
  fi

  # foil-var-unlock.service started exactly once in this boot (PID1's status line on the console)
  local us; us=$(novar_unlock_starts "$o.serial.log")
  if [ "${us:-0}" = 1 ]; then
    res "$n" novar-unlock-once PASS "foil-var-unlock.service started once in this boot"
  else
    res "$n" novar-unlock-once FAIL "foil-var-unlock.service started ${us:-0} times on the console"
  fi
  # PID 1's failure lines on the console: at least one, and every one is foil-var-unlock.service's (the unlock fails by
  # design; a second line is the start limit hit by a later start, the unlock ran once: novar-unlock-once; var.mount and
  # the units that need /var fail by dependency, "[DEPEND]", not counted); none or another unit = FAIL
  local fl
  if fl=$(novar_failed_ok "$o.serial.log"); then
    res "$n" novar-failed-units PASS "failure lines all foil-var-unlock.service: $fl"
  else
    res "$n" novar-failed-units FAIL "failure lines: ${fl:-none}"
  fi
  if [ "${KEEP:-0}" = 1 ]; then vm_stop "$n"; else vm_stop "$n" --wipe; fi
}
