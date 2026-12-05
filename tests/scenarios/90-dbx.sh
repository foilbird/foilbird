# SPDX-License-Identifier: Apache-2.0
# A dbx update through the agent on a fresh node n9: post refusals, post, the apply boot, the predicted boot, the commit,
# the NV binding of /var unchanged, rollback with the new dbx, and a dbx entry in no history (/var not opened).
# Exactly ten result lines, one per check (boot:dbx_install stage post-refused post boot:dbx_apply predicted-exact commit
# nv-unchanged rollback nothist); every other witness is in the detail of one of them. Helpers that write result lines of
# their own (node_config, node_reboot) are not used; boot_check runs in a subshell with RESULTS=/dev/null and its line is
# folded into the detail. The guest has no shell for the harness: witnesses are the agent API and the host's reads of
# the powered-off guest (disk.raw, vars.fd, a copy of the swtpm state), each after a clean ACPI power-off (vm_powerdown;
# a power-off that does not finish fails the check, a guest with /var open is never cut). The node without /var (nothist) ignores the
# power button by design and is stopped between its two boots by QMP quit (vm_quit), no host read in between.
# Inputs: IMAGE, FOILCTL, KEYS, CHANNEL (run.sh), DBX_PAYLOADS (a directory with exactly one .auth file of the CI
# history, ci/run-stage.sh: one dbx append of one EFI_CERT_SHA256 entry, named sha256(file).auth; any other list type,
# EFI_CERT_X509 included, fails the setup: lib/dbx_check.sh dbx_payloads); without DBX_PAYLOADS every check is SKIP
# (with STRICT=1 a failure), never PASS.
# Host tools: tpm2_nvreadpublic, tpm2_nvread (tpm2-tools), swtpm, virt-fw-vars.

DBX_CHECKS="boot:dbx_install stage post-refused post boot:dbx_apply predicted-exact commit nv-unchanged rollback nothist"
# a request for a passphrase, recovery key or PIN of the disk on a console or in a journal (systemd-cryptsetup and
# cryptsetup's own prompt), not the ask-password units that start in every boot
DBX_PROMPT_RE='[Pp]lease enter (passphrase|recovery key|LUKS2 token PIN|PIN)|[Ee]nter passphrase for|[Rr]ecovery key for disk'
. "$TESTS_DIR/lib/dbx_check.sh"

declare -A DBX_DONE
dbx_res() { DBX_DONE[$1]=1; res n9 "$@"; }
# every check not written yet: FAIL with the reason the flow stopped (or SKIP), so the count of checks never changes
dbx_rest() { local c; for c in $DBX_CHECKS; do [ -n "${DBX_DONE[$c]:-}" ] || dbx_res "$c" "$1" "$2"; done; }

# dbx_boot <label> [boot_check args]: boot_check without its own result line; prints "PASS|FAIL <detail>"
dbx_boot() {
  local lb=$1 l; shift
  l=$(RESULTS=/dev/null; boot_check n9 "$lb" "$@" 2>/dev/null | grep -a -m1 "^TEST [^ ]* n9 boot:$lb ")
  [ -n "$l" ] && echo "$l" | cut -d' ' -f5- || echo "FAIL no boot_check line"
}

# dbx_down <label>: clean power-off; 1 when it did not finish (the guest is then stopped hard and the caller fails)
dbx_down() { vm_powerdown n9 "${DBX_POWERDOWN:-180}" && return 0; vm_stop n9; return 1; }
dbx_up() { DBX_SER_FROM=$(wc -l < "$(vm_serial n9)" 2>/dev/null || echo 0); vm_start n9 "$IMAGE" --sb on --enroll "${ENROLL:-auto}"; }
# dbx_post_done: before the harness acts on a boot it does not check with boot_check (the post boot) and powers it off,
# the health gate of that boot has ended: update-status Confirmed (on a blessed entry: boot-check.result PASS of this boot)
# and PID 1's "Finished foil-boot-check.service" in this boot's journal. A power-off inside the gate kills the oneshot and
# fails it ("Failed with result 'signal'"), which the next boot's check counts. Failed or timeout = 1. Sets DBX_PD.
dbx_post_done() {
  local t0 t c f; t0=$(date +%s); t=0
  while :; do
    c=$(CTL_T=10 ctl n9 reader update-status | grep -a -m1 -o 'confirmation: [A-Za-z]*' | cut -d' ' -f2)
    CTL_T=10 dbx_journal foil-boot-check.service postgate
    f=$(grep -a -c -E ' <[0-9]> systemd\[1\]: Finished foil-boot-check\.service' "$LOGS/postgate.txt" || true)
    t=$(( $(date +%s) - t0 ))
    DBX_PD="confirmation=${c:-?} finished=${f:-0} after ${t}s"
    [ "$c" = Confirmed ] && [ "${f:-0}" -ge 1 ] && return 0
    [ "$c" = Failed ] && { DBX_PD="exit=Failed $DBX_PD"; return 1; }
    [ "$t" -ge "${DBX_POST_DONE:-360}" ] && { DBX_PD="exit=timeout $DBX_PD"; return 1; }
    sleep 5
  done
}

# dbx_luks <label>: the LUKS2 header of /var from disk.raw into the array LK (key=value of dbx_host.py luks)
declare -A LK
dbx_luks() {
  local o k v; LK=(); o=$(python3 -I "$TESTS_DIR/lib/dbx_host.py" luks "$(vm_dir n9)/disk.raw" 2>&1)
  echo "$o" > "$LOGS/luks_$1.txt"
  case $o in setup:*) LK[err]=$o; return 1 ;; esac
  for k in $o; do v=${k#*=}; LK[${k%%=*}]=$v; done
}
# dbx_vars <label>: PK KEK db dbx of vars.fd into $LOGS/vars_<label>.txt (one line each + dbx_entries); a failed read
# or a missing PK/KEK/db line sets DBX_VERR[<label>] to "setup: vars <label>: ..." and returns 1 (every check that uses
# the read then fails with it, never compares two failed reads)
declare -A DBX_VERR
dbx_vars() {
  local f=$LOGS/vars_$1.txt rc=0
  python3 -I "$TESTS_DIR/lib/dbx_host.py" vars "$(vm_dir n9)/vars.fd" > "$f" 2>&1 || rc=$?
  if [ "$rc" = 0 ] && grep -q '^PK ' "$f" && grep -q '^KEK ' "$f" && grep -q '^db ' "$f" && grep -q '^dbx_entries=' "$f"; then
    DBX_VERR[$1]=""; return 0; fi
  DBX_VERR[$1]="setup: vars $1: rc=$rc $(head -c 200 "$f" | tr '\n' ' ')"; return 1
}
dbx_var_line() { grep -a "^$2 " "$LOGS/vars_$1.txt" | head -1; }

# expected attributes of the binding index: the bound value of the tree's foil-tpm-policy.h at this revision
dbx_nv_attrs_want() {
  python3 -I -c 'import re, sys
t = open(sys.argv[1]).read()
d = re.search(r"^#define FOIL_VAR_NV_ATTRS_DEFINE (0x[0-9a-fA-F]+)u?\s*$", t, re.M)
b = re.search(r"^#define FOIL_VAR_NV_ATTRS_BOUND \(FOIL_VAR_NV_ATTRS_DEFINE \| (0x[0-9a-fA-F]+)u \| (0x[0-9a-fA-F]+)u\)", t, re.M)
if not d or not b:
    sys.exit(1)
print("0x%08x" % (int(d.group(1), 16) | int(b.group(1), 16) | int(b.group(2), 16)))' \
    "$REPO_DIR/images/debian/mkosi/tools/foil-tpm-policy.h" 2>/dev/null
}

# dbx_nv <label>: the binding index 0x01B0F01B read with tpm2-tools from a COPY of the guest's swtpm state (the guest
# is off), own TCP ports; prints "name=<hex> attrs=<hex> data=<hex>" or "error <what>"
dbx_nv() {
  local d c p pc pid o
  d=$(vm_dir n9); c=$d/nvcopy.$1; : "${c:?}"
  rm -rf -- "$c"; cp -a "$d/tpm" "$c" || { echo "error copy"; return 1; }
  for p in $(seq 20); do p=$(free_port); pc=$((p + 1))
    python3 -I -c 'import socket, sys; s = socket.socket(); s.bind(("127.0.0.1", int(sys.argv[1]))); s.close()' "$pc" 2>/dev/null && break; done
  swtpm socket --tpm2 --tpmstate dir="$c" --server type=tcp,port="$p",bindaddr=127.0.0.1 --ctrl type=tcp,port="$pc",bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear --pid file="$c.pid" --log file="$LOGS/nv_$1.swtpm.log" --daemon \
    || { rm -rf -- "$c"; echo "error swtpm"; return 1; }
  local t="swtpm:host=127.0.0.1,port=$p"
  o=$(tpm2_nvreadpublic -T "$t" 0x01B0F01B 2>&1); echo "$o" > "$LOGS/nv_$1.public.txt"
  tpm2_nvread -T "$t" -C 0x01B0F01B -s 32 -o "$c.data" 0x01B0F01B > "$LOGS/nv_$1.read.txt" 2>&1
  local rr=$?
  pid=$(cat "$c.pid" 2>/dev/null); [ -n "$pid" ] && kill "$pid" 2>/dev/null
  local i; for i in $(seq 30); do [ -n "$pid" ] && [ -e "/proc/$pid" ] || break; sleep 0.2; done
  local name attrs data
  name=$(echo "$o" | awk '$1 == "name:" { print $2; exit }')
  attrs=$(echo "$o" | awk '/^ *attributes:/ { a = 1 } a && $1 == "value:" { print tolower($2); exit }')
  data=$( [ "$rr" = 0 ] && [ -s "$c.data" ] && od -An -tx1 -v "$c.data" | tr -d ' \n')
  rm -rf -- "$c" "$c.data" "$c.pid"
  [ "$rr" = 0 ] || { echo "error tpm2_nvread rc=$rr $(tr '\n' ' ' < "$LOGS/nv_$1.read.txt" | cut -c1-120)"; return 1; }
  echo "name=${name:-none} attrs=${attrs:-none} data=${data:-none}"
}

# dbx_lines <serial log> <from>: the lines after <from> through ser_strip, the stamp removed
dbx_lines() { ser_from "$1" "$2" | sed -e 's/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]\.[0-9][0-9][0-9] //'; }
# dbx_prompts <file>: request lines of a password / recovery key
dbx_prompts() { grep -a -c -E "$DBX_PROMPT_RE" "$1" || true; }
# dbx_unit_prompts <label>: prompt lines in this boot's journals of the unlock and the ask-password units (short; each
# must be read whole: the agent returns at most 2000 entries, agent/src/server.rs); prints "<count> <entries of each, with -truncated if cut>"
dbx_unit_prompts() {
  local u n=0 js="" f
  for u in foil-var-unlock.service systemd-ask-password-console.service systemd-ask-password-wall.service; do
    f=$LOGS/$1.${u%.service}.txt; dbx_journal "$u" "$1.${u%.service}"
    n=$((n + $(dbx_prompts "$f"))); js="$js${js:+,}$(dbx_jsum "$f")"
  done
  echo "$n $js"
}
# the full journal of a boot is longer than the agent returns (2000 entries): it is read for the record (its prompt lines
# count, its truncation is printed), the witnesses that must be whole are the serial and the unit journals
# dbx_jsum <journal file>: "<entries>" of foilctl's summary, "<entries>-truncated" when the agent cut the answer (it
# returns the newest entries; the early ones, those of the unlock, would be missing), "none" without a summary
dbx_jsum() {
  local l; l=$(grep -a -E '^-- [0-9]+ entries' "$1" | tail -n 1)
  case $l in '') echo none ;; *'(truncated)'*) echo "$(echo "$l" | cut -d' ' -f2)-truncated" ;; *) echo "$l" | cut -d' ' -f2 ;; esac
}
# dbx_journal <unit> <label>: this boot's journal of the unit into $LOGS/<label>.txt
dbx_journal() { ctl n9 controller --limit 2000 --unit "$1" journal > "$LOGS/$2.txt" 2>&1; }

scenario_dbx() {
  local NODE=n9 d ser
  channel_need || { dbx_rest SKIP "CHANNEL not set"; return 0; }
  # ---- input: the one payload of the CI history (PSHA, PSHA_E; lib/dbx_check.sh)
  if [ -z "${DBX_PAYLOADS:-}" ]; then dbx_rest SKIP "no payload names (DBX_PAYLOADS not set)"; return 0; fi
  local PSHA PSHA_E DBX_PBAD t
  if ! dbx_payloads "$DBX_PAYLOADS"; then dbx_rest FAIL "$DBX_PBAD"; return 0; fi
  local miss=""; for t in tpm2_nvreadpublic tpm2_nvread swtpm virt-fw-vars; do command -v "$t" >/dev/null || miss="$miss $t"; done
  local NVW; NVW=$(dbx_nv_attrs_want)
  # control of the prompt matcher on fixed lines: it sees each request and not the units of every boot
  local pc=0 l
  for l in 'Please enter passphrase for disk var (var):' 'Please enter recovery key for disk var (var):' 'Enter passphrase for /dev/vda5:'; do
    [ "$(printf '%s\n' "$l" | grep -a -c -E "$DBX_PROMPT_RE")" = 1 ] && pc=$((pc + 1)); done
  [ "$(printf '%s\n' 'Started systemd-ask-password-wall.path - Forward Password Requests to Wall Directory Watch.' | grep -a -c -E "$DBX_PROMPT_RE")" = 0 ] && pc=$((pc + 1))
  local PCTL="prompt-matcher control $pc/4"

  # ---- install: release 1, ApplyConfig (network, channel), no result lines of the helpers
  vm_stop n9 --wipe; d=$(vm_dir n9); ser=$(vm_serial n9); : "${d:?}"
  DBX_SER_FROM=0
  vm_start n9 "$IMAGE" --sb on --enroll "${ENROLL:-auto}"
  vm_wait_api n9 "${API_TIMEOUT:-600}" || { dbx_rest FAIL "install: no API in ${API_TIMEOUT:-600}s"; vm_stop n9 --wipe; return 0; }
  local g ng rr b0
  g=$(node_gen)
  ctl n9 controller --hostname harness-n9 --mac "$(vm_mac n9)" --dhcp --ntp "$NTP" $(channel_args) \
    --expected-generation "${g:-1}" apply > "$LOGS/apply_n9.txt"
  ng=$(grep -m1 -o 'generation: [0-9]*' "$LOGS/apply_n9.txt" | cut -d' ' -f2); rr=$(grep -m1 -o 'reboot_required: [a-z]*' "$LOGS/apply_n9.txt" | cut -d' ' -f2)
  if [ -z "$ng" ]; then dbx_rest FAIL "install: ApplyConfig: $(tr -s ' \n' ' ' < "$LOGS/apply_n9.txt" | cut -c1-200)"; vm_stop n9 --wipe; return 0; fi
  if [ "$rr" = true ]; then b0=$(vm_boot_id n9); ctl n9 controller --reason "harness: reboot_required" reboot > /dev/null
    vm_wait_new_boot n9 "$b0" "${API_TIMEOUT:-600}" || { dbx_rest FAIL "install: no boot after the config reboot"; vm_stop n9 --wipe; return 0; }; fi
  local bi; bi=$(dbx_boot dbx_install --version "$BASE_VERSION" --usrhash "$(node_want_usrhash "$BASE_VERSION")")
  dbx_journal foil-var-unlock.service unlock_install; local mi; mi=$(dbx_matched "$LOGS/unlock_install.txt")

  # ---- (d) on release 1, before any stage: refused, other slot unknown
  local pd; pd=$(ctl n9 operator --expect-booted "$BASE_VERSION" --variable dbx --sha256 "$PSHA" --reason "harness: dbx on 1" secureboot-post \
    | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  local okd=0; [ "$pd" = 'code: FailedPrecondition message: "other-slot-unknown: 0 other release(s) with tries left on /boot/EFI/Linux"' ] && okd=1

  # ---- stage: release 2, own reboot, the dbx gate answered "no dbx update open"
  local p sv; p=$(node_stage "$AB_VERSION")
  dbx_journal "foil-var-epoch@dbxgate-booted.service" dbxgate; local gate; gate=$(grep -a -c 'foil-var-epoch: ok: no dbx update open' "$LOGS/dbxgate.txt" || true)
  if [ "$p" = Staged ]; then
    b0=$(vm_boot_id n9); ctl n9 controller --expect-staged "$AB_VERSION" --reason "harness: dbx stage" reboot > "$LOGS/dbx_stage.rpc.txt"
    # the previous boot holds the refusal on release 1 above: its oneshot failed by design (refused = exit 1). boot_check
    # takes --prev failed here only, and the previous boot must hold exactly that unit's two failure lines of PID 1
    # (dbx_prev_only, the file boot_check saved: $LOGS/dbx_stage_n9.prev1.txt); anything else there fails the check
    if vm_wait_new_boot n9 "$b0" "${API_TIMEOUT:-600}"; then sv=$(dbx_boot dbx_stage --prev failed --version "$AB_VERSION" --usrhash "$(node_want_usrhash "$AB_VERSION")")
    else sv="FAIL no new boot"; fi
  else sv="FAIL phase=${p:-none}"; fi
  local pu="foil-var-epoch@dbx-$PSHA.service" po0; po0=$(dbx_prev_only "$LOGS/dbx_stage_n9.prev1.txt" "$pu")
  local pdet="previous boot: failed starts of PID 1 only $pu x2 (Failed with result, Failed to start): $([ "$po0" = 1 ] && echo yes || echo no), prev1 dbx_stage_n9.prev1.txt"
  if [ "${sv%% *}" = PASS ] && [ "${gate:-0}" -ge 1 ] && [ "$po0" = 1 ]; then dbx_res stage PASS "Staged $AB_VERSION, gate 'no dbx update open' x$gate; $pdet; boot: ${sv#PASS }"
  else dbx_res stage FAIL "gate x${gate:-0}; $pdet; boot: $sv"; dbx_rest FAIL "not reached: stage failed"; vm_stop n9 --wipe; return 0; fi

  # ---- (a) (b) (c) on release 2, then the one line of post-refused
  local pa pb pc2 zero
  zero=0000000000000000000000000000000000000000000000000000000000000000
  pa=$(ctl n9 reader --expect-booted "$AB_VERSION" --variable dbx --sha256 "$PSHA" secureboot-post | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  pb=$(ctl n9 operator --expect-booted "$AB_VERSION" --variable dbx --sha256 "$zero" secureboot-post | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  pc2=$(ctl n9 operator --expect-booted "$AB_VERSION" --variable db --sha256 "$PSHA" secureboot-post | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  local okr=1 why=""
  [ "$okd" = 1 ] || { okr=0; why="$why d"; }
  echo "$pa" | grep -q -E "$CODE_DENIED" || { okr=0; why="$why a"; }
  echo "$pb" | grep -q -E '^code: FailedPrecondition message: "payload-not-in-image: ' || { okr=0; why="$why b"; }
  [ "$pc2" = 'code: FailedPrecondition message: "db-not-in-alpha5: only dbx is updated in this release line, nothing written"' ] || { okr=0; why="$why c"; }
  # no intent after any refusal: the dbx of vars.fd does not hold the payload's entry (read at the power-off below)

  # ---- off 1: header before any post (exactly one token, id 0, systemd-tpm2), the LUKS UUID, the NV index, the variables
  if ! dbx_down off1; then dbx_rest FAIL "off1: the clean power-off did not finish"; vm_stop n9 --wipe; return 0; fi
  dbx_luks off1; local L1="tokens=${LK[tokens]:-?} keyslots=${LK[keyslots]:-?} untokened=${LK[untokened]:-?} ${LK[err]:-}" U0=${LK[uuid]:-}
  local okA0=0; [ "${LK[tokens]:-}" = 0:systemd-tpm2 ] && [ "${LK[untokened]:-}" = - ] && okA0=1
  local NV0="error tools:$miss" NV1="error tools:$miss" NV2="error tools:$miss"; [ -z "$miss" ] && NV0=$(dbx_nv off1)
  dbx_vars off1 || true; local h1s
  h1s=$(python3 -I "$TESTS_DIR/lib/dbx_host.py" has "$d/vars.fd" sha256 "$PSHA_E")
  [ "$h1s" = 0 ] || { okr=0; why="$why dbx-written(sha256=$h1s)"; }
  local rdet="d: $pd; a: $pa; b: $pb; c: $pc2; dbx after the refusals: sha256-entry=$h1s"
  if [ -n "${DBX_VERR[off1]}" ]; then dbx_res post-refused FAIL "${DBX_VERR[off1]}; $rdet"
  elif [ "$okr" = 1 ]; then dbx_res post-refused PASS "$rdet"; else dbx_res post-refused FAIL "$rdet | failed:$why"; fi
  if [ "${bi%% *}" = PASS ] && [ "$mi" = current ] && [ "$okA0" = 1 ]; then
    dbx_res boot:dbx_install PASS "matched=$mi; header at off1: $L1; boot: ${bi#PASS }"
  else dbx_res boot:dbx_install FAIL "matched=$mi; header at off1 (want exactly 0:systemd-tpm2, no untokened slot): $L1; boot: $bi"; fi
  if [ "$okA0" != 1 ]; then dbx_rest FAIL "not reached: the header before the post is not exactly one TPM2 token id 0 ($L1)"; vm_stop n9 --wipe; return 0; fi

  # ---- post on release 2; off 2: dbx not written by the post
  dbx_up; vm_wait_api n9 "${API_TIMEOUT:-600}" || { dbx_rest FAIL "no API after off1"; vm_stop n9 --wipe; return 0; }
  dbx_post_done || { dbx_rest FAIL "post: the boot did not end its health gate before the post ($DBX_PD)"; vm_stop n9 --wipe; return 0; }
  local po; po=$(ctl n9 operator --expect-booted "$AB_VERSION" --variable dbx --sha256 "$PSHA" --reason "harness: dbx post" secureboot-post | tr -s ' \n' ' ' | cut -c1-400)
  dbx_journal "foil-var-epoch@dbx-$PSHA.service" post
  if ! dbx_down off2; then dbx_rest FAIL "off2: the clean power-off did not finish"; vm_stop n9 --wipe; return 0; fi
  dbx_vars off2 || true; local h2s; h2s=$(python3 -I "$TESTS_DIR/lib/dbx_host.py" has "$d/vars.fd" sha256 "$PSHA_E")
  local dbx1 dbx0; dbx0=$(dbx_var_line off1 dbx); dbx1=$(dbx_var_line off2 dbx)
  if [ -n "${DBX_VERR[off1]}${DBX_VERR[off2]}" ]; then
    dbx_res post FAIL "${DBX_VERR[off1]}${DBX_VERR[off1]:+; }${DBX_VERR[off2]}; answer: $po; health gate ended before the post: $DBX_PD"; dbx_rest FAIL "not reached: post failed"; vm_stop n9 --wipe; return 0
  elif echo "$po" | grep -q "dbx update $PSHA posted on release $AB_VERSION: " && [ "$h2s" = 0 ] && [ "$dbx0" = "$dbx1" ]; then
    dbx_res post PASS "$(echo "$po" | grep -o "dbx update $PSHA posted on release [^\"]*" | head -1); dbx unchanged at the post (${dbx1:-no dbx}); health gate ended before the post: $DBX_PD"
  else dbx_res post FAIL "answer: $po; sha256-entry after the post=$h2s; dbx off1=[${dbx0:-none}] off2=[${dbx1:-none}]; health gate ended before the post: $DBX_PD"; dbx_rest FAIL "not reached: post failed"; vm_stop n9 --wipe; return 0; fi

  # ---- the apply boot F
  dbx_up; local bF; bF=$(dbx_boot dbx_apply --version "$AB_VERSION" --usrhash "$(node_want_usrhash "$AB_VERSION")")
  dbx_journal foil-var-selfenroll.service apply; local io pred; io=$(dbx_intent_order "$LOGS/apply.txt"); pred=$(dbx_predicted "$LOGS/apply.txt")
  ser_from "$ser" "$DBX_SER_FROM" > "$LOGS/serial_F.log"
  if ! dbx_down off3; then dbx_res boot:dbx_apply FAIL "off3: the clean power-off did not finish"; dbx_rest FAIL "not reached: off3"; vm_stop n9 --wipe; return 0; fi
  dbx_luks off3; local L3="tokens=${LK[tokens]:-?} tpm2_pcrs=${LK[tpm2_pcrs]:-?} keyslots=${LK[keyslots]:-?} untokened=${LK[untokened]:-?} ${LK[err]:-}"
  local tid tprime=""; tid=${LK[tpm2_ids]:-}
  case $tid in 0,[1-9]|0,[1-9][0-9]) tprime=${tid#0,} ;; esac
  local pcT=${LK[tpm2_pcrs]:-}; pcT=$(echo "$pcT" | tr ',' '\n' | grep "^$tprime:" | cut -d: -f2)
  dbx_vars off3 || true; local h3s; h3s=$(python3 -I "$TESTS_DIR/lib/dbx_host.py" has "$d/vars.fd" sha256 "$PSHA_E")
  if [ -z "${DBX_VERR[off3]}" ] && [ "${bF%% *}" = PASS ] && [ "$io" = 1 ] && [ -n "$pred" ] && [ "${LK[tpm2]:-}" = 2 ] && [ -n "$tprime" ] && [ "${LK[untokened]:-}" = - ] \
     && [ "$pcT" = 7+12 ] && [ "$h3s" = 1 ]; then
    dbx_res boot:dbx_apply PASS "intent order=1 pred7=$pred; order before systemd-pcrphase-sysinit: NINV (unit Before=, foil-var-selfenroll.service :14; no monotonic time in the journal API); header: tpm2=2 T=0 T'=$tprime pcrs=$pcT; dbx has the entry; boot: ${bF#PASS }"
  else dbx_res boot:dbx_apply FAIL "${DBX_VERR[off3]}${DBX_VERR[off3]:+; }order before systemd-pcrphase-sysinit: NINV (unit Before=, foil-var-selfenroll.service :14; no monotonic time in the journal API); intent order=$io pred7=${pred:-none}; header: tpm2=${LK[tpm2]:-?} ids=${tid:-?} T' pcrs=${pcT:-?} $L3; sha256-entry=$h3s; boot: $bF"
    dbx_rest FAIL "not reached: the apply boot failed"; vm_stop n9 --wipe; return 0; fi

  # ---- the predicted boot G (before the commit): T' opened /var, then the commit runs in it
  dbx_up; local bG; bG=$(dbx_boot dbx_predicted --version "$AB_VERSION" --usrhash "$(node_want_usrhash "$AB_VERSION")")
  local bidG; bidG=$(vm_boot_id n9)
  varprot_wait n9 "$LOGS/varprot_G.txt" bind_state || true
  local otG=${VP[bind.opened_token]:-none} vbG=${VP[bind.boot_id]:-none}
  dbx_journal foil-var-unlock.service unlock_G; local mG; mG=$(dbx_matched "$LOGS/unlock_G.txt")
  local i cm=0; for i in $(seq 30); do dbx_journal "foil-var-epoch@dbxcommit-$AB_VERSION.service" commit
    cm=$(grep -a -c -F "ok: dbx update committed: T' (token $tprime) kept" "$LOGS/commit.txt" || true); [ "${cm:-0}" -ge 1 ] && break; sleep 10; done
  local ce; ce=$(grep -a -c -F "early phase of this boot: T' (token $tprime) of the dbx update opened /var" "$LOGS/commit.txt" || true)
  ctl n9 controller --limit 3000 journal > "$LOGS/journal_G.txt" 2>&1
  ser_from "$ser" "$DBX_SER_FROM" > "$LOGS/serial_G.log"
  local qG=$(( $(dbx_prompts "$LOGS/serial_G.log") + $(dbx_prompts "$LOGS/journal_G.txt") )) jG uG; jG=$(dbx_jsum "$LOGS/journal_G.txt"); uG=$(dbx_unit_prompts prompts_G); qG=$((qG + ${uG%% *}))
  if ! dbx_down off4; then dbx_rest FAIL "off4: the clean power-off did not finish"; vm_stop n9 --wipe; return 0; fi
  dbx_luks off4; local L4="tokens=${LK[tokens]:-?} keyslots=${LK[keyslots]:-?} untokened=${LK[untokened]:-?} recovery=${LK[recovery]:-?} ${LK[err]:-}"
  local U4=${LK[uuid]:-} t4=${LK[tpm2]:-} id4=${LK[tpm2_ids]:-} un4=${LK[untokened]:-}
  dbx_vars off4 || true; [ -z "$miss" ] && NV1=$(dbx_nv off4)
  local v34=0; [ -z "${DBX_VERR[off3]}${DBX_VERR[off4]}" ] && grep -q '^dbx ' "$LOGS/vars_off3.txt" && grep -q '^dbx ' "$LOGS/vars_off4.txt" && cmp -s <(grep -v '^dbx_entries' "$LOGS/vars_off3.txt") <(grep -v '^dbx_entries' "$LOGS/vars_off4.txt") && [ -s "$LOGS/vars_off3.txt" ] && v34=1
  local cdet="committed x${cm:-0}, early T' line x${ce:-0}; header off4: tpm2=$t4 ids=$id4 uuid $([ "$U4" = "$U0" ] && echo same || echo "$U0->$U4"); $L4; boot G: $bG"
  if [ "${cm:-0}" -ge 1 ] && [ "${ce:-0}" -ge 1 ] && [ "$t4" = 1 ] && [ "$id4" = "$tprime" ] && [ "$(dbx_uuid_equal "$U4" "$U0")" = 1 ] \
     && [ "$un4" = - ] && [ "${bG%% *}" = PASS ]; then dbx_res commit PASS "$cdet"; else dbx_res commit FAIL "$cdet"; fi

  # ---- the boot after the commit H
  dbx_up; local bH; bH=$(dbx_boot dbx_after_commit --version "$AB_VERSION" --usrhash "$(node_want_usrhash "$AB_VERSION")")
  local bidH; bidH=$(vm_boot_id n9)
  varprot_wait n9 "$LOGS/varprot_H.txt" bind_state || true
  local otH=${VP[bind.opened_token]:-none} vbH=${VP[bind.boot_id]:-none}
  dbx_journal foil-var-unlock.service unlock_H; local mH; mH=$(dbx_matched "$LOGS/unlock_H.txt")
  ctl n9 controller --limit 3000 journal > "$LOGS/journal_H.txt" 2>&1
  ser_from "$ser" "$DBX_SER_FROM" > "$LOGS/serial_H.log"
  local qH=$(( $(dbx_prompts "$LOGS/serial_H.log") + $(dbx_prompts "$LOGS/journal_H.txt") )) jH uH; jH=$(dbx_jsum "$LOGS/journal_H.txt"); uH=$(dbx_unit_prompts prompts_H); qH=$((qH + ${uH%% *}))
  # predicted-exact: the token order on G, the boot after the commit opened by T' alone, the same PCR 7 inputs, no prompt
  local pdet="G boot_id=$bidG id(T)=0 tprime=$tprime opened_token=$otG bind.boot_id=$vbG matched=$mG pred7=${pred:-none};"
  pdet="$pdet H boot_id=$bidH opened_token=$otH bind.boot_id=$vbH matched=$mH; header off4: tpm2=$t4 ids=$id4 recovery=${LK[recovery]:-?};"
  pdet="$pdet PK/KEK/db/dbx of vars.fd off3 (G boots from it) == off4 (H boots from it): $v34 (SecureBoot is volatile, not in vars.fd);"
  pdet="$pdet prompts G=$qG H=$qH (serial + unit journals, entries G=${uG#* } H=${uH#* }; full journal for the record G=$jG H=$jH; $PCTL); boot H: $bH"
  local px=""
  [ "$pc" = 4 ] || px="$px matcher-control"
  [ -n "$tprime" ] && [ "$tprime" -gt 0 ] && [ "$otG" = "$tprime" ] && [ "$vbG" = "$bidG" ] && [ -n "$bidG" ] || px="$px token-order"
  [ "$mG" = history ] && [ "$mH" = history ] || px="$px matched"
  [ "$otH" = "$tprime" ] && [ "$vbH" = "$bidH" ] && [ "$t4" = 1 ] && [ "$id4" = "$tprime" ] || px="$px after-commit-token"
  [ -z "${DBX_VERR[off3]}${DBX_VERR[off4]}" ] || px="$px ${DBX_VERR[off3]}${DBX_VERR[off3]:+;}${DBX_VERR[off4]}"
  [ "$v34" = 1 ] || px="$px vars"
  # every token of the header after the commit is TPM2 or a recovery key (a recovery key only with 0 prompts, below)
  [ -z "$(echo "${LK[tokens]:-x}" | tr ',' '\n' | grep -v -E '^[0-9]+:(systemd-tpm2|systemd-recovery)$')" ] || px="$px foreign-token"
  [ "$qG" = 0 ] && [ "$qH" = 0 ] || px="$px prompts"
  case "${uG#* },${uH#* }" in *truncated*) px="$px unit-journal-truncated" ;; esac
  case ",${uG#* },${uH#* }," in *,none,*) px="$px unit-journal-no-summary" ;; esac
  [ "${bH%% *}" = PASS ] || px="$px boot-H"
  # a reading that is not there (no record, no boot id, no T') = not shown = NINV; a reading that differs = FAIL
  local ninv=""
  { [ -z "$tprime" ] || [ -z "$bidG" ] || [ -z "$bidH" ] || [ "$otG" = none ] || [ "$otH" = none ] || [ "$mG" = none ] || [ "$mH" = none ] \
    || [ -n "${DBX_VERR[off3]}${DBX_VERR[off4]}" ] || [[ "${uG#* },${uH#* }" == *truncated* || ",${uG#* },${uH#* }," == *,none,* ]]; } && ninv="NINV: "
  if [ -z "$px" ]; then dbx_res predicted-exact PASS "$pdet"; else dbx_res predicted-exact FAIL "${ninv}failed:$px; $pdet"; fi

  # ---- rollback to release 1 with the new dbx
  b0=$(vm_boot_id n9)
  local rbo; rbo=$(ctl n9 controller --expect-booted "$AB_VERSION" --reason "harness: dbx rollback" rollback | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  local bR="FAIL no new boot"; vm_wait_new_boot n9 "$b0" "${API_TIMEOUT:-600}" && bR=$(dbx_boot dbx_rollback --version "$BASE_VERSION" --usrhash "$(node_want_usrhash "$BASE_VERSION")")
  dbx_journal foil-var-unlock.service unlock_R; local mR; mR=$(dbx_matched "$LOGS/unlock_R.txt")
  if ! dbx_down off5; then dbx_rest FAIL "off5: the clean power-off did not finish"; vm_stop n9 --wipe; return 0; fi
  dbx_luks off5; local t5=${LK[tpm2]:-}; dbx_vars off5 || true; [ -z "$miss" ] && NV2=$(dbx_nv off5)
  local dbx3 dbx5; dbx3=$(dbx_var_line off3 dbx); dbx5=$(dbx_var_line off5 dbx)
  if [ -z "${DBX_VERR[off3]}${DBX_VERR[off5]}" ] && [ "${bR%% *}" = PASS ] && [ "$mR" = history ] && [ "$t5" = 1 ] && [ -n "$dbx3" ] && [ "$dbx3" = "$dbx5" ]; then
    dbx_res rollback PASS "${rbo:-accepted}; matched=$mR; header tpm2=$t5; dbx off5 == off3; boot: ${bR#PASS }"
  else dbx_res rollback FAIL "${DBX_VERR[off3]}${DBX_VERR[off3]:+; }${DBX_VERR[off5]}${DBX_VERR[off5]:+; }${rbo:-accepted}; matched=$mR; header tpm2=${t5:-?}; dbx off3=[${dbx3:-none}] off5=[${dbx5:-none}]; boot: $bR"; fi

  # ---- nv-unchanged: name, attributes and data of the binding index at off1, off4, off5
  local nd="want attrs=${NVW:-none} (foil-tpm-policy.h at this revision); off1: $NV0; off4: $NV1; off5: $NV2"
  if [ -z "$NVW" ]; then dbx_res nv-unchanged FAIL "setup: FOIL_VAR_NV_ATTRS_DEFINE/BOUND not parsed in foil-tpm-policy.h; $nd"
  elif [ -n "$miss" ]; then dbx_res nv-unchanged FAIL "missing tools:$miss"
  elif [ "$NV0" = "$NV1" ] && [ "$NV0" = "$NV2" ] && [[ $NV0 =~ ^name=[0-9a-f]{8,}\ attrs=(0x[0-9a-f]{8})\ data=[0-9a-f]{64}$ ]] \
       && [ "${BASH_REMATCH[1]}" = "$NVW" ]; then dbx_res nv-unchanged PASS "$nd"
  else dbx_res nv-unchanged FAIL "$nd"; fi

  # ---- nothist: a dbx entry in no history, written offline into the guest's own vars.fd
  local nh nhd="" nok=0 vf=$d/vars.fd
  nh=$(printf 'foilbird harness dbx entry in no history' | sha256sum | cut -c1-64)
  [ "$nh" != "$PSHA_E" ] || nhd="the hash is the payload's"
  [ -n "$nhd" ] || python3 -I "$TESTS_DIR/lib/dbx_host.py" nothist-file "$vf" "$nh" "$(cat "$KEYS/sb/owner.guid")" "$d/nothist.dbx" > "$LOGS/nothist_file.txt" 2>&1 \
    || nhd="$(cat "$LOGS/nothist_file.txt")"
  if [ -z "$nhd" ]; then
    cp "$vf" "$d/vars.before.fd"
    virt-fw-vars --input "$vf" --set-dbx "$d/nothist.dbx" --output "$d/vars.new.fd" > "$LOGS/nothist_vfv.txt" 2>&1 \
      || nhd="virt-fw-vars: $(tail -n 2 "$LOGS/nothist_vfv.txt" | tr '\n' ' ' | cut -c1-200)"
  fi
  [ -n "$nhd" ] || nhd=$(python3 -I "$TESTS_DIR/lib/dbx_host.py" nothist-check "$d/vars.before.fd" "$d/vars.new.fd" "$nh" 2>&1) && case $nhd in dbx_before=*) nok=1 ;; esac
  if [ "$nok" != 1 ]; then dbx_res nothist FAIL "setup: ${nhd#setup: }"; vm_stop n9 --wipe; return 0; fi
  mv -f "$d/vars.new.fd" "$vf"; rm -f "$d/vars.before.fd" "$d/nothist.dbx"
  # two boots, each: exit 3 of the boot check, one kernel start and no restart, the unlock once, one code 4 console line
  local nb c x3 kb rs us cl nr=""
  for nb in 1 2; do
    dbx_up
    if vm_wait_serial n9 'boot-check: committed entry, /var not opened \(code 4\): no reboot, diagnostics only' "${API_TIMEOUT:-600}" "$DBX_SER_FROM"; then x3=1; else x3=0; fi
    sleep "${NOVAR_WATCH_DBX:-60}"
    dbx_lines "$ser" "$DBX_SER_FROM" > "$LOGS/nothist_$nb.serial.log"
    kb=$(grep -a -c -E 'Linux version [0-9]' "$LOGS/nothist_$nb.serial.log" || true)
    rs=$(grep -a -c -E 'reboot: Restarting system|systemd-shutdown\[1\]: Rebooting' "$LOGS/nothist_$nb.serial.log" || true)
    us=$(novar_unlock_starts "$LOGS/nothist_$nb.serial.log")
    # one console line of foil-var-report, code 4 with the tail, the line ending there or in a kernel message (novar_r5,
    # lib/serial.sh): the verdict is its status, its counts go to the detail in every case
    if c=$(novar_r5 "$LOGS/nothist_$nb.serial.log"); then cl=1; else cl=0; nok=0; fi
    nr="$nr boot$nb: exit3=$x3 kernels=${kb:-0} restarts=${rs:-0} unlock=${us:-0} code4-lines=${c% *}/${c#* };"
    [ "$x3" = 1 ] && [ "${kb:-0}" = 1 ] && [ "${rs:-0}" = 0 ] && [ "${us:-0}" = 1 ] && [ "$cl" = 1 ] || nok=0
    # between the two boots: QMP quit, not ACPI (this boot masks systemd-logind, nobody handles the power button);
    # vars.fd with the entry and the swtpm state go to boot 2
    if [ "$nb" = 1 ] && ! vm_quit n9 "${DBX_QUIT:-30}"; then
      vm_stop n9; dbx_res nothist FAIL "the stop by QMP quit between the two boots did not finish: $VM_QUIT_WHY;$nr"; vm_stop n9 --wipe; return 0
    fi
  done
  [ "$nok" = 1 ] && dbx_res nothist PASS "${nhd};$nr" || dbx_res nothist FAIL "${nhd};$nr"
  dbx_rest FAIL "not written"
  if [ "${KEEP:-0}" = 1 ]; then vm_stop n9; else vm_stop n9 --wipe; fi
}
