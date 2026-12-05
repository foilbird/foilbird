# SPDX-License-Identifier: Apache-2.0
# Steps of the scenarios after ApplyConfig on the node $NODE (sourced after node.sh; bash). Each step is one phase of
# the release test of a Kubernetes node (A/B, rollback, T7, epoch) for one guest without Kubernetes: the same RPCs
# and expectations; refusal codes and record names from lib/codes.sh. Every boot change ends with boot_check (lib/check.sh)
# against the expected version and its usrhash (release 1: IMAGE; the others: the channel's UKI, listed in the signed
# SHA256SUMS), health Pass without exceptions. A step marks the node (node_set_state) only when it ends in the state
# the next step starts from.
# Releases (environment): BASE_VERSION (1, the IMAGE), AB_VERSION (2: same commit, version only), T7_VERSION (3: a
# release whose boot check fails, see tests/README.md), EPOCH_VERSION (4: PCR epoch EPOCH 2, min version 4).

AB_VERSION=${AB_VERSION:-2}; T7_VERSION=${T7_VERSION:-3}; EPOCH_VERSION=${EPOCH_VERSION:-4}; EPOCH=${EPOCH:-2}
BASE_VERSION=${BASE_VERSION:-1}

# step_release_needed <V>: the channel lists release V, else one FAIL line
step_release_needed() { channel_has "$1" && return 0; res "$NODE" "release-$1" FAIL "release $1 not in CHANNEL $CHANNEL"; return 1; }

# A/B: stage AB_VERSION, reboot with --expect-staged; booted AB_VERSION, Confirmed, the agent's audit line; `foilctl
# events -f` follows the same stage and reboot from before the stage (cli-events, lib/smoke.sh; no reboot of its own;
# the reboot waits up to 15 s for its row stage STAGED, events -f polls once a second)
node_step_ab() {
  local v=$AB_VERSION p; step_release_needed "$v" || return 1
  events_start "$NODE"
  p=$(node_stage "$v")
  [ "$p" = Staged ] || { events_stop; res "$NODE" stage FAIL "release $v: phase=${p:-none}"; return 1; }
  res "$NODE" stage PASS "Staged $v"
  events_wait_staged
  node_reboot ab controller --expect-staged "$v" --reason "harness: A/B $BASE_VERSION->$v" reboot || { events_stop; return 1; }
  boot_check "$NODE" ab --version "$v" --usrhash "$(node_want_usrhash "$v")"
  events_check "$NODE"
  local a; a=$(ctl "$NODE" controller --unit foil-agent.service --limit 2000 journal | audit_confirmed "$v" | cut -c1-200)
  [ -n "$a" ] && res "$NODE" audit PASS "$a" || res "$NODE" audit FAIL "no 'update confirmed version=$v' in the foil-agent journal"
  [ "$(node_booted)" = "$v" ] && node_set_state ab
}

# Rollback AB_VERSION -> BASE_VERSION by the operator RPC; a wrong expect_booted is refused first
node_step_rollback() {
  local neg; neg=$(ctl "$NODE" controller --expect-booted "$BASE_VERSION" --reason "harness: negative" rollback \
    | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  echo "$neg" | grep -q -E "$CODE_EXPECT_MISMATCH" && res "$NODE" negative PASS "expect_booted=$BASE_VERSION: $neg" \
    || res "$NODE" negative FAIL "expect_booted=$BASE_VERSION: ${neg:-accepted}"
  node_reboot rollback controller --expect-booted "$AB_VERSION" --reason "harness: rollback $AB_VERSION->$BASE_VERSION" rollback || return 1
  boot_check "$NODE" rollback --version "$BASE_VERSION" --usrhash "$(node_want_usrhash "$BASE_VERSION")"
  local ri; ri=$(rollback_block "$LOGS/rollback_$NODE.us.txt")
  echo "$ri" | grep -q -E "$RB_OPERATOR" && res "$NODE" record PASS "${ri:0:400}" || res "$NODE" record FAIL "no Operator rollback record: ${ri:-none}"
  [ "$(node_booted)" = "$BASE_VERSION" ] && node_set_state rollback
}

# T7: stage the broken release, reboot into it; the node must come back to BASE_VERSION by itself (boot counting: three
# failed boot checks), without a Rollback RPC; staging the abandoned release again is refused
node_step_t7() {
  local v=$T7_VERSION p; step_release_needed "$v" || return 1
  p=$(node_stage "$v")
  [ "$p" = Staged ] || { res "$NODE" stage FAIL "release $v: phase=${p:-none}"; return 1; }
  res "$NODE" stage PASS "Staged $v (broken release)"
  local ser l0 t0 seen="" b c i; ser=$(vm_serial "$NODE"); l0=$(wc -l < "$ser"); t0=$(date +%s)
  ctl "$NODE" controller --expect-staged "$v" --reason "harness: T7 broken release" reboot > "$LOGS/t7.rpc.txt"
  for i in $(seq 1 $(( ${T7_TIMEOUT:-1800} / 10 ))); do
    sleep 10
    b=$(node_booted 2>/dev/null); c=$(CTL_T=10 node_us 2>/dev/null | grep -m1 -o 'confirmation: [A-Za-z]*' | cut -d' ' -f2)
    [ "$b$c" != "$seen" ] && { log "T7 +$(( $(date +%s) - t0 ))s booted=${b:-?} ${c:-?}"; seen="$b$c"; }
    [ "$b" = "$BASE_VERSION" ] && [ "$c" = Confirmed ] && [ $(( $(date +%s) - t0 )) -gt 120 ] && break
  done
  local dt=$(( $(date +%s) - t0 )) tries ri
  ser_from "$ser" "$l0" > "$LOGS/t7.serial.log"
  tries=$(grep -a -c 'boot-check FAIL' "$LOGS/t7.serial.log")
  node_us > "$LOGS/t7_us.txt"; ri=$(rollback_block "$LOGS/t7_us.txt")
  # Expected path: the gate's timeout, not a fail-fast. The T7 overlay fails foil-config, which is not a hard failure of the
  # gate (hard: usr-verity, var-mounted, kubelet-crashloop, gpu; agent main.rs), and there is no kubelet without a join,
  # so each of the three tries waits the gate's 300 s (foil-agent boot-check --timeout). The node is back on BASE_VERSION
  # within [3 x 300, 3 x (300 + T7_BOOT_MAX)] s of the reboot, T7_BOOT_MAX (default 60) for shutdown + boot + API per try
  # (seen: about 10 s); faster is a fail-fast that must not happen here, slower is a FAIL too.
  local lo=900 hi=$(( 3 * (300 + ${T7_BOOT_MAX:-60}) )) at; at=$(echo "$ri" | grep -oE 'attempts: [0-9]+' | head -1 | cut -d' ' -f2)
  if [ "$b" = "$BASE_VERSION" ] && [ "$c" = Confirmed ] && echo "$ri" | grep -q -E "$RB_EXHAUSTED" && [ "${at:-}" = 3 ] &&
     [ "$dt" -ge $lo ] && [ "$dt" -le $hi ]; then
    res "$NODE" rollback PASS "back to $BASE_VERSION by itself in ${dt}s (window ${lo}-${hi}s: 3 gate timeouts), boot-check FAIL on serial: $tries; $(echo "$ri" | grep -oE 'reason_code: [A-Za-z]+|attempts: [0-9]+' | paste -sd' ')"
  else
    res "$NODE" rollback FAIL "booted=${b:-?} ${c:-?} after ${dt}s (window ${lo}-${hi}s), attempts=${at:-?}, boot-check FAIL on serial: $tries; ${ri:-no rollback record}"
    return 1
  fi
  boot_check "$NODE" t7_after --prev failed --version "$BASE_VERSION" --usrhash "$(node_want_usrhash "$BASE_VERSION")"
  local re rp
  re=$(ctl "$NODE" controller --target "$v" stage | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  sleep 5; rp=$(node_us | sed -n '/stage: Some/,/boot: Some/p' | grep -oE 'phase: [A-Za-z]+|error: [A-Za-z_]+|STAGE_ERROR_[A-Z_]+' | paste -sd' ')
  echo "$re $rp" | grep -q -E "$CODE_ROLLED_BACK" && res "$NODE" restage PASS "release $v refused: $re $rp" \
    || res "$NODE" restage FAIL "release $v: $re $rp"
  [ "$(node_booted)" = "$BASE_VERSION" ] && node_set_state t7
}

# The node's records of how /var was opened and tested this boot (GetHealth var_protection, agent.proto
# VarProtectionRecords) from the Debug reply of `foilctl reader health`: one key=value line per field, "rt." the runtime
# record, "bind." the var-bind record; whitespace in a value becomes "_", an empty value "<none>", enum states their name
# (PRESENT, ABSENT, OTHER_BOOT, INVALID). A reply without var_protection prints nothing.
VARPROT_PY='import re, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
i = t.find("var_protection:")
if i < 0:
    sys.exit(0)
t = t[i:]
tok = re.compile(r"(VarRuntimeRecord|VarBindRecord) \{|(\w+): (\x22(?:[^\x22\\]|\\.)*\x22|[A-Za-z_][\w:]*|-?[0-9]+)")
esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\x22": "\x22", "\x27": "\x27", "\\": "\\"}
def unq(v):
    v = v[1:-1]
    v = re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: chr(int(m.group(1), 16)), v)
    return re.sub(r"\\(.)", lambda m: esc.get(m.group(1), m.group(1)), v)
STATES = {"0": "UNSPECIFIED", "1": "ABSENT", "2": "OTHER_BOOT", "3": "PRESENT", "4": "INVALID"}
def state(v):
    v = v.split("::")[-1]
    if v in STATES:
        return STATES[v]
    v = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", v).upper()
    return v[len("RECORD_STATE_"):] if v.startswith("RECORD_STATE_") else v
RT = ("boot_id", "verdict", "reason", "token_id", "token_key_epoch", "token_in_header", "token_ours",
      "opened_by_this_token", "probe_rc", "probe_err")
BIND = ("boot_id", "opened_token", "opened_key")
TOP = ("runtime_state", "bind_state", "runtime_error", "bind_error")
pre, out = "", {}
for m in tok.finditer(t):
    if m.group(1):
        pre = "rt." if m.group(1) == "VarRuntimeRecord" else "bind."
        continue
    k, v = m.group(2), m.group(3)
    if k in TOP:
        key = k
    elif pre == "rt." and k in RT or pre == "bind." and k in BIND:
        key = pre + k
    else:
        continue
    if key in out:
        continue
    v = unq(v) if v.startswith("\x22") else (state(v) if k.endswith("_state") else v)
    out[key] = re.sub(r"\s", "_", v) or "<none>"
for k, v in out.items():
    print("%s=%s" % (k, v))
'

# varprot_read <node> <file>: GetHealth of <node> into <file>, its var_protection records into the array VP (cleared)
declare -A VP
varprot_read() {
  local k v
  ctl "$1" reader health > "$2"; VP=()
  while IFS='=' read -r k v; do [ -n "$k" ] && VP[$k]=$v; done < <(python3 -I -c "$VARPROT_PY" "$2" 2>/dev/null)
}
# varprot_wait <node> <file> <state keys...>: read until every given state is PRESENT, every 10 s up to
# VARPROT_WAIT (default 180) s; exit 0 when all are PRESENT, else 1 (VP holds the last read)
varprot_wait() {
  local n=$1 f=$2 t0 k ok; shift 2; t0=$(date +%s)
  while :; do
    varprot_read "$n" "$f"; ok=1
    for k in "$@"; do [ "${VP[$k]:-}" = PRESENT ] || ok=0; done
    [ "$ok" = 1 ] && return 0
    # a record of another boot or an invalid one does not turn PRESENT by waiting
    for k in "$@"; do case ${VP[$k]:-} in OTHER_BOOT|INVALID) return 1 ;; esac; done
    [ $(( $(date +%s) - t0 )) -lt "${VARPROT_WAIT:-180}" ] || return 1
    sleep 10
  done
}
# want_key_epoch <N>: sha256 of the DER SPKI of the harness PCR key of epoch N ($KEYS/pcr/epoch-keys, tests/lib/keys.sh),
# the form of var-bind opened_key (nothing when the list has no such line)
want_key_epoch() {
  local b; b=$(awk -v e="$1" '$1 == e { print $2; exit }' "$KEYS/pcr/epoch-keys")
  [ -n "$b" ] || return 0
  printf '%s' "$b" | base64 -d 2>/dev/null | sha256sum | cut -c1-64
}

# var-epoch: release EPOCH_VERSION is the transition release of PCR epoch EPOCH (signed by the key of EPOCH and of the
# epoch before, early phases only): StageUpdate enrolls nothing, the release enrolls its own key in its first boot before
# sysinit (foil-var-selfenroll.service), and after sysinit the TPM no longer opens /var (runtime record). RaiseMinVersion
# is operator-only and bound to the booted release; afterwards an older release is refused and /var still opens after a
# reboot
node_step_epoch() {
  local v=$EPOCH_VERSION p; step_release_needed "$v" || return 1
  p=$(node_stage "$v")
  [ "$p" = Staged ] || { res "$NODE" stage FAIL "release $v: phase=${p:-none}"; return 1; }
  # no enroll at stage: the enroll unit (foil-var-epoch@.service, instance enroll-<epoch>) has no line this boot. The
  # empty answer counts only if the same query reads this boot's journal: rc 0 and lines of foil-agent.service
  local ec=0 ac=0 en an
  ctl "$NODE" controller --limit 300 --unit "foil-var-epoch@enroll-$EPOCH.service" journal > "$LOGS/epoch_enroll.txt" || ec=$?
  ctl "$NODE" controller --limit 20 --unit foil-agent.service journal > "$LOGS/epoch_enroll_control.txt" || ac=$?
  en=$(grep -c -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+ <[0-9]+> ' "$LOGS/epoch_enroll.txt" || true)
  an=$(grep -c -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+ <[0-9]+> ' "$LOGS/epoch_enroll_control.txt" || true)
  if [ "$ec" != 0 ] || [ "$ac" != 0 ] || [ "${an:-0}" -lt 1 ]; then
    res "$NODE" stage FAIL "Staged $v, journal not readable: enroll query rc=$ec, control foil-agent.service rc=$ac lines=${an:-0}"
  elif [ "${en:-0}" != 0 ]; then
    res "$NODE" stage FAIL "Staged $v with an enroll at stage: $en lines of foil-var-epoch@enroll-$EPOCH.service: $(grep -o 'foil-var-epoch: .*' "$LOGS/epoch_enroll.txt" | tail -1 | cut -c1-120)"
  else
    res "$NODE" stage PASS "Staged $v, no enroll at stage (foil-var-epoch@enroll-$EPOCH.service 0 lines; control foil-agent.service $an lines)"
  fi
  node_reboot epoch controller --expect-staged "$v" --reason "harness: var-epoch $EPOCH" reboot || return 1
  boot_check "$NODE" epoch --version "$v" --usrhash "$(node_want_usrhash "$v")"
  # criterion (selfenroll): the first boot of the release adds the token of its own key (foil-var-epoch early: "added",
  # never "present": stage enrolled nothing), and /var was opened this boot by the token of the epoch before (var-bind).
  # The order before systemd-pcrphase-sysinit is in the unit (Before=); the journal API gives no monotonic time, so the
  # order is checked on the journal of a VM boot (order=NINV here)
  local sc=0 sa sp sk1
  ctl "$NODE" controller --limit 100 --unit foil-var-selfenroll.service journal > "$LOGS/epoch_selfenroll.txt" || sc=$?
  sa=$(grep -c "early: token of epoch $EPOCH added (token [0-9]*)" "$LOGS/epoch_selfenroll.txt" || true)
  sp=$(grep -c "early: token of epoch $EPOCH present" "$LOGS/epoch_selfenroll.txt" || true)
  sk1=$(want_key_epoch $((EPOCH - 1)))
  varprot_wait "$NODE" "$LOGS/epoch_varprot.txt" bind_state || true
  local sd="added=${sa:-0} present=${sp:-0} journal_rc=$sc bind_state=${VP[bind_state]:-<none>} bind.opened_token=${VP[bind.opened_token]:-<none>} bind.opened_key=${VP[bind.opened_key]:-<none>} bind.boot_id=${VP[bind.boot_id]:-<none>} node.boot_id=$(vm_boot_id "$NODE") want.key_epoch$((EPOCH - 1))=$sk1 bind_error=${VP[bind_error]:-<none>} order=NINV"
  if [ "$sc" = 0 ] && [ "${sa:-0}" -ge 1 ] && [ "${sp:-0}" = 0 ] && [ "${VP[bind_state]:-}" = PRESENT ] \
     && [ "${VP[bind.opened_key]:-}" = "$sk1" ] && [ "${VP[bind.boot_id]:-}" = "$(vm_boot_id "$NODE")" ]; then
    res "$NODE" selfenroll PASS "$sd $(grep -o "early: token of epoch $EPOCH added (token [0-9]*)" "$LOGS/epoch_selfenroll.txt" | head -1 | tr ' ' '_')"
  else
    res "$NODE" selfenroll FAIL "$sd"
  fi
  local d1 d0 d2 r mv i rb n
  # criterion (auto-raise): a release of an epoch >= 2 raises the floor itself after its commit
  # (foil-var-raise-on-commit.service), before any RaiseMinVersion
  for i in $(seq 1 30); do
    mv=$(node_us | sed -n '/min_version: Some/,/}/p' | grep -o 'image_version: "[^"]*"' | cut -d'"' -f2)
    [ "$mv" = "$v" ] && break; sleep 5
  done
  ctl "$NODE" controller --limit 300 --unit "foil-var-epoch@raise-$v.service" journal > "$LOGS/epoch_autoraise.txt"
  ctl "$NODE" controller --limit 100 --unit foil-var-raise-on-commit.service journal > "$LOGS/epoch_autoraise_unit.txt"
  [ "$mv" = "$v" ] && grep -q "ok: release $v: " "$LOGS/epoch_autoraise.txt" \
    && res "$NODE" auto-raise PASS "floor $v after the commit, no RaiseMinVersion: $(grep -o "ok: release $v: [^\"]*" "$LOGS/epoch_autoraise.txt" | head -1 | cut -c1-160)" \
    || res "$NODE" auto-raise FAIL "floor=${mv:-none}, raise journal: $(grep -o 'foil-var-epoch: [a-z]*: .*' "$LOGS/epoch_autoraise.txt" | tail -1 | cut -c1-160)"
  # code and message: CODE_DENIED matches both ("... is not allowed for role R; allowed: operator")
  d1=$(ctl "$NODE" reader --expect-booted "$v" raise | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  d0=$(ctl "$NODE" controller --expect-booted "$v" raise | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  d2=$(ctl "$NODE" operator --expect-booted "$BASE_VERSION" raise | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  if echo "$d1" | grep -q -E "$CODE_DENIED" && echo "$d0" | grep -q -E "$CODE_DENIED" && echo "$d2" | grep -q -E "$CODE_EXPECT_MISMATCH"; then
    res "$NODE" raise-negative PASS "reader: $d1; controller: $d0; operator expect_booted=$BASE_VERSION: $d2"
  else
    res "$NODE" raise-negative FAIL "reader: ${d1:-accepted}; controller: ${d0:-accepted}; operator expect_booted=$BASE_VERSION: ${d2:-accepted}"
  fi
  r=$(ctl "$NODE" operator --expect-booted "$v" raise | tr -s ' \n' ' ' | cut -c1-200)
  mv=$(node_us | sed -n '/min_version: Some/,/}/p' | grep -o 'image_version: "[^"]*"' | cut -d'"' -f2)
  # criterion (repeat): RaiseMinVersion after the auto-raise is a no-op (nothing to wipe)
  ctl "$NODE" controller --limit 300 --unit "foil-var-epoch@raise-$v.service" journal > "$LOGS/epoch_raise.txt"
  n=$(grep -c "ok: release $v: nothing to wipe" "$LOGS/epoch_raise.txt" || true)
  [ "$mv" = "$v" ] && [ "${n:-0}" -ge 1 ] && res "$NODE" raise PASS "floor $v, repeated raise: nothing to wipe" \
    || res "$NODE" raise FAIL "floor=${mv:-none}, 'nothing to wipe' lines: ${n:-0} ($r)"
  # criterion (rollback after the raise): Rollback to the release of the older epoch is refused, nothing done.
  # The floor check comes before the epoch guard in Rollback (agent/src/server.rs), so either refusal counts.
  rb=$(ctl "$NODE" operator --expect-booted "$v" --reason "harness: rollback after the raise" rollback \
    | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  echo "$rb" | grep -q -E 'BELOW_MIN_VERSION|EPOCH_NOT_ENROLLED' && [ "$(node_booted)" = "$v" ] \
    && res "$NODE" rollback-refused PASS "$rb" || res "$NODE" rollback-refused FAIL "${rb:-accepted} (booted $(node_booted))"
  local s1 s1p
  s1=$(ctl "$NODE" controller --target "$BASE_VERSION" stage | grep -oE 'code: [A-Za-z]+|message: "[^"]*"' | paste -sd' ')
  sleep 5; s1p=$(node_us | sed -n '/stage: Some/,/boot: Some/p' | grep -oE 'BELOW_MIN_VERSION|BelowMinVersion' | head -1)
  echo "$s1 $s1p" | grep -q -E "$CODE_BELOW_MIN" && res "$NODE" old-refused PASS "release $BASE_VERSION: $s1 $s1p" \
    || res "$NODE" old-refused FAIL "release $BASE_VERSION: $s1 $s1p"
  node_reboot epoch_reboot controller --reason "harness: var-epoch floor kept" reboot || return 1
  boot_check "$NODE" epoch_reboot --version "$v" --usrhash "$(node_want_usrhash "$v")"
  node_runtime_refused
  mv=$(node_us | sed -n '/min_version: Some/,/}/p' | grep -o 'image_version: "[^"]*"' | cut -d'"' -f2)
  [ "$mv" = "$v" ] && res "$NODE" floor-kept PASS "floor $v after a reboot, /var opened (boot_check var_protection)" \
    || res "$NODE" floor-kept FAIL "floor=${mv:-none} after a reboot"
  [ "$(node_booted)" = "$v" ] && node_set_state epoch
}

# criterion (runtime-refused), a boot whose /var the token of epoch EPOCH opened before sysinit: after sysinit the TPM
# refuses that same token (the release is signed for the early phases only: no signature for PCR 11 after sysinit,
# reason pcrsig-nomatch). Fields of the runtime and var-bind records (GetHealth var_protection) in a fixed order in the
# detail, PASS and FAIL alike; a copy in $LOGS/runtime_refused.fields.txt. Both records must be PRESENT (waited for);
# ABSENT after the wait, OTHER_BOOT or INVALID = FAIL. Every judged field must be set: "" (shown <none>) = FAIL
node_runtime_refused() {
  local nb k miss= d want
  want=$(want_key_epoch "$EPOCH")
  varprot_wait "$NODE" "$LOGS/epoch_reboot_varprot.txt" runtime_state bind_state || true
  nb=$(vm_boot_id "$NODE")
  d="runtime_state=${VP[runtime_state]:-<none>} bind_state=${VP[bind_state]:-<none>}"
  for k in rt.boot_id rt.verdict rt.reason rt.token_id rt.token_key_epoch rt.token_in_header rt.token_ours \
           rt.opened_by_this_token rt.probe_rc rt.probe_err bind.opened_token bind.opened_key bind.boot_id; do
    d="$d $k=${VP[$k]:-<none>}"
  done
  d="$d node.boot_id=${nb:-<none>} want.key_epoch$EPOCH=${want:-<none>}"
  # the first field that fails, in the order of the detail (states first, then every judged field set, then values)
  [ "${VP[runtime_state]:-}" = PRESENT ] || miss=runtime_state
  [ -n "$miss" ] || [ "${VP[bind_state]:-}" = PRESENT ] || miss=bind_state
  if [ -z "$miss" ]; then
    for k in rt.boot_id rt.verdict rt.reason rt.token_id rt.token_key_epoch rt.token_in_header rt.token_ours \
             rt.opened_by_this_token rt.probe_err bind.opened_token bind.opened_key bind.boot_id; do
      case ${VP[$k]:-<none>} in '<none>') miss=$k; break ;; esac
    done
  fi
  [ -n "$miss" ] || [ "${VP[rt.verdict]}" = refused ] || miss=rt.verdict
  [ -n "$miss" ] || [ "${VP[rt.reason]}" = pcrsig-nomatch ] || miss=rt.reason
  [ -n "$miss" ] || case ${VP[rt.probe_err]} in *Failed_to_unseal_secret_using_TPM2:_No_such_device_or_address*) ;; *) miss=rt.probe_err ;; esac
  [ -n "$miss" ] || [ "${VP[rt.token_key_epoch]}" = "$EPOCH" ] || miss=rt.token_key_epoch
  [ -n "$miss" ] || [ "${VP[rt.token_in_header]}" = yes ] || miss=rt.token_in_header
  [ -n "$miss" ] || [ "${VP[rt.token_ours]}" = yes ] || miss=rt.token_ours
  [ -n "$miss" ] || [ "${VP[rt.opened_by_this_token]}" = yes ] || miss=rt.opened_by_this_token
  [ -n "$miss" ] || [ "${VP[rt.token_id]}" = "${VP[bind.opened_token]}" ] || miss=rt.token_id
  if [ -z "$miss" ] && { [ -z "$want" ] || [ "${VP[bind.opened_key]}" != "$want" ]; }; then miss=bind.opened_key; fi
  if [ -z "$miss" ] && { [ -z "$nb" ] || [ "${VP[rt.boot_id]}" != "${VP[bind.boot_id]}" ] || [ "${VP[rt.boot_id]}" != "$nb" ]; }; then
    miss=rt.boot_id
  fi
  if [ -z "$miss" ]; then
    echo "$d" > "$LOGS/runtime_refused.fields.txt"
    res "$NODE" runtime-refused PASS "$d"
  else
    d="$d runtime_error=${VP[runtime_error]:-<none>} bind_error=${VP[bind_error]:-<none>} miss=$miss"
    echo "$d" > "$LOGS/runtime_refused.fields.txt"
    res "$NODE" runtime-refused FAIL "$d"
  fi
}
