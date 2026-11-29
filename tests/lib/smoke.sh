# SPDX-License-Identifier: Apache-2.0
# foilctl as an operator runs it, on the configured node (sourced after vm.sh; bash). Unlike `ctl` (always `-o debug`,
# the form the harness parses) these calls take foilctl's default output on purpose: they check that default.
#
#   smoke <node>         four result lines, once per run (scenario_config, after node_step_config; not inside the step,
#                        node_ensure repeats that one):
#     cli-health         `health`: status 0, first line the header NODE NAME STATUS DETAIL
#     cli-info           `info`: status 0, first line `NODE <node>` (the card)
#     cli-services       `services`: status 0, header NODE SERVICE STATE HEALTH LAST-CHANGE, 10-20 rows (the profile)
#     follow-cpu         CPU of the guest's QEMU process (utime+stime, /proc/<pid>/stat) over SMOKE_WIN s (60) idle, then
#                        over SMOKE_WIN s of `journal -f --interval 2`; (follow - idle) / (SMOKE_WIN x CLK_TCK) in % of
#                        one core <= CPU_MAX_PCT (5). The whole guest, not only the agent: an upper bound for the agent;
#                        the journal of a fresh node is small, so the cost of a long journal is not measured here.
#   events_start <node>  `foilctl -o table -f events` in the background (stdout $LOGS/ab_events.txt), PID in EVENTS_PID
#   events_stop          kill it by its PID (never by name); also first in cleanup() of run.sh (die, INT, TERM)
#   events_wait_staged   after the stage, before the reboot: waits up to 15 s (polls 1 s apart) for the row stage STAGED;
#                        `events -f` polls (--interval 1), a state shorter than the interval can be missed, and the agent
#                        goes down soon after the reboot request. Not seen: the FAIL is kept for events_check (one
#                        cli-events line, at its usual place, with the rows and the whole file); the reboot goes on
#   events_check <node>  one result line cli-events: the file has, in this order, stage STAGED, reboot, confirmation
#                        CONFIRMED (waits up to 15 s for the last one, polls are 1 s apart), then events_stop; a FAIL
#                        names the first row of each of the three (- when missing) and prints the whole file
CPU_MAX_PCT=${CPU_MAX_PCT:-5}
SMOKE_WIN=${SMOKE_WIN:-60}

# ctl0 <node> <role> <foilctl args...>: foilctl like ctl, without -o; stdout only (stderr: the caller's redirection)
ctl0() {
  local name=$1 role=$2; shift 2
  timeout "${CTL_T:-60}" "${FOILCTL:?}" --addr "https://127.0.0.1:$(vm_port "$name")" --server-name "$SERVER_NAME" \
    --tls-dir "$KEYS/pki/$role" "$@"
}

# smoke_one <node> <check> <foilctl command> <want first line: exact|prefix> <text> [min max rows]
smoke_one() {
  local n=$1 ck=$2 cmd=$3 how=$4 want=$5 lo=${6:-} hi=${7:-} f rc h rows ok=1
  f=$LOGS/smoke_$cmd.txt
  ctl0 "$n" reader "$cmd" > "$f" 2> "$f.err"; rc=$?
  h=$(head -1 "$f" | tr -s ' '); rows=$(($(wc -l < "$f") - 1))
  [ "$rc" = 0 ] || ok=0
  case $how in exact) [ "$h" = "$want" ] || ok=0 ;; prefix) [[ "$h" == "$want"* ]] || ok=0 ;; esac
  [ -z "$lo" ] || { [ "$rows" -ge "$lo" ] && [ "$rows" -le "$hi" ]; } || ok=0
  if [ $ok = 1 ]; then res "$n" "$ck" PASS "rc 0, first line '${h:0:80}', $rows rows"
  else res "$n" "$ck" FAIL "rc $rc, first line '${h:0:120}' (want $how '$want'${lo:+, $lo-$hi rows}), $rows rows; $(head -c 200 "$f.err" | tr '\n' ' ')"; fi
}

# utime+stime of a process, in clock ticks (fields 14 and 15 of /proc/<pid>/stat, counted after the comm in parentheses)
smoke_ticks() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | awk '{ print $12 + $13 }'; }

smoke_follow_cpu() {
  local n=$1 pid tck a b c rc lines pct
  pid=$(cat "$(vm_dir "$n")/qemu.pid" 2>/dev/null); tck=$(getconf CLK_TCK)
  if [ -z "$pid" ] || [ ! -r "/proc/$pid/stat" ]; then res "$n" follow-cpu FAIL "no QEMU process of $n"; return 1; fi
  a=$(smoke_ticks "$pid"); sleep "$SMOKE_WIN"; b=$(smoke_ticks "$pid")
  CTL_T=$SMOKE_WIN ctl0 "$n" diag -f --interval 2 journal > "$LOGS/smoke_follow.txt" 2> "$LOGS/smoke_follow.err"; rc=$?
  c=$(smoke_ticks "$pid"); lines=$(wc -l < "$LOGS/smoke_follow.txt")
  pct=$(awk -v i=$((b - a)) -v f=$((c - b)) -v w="$SMOKE_WIN" -v t="$tck" 'BEGIN { printf "%.2f", (f - i) * 100 / (w * t) }')
  local d="${pct}% of a core (max ${CPU_MAX_PCT}%): idle $((b - a)) follow $((c - b)) ticks over ${SMOKE_WIN}s each, CLK_TCK=$tck, $lines lines followed, rc $rc; whole guest, fresh journal: lower bound"
  # rc 124: timeout ended the follow (expected); anything else: foilctl stopped by itself (an error)
  if [ "$rc" = 124 ] && awk -v p="$pct" -v m="$CPU_MAX_PCT" 'BEGIN { exit !(p <= m) }'; then res "$n" follow-cpu PASS "$d"
  else res "$n" follow-cpu FAIL "$d $(head -c 200 "$LOGS/smoke_follow.err" | tr '\n' ' ')"; fi
}

smoke() {
  local n=$1
  smoke_one "$n" cli-health health exact "NODE NAME STATUS DETAIL"
  smoke_one "$n" cli-info info prefix "NODE "
  smoke_one "$n" cli-services services exact "NODE SERVICE STATE HEALTH LAST-CHANGE" 10 20
  smoke_follow_cpu "$n"
  return 0
}

EVENTS_PID=; EVENTS_EARLY=
events_start() {
  EVENTS_EARLY=
  "${FOILCTL:?}" --addr "https://127.0.0.1:$(vm_port "$1")" --server-name "$SERVER_NAME" --tls-dir "$KEYS/pki/reader" \
    -o table -f --interval 1 --timeout "${API_TIMEOUT:-600}" events > "$LOGS/ab_events.txt" 2> "$LOGS/ab_events.err" < /dev/null &
  EVENTS_PID=$!
}

events_stop() {
  [ -n "${EVENTS_PID:-}" ] || return 0
  kill "$EVENTS_PID" 2>/dev/null; wait "$EVENTS_PID" 2>/dev/null; EVENTS_PID=
  return 0
}

# the row numbers of stage STAGED, then reboot, then confirmation CONFIRMED (columns TIME NODE EVENT DETAIL), "" if missing
events_order() {
  awk '$3 == "stage" && $4 == "STAGED" && !s { s = NR } $3 == "reboot" && s && !r { r = NR; d = $0 }
       $3 == "confirmation" && $4 == "CONFIRMED" && r && !c { c = NR }
       END { if (c) { sub(/^.* reboot +/, "", d); printf "stage STAGED row %d, reboot row %d (%s), confirmation CONFIRMED row %d", s, r, d, c } }' "$1"
}

# the first row of each of stage STAGED, reboot, confirmation CONFIRMED, in any order ("-" when missing): the FAIL detail
events_rows() {
  awk '$3 == "stage" && $4 == "STAGED" && !s { s = NR } $3 == "reboot" && !r { r = NR }
       $3 == "confirmation" && $4 == "CONFIRMED" && !c { c = NR }
       END { printf "first rows: stage STAGED %s, reboot %s, confirmation CONFIRMED %s", s ? s : "-", r ? r : "-", c ? c : "-" }' "$1"
}

# the whole events file on one line (it is short: a header and ~15 rows)
events_file() { tr -s ' ' < "$1" | tr '\n' '|'; }

events_wait_staged() {
  local f=$LOGS/ab_events.txt i
  for i in $(seq 15); do awk '$3 == "stage" && $4 == "STAGED" { x = 1 } END { exit !x }' "$f" 2>/dev/null && return 0; sleep 1; done
  EVENTS_EARLY="stage STAGED not seen by events -f within 15s of Staged (before the reboot)"
}

events_check() {
  local n=$1 f=$LOGS/ab_events.txt o= i alive=dead
  [ -n "$EVENTS_EARLY" ] || for i in $(seq 15); do o=$(events_order "$f"); [ -n "$o" ] && break; sleep 1; done
  [ -n "$EVENTS_PID" ] && kill -0 "$EVENTS_PID" 2>/dev/null && alive=running
  events_stop
  if [ -n "$EVENTS_EARLY" ]; then res "$n" cli-events FAIL "$EVENTS_EARLY; $(events_rows "$f"); foilctl $alive; file: $(events_file "$f") $(head -c 200 "$LOGS/ab_events.err" | tr '\n' ' ')"
  elif [ -n "$o" ]; then res "$n" cli-events PASS "$o; $(($(wc -l < "$f") - 1)) events, foilctl $alive until stopped"
  else res "$n" cli-events FAIL "no stage STAGED -> reboot -> confirmation CONFIRMED in order; $(events_rows "$f"); foilctl $alive; file: $(events_file "$f") $(head -c 200 "$LOGS/ab_events.err" | tr '\n' ' ')"; fi
  EVENTS_EARLY=
}
