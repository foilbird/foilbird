# SPDX-License-Identifier: Apache-2.0
# The serial console as text for matchers (sourced; bash). PID 1 colours its status lines on the serial console: the
# unit name of "Starting <unit>" and the tag of "[FAILED]" come wrapped in ANSI escapes ("Starting \e[0;1;39mfoo.service\e[0m",
# systemd 257 also with colon sub-parameters, "\e[0;1;38:5:185m"), and the firmware and the kernel write OSC and private
# CSI sequences. A matcher on the raw log misses those lines (a count of 0 that looks like "never started"), so every
# matcher on the serial console reads it through ser_strip; the raw log is kept as it is (vm_stop copies it for CI).
#
#   ser_strip                 stdin -> stdout: CSI (ESC [ parameter bytes 0x30-0x3F, intermediate bytes 0x20-0x2F, final
#                             byte 0x40-0x7E), OSC (ESC ] ... BEL or ESC \), any other two-byte ESC sequence and a CR at
#                             the end of a line removed; the "HH:MM:SS.mmm " stamp of serial_stamp.py is kept
#   ser_from <log> <line>     the lines of a raw serial log after line <line>, through ser_strip
#
# The matchers of 80-novar on a stripped log (here, so that tests/lib/check_selftest.sh runs the same code on fixtures):
#   novar_unlock_starts <f>   PID 1's "Starting foil-var-unlock.service" lines (count; the name in full or ellipsized)
#   novar_failed_lines <f>    PID 1's failure lines: "[FAILED]" status lines and "Failed to start|mount <unit>" lines
#   novar_failed_ok <f>       0 when there is at least one failure line, every one is foil-var-unlock.service's and the
#                             unlock has exactly one Starting line (79c; a boot
#                             without /var: the unlock fails by design, once or more - a later start by a unit that needs
#                             /var fails at once on its start limit, foil-var-unlock.service :22-27 - every other unit does
#                             not); prints the counts and the lines found, each "ok|no <line>"
# PID 1 ellipsizes "<unit> - <description>" to the console width, also inside the unit name ("foil-var-unlock.se…2: PCR 7
# ...", C2 46762154396): the unit after "Failed to start|mount " is foil-var-unlock.service when it is the name in full, or
# "<prefix>…" with <prefix> a prefix of the name of at least NOVAR_UNIT_MIN characters ("foil-var-unl": no other unit of
# the tree starts with it: check_selftest.sh checks this on the unit files of the tree); a shorter prefix names no unit
# for sure and does not count as the unlock (fail-closed). The same rule counts the "Starting" lines.
#   novar_detail_lines <f>    lines with a detail of the cause (count; the console carries the class and code only)
#   novar_r5 <f>              the console line of foil-var-report, code 4 with its tail, exactly once (below)

# one python process reads the log itself (no `tail |` in front): with pipefail a reader that stops early (grep -q,
# grep -m1) must not turn a match into a failed pipeline; a closed stdout ends it quietly with status 0
SER_PY='import os, re, sys
esc = re.compile(rb"\x1b\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[\x40-\x5a\x5c-\x7e]")
src = open(sys.argv[1], "rb") if len(sys.argv) > 1 else sys.stdin.buffer
skip = int(sys.argv[2]) if len(sys.argv) > 2 else 0
try:
    for i, line in enumerate(src):
        if i < skip:
            continue
        line = line.rstrip(b"\n")
        if line.endswith(b"\r"):
            line = line[:-1]
        sys.stdout.buffer.write(esc.sub(b"", line) + b"\n")
    sys.stdout.buffer.flush()
except BrokenPipeError:
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
'
ser_strip() { python3 -I -c "$SER_PY"; }
ser_from() { python3 -I -c "$SER_PY" "$1" "$2"; }

NOVAR_UNIT=foil-var-unlock.service NOVAR_UNIT_MIN=12
# the unit of a status line is foil-var-unlock.service when its token is the name in full or "<prefix>…" (see above);
# mode starts: the "Starting <unit>" lines of the unlock; mode failed: every failure line, "ok|no <line>"
NOVAR_PY='import re, sys
mode, f, unit, least = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
def ours(t):
    if "\u2026" in t:
        p = t.split("\u2026")[0]
        return len(p) >= least and unit.startswith(p)
    return t.rstrip(".") == unit
for line in open(f, "rb").read().decode("utf-8", "replace").splitlines():
    if mode == "starts":
        m = re.search(r"Starting (\S+)", line)
        if m and ours(m.group(1)):
            print(" ".join(line.split())[:160])
    elif re.search(r"\[FAILED\]|Failed to (start|mount) [^ ]", line):
        m = re.search(r"Failed to (?:start|mount) (\S+)", line)
        print(("ok " if m and ours(m.group(1)) else "no ") + " ".join(line.split())[:160])
'
novar_unlock_starts() { python3 -I -c "$NOVAR_PY" starts "$1" "$NOVAR_UNIT" "$NOVAR_UNIT_MIN" | grep -a -c . || true; }

novar_failed_units() { python3 -I -c "$NOVAR_PY" failed "$1" "$NOVAR_UNIT" "$NOVAR_UNIT_MIN"; }

# 79c: at least one failure line, every one foil-var-unlock.service's, and one Starting of the unlock in this boot (a
# second [FAILED] must not hide a second attempt of the TPM)
novar_failed_ok() {
  local l n bad st; l=$(novar_failed_units "$1"); n=$(printf '%s' "$l" | grep -a -c . || true)
  bad=$(printf '%s' "$l" | grep -a -c '^no ' || true); st=$(novar_unlock_starts "$1")
  echo "starts=$st lines=$n foreign=$bad: $(printf '%s\n' "$l" | paste -sd'|')"
  [ "$n" -ge 1 ] && [ "$bad" = 0 ] && [ "$st" = 1 ]
}

# The uniqueness the "<prefix>…" rule rests on, from the unit list of the tree (79c §5), not from a literal:
#   novar_unit_names <repo>   the unit names of the tree: files and links under */systemd/system/ (mkosi.extra of the
#                             images, profiles, overlays) and agent/systemd/ (installed to usr/lib/systemd/system), by suffix
#   novar_prefix_check <list> 0 when NOVAR_UNIT is in the list, its shortest prefix that no other unit shares is at most
#                             NOVAR_UNIT_MIN characters, and its first NOVAR_UNIT_MIN characters start exactly one unit
#                             (NOVAR_UNIT); prints "shortest=<n> min=<m> matches=<units>"
novar_unit_names() {
  find "$1" -path "$1/.git" -prune -o \( -type f -o -type l \) \( -path '*/systemd/system/*' -o -path "$1/agent/systemd/*" \) \
    -regextype posix-extended -regex '.*/[^/]+\.(service|socket|target|mount|automount|swap|timer|path|slice|scope)' -print \
    | sed 's#.*/##' | LC_ALL=C sort -u
}
novar_prefix_check() {
  python3 -I -c 'import sys
unit, least = sys.argv[2], int(sys.argv[3])
names = sorted(set(l.strip() for l in open(sys.argv[1]) if l.strip()))
def lcp(a, b):
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return n
others = [n for n in names if n != unit]
shortest = (max([lcp(unit, o) for o in others] or [0]) + 1) if unit in names else 0
matches = [n for n in names if n.startswith(unit[:least])]
print("shortest=%d min=%d matches=%s" % (shortest, least, ",".join(matches) or "-"))
sys.exit(0 if unit in names and 0 < shortest <= least and matches == [unit] else 1)' "$1" "$NOVAR_UNIT" "$NOVAR_UNIT_MIN"
}

novar_detail_lines() {
  grep -a -c -E 'no TPM2 token opened|Failed to unseal|foil-var-unlock\.service: |foil-var-bind: |NV index' "$1" || true
}

# novar_r5 <f>: the console line of foil-var-report in a stripped log ("foilbird: /var not opened, code N: ..."; the
# boot-check echo "boot-check FAIL var-mounted: ..." is not counted). Prints "<cl> <total>": total = occurrences of the
# text (two messages on one serial line count 2), cl = lines with one occurrence that is code 4 with the full tail and
# ends there, or in a kernel message the console wrote between the text and its newline ("...without /var)[   11.507701]
# iTCO_wdt ...", C2 47352806013); any other text after the tail is no match. Lines end at a newline only (a CR inside a
# line is text: ser_strip removes only the CR at its end). The text between "code 4: " and the tail is not checked.
# Status 0 only for "1 1"; a failed reader prints "err err".
NOVAR_R5_PY='import re, sys
s = "foilbird: /var not opened, code "
ok = re.compile(r"(?:.*[]:] )?foilbird: /var not opened, code 4: .*; no diagnostics API \(no TLS material without /var\)(?:\[ *[0-9]+\.[0-9]+\] .*)?")
cl = total = 0
for line in open(sys.argv[1], "rb").read().decode("utf-8", "replace").split("\n"):
    if s not in line or "boot-check FAIL var-mounted: " in line:
        continue
    n = line.count(s)
    total += n
    cl += 1 if n == 1 and ok.fullmatch(line) else 0
print(cl, total)
'
novar_r5() { local o; o=$(python3 -I -c "$NOVAR_R5_PY" "$1") || o="err err"; echo "$o"; [ "$o" = "1 1" ]; }
