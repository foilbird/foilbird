# SPDX-License-Identifier: Apache-2.0
# QEMU guests of the test harness (sourced after common.sh; bash). One guest = one directory $WORK/vm/<name>/:
#   disk.raw (copy of the image, grown to DISK_SIZE), vars.fd (UEFI variables), tpm/ (swtpm state), serial.log
#   (stamped, serial_stamp.py), qemu.log, port (host port of the agent API), qemu.pid, swtpm.pid, stamp.pid.
# The guest reboots inside the same QEMU process (no -no-reboot): updates, rollbacks and automatic boot assessment
# need it. Removing the directory (vm_stop --wipe) is a fresh machine: new disk, new UEFI variables, new TPM.
#
#   vm_start <name> <image.raw> [--sb on|off] [--enroll auto|vars] [--mem M] [--smp N] [--no-bridge]
#       --sb on (default): OVMF with Secure Boot (SMM); --enroll auto: empty variables, setup mode, the image enrolls
#       its own db certificate on the first boot (SecureBootAutoEnroll); --enroll vars: PK, KEK and db of $KEYS
#       enrolled with virt-fw-vars before the first boot, Secure Boot on (the image must be signed with $KEYS/sb/db).
#       --sb off: OVMF without Secure Boot support.
#       A fresh machine gets the first-boot bridge on its ESP before the first boot: the files of $KEYS/bridge (the
#       agent's TLS material) in \loader\foilbird\ (mtools); the boot that creates /var keeps them there and removes
#       them from the ESP (--no-bridge: a machine without them). No SMBIOS or other systemd credentials: the image
#       imports none. The API (guest :7443) is forwarded to 127.0.0.1:<free port>. Environment: DISK_SIZE (16G), VM_MEM (4G), VM_SMP (2), VM_CPUS (taskset
#       list, unset = no pinning), ACCEL (kvm if /dev/kvm is usable, else tcg), OVMF_CODE_SB, OVMF_CODE, OVMF_VARS.
#   vm_stop <name> [--wipe]
#   vm_powerdown <name> [seconds]             a clean power-off: ACPI power button through QMP (the guest shuts down by
#                                             itself), QEMU and swtpm waited for by the pids read before; exit 1 (reason
#                                             logged) without a QMP socket, a running QEMU or swtpm, when QEMU is still
#                                             there after <seconds> (default 180) or swtpm after QEMU's exit: the caller
#                                             fails its check, then vm_stop. VM_POWERDOWN_S = the seconds it took
#   vm_quit <name> [seconds]                  a stop by QMP quit, no ACPI (a guest that ignores the power button by
#                                             design), QEMU (default 30 s) and swtpm waited for by the pids read before,
#                                             the directory kept; exit 1 (VM_QUIT_WHY, logged) when a step does not finish
#   vm_pid <dir> <file>; vm_alive <pid>       a pid read before the stop; running (a non-empty pid only)
#   vm_serial <name>                          path of the stamped serial log
#   vm_mac <name>                             MAC of the guest's NIC (fixed per name)
#   vm_wait_serial <name> <ERE> <seconds> [line]   wait for a serial line after line number <line> (default 0)
#   ctl <name> <role> <foilctl args...>        foilctl against the guest with the client certificate of <role>
#   vm_wait_api <name> <seconds>              until GetInfo answers
#   vm_boot_id <name>; vm_wait_new_boot <name> <old boot id> <seconds>

OVMF_CODE_SB=${OVMF_CODE_SB:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
SERVER_NAME=${SERVER_NAME:-agent.test}

vm_dir() { echo "${WORK:?}/vm/$1"; }
vm_serial() { echo "$(vm_dir "$1")/serial.log"; }
vm_port() { cat "$(vm_dir "$1")/port"; }
# MAC of the guest's NIC: fixed per name (ApplyConfig matches the interface by MAC)
vm_mac() { printf '52:54:00:%s\n' "$(printf '%s' "$1" | sha256sum | sed 's/^\(..\)\(..\)\(..\).*/\1:\2:\3/')"; }

vm_accel() {
  if [ -n "${ACCEL:-}" ]; then echo "$ACCEL"; return; fi
  if [ -w /dev/kvm ] && [ -r /dev/kvm ]; then echo kvm; else echo tcg; fi
}

# vm_bridge <disk.raw> <dir>: the files of <dir> into \loader\foilbird\ on the ESP of the disk (the first partition of
# type ESP, found with sfdisk), before the first boot, each read back and compared; their sha256 into bridge.txt next to
# the disk. Any failure (no ESP, mcopy, a file read back different) stops the run (die). run.sh --selfcheck tests it.
vm_bridge() {
  local disk=$1 src=$2 off f n=0
  off=$(sfdisk -J "$disk" | python3 -I -c 'import json,sys
t=json.load(sys.stdin)["partitiontable"]; ss=t.get("sectorsize",512)
e=[p for p in t["partitions"] if p["type"].upper()=="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"]
print(e[0]["start"]*ss if e else "")') || die "vm_bridge: sfdisk -J $disk failed"
  [ -n "$off" ] || die "vm_bridge: no ESP partition in $disk"
  local MTOOLS_SKIP_CHECK=1; export MTOOLS_SKIP_CHECK
  mdir -i "$disk@@$off" ::/loader > /dev/null 2>&1 || mmd -i "$disk@@$off" ::/loader || die "vm_bridge: mmd /loader failed"
  mdir -i "$disk@@$off" ::/loader/foilbird > /dev/null 2>&1 || mmd -i "$disk@@$off" ::/loader/foilbird \
    || die "vm_bridge: mmd /loader/foilbird failed"
  : > "$(dirname "$disk")/bridge.txt"
  for f in "$src"/*; do
    [ -f "$f" ] || continue
    mcopy -o -i "$disk@@$off" "$f" "::/loader/foilbird/${f##*/}" || die "vm_bridge: mcopy ${f##*/} failed"
    # read back: a partial write (a full or too small ESP) must stop here, never reach the guest
    [ "$(mtype -i "$disk@@$off" "::/loader/foilbird/${f##*/}" | sha256sum | cut -c1-64)" = "$(sha256sum < "$f" | cut -c1-64)" ] \
      || die "vm_bridge: ${f##*/} on the ESP is not the file written (read back with mtype)"
    echo "${f##*/} $(sha256sum < "$f" | cut -c1-64)" >> "$(dirname "$disk")/bridge.txt"; n=$((n + 1))
  done
  [ "$n" -gt 0 ] || die "vm_bridge: no files in $src"
}

vm_start() {
  local name=$1 image=$2; shift 2
  local sb=on enroll=auto mem=${VM_MEM:-4G} smp=${VM_SMP:-2} bridge=1
  while [ $# -gt 0 ]; do
    case $1 in
      --sb) sb=$2; shift 2 ;; --enroll) enroll=$2; shift 2 ;; --mem) mem=$2; shift 2 ;; --smp) smp=$2; shift 2 ;;
      --no-bridge) bridge=0; shift ;;
      *) die "vm_start: unknown option $1" ;;
    esac
  done
  local d; d=$(vm_dir "$name")
  [ -s "$image" ] || die "vm_start: image $image missing"
  [ -e "$d/qemu.pid" ] && kill -0 "$(cat "$d/qemu.pid")" 2>/dev/null && die "vm_start: $name already running"
  mkdir -p "$d/tpm"
  if [ ! -s "$d/disk.raw" ]; then                  # a fresh machine
    cp --sparse=always "$image" "$d/disk.raw"
    # the bridge before the disk grows (the image's GPT as built, its backup header still at the end)
    if [ "$bridge" = 1 ]; then vm_bridge "$d/disk.raw" "${KEYS:?}/bridge"; else echo "no bridge" > "$d/bridge.txt"; fi
    truncate -s "${DISK_SIZE:-16G}" "$d/disk.raw"
    echo "$image $(sha256sum < "$image" | cut -c1-64)" > "$d/image.txt"
    case $sb/$enroll in
      on/auto|off/*) cp "$OVMF_VARS" "$d/vars.fd" ;;
      on/vars)
        local g; g=$(cat "${KEYS:?}/sb/owner.guid")
        virt-fw-vars --input "$OVMF_VARS" --output "$d/vars.fd" --set-pk "$g" "$KEYS/sb/PK.crt" \
          --add-kek "$g" "$KEYS/sb/KEK.crt" --add-db "$g" "$KEYS/sb/db.crt" --secure-boot > "$d/enroll.log" 2>&1 \
          || { cat "$d/enroll.log" >&2; die "vm_start: virt-fw-vars failed"; } ;;
      *) die "vm_start: --sb on|off, --enroll auto|vars" ;;
    esac
    echo "sb=$sb enroll=$enroll" > "$d/firmware.txt"
  fi
  local code=$OVMF_CODE_SB secure=on
  [ "$sb" = off ] && { code=$OVMF_CODE; secure=off; }
  swtpm socket --tpm2 --tpmstate dir="$d/tpm" --ctrl type=unixio,path="$d/swtpm.sock" \
    --log file="$d/swtpm.log" --pid file="$d/swtpm.pid" --daemon || die "vm_start: swtpm failed"
  local i
  for i in $(seq 50); do [ -S "$d/swtpm.sock" ] && break; sleep 0.1; done
  python3 -I "$TESTS_DIR/lib/serial_stamp.py" "$d/serial.sock" "$d/serial.log" > "$d/stamp.log" 2>&1 < /dev/null &
  echo $! > "$d/stamp.pid"
  for i in $(seq 50); do [ -S "$d/serial.sock" ] && break; sleep 0.1; done
  local port; port=$(free_port); echo "$port" > "$d/port"
  local accel cpu=host pin=()
  accel=$(vm_accel); [ "$accel" = tcg ] && cpu=max
  [ -n "${VM_CPUS:-}" ] && pin=(taskset -c "$VM_CPUS")
  "${pin[@]}" qemu-system-x86_64 -name "harness-$name" -machine q35,smm=on -accel "$accel" -cpu "$cpu" -m "$mem" -smp "$smp" \
    -global driver=cfi.pflash01,property=secure,value=$secure \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$code" -drive if=pflash,format=raw,unit=1,file="$d/vars.fd" \
    -chardev socket,id=chrtpm,path="$d/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
    -drive if=virtio,format=raw,file="$d/disk.raw" \
    -netdev user,id=n1,ipv6=off,hostfwd=tcp:127.0.0.1:"$port"-:7443 -device virtio-net-pci,netdev=n1,mac="$(vm_mac "$name")" \
    -chardev socket,id=ser0,path="$d/serial.sock",server=off -serial chardev:ser0 \
    -qmp unix:"$d/qmp.sock",server=on,wait=off \
    -display none -monitor none -pidfile "$d/qemu.pid" -daemonize > "$d/qemu.log" 2>&1 \
    || { cat "$d/qemu.log" >&2; die "vm_start: qemu failed"; }
  log "vm $name: started (sb=$(cut -d' ' -f1 "$d/firmware.txt" | cut -d= -f2), accel=$accel, api 127.0.0.1:$port, pid $(cat "$d/qemu.pid"))"
}

# kill a pid only if its command line names this guest's directory (never someone else's process)
vm_kill() { local p; p=$(cat "$2" 2>/dev/null) || return 0; [ -n "$p" ] || return 0
  tr '\0' ' ' 2>/dev/null < "/proc/$p/cmdline" | grep -q -F "$1" && kill "$p" 2>/dev/null; return 0; }

# vm_pid <dir> <file>: the pid in one of the guest's pid files, "" when there is none. Read it BEFORE the process is
# stopped: QEMU and swtpm remove their pid files when they exit, and /proc/<empty pid> is /proc itself (always there)
vm_pid() { cat "$1/$2" 2>/dev/null || true; }
# vm_alive <pid>: a pid read before the stop names a running process (an empty pid never does)
vm_alive() { [ -n "$1" ] && [ -e "/proc/$1" ]; }

vm_stop() {
  local name=$1 d qp; d=$(vm_dir "$1")
  [ -d "$d" ] || return 0
  qp=$(vm_pid "$d" qemu.pid)
  # the guest's journal before QEMU is killed: read through the agent (ReadJournal reads journald's files, the runtime
  # and the persistent journal); best effort, never blocks the stop. Limit: the agent has no RPC to make journald flush
  # (no SIGUSR1/`journalctl --sync`; the agent cannot signal other services), so messages still queued in journald's
  # sockets and not yet written to a file are missed; journald appends to its files as it processes each message, so
  # what it has processed is in them. The text is ReadJournal's: redacted like every DIAG read (journal::redact), and the
  # harness's material is TEST only.
  if vm_alive "$qp" && [ -n "${KEYS:-}" ]; then
    local o=${LOGS:-${WORK:?}}/${name}.final
    CTL_T=20 ctl "$name" controller --limit 2000 journal > "$o.journal.txt" 2>&1 || true
    CTL_T=20 ctl "$name" controller --limit 500 dmesg > "$o.dmesg.txt" 2>&1 || true
  fi
  vm_kill "$d" "$d/qemu.pid"
  local i; for i in $(seq 30); do vm_alive "$qp" || break; sleep 0.5; done
  vm_kill "$d" "$d/swtpm.pid"; vm_kill "$d" "$d/stamp.pid"
  # the raw serial console of the guest, for CI (ci/run-stage.sh prints $WORK/serial/ in every harness run). The log
  # grows across the starts of the same directory (several scenarios on one node), so one copy per directory, replaced at
  # each stop, holds all of it; a directory made again after --wipe is a new generation with its own copy
  if [ -s "$d/serial.log" ] && [ -n "${WORK:-}" ]; then
    [ -s "$d/serial.gen" ] || date -u +%H%M%S.%N > "$d/serial.gen"
    mkdir -p "$WORK/serial" && cp "$d/serial.log" "$WORK/serial/${name}.$(cat "$d/serial.gen").serial.log" || true
  fi
  rm -f "$d/qemu.pid"
  [ "${2:-}" = --wipe ] && rm -rf "$d"
  log "vm $name: stopped${2:+ ($2)}"
}

# vm_powerdown <name> [limit s]: ACPI power-off, QEMU's exit waited for; VM_POWERDOWN_S = the seconds it took
vm_powerdown() {
  local name=$1 limit=${2:-180} d i qp sp; d=$(vm_dir "$1"); VM_POWERDOWN_S=""
  # both pids before the power-off (vm_pid); a guest without them is not one this function can power off
  qp=$(vm_pid "$d" qemu.pid); sp=$(vm_pid "$d" swtpm.pid)
  [ -S "$d/qmp.sock" ] || { log "vm $name: power-off refused: no QMP socket"; return 1; }
  vm_alive "$qp" || { log "vm $name: power-off refused: no running QEMU (pid '${qp}')"; return 1; }
  vm_alive "$sp" || { log "vm $name: power-off refused: no running swtpm (pid '${sp}')"; return 1; }
  python3 -I -c 'import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); f = s.makefile("rw")
f.readline()
for c in ("qmp_capabilities", "system_powerdown"):
    f.write(json.dumps({"execute": c}) + "\n"); f.flush()
    while True:
        r = json.loads(f.readline())
        if "return" in r or "error" in r:
            break
    if "error" in r:
        sys.exit("qmp %s: %s" % (c, r["error"]))' "$d/qmp.sock" > "$d/qmp.log" 2>&1 || return 1
  local t0; t0=$(date +%s)
  for i in $(seq "$limit"); do vm_alive "$qp" || break; sleep 1; done
  vm_alive "$qp" && { log "vm $name: QEMU still running $(( $(date +%s) - t0 )) s after the ACPI power-off"; return 1; }
  # swtpm and the serial stamper do not end with QEMU: stopped here and waited for (swtpm writes its state on each
  # change, the stop is a clean exit, not a cut)
  vm_kill "$d" "$d/swtpm.pid"; vm_kill "$d" "$d/stamp.pid"
  for i in $(seq 30); do vm_alive "$sp" || break; sleep 0.5; done
  vm_alive "$sp" && { log "vm $name: swtpm still running after QEMU's exit"; return 1; }
  rm -f "$d/qemu.pid"
  VM_POWERDOWN_S=$(( $(date +%s) - t0 ))
  log "vm $name: powered off (ACPI) after $VM_POWERDOWN_S s"
}

# vm_quit <name> [limit s]: stop by QMP quit, no ACPI: for a guest that ignores the power button by design (a node
# without /var masks systemd-logind for that boot). The pids are read before; QEMU's exit waited for <limit> s
# (default 30), then swtpm and the serial stamper stopped and waited for, as vm_powerdown does. The directory stays:
# disk.raw, vars.fd and tpm/ go to the next start. Exit 1 when a step does not finish (VM_QUIT_WHY = the reason, logged)
vm_quit() {
  local name=$1 limit=${2:-30} d i qp sp t0; d=$(vm_dir "$1"); VM_QUIT_WHY=""
  qp=$(vm_pid "$d" qemu.pid); sp=$(vm_pid "$d" swtpm.pid)
  [ -S "$d/qmp.sock" ] || VM_QUIT_WHY="no QMP socket"
  [ -n "$VM_QUIT_WHY" ] || vm_alive "$qp" || VM_QUIT_WHY="no running QEMU (pid '${qp}')"
  [ -n "$VM_QUIT_WHY" ] || vm_alive "$sp" || VM_QUIT_WHY="no running swtpm (pid '${sp}')"
  if [ -n "$VM_QUIT_WHY" ]; then log "vm $name: quit refused: $VM_QUIT_WHY"; return 1; fi
  # QEMU may close the socket before it answers quit: the answer is only logged, QEMU's exit is the witness
  python3 -I -c 'import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); f = s.makefile("rw")
f.readline()
for c in ("qmp_capabilities", "quit"):
    f.write(json.dumps({"execute": c}) + "\n"); f.flush()
    r = None
    while True:
        l = f.readline()
        if not l:
            break
        r = json.loads(l)
        if "return" in r or "error" in r:
            break
    print("qmp %s: %s" % (c, json.dumps(r) if r is not None else "closed"))' "$d/qmp.sock" > "$d/qmp_quit.log" 2>&1 || true
  t0=$(date +%s)
  for i in $(seq "$limit"); do vm_alive "$qp" || break; sleep 1; done
  if vm_alive "$qp"; then
    VM_QUIT_WHY="QEMU still running $(( $(date +%s) - t0 )) s after QMP quit"; log "vm $name: $VM_QUIT_WHY"; return 1
  fi
  vm_kill "$d" "$d/swtpm.pid"; vm_kill "$d" "$d/stamp.pid"
  for i in $(seq 30); do vm_alive "$sp" || break; sleep 0.5; done
  if vm_alive "$sp"; then VM_QUIT_WHY="swtpm still running after QEMU's exit"; log "vm $name: $VM_QUIT_WHY"; return 1; fi
  rm -f "$d/qemu.pid"
  log "vm $name: stopped by QMP quit after $(( $(date +%s) - t0 )) s"
}

vm_wait_serial() {
  local f; f=$(vm_serial "$1"); local re=$2 limit=$3 from=${4:-0} t0; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$limit" ]; do
    [ -f "$f" ] && [ "$(ser_from "$f" "$from" | grep -a -c -E "$re" || true)" != 0 ] && return 0
    sleep 1
  done
  return 1
}

ctl() {
  local name=$1 role=$2; shift 2
  timeout "${CTL_T:-60}" "${FOILCTL:?}" --addr "https://127.0.0.1:$(vm_port "$name")" --server-name "$SERVER_NAME" \
    --tls-dir "$KEYS/pki/$role" -o debug "$@" 2>&1
}

vm_wait_api() {
  local t0; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$2" ]; do
    CTL_T=10 ctl "$1" reader info | grep -q boot_id && return 0
    sleep 5
  done
  return 1
}

vm_boot_id() { CTL_T=10 ctl "$1" reader info | awk '/boot_id:/ { gsub(/[",]/, "", $2); print $2; exit }'; }

vm_wait_new_boot() {
  local t0 b; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$3" ]; do
    b=$(vm_boot_id "$1"); [ -n "$b" ] && [ "$b" != "$2" ] && return 0
    sleep 5
  done
  return 1
}
