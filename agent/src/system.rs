// SPDX-License-Identifier: Apache-2.0
//! Read-only facts about the node: os-release, EFI variables, boot entry,
//! health checks. No command execution; only /proc, /sys, /boot (read) and
//! D-Bus property reads.

use crate::pb::{
    BootConfirmation, BootState, CheckStatus, HealthCheck, Profile, RecordState, UnitStatus, VarBindRecord, VarProtection, VarProtectionRecords,
    VarRuntimeRecord,
};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const LOADER: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

pub fn os_release() -> HashMap<String, String> {
    let text = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').to_string()))
        .collect()
}

/// sha256 (lower-case hex) of the file `p`; empty when it cannot be read.
pub fn sha256_file(p: impl AsRef<Path>) -> String {
    use sha2::Digest;
    fs::read(p).map(|b| hex::encode(sha2::Sha256::digest(&b))).unwrap_or_default()
}

/// sha256 of this process's own binary (/proc/self/exe): the agent's in GetInfo, foilctl's in its `info`; empty when
/// it cannot be read.
pub fn self_sha256() -> String {
    sha256_file("/proc/self/exe")
}

pub fn read_trim(p: impl AsRef<Path>) -> String {
    fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default()
}

pub fn hostname() -> String {
    read_trim("/proc/sys/kernel/hostname")
}

pub fn kernel_release() -> String {
    read_trim("/proc/sys/kernel/osrelease")
}

pub fn uptime_seconds() -> i64 {
    read_trim("/proc/uptime").split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn efivar(name: &str, guid: &str) -> Option<Vec<u8>> {
    let data = fs::read(format!("/sys/firmware/efi/efivars/{name}-{guid}")).ok()?;
    // first 4 bytes are the attributes
    (data.len() >= 4).then(|| data[4..].to_vec())
}

fn efivar_utf16(name: &str, guid: &str) -> Option<String> {
    let d = efivar(name, guid)?;
    let u: Vec<u16> = d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16(&u).ok()
}

pub fn secure_boot() -> bool {
    efivar("SecureBoot", EFI_GLOBAL).is_some_and(|d| d.first() == Some(&1))
}

pub fn tpm_present() -> bool {
    Path::new("/dev/tpmrm0").exists() || Path::new("/sys/class/tpm/tpm0").exists()
}

pub fn profile(osr: &HashMap<String, String>, has_k8s: bool) -> Profile {
    match osr.get("FOILBIRD_PROFILE").map(String::as_str) {
        Some("k8s-worker") => Profile::K8s,
        Some("container-host") => Profile::ContainerHost,
        _ if has_k8s => Profile::K8s,
        _ => Profile::Unspecified,
    }
}

// ------------------------------------------------------------- boot state

/// Remaining tries of the selected entry, from the UKI file name on the ESP:
/// `<id-stem>+<left>[-<done>].efi`; -1 when the file has no counter.
/// Read at most every ESP_PROBE_EVERY per mount instance of the ESP (mountinfo mount id). A read_dir of an idle
/// automount mounts it again (a GetHealth every few seconds kept the FAT mounted and dirty), and a read_dir of a mounted
/// ESP is an access that restarts its idle timeout (reading on every call while mounted, a GetHealth every 10-30 s kept
/// it mounted for 15 min). A new mount instance (bless, sysupdate,
/// foil-rollback@ mount it themselves after the idle unmount) is read again; renames under the same mount instance
/// show up within 10 min; an agent's StageUpdate or Rollback drops the cache (esp_names_changed), a new boot is a new
/// process. Report only: BootState.confirmation and every decision (gate, Rollback, commit) do not use it.
static TRIES_CACHE: std::sync::Mutex<Option<TriesCache>> = std::sync::Mutex::new(None);

struct TriesCache {
    entry: String,
    left: i32,
    at: Instant,
    /// mount id of the ESP right after the read (None: not mounted)
    mount: Option<String>,
}

/// The agent's own installer or rollback unit renamed ESP entries: the next GetHealth reads them again.
pub fn esp_names_changed() {
    *TRIES_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// mount id of the ESP filesystem (not the autofs trigger), None while the automount is idle
fn esp_mount_id(mounts: &[MountEntry]) -> Option<String> {
    mounts.iter().rev().find(|m| m.point == ESP_MOUNT && m.fstype != "autofs").map(|m| m.id.clone())
}

/// Cached counter still good: same entry, younger than ESP_PROBE_EVERY, and the ESP is either at rest or still the mount
/// instance the value was read from.
fn tries_cache_hit(c: &TriesCache, age: Duration, entry: &str, now_mount: Option<&str>) -> bool {
    c.entry == entry && age < ESP_PROBE_EVERY && (now_mount.is_none() || now_mount == c.mount.as_deref())
}

fn tries_left(entry: &str) -> i32 {
    let read = || parse_mountinfo(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let mut c = TRIES_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let now_mount = esp_mount_id(&read());
    if let Some(hit) = c.as_ref().filter(|c| tries_cache_hit(c, c.at.elapsed(), entry, now_mount.as_deref())) {
        return hit.left;
    }
    let left = tries_left_in(&Path::new(ESP_MOUNT).join("EFI/Linux"), entry);
    *c = Some(TriesCache { entry: entry.to_string(), left, at: Instant::now(), mount: esp_mount_id(&read()) });
    left
}

fn tries_left_in(dir: &Path, entry: &str) -> i32 {
    let stem = entry.strip_suffix(".efi").unwrap_or(entry);
    let Ok(rd) = fs::read_dir(dir) else { return -1 };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = n.strip_prefix(stem).and_then(|r| r.strip_suffix(".efi")) else { continue };
        if rest.is_empty() {
            return -1;
        }
        if let Some(c) = rest.strip_prefix('+') {
            let left = c.split('-').next().unwrap_or("");
            if let Ok(v) = left.parse() {
                return v;
            }
        }
    }
    -1
}

async fn unit_active(conn: &zbus::Connection, unit: &str) -> Option<bool> {
    let reply = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "GetUnit",
            &(unit,),
        )
        .await
        .ok()?;
    let path: zbus::OwnedObjectPath = reply.body().deserialize().ok()?;
    let reply = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.systemd1.Unit", "ActiveState"),
        )
        .await
        .ok()?;
    let v: zbus::OwnedVariant = reply.body().deserialize().ok()?;
    let s: String = v.try_into().ok()?;
    Some(s == "active")
}

/// LoadState of a unit as systemd sees it, with /etc overrides, masks and drop-ins applied ("loaded", "not-found",
/// "masked", "bad-setting", "error"). Manager.LoadUnit answers for a unit that does not exist too (an object with
/// LoadState=not-found), GetUnit does not. None = D-Bus did not answer.
async fn unit_load_state(conn: &zbus::Connection, unit: &str) -> Option<String> {
    let reply = conn
        .call_method(Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), "LoadUnit", &(unit,))
        .await
        .ok()?;
    let path: zbus::OwnedObjectPath = reply.body().deserialize().ok()?;
    let reply = conn
        .call_method(Some("org.freedesktop.systemd1"), path.as_str(), Some("org.freedesktop.DBus.Properties"), "Get", &("org.freedesktop.systemd1.Unit", "LoadState"))
        .await
        .ok()?;
    let v: zbus::OwnedVariant = reply.body().deserialize().ok()?;
    v.try_into().ok()
}

/// One property of a unit (GetUnit -> Properties.Get), e.g. ("org.freedesktop.systemd1.Service", "NRestarts").
async fn unit_prop(conn: &zbus::Connection, unit: &str, iface: &str, prop: &str) -> Option<zbus::OwnedVariant> {
    let reply = conn
        .call_method(Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), "GetUnit", &(unit,))
        .await
        .ok()?;
    let path: zbus::OwnedObjectPath = reply.body().deserialize().ok()?;
    let reply = conn
        .call_method(Some("org.freedesktop.systemd1"), path.as_str(), Some("org.freedesktop.DBus.Properties"), "Get", &(iface, prop))
        .await
        .ok()?;
    reply.body().deserialize().ok()
}

pub async fn boot_state(run_dir: &Path) -> BootState {
    let entry = efivar_utf16("LoaderEntrySelected", LOADER).unwrap_or_default();
    let tries = if entry.is_empty() { -1 } else { tries_left(&entry) };
    let counted = efivar("LoaderBootCountPath", LOADER).is_some();
    let result = read_trim(run_dir.join("boot-check.result"));
    let complete = match zbus::Connection::system().await {
        Ok(c) => unit_active(&c, "boot-complete.target").await.unwrap_or(false),
        Err(_) => false,
    };
    let confirmation = if result == "FAIL" {
        BootConfirmation::Failed
    } else if complete || (!counted && result == "PASS") {
        // no counter: entry already committed (blessed) earlier
        BootConfirmation::Confirmed
    } else {
        BootConfirmation::Pending
    };
    BootState { confirmation: confirmation as i32, entry, tries_left: tries, rollback: None }
}

// ------------------------------------------------------------- health

fn check(name: &str, status: CheckStatus, detail: impl Into<String>) -> HealthCheck {
    let mut d: String = detail.into();
    crate::text::clip_to(&mut d, 256);
    HealthCheck { name: name.into(), status: status as i32, detail: d }
}

/// /var is a mount point on this node (/proc/self/mountinfo).
pub fn var_mounted() -> bool {
    mountinfo().iter().any(|m| m.1 == "/var")
}

fn mountinfo() -> Vec<(String, String, String)> {
    mountinfo_from(&read_trim("/proc/self/mountinfo"))
}

fn mountinfo_from(text: &str) -> Vec<(String, String, String)> {
    // (major:minor, mount point, source)
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|x| *x == "-")?;
            Some((f.get(2)?.to_string(), f.get(4)?.to_string(), f.get(sep + 2)?.to_string()))
        })
        .collect()
}

fn check_usr_verity(mi: &[(String, String, String)]) -> HealthCheck {
    let Some((dev, _, src)) = mi.iter().rev().find(|m| m.1 == "/usr") else {
        return check("usr-verity", CheckStatus::Fail, "/usr is not a separate mount");
    };
    let uuid = read_trim(format!("/sys/dev/block/{dev}/dm/uuid"));
    if uuid.starts_with("CRYPT-VERITY-") {
        check("usr-verity", CheckStatus::Pass, format!("{src} dm-verity"))
    } else {
        check("usr-verity", CheckStatus::Fail, format!("{src} is not dm-verity"))
    }
}

/// /var at rest, from the dm uuid of its block device:
/// CRYPT-LUKS2-* -> LUKS2_TPM2, other dm -> OTHER, no dm -> NONE.
pub fn var_protection_from(mi: &[(String, String, String)], dm_uuid: impl Fn(&str) -> Option<String>) -> VarProtection {
    let Some((dev, _, _)) = mi.iter().rev().find(|m| m.1 == "/var") else { return VarProtection::Unspecified };
    match dm_uuid(dev) {
        Some(u) if u.starts_with("CRYPT-LUKS2-") => VarProtection::Luks2Tpm2,
        Some(u) if !u.is_empty() => VarProtection::Other,
        _ => VarProtection::None,
    }
}

pub fn var_protection() -> VarProtection {
    var_protection_from(&mountinfo(), |dev| {
        let d = format!("/sys/dev/block/{dev}/dm");
        std::path::Path::new(&d).exists().then(|| read_trim(format!("{d}/uuid")))
    })
}

/// /var missing is the most severe state a running node can be in (e.g. the
/// TPM was reset and the LUKS volume cannot be opened): containerd and
/// kubelet do not start and no gate runs on a committed entry. The detail
/// names the failed units behind it (var.mount, systemd-cryptsetup@*).
/// Report of the image's foil-var-epoch unit on the LUKS key slots of /var (format shared
/// with that unit): key=value lines, `schema=1` first, lists of numbers comma-separated ascending, empty = none. Rewritten
/// atomically by every run (sync-booted at boot, enroll, raise); absent = /var not LUKS2 or the unit did not run.
pub const VAR_SLOTS_REPORT: &str = "/run/foilbird/var-epoch/slots";
/// Why /var was not opened, written by `foil-agent var-report` (foil-var-report.service, before sysinit, only when /var
/// is not mounted) and read by GetHealth (var-mounted). Root only (0600): the detail goes to GetHealth over mTLS; the
/// console gets the class and the code only ("/var not opened, code N").
pub const VAR_UNLOCK_REPORT: &str = "/run/foilbird/var-unlock";

/// The verdict of foil-var-bind (create at first boot, unlock at every boot) under `root`: /run/foilbird/var-bind, root
/// only, `key=value` lines. Only a file of this boot counts (its boot_id equals /proc/sys/kernel/random/boot_id).
pub const VAR_BIND_REPORT: &str = "run/foilbird/var-bind";

/// (binding, reason, detail) of this boot's var-bind file under `root`; None when absent, unreadable or of another boot.
/// Bytes that are not UTF-8 are replaced, not a reason to ignore the verdict (an unreadable reason is still a refusal).
pub fn read_var_bind(root: &Path) -> Option<(String, String, String)> {
    let t = String::from_utf8_lossy(&fs::read(root.join(VAR_BIND_REPORT)).ok()?).into_owned();
    let bid = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id")).ok()?;
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).map(str::to_string);
    if get("boot_id=")?.trim() != bid.trim() {
        return None;
    }
    Some((get("binding=").unwrap_or_default(), get("reason=").unwrap_or_default(), get("detail=").unwrap_or_default()))
}

/// The cause of an unopened /var from the device links and the var-bind verdict under `root` ("/" on the node):
/// (code, class, detail). 1 a plain var partition refused by a product image, 2 no TPM2 token opened the LUKS2 /var,
/// 3 no TPM device (or no sha256 PCR bank), 4 the volume is not the one bound in this node's TPM (or there is a binding
/// and no /var: installed before), 0 anything else. A foil-var-bind refusal (binding=unbound) is 3 for its reasons
/// no-tpm and no-sha256-bank and 4 for every other reason (sb-off, sb-unknown, sb-log, pcr12, pcr-sig, pcr-key,
/// handle-in-use, tpm-nv, content, ...),
/// an empty or unknown one included: never 0. Code 2 stays the systemd LUKS2 token's; the set of codes does not grow,
/// the reason is told apart by the detail, which starts with "<reason>: " and ends with " (foil-var-bind)".
pub fn var_unlock_cause(root: &Path) -> (u32, &'static str, String) {
    let e = |p: &str| root.join(p).exists();
    let tpm = e("dev/tpmrm0") || e("dev/tpm0");
    let luks = e("dev/disk/foilbird/var-luks");
    let bind = read_var_bind(root);
    let unbound = bind.as_ref().filter(|(b, _, _)| b == "unbound");
    if e("dev/disk/foilbird/var-plain-refused") {
        (1, "plain-refused", "the var partition holds a plain ext4 file system; this image accepts only the TPM-bound LUKS2 /var (foil-var-plain-refused.service)".into())
    } else if luks && e("dev/mapper/var") {
        (0, "other", "the LUKS2 /var is open but not mounted (var.mount)".into())
    } else if (luks || unbound.is_some()) && !tpm {
        (3, "no-tpm", "the var partition is LUKS2 and the node has no TPM device (foil-var-unlock.service)".into())
    } else if let Some((_, reason, detail)) = unbound {
        let (code, class) = bind_reason_code(reason);
        (code, class, format!("{reason}: {detail} (foil-var-bind)"))
    } else if luks {
        (2, "no-token", "the var partition is LUKS2 and no TPM2 token opened it (foil-var-unlock.service)".into())
    } else {
        (0, "other", format!("no var partition link (var-luks, var-plain-refused); TPM device {}", if tpm { "present" } else { "absent" }))
    }
}

/// (code, class) of a foil-var-bind refusal by its reason: no-tpm and no-sha256-bank -> 3 no-tpm, any other -> 4.
pub fn bind_reason_code(reason: &str) -> (u32, &'static str) {
    if matches!(reason, "no-tpm" | "no-sha256-bank") { (3, "no-tpm") } else { (4, "var-unbound") }
}

/// The report file: `code=`, `class=`, `detail=` lines.
pub fn var_unlock_report(code: u32, class: &str, detail: &str) -> String {
    format!("code={code}\nclass={class}\ndetail={}\n", detail.replace('\n', " "))
}

/// (code, class, detail) from a report file; None when absent or unreadable.
pub fn read_var_unlock(path: &Path) -> Option<(u32, String, String)> {
    let t = fs::read_to_string(path).ok()?;
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).map(str::to_string);
    Some((get("code=")?.trim().parse().ok()?, get("class=").unwrap_or_default(), get("detail=").unwrap_or_default()))
}

/// The console line for an unopened /var (foil-var-report, again at the end of boot-check): the code, the state of the
/// var partition (absent / unknown from foil-var-bind create, else unbound: there, not opened), a reason token, and
/// whether the diagnostics API comes up (novar_denied: one decision, this one line says it, with every source; "Secure
/// Boot is off" when one of them is sb-*). No detail (GetHealth over mTLS). The prefix "foilbird: /var not opened, code
/// N" is the one the harness looks for. `reason` is the root of this boot (create's refusal when create refused, else the
/// current verdict's); `unlock` the reason of unlock when it refused for another reason than the root (" unlock=<t>").
/// `tls`: TLS material for the API without /var (novar_tls); none and nothing denied -> the API does not come up either,
/// for want of TLS (no credentials, the bridge's TLS lives on /var), said by its own tail.
pub fn var_unlock_console(code: u32, state: &str, reason: &str, unlock: Option<&str>, denied: &[&str], tls: bool) -> String {
    let unlock = unlock.map(|u| [" unlock=", u].concat()).unwrap_or_default();
    if denied.is_empty() && tls {
        return format!("foilbird: /var not opened, code {code}: state={state} reason={reason}{unlock}; diagnostics API :7443 (mTLS)");
    }
    if denied.is_empty() {
        return format!("foilbird: /var not opened, code {code}: state={state} reason={reason}{unlock}; {NO_TLS_TAIL}");
    }
    let sb = if denied.iter().any(|d| d.starts_with("sb-")) { "Secure Boot is off, " } else { "" };
    format!(
        "foilbird: /var not opened, code {code}: state={state} reason={reason}{unlock}; security: {sb}no diagnostics API (untrusted boot inputs: {})",
        denied.join(", ")
    )
}

/// var_unlock_console for this boot under `root`: state from create's var=; the reason: the root of foil-var-bind's
/// refusal (create_reason= when create refused this boot, else the reason of the refusal, binding=unbound), else the
/// class of var_unlock_cause; unlock's own reason next to it when it differs from the root; the API decision of
/// novar_denied.
pub fn var_unlock_line(root: &Path, code: u32, class: &str) -> String {
    var_unlock_line_with(root, code, class, novar_tls(root))
}

/// var_unlock_line with the TLS fact given (the tests: either value on any build).
pub fn var_unlock_line_with(root: &Path, code: u32, class: &str, tls: bool) -> String {
    let state = match var_bind_value(root, "var=").as_deref() {
        Some("absent") => "absent",
        Some("unknown") => "unknown",
        _ => "unbound",
    };
    let cur = match read_var_bind(root) {
        Some((b, r, _)) if b.trim() == "unbound" => Some(console_token(r.trim())),
        _ => None,
    };
    let root_reason = var_bind_value(root, "create_reason=").filter(|r| !r.is_empty()).map(|r| console_token(&r));
    let (reason, unlock) = match (root_reason, cur) {
        (Some(r), Some(c)) if r != c => (r, Some(c)),
        (Some(r), _) => (r, None),
        (None, Some(c)) => (c, None),
        (None, None) => (console_token(class), None),
    };
    var_unlock_console(code, state, &reason, unlock.as_deref(), &novar_denied(root), tls)
}

/// The units a boot without a var partition must not wait for: masked in /run for this boot by `foil-agent var-absent`.
/// Everything that needs /var (basic.target RequiresMountsFor=/var, var-lib-dpkg.mount, the PCR 15 measurements) then
/// fails at once on the masked var.mount instead of waiting for its devices.
pub const VAR_ABSENT_MASK: [&str; 3] = ["var.mount", "foil-var-unlock.service", "foil-var-plain-refused.service"];
/// The devices var.mount and foil-var-unlock wait for (360 s and 480 s, the drop-ins of the image): their pending jobs
/// are cancelled after the mask. The names as systemd lists them.
pub const VAR_DEVICES: [&str; 2] = ["dev-disk-by\\x2dpartlabel-var.device", "dev-disk-foilbird-var\\x2dfs.device"];

/// What foil-var-absent.service does this boot, from create's `var=` in this boot's var-bind file (foil-var-bind.c):
/// absent (create counted no partition labelled var, none comes this boot) -> Mask: stop waiting for the var devices;
/// unknown (create could not count them) -> Wait: keep waiting as before, one console line with the code and the reason
/// of the refusal; present, no file, a file of another boot, no or any other `var=` -> Nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarAbsent {
    Mask,
    Wait { code: u32, reason: String },
    Nothing,
}

/// `<key>` of this boot's var-bind file under `root` (lossy UTF-8, trimmed); None when absent, of another boot, or no line.
fn var_bind_value(root: &Path, key: &str) -> Option<String> {
    let t = String::from_utf8_lossy(&fs::read(root.join(VAR_BIND_REPORT)).ok()?).into_owned();
    let bid = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id")).ok()?;
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string());
    if get("boot_id=")? != bid.trim() {
        return None;
    }
    get(key)
}

/// The record of foil-var-epoch sync-booted under `root`: the test after the sysinit phase that the TPM no longer opens
/// /var (`schema=1`, key=value lines, rewritten every boot; docs/disk-encryption.md). Reported by GetHealth.
pub const VAR_RUNTIME_REPORT: &str = "run/foilbird/var-epoch/runtime";
/// Longest value of a record field reported by GetHealth (the writers bound theirs lower).
const RECORD_VALUE_MAX: usize = 256;

/// `v` cut to at most RECORD_VALUE_MAX bytes on a character boundary.
fn record_value(mut v: String) -> String {
    if v.len() > RECORD_VALUE_MAX {
        let mut n = RECORD_VALUE_MAX;
        while !v.is_char_boundary(n) {
            n -= 1;
        }
        v.truncate(n);
    }
    v
}

/// One record: its state, why it is INVALID ("" in any other state), its fields when PRESENT (else none).
pub type Record = (RecordState, String, Vec<String>);

/// The record from its bytes (`None`: no file) and this boot's id (`None`: unreadable), its fields `keys` in that order.
/// Lines are `key=value` (the key up to the first `=`), read as bytes; only the keys read here count (boot_id, schema
/// when given, `keys`), other lines (a free-text detail=, keys of newer writers) are ignored and not checked.
/// INVALID, first match: the boot id of the node unreadable or empty ("node boot_id unreadable"), a key read here on
/// more than one line ("duplicate: <key>"), its value not UTF-8 ("not utf-8: <key>", boot_id and schema first, then
/// `keys` in order), no or an empty `boot_id=` ("no boot_id"), another `schema=` than `schema` when given ("schema
/// <found>", "schema none"). Then a record of another boot is OTHER_BOOT and gives no fields (a stale record is no
/// answer), one of this boot is PRESENT. A key missing from the record is "" (as the writers write "none"); values are
/// trimmed, at most RECORD_VALUE_MAX bytes.
pub fn record_fields(text: Option<&[u8]>, boot_id: Option<&str>, schema: Option<&str>, keys: &[&str]) -> Record {
    let bad = |why: &str| (RecordState::Invalid, record_value(why.to_string()), Vec::new());
    let Some(text) = text else { return (RecordState::Absent, String::new(), Vec::new()) };
    let Some(now) = boot_id.map(str::trim).filter(|b| !b.is_empty()) else { return bad("node boot_id unreadable") };
    let mut read: Vec<&str> = vec!["boot_id"];
    read.extend(schema.map(|_| "schema"));
    read.extend(keys.iter().copied().filter(|k| *k != "boot_id" && *k != "schema"));
    let mut val: Vec<Option<&[u8]>> = vec![None; read.len()];
    for l in text.split(|&b| b == b'\n') {
        let Some(eq) = l.iter().position(|&b| b == b'=') else { continue };
        let Some(i) = read.iter().position(|k| k.as_bytes() == &l[..eq]) else { continue };
        if val[i].is_some() {
            return bad(&format!("duplicate: {}", read[i]));
        }
        val[i] = Some(&l[eq + 1..]);
    }
    let mut got: Vec<Option<String>> = Vec::with_capacity(read.len());
    for (k, v) in read.iter().zip(&val) {
        match (*v).map(std::str::from_utf8) {
            Some(Err(_)) => return bad(&format!("not utf-8: {k}")),
            Some(Ok(v)) => got.push(Some(v.trim().to_string())),
            None => got.push(None),
        }
    }
    let get = |k: &str| read.iter().position(|r| *r == k).and_then(|i| got[i].clone());
    let Some(bid) = get("boot_id").filter(|b| !b.is_empty()) else { return bad("no boot_id") };
    if let Some(want) = schema {
        let g = get("schema");
        if g.as_deref() != Some(want) {
            return bad(&format!("schema {}", g.filter(|g| !g.is_empty()).as_deref().unwrap_or("none")));
        }
    }
    if bid != now {
        return (RecordState::OtherBoot, String::new(), Vec::new());
    }
    (RecordState::Present, String::new(), keys.iter().map(|k| record_value(get(k).unwrap_or_default())).collect())
}

/// The record at `rel` under `root` (record_fields): no file is ABSENT; a file that cannot be read (EACCES, EIO, a
/// directory) is INVALID with "read: <error>".
pub fn read_record(root: &Path, rel: &str, boot_id: Option<&str>, schema: Option<&str>, keys: &[&str]) -> Record {
    match fs::read(root.join(rel)) {
        Ok(t) => record_fields(Some(&t), boot_id, schema, keys),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => record_fields(None, boot_id, schema, keys),
        Err(e) => (RecordState::Invalid, record_value(format!("read: {e}")), Vec::new()),
    }
}

/// GetHealth var_protection: the runtime record of foil-var-epoch and the var-bind record of foil-var-bind under `root`
/// ("/" on the node), each with its state and, when INVALID, why (read_record).
pub fn var_protection_records(root: &Path) -> VarProtectionRecords {
    let now = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id")).ok();
    let (rs, runtime_error, v) = read_record(
        root,
        VAR_RUNTIME_REPORT,
        now.as_deref(),
        Some("1"),
        &["boot_id", "verdict", "reason", "token_id", "token_key_epoch", "token_in_header", "token_ours", "opened_by_this_token", "probe_rc", "probe_err"],
    );
    let runtime = (rs == RecordState::Present).then(|| {
        let mut v = v.into_iter();
        let mut n = || v.next().unwrap_or_default();
        VarRuntimeRecord {
            boot_id: n(),
            verdict: n(),
            reason: n(),
            token_id: n(),
            token_key_epoch: n(),
            token_in_header: n(),
            token_ours: n(),
            opened_by_this_token: n(),
            probe_rc: n(),
            probe_err: n(),
        }
    });
    let (bs, bind_error, v) = read_record(root, VAR_BIND_REPORT, now.as_deref(), None, &["boot_id", "opened_token", "opened_key"]);
    let bind = (bs == RecordState::Present).then(|| {
        let mut v = v.into_iter();
        let mut n = || v.next().unwrap_or_default();
        VarBindRecord { boot_id: n(), opened_token: n(), opened_key: n() }
    });
    VarProtectionRecords { runtime_state: rs as i32, runtime, bind_state: bs as i32, bind, runtime_error, bind_error }
}

/// A reason as a console token: [a-z0-9-] only, at most 32 bytes; "-" when nothing is left.
fn console_token(s: &str) -> String {
    let t: String = s.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-').take(32).collect();
    if t.is_empty() { "-".into() } else { t }
}

pub fn var_absent_action(root: &Path) -> VarAbsent {
    match var_bind_value(root, "var=").as_deref() {
        Some("absent") => VarAbsent::Mask,
        Some("unknown") => {
            let reason = var_bind_value(root, "reason=").unwrap_or_default();
            VarAbsent::Wait { code: bind_reason_code(&reason).0, reason: console_token(&reason) }
        }
        _ => VarAbsent::Nothing,
    }
}

/// The SecureBoot efivar (EFI_GLOBAL_VARIABLE): 4 bytes of attributes, then the value.
pub const SECUREBOOT_EFIVAR: &str = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Why the diagnostics API without /var must not start this boot: every untrusted boot input found, in this order
/// (empty: it may start; the decision is "empty <=> allow", the console line lists them all). Under `root` ("/" on the
/// node):
///   sb-off-bind | sb-unknown-bind | sb-log-bind
///                     foil-var-bind refused this boot because Secure Boot is not on by the PCR 7 event log (var-bind
///                     binding=unbound, reason=sb-off | sb-unknown | sb-log; or create_reason= the same): with Secure
///                     Boot off the boot inputs, the TLS credentials of the API among them, are not those of a signed
///                     boot;
///   tpm-unknown-bind  foil-var-bind refused before Secure Boot could be judged (reason or create_reason no-tpm, tpm-nv or
///                     no-sha256-bank: no TPM, a TPM call failed, no SHA-256 bank to replay the PCR 7 log against): Secure
///                     Boot unknown, the same class as sb-unknown (r10, tc variant B); otherwise the efivar would be the
///                     only witness and root can write it with Secure Boot off;
///   sb-off-efivar     the SecureBoot efivar is missing, unreadable or not 1. Only ever adds a refusal:
///                     with Secure Boot off root can write it, so a 1 here allows nothing by itself;
///   pcr12-sysfs | pcr12-unreadable
///                     PCR 12 not empty means something was measured into the boot from outside the UKI (cmdline extra,
///                     credentials). The kernel lists PCR 12 of every active bank of tpm0 as /sys/class/tpm/tpm0/pcr-<alg>/12
///                     (no TSS); the stub extends PCR 12 in all active banks, so a zero PCR 12 in any bank witnesses an
///                     empty one. pcr12-sysfs: a bank's PCR 12 reads not all zero; pcr12-unreadable: tpm0 exists and no
///                     bank's PCR 12 was read, or a bank has no file 12, or it cannot be read, is not hex or has the wrong
///                     length for its algorithm (sha1 40, sha256 and sm3_256 64, sha384 96, sha512 128 hex digits; another
///                     algorithm: any even length) (fail-closed). No tpm0 at all adds nothing here (without a TPM PCR 12
///                     is not measured);
///   pcr12-bind        foil-var-bind refused for PCR 12 this boot (var-bind binding=unbound, reason=pcr12; or
///                     create_reason=pcr12).
/// The foil-var-bind sources look at both reasons of this boot (var_bind_reasons): the root (create's refusal) and the
/// current one (unlock's): a create refused for sb-off is denied even when unlock then refused for another reason.
pub fn novar_denied(root: &Path) -> Vec<&'static str> {
    let mut why = Vec::new();
    let rs = var_bind_reasons(root);
    let has = |set: &[&str]| rs.iter().any(|r| set.contains(&r.as_str()));
    if has(&["sb-off"]) {
        why.push("sb-off-bind");
    }
    if has(&["sb-unknown"]) {
        why.push("sb-unknown-bind");
    }
    if has(&["sb-log"]) {
        why.push("sb-log-bind");
    }
    if has(&["no-tpm", "tpm-nv", "no-sha256-bank"]) {
        why.push("tpm-unknown-bind");
    }
    if !matches!(fs::read(root.join(SECUREBOOT_EFIVAR)).as_deref(), Ok([_, _, _, _, 1])) {
        why.push("sb-off-efivar");
    }
    if let Some(p) = pcr12_sysfs(root) {
        why.push(p);
    }
    if has(&["pcr12"]) {
        why.push("pcr12-bind");
    }
    why
}

/// The refusal reasons of foil-var-bind this boot under `root`, trimmed: create_reason= (create refused: the root) first,
/// then reason= when binding=unbound and it is not the same. Empty: no refusal (or no file of this boot).
pub fn var_bind_reasons(root: &Path) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(c) = var_bind_value(root, "create_reason=").filter(|c| !c.is_empty()) {
        v.push(c);
    }
    if let Some((b, r, _)) = read_var_bind(root) {
        let r = r.trim().to_string();
        if b.trim() == "unbound" && !v.contains(&r) {
            v.push(r);
        }
    }
    v
}

/// PCR 12 from sysfs for novar_denied: Some("pcr12-sysfs" | "pcr12-unreadable") or None (all banks read zero, or no tpm0).
fn pcr12_sysfs(root: &Path) -> Option<&'static str> {
    let tpm = root.join("sys/class/tpm/tpm0");
    if !tpm.exists() {
        return None;
    }
    let Ok(rd) = fs::read_dir(&tpm) else { return Some("pcr12-unreadable") };
    let (mut read, mut bad, mut nonzero) = (0, false, false);
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(alg) = name.strip_prefix("pcr-") else { continue };
        // the kernel lists all 24 PCRs of a bank: a bank without 12 is an anomaly, fail-closed
        let Ok(v) = fs::read_to_string(e.path().join("12")) else {
            bad = true;
            continue;
        };
        let v = v.trim();
        let len_ok = match alg {
            "sha1" => v.len() == 40,
            "sha256" | "sm3_256" => v.len() == 64,
            "sha384" => v.len() == 96,
            "sha512" => v.len() == 128,
            _ => !v.is_empty() && v.len() % 2 == 0,
        };
        if !len_ok || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
            bad = true;
            continue;
        }
        read += 1;
        if v.bytes().any(|b| b != b'0') {
            nonzero = true;
        }
    }
    if nonzero {
        return Some("pcr12-sysfs");
    }
    if bad || read == 0 {
        return Some("pcr12-unreadable");
    }
    None
}

/// foil-var-bind reasons that belong to the node, not to the release: no new release opens /var
/// there, so an assessed entry stays up in diagnostics instead of rebooting into a rollback.
/// Secure Boot off (sb-off, sb-unknown, sb-log) is a setting of the node's firmware: a node reason too.
/// It never stays on an assessed entry all the same, the API is denied for it (novar_denied, rule v3.5 unchanged).
/// no-tpm and no-sha256-bank are not here since r10 (tc variant B): Secure Boot cannot be judged there, novar_denied
/// denies the API for them (tpm-unknown-bind), so they could never stay on an assessed entry anyway; the console code 3
/// stays theirs (bind_reason_code).
pub const VAR_NODE_REASONS: [&str; 5] = ["index-without-var", "handle-in-use", "sb-off", "sb-unknown", "sb-log"];

/// boot-check without /var: true = stay up for diagnostics (exit 3, no reboot), false = fail (reboot; on an assessed
/// entry that spends a try and in the end rolls back). A committed entry (not counted) always stays, as before. An
/// assessed entry stays only for a node reason of foil-var-bind this boot (VAR_NODE_REASONS: the current refusal,
/// binding=unbound, and the root, create_reason=, when there is one, both node reasons) and when the diagnostics API may
/// come up (novar_denied empty): without the API nothing could be seen of a node held on an unproven entry.
pub fn no_var_stays(root: &Path, counted: bool) -> bool {
    no_var_stays_with(root, counted, novar_tls(root))
}

/// no_var_stays with the TLS fact given: "the API may come up" is novar_allowed_with (nothing denied and TLS there).
pub fn no_var_stays_with(root: &Path, counted: bool, tls: bool) -> bool {
    if !counted {
        return true;
    }
    let unbound = matches!(read_var_bind(root), Some((b, _, _)) if b.trim() == "unbound");
    let rs = var_bind_reasons(root);
    let node = unbound && !rs.is_empty() && rs.iter().all(|r| VAR_NODE_REASONS.contains(&r.as_str()));
    node && novar_allowed_with(root, tls)
}

/// Written by boot-check (under the root) before it stays up on an assessed entry: systemd-bless-boot is skipped on it
/// (drop-in 50-foil-counted-only.conf), so the entry is not marked good by a boot that could not check it.
pub const NO_BLESS_FLAG: &str = "run/foilbird/boot-check.no-bless";

/// The decision of boot-check without /var under `root`: Ok(true) stay up (exit 3), Ok(false) fail (reboot). Staying
/// on an assessed entry writes NO_BLESS_FLAG first; a flag that cannot be written is Err (the caller fails instead).
pub fn no_var_decide(root: &Path, counted: bool) -> Result<bool, String> {
    no_var_decide_with(root, counted, novar_tls(root))
}

/// no_var_decide with the TLS fact given.
pub fn no_var_decide_with(root: &Path, counted: bool, tls: bool) -> Result<bool, String> {
    if !no_var_stays_with(root, counted, tls) {
        return Ok(false);
    }
    if counted {
        let f = root.join(NO_BLESS_FLAG);
        fs::create_dir_all(f.parent().unwrap()).and_then(|_| fs::write(&f, b"")).map_err(|e| format!("{}: {e}", f.display()))?;
    }
    Ok(true)
}

/// foil-agent-novar.service (ExecCondition): novar_denied is empty and there is TLS material without /var (novar_tls).
pub fn novar_allowed(root: &Path) -> bool {
    novar_allowed_with(root, novar_tls(root))
}

/// novar_allowed with the TLS fact given.
pub fn novar_allowed_with(root: &Path, tls: bool) -> bool {
    tls && novar_denied(root).is_empty()
}

/// The tail of the console line when nothing denies the API but there is no TLS material for it.
pub const NO_TLS_TAIL: &str = "no diagnostics API (no TLS material without /var)";

/// TLS material for the agent without /var under `root`. The product has none: no credentials (the units import none),
/// the bridge's TLS lives on /var. A lab build (feature esp-bridge-tls) reads the ESP bridge: agent.tls-cert there.
pub fn novar_tls(root: &Path) -> bool {
    cfg!(feature = "esp-bridge-tls") && root.join("boot/loader/foilbird/agent.tls-cert").exists()
}

/// The console line when create could not tell whether a var partition exists: the boot keeps waiting for the var
/// devices as before (no mask); the code and the reason token, no detail (the detail goes to GetHealth over mTLS).
pub fn var_unknown_console(code: u32, reason: &str) -> String {
    format!("foilbird: var state unknown, waiting: code={code} reason={reason}")
}

/// Job ids of `units` in the output of `systemctl list-jobs --no-legend --plain` ("<id> <unit> <type> <state>").
pub fn jobs_of(list: &str, units: &[&str]) -> Vec<String> {
    list.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (id, unit) = (f.next()?, f.next()?);
            (id.bytes().all(|b| b.is_ascii_digit()) && units.contains(&unit)).then(|| id.to_string())
        })
        .collect()
}

/// (LoadState, FragmentPath) from `systemctl show -p LoadState -p FragmentPath <unit>`; "" for a missing line.
pub fn load_and_fragment(show: &str) -> (String, String) {
    let get = |k: &str| show.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
    (get("LoadState="), get("FragmentPath="))
}

/// The line after the mask for each masked unit (journal and console): the witness that the mask is in effect.
pub fn var_absent_unit_line(unit: &str, load: &str, fragment: &str) -> String {
    format!("foilbird: no var partition: {unit} LoadState={load} FragmentPath={}", if fragment.is_empty() { "-" } else { fragment })
}

/// The summary line after the mask, the reload and the cancel.
pub fn var_absent_console(cancelled: &[String]) -> String {
    format!(
        "foilbird: no var partition: var.mount, foil-var-unlock, foil-var-plain-refused masked for this boot; device jobs cancelled: {}",
        if cancelled.is_empty() { "none".to_string() } else { cancelled.join(" ") }
    )
}

/// Keys whose non-empty value is an incident (unknown or foreign key material on /var): CRITICAL, never gating.
const SLOT_ALERTS: &[(&str, &str)] = &[
    ("unknown_tpm2_slots", "unknown LUKS key slot {} (TPM2 token of an unknown epoch)"),
    ("tokenless_slots", "unknown LUKS key slot {} (no token)"),
    ("foreign_token_slots", "unknown LUKS key slot {} (token of another type)"),
    ("foreign_tokens", "foreign LUKS token {} (not systemd-tpm2)"),
    ("tpm2_bad_tokens", "LUKS token {} (systemd-tpm2 without exactly one key slot)"),
    ("duplicate_epoch_tokens", "LUKS token {} (second systemd-tpm2 token of one epoch)"),
    // epoch-keys/ is an unsigned cache; a key filed under two epochs or above the staged release is root at work
    ("epoch_keys_suspect", "epoch key file for epoch {} (same key as another epoch, or above the staged release)"),
];
/// Keys that only report what the run did.
const SLOT_DONE: &[&str] = &["wiped_unknown_slots", "wiped_extra_slots", "interrupted_enroll_removed", "orphan_tokens_removed", "removed_tokens"];

/// var-key-slots (pure, for tests): None = no report. Unknown keys are ignored (new keys come without a schema change);
/// schema other than 1 or a malformed list is a WARN (the report is not trusted, nothing is claimed).
pub fn var_slots_status(text: Option<&str>) -> (CheckStatus, String) {
    let Some(text) = text else {
        return (CheckStatus::Skipped, "no key slot report (/var not LUKS2 or foil-var-epoch did not run)".into());
    };
    let kv: Vec<(&str, &str)> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim(), v.trim())).collect();
    let get = |k: &str| kv.iter().find(|(x, _)| *x == k).map(|(_, v)| *v).unwrap_or("");
    if get("schema") != "1" {
        return (CheckStatus::Warn, format!("key slot report: schema {:?} not understood", get("schema")));
    }
    let list = |k: &str| -> Result<Vec<u32>, String> {
        let v = get(k);
        if v.is_empty() {
            return Ok(vec![]);
        }
        v.split(',').map(|x| x.trim().parse::<u32>().map_err(|_| format!("key slot report: {k}={v:?} is not a list of numbers"))).collect()
    };
    let mut alerts = vec![];
    for (k, msg) in SLOT_ALERTS {
        match list(k) {
            Ok(l) if l.is_empty() => {}
            Ok(l) => alerts.push(msg.replace("{}", &l.iter().map(u32::to_string).collect::<Vec<_>>().join(", "))),
            Err(e) => return (CheckStatus::Warn, e),
        }
    }
    let mut done = vec![];
    for k in SLOT_DONE {
        match list(k) {
            Ok(l) if l.is_empty() => {}
            Ok(l) => done.push(format!("{k}={}", l.iter().map(u32::to_string).collect::<Vec<_>>().join(","))),
            Err(e) => return (CheckStatus::Warn, e),
        }
    }
    let op = get("op").chars().filter(|c| c.is_ascii_alphanumeric() || "-._~+".contains(*c)).take(80).collect::<String>();
    let at = get("time_unix").parse::<u64>().unwrap_or(0);
    // T' of an open dbx update: the token of the next PCR 7 until the commit, not an alert; the status is unchanged
    let dbx = match get("dbx_update_token").parse::<u32>() {
        Ok(t) => {
            let step = get("dbx_update_step").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(24).collect::<String>();
            format!("dbx update at step {step}: token {t} is the next PCR 7's token until the commit; ")
        }
        Err(_) => String::new(),
    };
    let tail = format!("{dbx}{}(report of {op} at {at})", if done.is_empty() { String::new() } else { format!("done: {}; ", done.join(" ")) });
    if alerts.is_empty() {
        (CheckStatus::Pass, format!("no unknown key material on /var; {tail}"))
    } else {
        (CheckStatus::Fail, format!("CRITICAL: {}; {tail}", alerts.join("; ")))
    }
}

/// var-key-slots: CRITICAL on unknown or foreign key material (an incident, not a broken release: outside the gate).
/// The first sight of each new report content is written to the audit log.
fn check_var_slots(path: &Path) -> HealthCheck {
    use std::io::Read;
    let text = fs::File::open(path).ok().and_then(|f| {
        let mut b = String::new();
        f.take(64 * 1024).read_to_string(&mut b).ok().map(|_| b)
    });
    let (st, d) = var_slots_status(text.as_deref());
    static LAST: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
    if st == CheckStatus::Fail {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if *last != d {
            tracing::warn!(target: "audit", detail = ?d, "var-key-slots: unknown key material on /var");
            *last = d.clone();
        }
    }
    check("var-key-slots", st, d)
}

/// The record of foil-var-epoch early (foil-var-selfenroll.service, before the sysinit phase) under the root: whether a
/// token of the booted PCR epoch opens /var in the early boot phase, rewritten once per boot (format of that unit).
pub const VAR_EARLY_REPORT: &str = "run/foilbird/var-epoch/early";
/// The var partition holds LUKS2 (udev 61-foil-var.rules), under the root. Not visible to a unit with PrivateDevices=yes
/// (foil-agent, foil-boot-check): there the opened device of /var tells it (`selfenroll_check_in`).
const VAR_LUKS_LINK: &str = "dev/disk/foilbird/var-luks";
/// The dm-crypt device foil-var-bind opens /var as (MAPNAME of foil-var-bind.c).
const VAR_MAPPER: &str = "/dev/mapper/var";
/// A lab build that accepts a plain /var carries this file in its /usr (tests/overlays/lab-plain-var; tools/lab-gate reports
/// it), under the root. Without it the image declares an encrypted /var (repart.d/30-var.conf Encrypt=tpm2).
const LAB_PLAIN_VAR: &str = "usr/lib/foilbird/lab-plain-var";
/// Keys of the early record that var-selfenroll reads; each at most once.
const EARLY_KEYS: &[&str] = &["schema", "boot_id", "epoch", "verdict", "reason", "selfenroll", "added_token"];

/// A record value in a detail: [A-Za-z0-9._-] only, at most 40 bytes; "-" when nothing is left.
fn record_token(s: &str) -> String {
    let t: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(40).collect();
    if t.is_empty() { "-".into() } else { t }
}

/// var-selfenroll (pure, for tests): the early record (None = no record) against this boot's id, on a node whose /var is
/// LUKS2 and mounted. Pass when a token of the booted epoch with our policy opened /var in the early phase of this boot
/// (selfenroll=present) or was added and tested there (added). Otherwise Fail, the class first in the detail:
/// `refused:<reason>` (the unit refused), `no-record`, `other-boot`, `record-inconsistent` (schema, a key missing or
/// twice, verdict=ok without present/added, not UTF-8). Fail-closed: anything not understood fails.
pub fn selfenroll_status(record: Option<&[u8]>, boot_id: &str) -> (CheckStatus, String) {
    let fail = |class: &str, d: String| (CheckStatus::Fail, format!("{class}: {d}"));
    let bad = |d: String| fail("record-inconsistent", d);
    let Some(raw) = record else {
        return fail("no-record", "no record of this boot's early phase (/run/foilbird/var-epoch/early): foil-var-selfenroll did not run or did not finish".into());
    };
    let Ok(text) = std::str::from_utf8(raw) else { return bad("record not UTF-8".into()) };
    let mut kv: HashMap<&str, &str> = HashMap::new();
    for l in text.lines().filter(|l| !l.is_empty()) {
        let Some((k, v)) = l.split_once('=') else { return bad("a line without '='".into()) };
        if kv.insert(k, v).is_some() && EARLY_KEYS.contains(&k) {
            return bad(format!("{k}= twice"));
        }
    }
    if let Some(k) = EARLY_KEYS.iter().find(|k| !kv.contains_key(*k)) {
        return bad(format!("no {k}="));
    }
    if kv["schema"] != "1" {
        return bad(format!("schema {}, not 1", record_token(kv["schema"])));
    }
    if kv["boot_id"] != boot_id.trim() || boot_id.trim().is_empty() {
        return fail("other-boot", format!("record of boot {}, this boot {}", record_token(kv["boot_id"]), record_token(boot_id.trim())));
    }
    let epoch = kv["epoch"];
    if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) || epoch.len() > 9 {
        return bad(format!("epoch {} not a number", record_token(epoch)));
    }
    match (kv["verdict"], kv["selfenroll"]) {
        ("refused", _) => fail(&format!("refused:{}", record_token(kv["reason"])), format!("no token of epoch {epoch} opens /var in the early boot phase")),
        ("ok", "present") => (CheckStatus::Pass, format!("token of epoch {epoch} present")),
        ("ok", "added") => match kv["added_token"].parse::<u32>() {
            Ok(n) => (CheckStatus::Pass, format!("token of epoch {epoch} added (token {n})")),
            Err(_) => bad(format!("selfenroll=added, added_token {} not a number", record_token(kv["added_token"]))),
        },
        ("ok", s) => bad(format!("verdict=ok, selfenroll={}", record_token(s))),
        (v, _) => bad(format!("verdict={}", record_token(v))),
    }
}

/// var-selfenroll under `root` ("/" on the node). `var` = the source of the /var mount and the dm uuid of its device
/// (None = /var not mounted). What /var must be comes from the image, not from the node: without `LAB_PLAIN_VAR` in its
/// /usr the image declares an encrypted /var, so /var not mounted fails `no-var` and a /var that shows no sign of LUKS2
/// (`var_luks_in`) fails `not-luks` (without /var var-mounted fails too: docs/disk-encryption.md, "When no token opens
/// /var"). Not applicable (Pass, "n/a") only in a lab build with `LAB_PLAIN_VAR`: there /var not mounted (var-mounted
/// answers) or a plain /var. A LUKS2 /var without the link needs the record all the same (the unit did not run, so
/// no-record).
pub fn selfenroll_check_in(root: &Path, var: Option<(&str, Option<&str>)>) -> (CheckStatus, String) {
    let lab_plain = root.join(LAB_PLAIN_VAR).symlink_metadata().is_ok();
    let Some((src, uuid)) = var else {
        if lab_plain {
            return (CheckStatus::Pass, "n/a: /var not mounted (var-mounted answers)".into());
        }
        return (CheckStatus::Fail, "no-var: the image declares an encrypted /var (repart.d/30-var.conf Encrypt=tpm2), /var is not mounted".into());
    };
    if !var_luks_in(root, src, uuid) {
        if lab_plain {
            return (CheckStatus::Pass, "n/a: lab plain /var (lab-plain-var)".into());
        }
        return (
            CheckStatus::Fail,
            format!("not-luks: the image declares an encrypted /var (repart.d/30-var.conf Encrypt=tpm2), /var from {src} is not LUKS2"),
        );
    }
    let bid = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id")).unwrap_or_default();
    match fs::read(root.join(VAR_EARLY_REPORT)) {
        Ok(b) => selfenroll_status(Some(&b), &bid),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => selfenroll_status(None, &bid),
        Err(e) => (CheckStatus::Fail, format!("record-inconsistent: record unreadable: {e}")),
    }
}

/// The var partition is LUKS2 (pure over `root`): the var-luks link, or /var from /dev/mapper/var, or its dm device a
/// LUKS2 one (`uuid`). The agent units run with PrivateDevices=yes and never see the link: the other two tell it there.
pub fn var_luks_in(root: &Path, src: &str, uuid: Option<&str>) -> bool {
    root.join(VAR_LUKS_LINK).symlink_metadata().is_ok() || src == VAR_MAPPER || uuid.is_some_and(|u| u.starts_with("CRYPT-LUKS2-"))
}

/// The source of the /var mount and the dm uuid of its device (None = /var not mounted).
fn var_source(mi: &[(String, String, String)]) -> Option<(String, Option<String>)> {
    var_source_in(Path::new("/"), mi)
}

/// `var_source` with /sys under `root` (pure over `root`, for tests).
fn var_source_in(root: &Path, mi: &[(String, String, String)]) -> Option<(String, Option<String>)> {
    mi.iter().rev().find(|m| m.1 == "/var").map(|(dev, _, src)| {
        let d = root.join(format!("sys/dev/block/{dev}/dm"));
        (src.clone(), d.exists().then(|| read_trim(d.join("uuid"))))
    })
}

/// /var is mounted from a LUKS2 var partition on this node (`var_luks_in` over "/").
pub fn var_luks() -> bool {
    var_source(&mountinfo()).is_some_and(|(s, u)| var_luks_in(Path::new("/"), &s, u.as_deref()))
}

/// What boot-check does with var-selfenroll (pure, for tests): a pass passes; a failure on an entry with a boot counter
/// fails the boot (FailureAction=reboot, the tries run out, the previous release boots, its token was not wiped); on a
/// committed entry there is nothing to roll back to and a reboot would loop: no reboot, an incident (exit status 3), but
/// only when var-selfenroll is the only hard failure: with another one (usr-verity, kubelet-crashloop, gpu) boot-check
/// fails as it did without var-selfenroll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfenrollDecision {
    Pass,
    NoReboot,
    Fail,
}

pub fn selfenroll_decide(counted: bool, status: CheckStatus, other_hard_failure: bool) -> SelfenrollDecision {
    match (status, counted, other_hard_failure) {
        (CheckStatus::Fail, false, false) => SelfenrollDecision::NoReboot,
        (CheckStatus::Fail, _, _) => SelfenrollDecision::Fail,
        _ => SelfenrollDecision::Pass,
    }
}

/// var-selfenroll: gating. The early phase of a release of a new PCR epoch did not leave a token of that epoch opening
/// /var -> the boot is not committed (rollback on a counted entry); the class goes to the rollback reason.
fn check_var_selfenroll(mi: &[(String, String, String)]) -> HealthCheck {
    let var = var_source(mi);
    let (st, d) = selfenroll_check_in(Path::new("/"), var.as_ref().map(|(s, u)| (s.as_str(), u.as_deref())));
    check("var-selfenroll", st, d)
}

/// ESP mount point (systemd-gpt-auto-generator automount, idle timeout: not mounted at rest is normal).
pub const ESP_MOUNT: &str = "/boot";
/// Set by systemd-boot: the firmware booted from an ESP, so one is expected at /boot.
const LOADER_DEVICE_PART_UUID: &str = "/sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// A /proc/self/mountinfo line: mount point, per-mount options, fs type, source, super block options.
#[derive(Debug, Clone, PartialEq)]
pub struct MountEntry {
    /// mountinfo mount id (field 1): a new mount of the same path gets a new id
    pub id: String,
    pub point: String,
    pub opts: String,
    pub fstype: String,
    pub source: String,
    pub super_opts: String,
}

pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|x| *x == "-")?;
            Some(MountEntry {
                id: f.first()?.to_string(),
                point: f.get(4)?.replace("\\040", " "),
                opts: f.get(5)?.to_string(),
                fstype: f.get(sep + 1)?.to_string(),
                source: f.get(sep + 2)?.to_string(),
                super_opts: f.get(sep + 3).unwrap_or(&"").to_string(),
            })
        })
        .collect()
}

/// esp-writable (pure, for tests): `mounts` read right after an access to the ESP path (which triggers
/// the automount), `access_err` = the error of that access, `expected` = the boot loader named an ESP. A read-only super
/// block (vfat errors=remount-ro after a dirty FAT, or a remount ro) or a failed mount -> CRITICAL: without a writable ESP
/// the node cannot bless a boot, stage an update or roll back. Outside the gate: the booted image is not what is broken.
/// The per-mount flags are not used: the agent runs with ProtectSystem=strict, so in its namespace every mount is ro.
pub fn esp_status(mounts: &[MountEntry], point: &str, access_err: Option<&str>, expected: bool) -> (CheckStatus, String) {
    let ro = |o: &str| o.split(',').any(|x| x == "ro");
    let autofs = mounts.iter().any(|m| m.point == point && m.fstype == "autofs");
    match mounts.iter().rev().find(|m| m.point == point && m.fstype != "autofs") {
        Some(m) if ro(&m.super_opts) => (
            CheckStatus::Fail,
            format!("CRITICAL: ESP {} at {point} is read-only ({}): no bless, StageUpdate or Rollback; reboot the node (fsck runs before the first mount)", m.source, m.super_opts),
        ),
        Some(m) => (CheckStatus::Pass, format!("{} {} at {point}, read-write", m.source, m.fstype)),
        None if autofs || expected => (
            CheckStatus::Fail,
            format!(
                "CRITICAL: ESP not mounted at {point}{}{}: no bless, StageUpdate or Rollback",
                if autofs { " (automount did not mount it)" } else { "" },
                access_err.map(|e| format!(", access: {e}")).unwrap_or_default()
            ),
        ),
        None => (CheckStatus::Skipped, format!("no ESP at {point} (the boot loader names none)")),
    }
}

/// How often an ESP at rest (automount idle) is mounted just to look at it. Linux marks a FAT dirty while it is mounted
/// read-write, so a probe on every GetHealth (the controller polls) would keep it mounted and dirty across power losses.
const ESP_PROBE_EVERY: Duration = Duration::from_secs(600);

fn check_esp() -> HealthCheck {
    static CACHE: std::sync::Mutex<Option<(Instant, CheckStatus, String)>> = std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let read = || parse_mountinfo(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let expected = Path::new(LOADER_DEVICE_PART_UUID).exists();
    let mut mounts = read();
    let mounted = mounts.iter().any(|m| m.point == ESP_MOUNT && m.fstype != "autofs");
    let (st, d) = match cache.as_ref() {
        // at rest and probed recently: the last result, the automount stays idle
        Some((at, st, d)) if !mounted && at.elapsed() < ESP_PROBE_EVERY => (*st, format!("{d} (at rest; probed {}s ago)", at.elapsed().as_secs())),
        _ => {
            // mounted already: mountinfo is enough; at rest: the access mounts the idle automount, mountinfo is read after it
            let err = if mounted { None } else { fs::read_dir(Path::new(ESP_MOUNT).join("loader")).err().map(|e| e.to_string()) };
            if !mounted {
                mounts = read();
            }
            let (st, d) = esp_status(&mounts, ESP_MOUNT, err.as_deref(), expected);
            if st == CheckStatus::Fail && cache.as_ref().map(|c| &c.2) != Some(&d) {
                tracing::warn!(detail = %d, "esp-writable: the ESP cannot be written");
            }
            *cache = Some((Instant::now(), st, d.clone()));
            (st, d)
        }
    };
    check("esp-writable", st, d)
}

async fn check_var(mi: &[(String, String, String)]) -> HealthCheck {
    if let Some((_, _, src)) = mi.iter().rev().find(|m| m.1 == "/var") {
        return check("var-mounted", CheckStatus::Pass, src.clone());
    }
    let why: Option<Vec<String>> = async {
        type Row = (String, String, String, String, String, String, zbus::OwnedObjectPath, u32, String, zbus::OwnedObjectPath);
        let c = zbus::Connection::system().await.ok()?;
        let rows: Vec<Row> = c
            .call_method(Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), "ListUnits", &())
            .await
            .ok()?
            .body()
            .deserialize()
            .ok()?;
        Some(
            rows.into_iter()
                // foil-var-plain-refused: a plain var partition refused by a product image (docs/disk-encryption.md)
                .filter(|r| r.0 == "var.mount" || ((r.0.starts_with("systemd-cryptsetup@") || r.0 == "foil-var-unlock.service" || r.0 == "foil-var-plain-refused.service") && r.3 == "failed"))
                .map(|r| format!("{}: {}/{}", r.0, r.3, r.4))
                .collect(),
        )
    }
    .await;
    // the cause first: the detail is clipped to 256 bytes
    let mut detail = "CRITICAL: /var is not mounted".to_string();
    if let Some((code, class, d)) = read_var_unlock(Path::new(VAR_UNLOCK_REPORT)) {
        detail.push_str(&format!("; code {code} ({class}): {d}"));
    }
    if let Some(v) = why.filter(|v| !v.is_empty()) {
        detail.push_str(&format!("; {}", v.join(", ")));
    }
    check("var-mounted", CheckStatus::Fail, detail)
}

/// Default route (v4 or v6). Reported only: it depends on the environment (a router can be down while a release
/// boots), not on the image, so it never gates the boot; WARN when missing.
fn check_default_route() -> HealthCheck {
    let v4 = read_trim("/proc/net/route").lines().skip(1).any(|l| l.split_whitespace().nth(1) == Some("00000000"));
    let v6 = read_trim("/proc/net/ipv6_route")
        .lines()
        .any(|l| l.starts_with("00000000000000000000000000000000 00 ") && !l.trim_end().ends_with(" lo"));
    if v4 || v6 {
        check("network-online", CheckStatus::Pass, format!("default route v4={v4} v6={v6}"))
    } else {
        check("network-online", CheckStatus::Warn, "no default route")
    }
}

/// One networkd file rendered from NodeConfig (`/run/systemd/network/50-foil-*.network`): its `[Match]`,
/// static addresses and whether DHCP is on.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct NetMatch {
    pub file: String,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub ether: bool,
    /// `Address=` without the prefix length (static addresses, required on the host).
    pub addresses: Vec<std::net::IpAddr>,
    pub dhcp: bool,
}

/// One kernel link as seen in /sys/class/net (+ addresses) and networkd's state for it.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct LinkInfo {
    pub name: String,
    pub mac: String,
    pub arphrd: u32,
    pub up: bool,
    pub addr: bool,
    /// networkd AdministrativeState (pending, initialized, configuring, configured, unmanaged, failed, linger); None = unknown.
    pub admin: Option<String>,
    /// Physical carrier (networkd CarrierState, else /sys/class/net/<if>/carrier).
    pub carrier: bool,
}

pub fn parse_net_match(file: &str, text: &str) -> NetMatch {
    let mut m = NetMatch { file: file.to_string(), ..Default::default() };
    let mut sec = "";
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            sec = match l {
                "[Match]" => "match",
                "[Network]" => "network",
                "[Address]" => "address",
                _ => "",
            };
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match (sec, k) {
            ("match", "MACAddress") => m.mac = Some(v.to_ascii_lowercase()),
            ("match", "Name") => m.name = Some(v.to_string()),
            ("match", "Type") => m.ether = v == "ether",
            ("network" | "address", "Address") => {
                if let Ok(a) = v.split('/').next().unwrap_or("").parse() {
                    m.addresses.push(a);
                }
            }
            ("network", "DHCP") => m.dhcp = matches!(v, "yes" | "true" | "ipv4" | "ipv6"),
            _ => {}
        }
    }
    m
}

/// networkd-style name glob: `*` and `?` only.
fn glob(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    fn go(p: &[char], s: &[char]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], s) || (!s.is_empty() && go(p, &s[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => go(&p[1..], &s[1..]),
            _ => false,
        }
    }
    go(&p, &s)
}

fn link_matches(m: &NetMatch, l: &LinkInfo) -> bool {
    l.name != "lo"
        && m.mac.as_ref().is_none_or(|x| *x == l.mac)
        && m.name.as_ref().is_none_or(|g| g.split_whitespace().any(|g| glob(g, &l.name)))
        && (!m.ether || l.arphrd == 1)
}

/// Local addresses of the host: IPv4 from /proc/net/fib_trie (the `/32 host LOCAL` entries), IPv6 from
/// /proc/net/if_inet6. Pure, for tests.
pub fn host_addresses(fib_trie: &str, if_inet6: &str) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    let mut last: Option<std::net::IpAddr> = None;
    for l in fib_trie.lines() {
        let t = l.trim_start().trim_start_matches(['|', '+', '-', ' ']);
        if let Ok(a) = t.trim().parse::<std::net::Ipv4Addr>() {
            last = Some(a.into());
        } else if l.contains("/32 host LOCAL") {
            if let Some(a) = last {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    for l in if_inet6.lines() {
        let Some(h) = l.split_whitespace().next().filter(|h| h.len() == 32) else { continue };
        if let Ok(v) = u128::from_str_radix(h, 16) {
            out.push(std::net::Ipv6Addr::from(v).into());
        }
    }
    out
}

/// network-config (pure, for tests), as Talos: required = networkd applied the NodeConfig
/// interfaces without an error and their static addresses are on the host. Carrier and a DHCP address are
/// only a WARN: an unplugged cable or a DHCP outage during an A/B update must not roll back a healthy release.
///   no matching link / state unknown / pending, initialized, unmanaged / static address missing -> Pending
///   AdministrativeState failed or linger -> Fail
///   configuring or configured, static addresses present -> Pass, or Warn (no carrier; DHCP without address)
/// No rendered interfaces = nothing to check.
pub fn network_config_status(files: &[NetMatch], links: &[LinkInfo], host: &[std::net::IpAddr]) -> (CheckStatus, String) {
    if files.is_empty() {
        return (CheckStatus::Skipped, "no interfaces rendered from NodeConfig".into());
    }
    let (mut fail, mut pending, mut warn, mut ok) = (vec![], vec![], vec![], vec![]);
    for f in files {
        let cand: Vec<&LinkInfo> = links.iter().filter(|l| link_matches(f, l)).collect();
        if cand.is_empty() {
            pending.push(format!("{}: no matching link", f.file));
            continue;
        }
        // per link: Ok(warnings) | Err((status, why)); the file counts as applied if one link is
        let eval = |l: &LinkInfo| -> Result<Vec<String>, (CheckStatus, String)> {
            match l.admin.as_deref() {
                Some("failed" | "linger") => return Err((CheckStatus::Fail, format!("{} networkd state {}", l.name, l.admin.as_deref().unwrap_or("")))),
                Some("configuring" | "configured") => {}
                Some(a) => return Err((CheckStatus::Pending, format!("{} networkd state {a}", l.name))),
                None => return Err((CheckStatus::Pending, format!("{} networkd state unknown", l.name))),
            }
            let missing: Vec<String> = f.addresses.iter().filter(|a| !host.contains(a)).map(|a| a.to_string()).collect();
            if !missing.is_empty() {
                return Err((CheckStatus::Pending, format!("{}: static {} not on the host", l.name, missing.join(" "))));
            }
            let mut w = vec![];
            if !l.carrier {
                w.push(format!("{}: no carrier", l.name));
            }
            if f.dhcp && f.addresses.is_empty() && !l.addr {
                w.push(format!("{}: no DHCP address", l.name));
            }
            Ok(w)
        };
        let res: Vec<_> = cand.iter().map(|l| (l, eval(l))).collect();
        if let Some((l, Ok(w))) = res.iter().find(|(_, r)| r.as_ref().is_ok_and(|w| w.is_empty())).or_else(|| res.iter().find(|(_, r)| r.is_ok())) {
            ok.push(format!("{}={}", f.file, l.name));
            warn.extend(w.iter().map(|x| format!("{}: {x}", f.file)));
        } else if let Some((_, Err((_, why)))) = res.iter().find(|(_, r)| matches!(r, Err((CheckStatus::Fail, _)))) {
            fail.push(format!("{}: {why}", f.file));
        } else {
            let why: Vec<String> = res.iter().filter_map(|(_, r)| r.as_ref().err().map(|e| e.1.clone())).collect();
            pending.push(format!("{}: {}", f.file, why.join(", ")));
        }
    }
    if !fail.is_empty() {
        (CheckStatus::Fail, fail.join("; "))
    } else if !pending.is_empty() {
        (CheckStatus::Pending, pending.join("; "))
    } else if !warn.is_empty() {
        (CheckStatus::Warn, format!("applied: {}; {}", ok.join(" "), warn.join("; ")))
    } else {
        (CheckStatus::Pass, format!("applied, carrier, addresses: {}", ok.join(" ")))
    }
}

/// networkd's view of the links over D-Bus (org.freedesktop.network1, read-only properties): name ->
/// (AdministrativeState, CarrierState). None = network1 not reachable.
async fn network1_links(conn: &zbus::Connection) -> Option<std::collections::HashMap<String, (String, String)>> {
    let reply = conn
        .call_method(Some("org.freedesktop.network1"), "/org/freedesktop/network1", Some("org.freedesktop.network1.Manager"), "ListLinks", &())
        .await
        .ok()?;
    let list: Vec<(i32, String, zbus::OwnedObjectPath)> = reply.body().deserialize().ok()?;
    let mut out = std::collections::HashMap::new();
    for (_, name, path) in list {
        let get = |prop: &'static str| {
            let path = path.clone();
            async move {
                let r = conn
                    .call_method(Some("org.freedesktop.network1"), path.as_str(), Some("org.freedesktop.DBus.Properties"), "Get", &("org.freedesktop.network1.Link", prop))
                    .await
                    .ok()?;
                let v: zbus::OwnedVariant = r.body().deserialize().ok()?;
                String::try_from(v).ok()
            }
        };
        let admin = get("AdministrativeState").await.unwrap_or_default();
        let carrier = get("CarrierState").await.unwrap_or_default();
        out.insert(name, (admin, carrier));
    }
    Some(out)
}

/// Fallback when network1 is not reachable: networkd's state file /run/systemd/netif/links/<ifindex>
/// (internal format, not a stable interface): ADMIN_STATE=, CARRIER_STATE=.
fn netif_state_file(ifindex: &str) -> Option<(String, String)> {
    let t = std::fs::read_to_string(format!("/run/systemd/netif/links/{ifindex}")).ok()?;
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default();
    Some((get("ADMIN_STATE="), get("CARRIER_STATE=")))
}

/// IPv4 address on an interface (SIOCGIFADDR on an AF_INET socket: the gate unit allows AF_INET, not AF_NETLINK).
fn has_ipv4(ifname: &str) -> bool {
    if ifname.len() >= libc::IFNAMSIZ {
        return false;
    }
    // SAFETY: plain socket/ioctl/close on a zeroed ifreq with a NUL-terminated name shorter than IFNAMSIZ.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (i, b) in ifname.bytes().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
        let r = libc::ioctl(fd, libc::SIOCGIFADDR as _, &mut ifr);
        libc::close(fd);
        r == 0
    }
}

/// Kernel links with networkd's state: from network1 over D-Bus, else the /run state file. Returns the source.
async fn links(conn: Option<&zbus::Connection>) -> (Vec<LinkInfo>, &'static str) {
    let v6 = read_trim("/proc/net/if_inet6");
    let nd = match conn {
        Some(c) => network1_links(c).await,
        None => None,
    };
    let src = if nd.is_some() { "networkd state over D-Bus" } else { "networkd state from /run/systemd/netif (D-Bus not reachable)" };
    let Ok(rd) = fs::read_dir("/sys/class/net") else { return (vec![], src) };
    let v = rd
        .flatten()
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let d = e.path();
            // if_inet6: addr idx prefix scope flags name; scope 00 = global
            let g6 = v6.lines().any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.len() == 6 && f[5] == name && f[3] == "00"
            });
            let state = match &nd {
                Some(m) => m.get(&name).cloned(),
                None => netif_state_file(&read_trim(d.join("ifindex"))),
            };
            let sys_carrier = read_trim(d.join("carrier")) == "1";
            let carrier = match state.as_ref().map(|s| s.1.as_str()) {
                Some("carrier" | "enslaved" | "degraded-carrier") => true,
                Some("" ) | None => sys_carrier,
                Some(_) => false,
            };
            LinkInfo {
                mac: read_trim(d.join("address")).to_ascii_lowercase(),
                arphrd: read_trim(d.join("type")).parse().unwrap_or(0),
                up: read_trim(d.join("operstate")) == "up",
                addr: has_ipv4(&name) || g6,
                admin: state.map(|s| s.0).filter(|a| !a.is_empty()),
                carrier,
                name,
            }
        })
        .collect();
    (v, src)
}

/// network-config: NodeConfig interfaces applied by networkd; carrier and DHCP address only WARN.
async fn check_network_config(conn: Option<&zbus::Connection>, networkd_dir: &Path) -> HealthCheck {
    let mut files: Vec<NetMatch> = fs::read_dir(networkd_dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    (n.starts_with("50-foil-") && n.ends_with(".network")).then(|| parse_net_match(&n, &read_trim(e.path())))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| a.file.cmp(&b.file));
    let (links, src) = links(conn).await;
    let host = host_addresses(&read_trim("/proc/net/fib_trie"), &read_trim("/proc/net/if_inet6"));
    let (st, d) = network_config_status(&files, &links, &host);
    check("network-config", st, if st == CheckStatus::Skipped { d } else { format!("{d} ({src})") })
}

/// The agent counts only when it serves its API: an active unit whose listener is missing (e.g. a product build
/// without TLS material) would otherwise commit a release nobody can reach. TCP connect to the default
/// listener; TLS is not negotiated here (the gate has no client certificate).
pub const AGENT_API: &str = "127.0.0.1:7443";

async fn check_agent_api(unit: HealthCheck) -> HealthCheck {
    if unit.status != CheckStatus::Pass as i32 {
        return unit;
    }
    match tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(AGENT_API)).await {
        Ok(Ok(_)) => check("agent", CheckStatus::Pass, format!("{}; API {AGENT_API} listening", unit.detail)),
        _ => check("agent", CheckStatus::Pending, format!("{}; API {AGENT_API} not listening", unit.detail)),
    }
}

/// State of a required unit (pure, for tests): active = Pass, failed = Fail, an Assert*= that failed in this boot
/// (AssertResult=no) = Fail, skipped by a Condition*= evaluated in this boot (ConditionResult=no) = Skipped; anything
/// else (not started yet, its condition met but no job yet, activating, auto-restart) = Pending. `condition_ok` and
/// `assert_ok` are None when not evaluated in this boot. A service's ExecCondition is not a skip here: none of the
/// checked units uses one.
pub fn unit_status(active: &str, condition_ok: Option<bool>, assert_ok: Option<bool>) -> CheckStatus {
    if assert_ok == Some(false) {
        return CheckStatus::Fail;
    }
    match active {
        "active" => CheckStatus::Pass,
        "failed" => CheckStatus::Fail,
        "inactive" if condition_ok == Some(false) => CheckStatus::Skipped,
        _ => CheckStatus::Pending,
    }
}

/// State of a unit over D-Bus as (status, detail); None = not readable.
async fn unit_state(conn: Option<&zbus::Connection>, unit: &str) -> Option<(CheckStatus, String)> {
    const U: &str = "org.freedesktop.systemd1.Unit";
    let c = conn?;
    let a: String = unit_prop(c, unit, U, "ActiveState").await?.try_into().ok()?;
    let r: String = match unit_prop(c, unit, "org.freedesktop.systemd1.Service", "Result").await {
        Some(v) => v.try_into().unwrap_or_default(),
        None => String::new(),
    };
    let cond: Option<bool> = unit_prop(c, unit, U, "ConditionResult").await.and_then(|v| v.try_into().ok());
    let ct: u64 = unit_prop(c, unit, U, "ConditionTimestamp").await.and_then(|v| v.try_into().ok()).unwrap_or(0);
    let asr: Option<bool> = unit_prop(c, unit, U, "AssertResult").await.and_then(|v| v.try_into().ok());
    let at: u64 = unit_prop(c, unit, U, "AssertTimestamp").await.and_then(|v| v.try_into().ok()).unwrap_or(0);
    let (cond, asr) = (cond.filter(|_| ct != 0), asr.filter(|_| at != 0));
    let why = match (cond, asr) {
        (_, Some(false)) => " AssertResult=no",
        (Some(false), _) => " ConditionResult=no",
        _ => "",
    };
    Some((unit_status(&a, cond, asr), format!("{unit}: ActiveState={a} Result={r}{why}")))
}

async fn check_unit(conn: Option<&zbus::Connection>, name: &str, unit: &str) -> HealthCheck {
    match unit_state(conn, unit).await {
        Some((st, d)) => check(name, st, d),
        None => check(name, CheckStatus::Pending, format!("{unit}: state not readable over D-Bus")),
    }
}

/// Kernel clock synchronized (adjtimex without STA_UNSYNC: timesyncd clears it on sync).
pub fn clock_synced() -> bool {
    // SAFETY: zeroed timex with modes=0 is a read-only query.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let st = unsafe { libc::adjtimex(&mut tx) };
    st >= 0 && st != libc::TIME_ERROR
}

/// Written by `foil-agent wait-time-sync` when its wait before the first join
/// timed out; removed once the clock is synchronized.
pub const TIME_WAIT_RESULT: &str = "time-sync.result";

/// time-synced (pure, for tests). Before the first join (owner policy) an
/// unsynchronized clock blocks the join: PENDING while the join waits, FAIL
/// once the wait timed out. Otherwise it is only WARN. Never gates a boot.
pub fn time_check(synced: bool, first_join_pending: bool, wait_timeout: Option<&str>, servers: &str) -> (CheckStatus, String) {
    match (synced, first_join_pending, wait_timeout) {
        (true, _, _) => (CheckStatus::Pass, format!("clock synchronized; {servers}")),
        (false, true, Some(t)) => (CheckStatus::Fail, format!("first join blocked: clock not synchronized ({t}); {servers}")),
        (false, true, None) => (CheckStatus::Pending, format!("first join waits for time sync; {servers}")),
        (false, false, _) => (CheckStatus::Warn, format!("clock not synchronized; {servers}")),
    }
}

/// NTP servers as timesyncd sees them (D-Bus org.freedesktop.timesync1).
pub async fn ntp_servers() -> String {
    let r: Option<String> = async {
        let c = zbus::Connection::system().await.ok()?;
        let get = |p: &'static str| {
            let c = c.clone();
            async move {
                let reply = c
                    .call_method(
                        Some("org.freedesktop.timesync1"),
                        "/org/freedesktop/timesync1",
                        Some("org.freedesktop.DBus.Properties"),
                        "Get",
                        &("org.freedesktop.timesync1.Manager", p),
                    )
                    .await
                    .ok()?;
                reply.body().deserialize::<zbus::OwnedVariant>().ok()
            }
        };
        let list = |v: Option<zbus::OwnedVariant>| -> String {
            v.and_then(|v| Vec::<String>::try_from(v).ok()).map(|l| l.join(",")).unwrap_or_default()
        };
        let system = list(get("SystemNTPServers").await);
        let link = list(get("LinkNTPServers").await);
        let current = get("ServerName").await.and_then(|v| String::try_from(v).ok()).unwrap_or_default();
        Some(format!("ntp system=[{system}] link=[{link}] current={}", if current.is_empty() { "-" } else { &current }))
    }
    .await;
    r.unwrap_or_else(|| "timesyncd not reachable over D-Bus".into())
}

/// time-synced detail without /var: timesyncd is not asked (see check_time).
pub const NTP_NOT_QUERIED: &str = "timesyncd not queried without /var";

async fn check_time(profile: Profile, run_dir: &Path, var_mounted: bool) -> HealthCheck {
    let synced = clock_synced();
    let first_join = profile == Profile::K8s && !Path::new(KUBELET_CONF).exists();
    let wait = read_trim(run_dir.join(TIME_WAIT_RESULT));
    // Without /var the clock state comes from adjtimex only: systemd-timesyncd has StateDirectory= (an implicit
    // RequiresMountsFor=/var/lib/systemd/timesync), so a D-Bus activation of timesync1 would start var.mount again,
    // and with it foil-var-unlock, and wait for it (the D-Bus call times out after 25 s).
    let servers = if var_mounted { ntp_servers().await } else { NTP_NOT_QUERIED.to_string() };
    let (st, detail) = time_check(synced, first_join, (!wait.is_empty()).then_some(wait.as_str()), &servers);
    check("time-synced", st, detail)
}

async fn check_failed_units() -> HealthCheck {
    // the names of the failed units (ListUnits), so that a failure is visible without ListUnits (diagnostics-only mode)
    let names: Vec<String> = async {
        type Row = (String, String, String, String, String, String, zbus::OwnedObjectPath, u32, String, zbus::OwnedObjectPath);
        let c = zbus::Connection::system().await.ok()?;
        let rows: Vec<Row> = c
            .call_method(Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), "ListUnits", &())
            .await
            .ok()?
            .body()
            .deserialize()
            .ok()?;
        Some(rows.into_iter().filter(|r| r.3 == "failed").map(|r| r.0).collect())
    }
    .await
    .unwrap_or_default();
    let r: Option<u32> = async {
        let c = zbus::Connection::system().await.ok()?;
        let reply = c
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &("org.freedesktop.systemd1.Manager", "NFailedUnits"),
            )
            .await
            .ok()?;
        let v: zbus::OwnedVariant = reply.body().deserialize().ok()?;
        v.try_into().ok()
    }
    .await;
    match r {
        Some(0) => check("no-failed-units", CheckStatus::Pass, "0 failed units"),
        Some(n) if names.is_empty() => check("no-failed-units", CheckStatus::Warn, format!("{n} failed units")),
        Some(n) => check("no-failed-units", CheckStatus::Warn, format!("{n} failed units: {}", names.join(", "))),
        None => check("no-failed-units", CheckStatus::Warn, "systemd D-Bus not reachable"),
    }
}

async fn check_kubelet(profile: Profile) -> HealthCheck {
    if profile != Profile::K8s {
        return check("kubelet-healthy", CheckStatus::Skipped, "profile is not k8s-worker");
    }
    if !Path::new("/usr/bin/kubelet").exists() {
        return check("kubelet-healthy", CheckStatus::Fail, "kubelet not in image");
    }
    // required only once the node is in the cluster. Before the first join kubelet restarts until kubeadm writes
    // its configuration; whether the join itself can happen depends on the cluster and the clock (p.22), not on the
    // image. The probe is local (127.0.0.1:10248): no required check talks to the API server.
    if !Path::new(KUBELET_CONF).exists() {
        return check("kubelet-healthy", CheckStatus::Skipped, "node not joined yet: kubelet not required");
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut s = tokio::net::TcpStream::connect("127.0.0.1:10248").await.ok()?;
        s.write_all(b"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").await.ok()?;
        let mut buf = Vec::new();
        s.take(4096).read_to_end(&mut buf).await.ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    };
    kubelet_verdict(tokio::time::timeout(Duration::from_secs(3), probe).await.ok().flatten())
}

/// The check from the healthz answer (lossily decoded, <= 4096 bytes; None: not reachable). Pure, for tests.
fn kubelet_verdict(answer: Option<String>) -> HealthCheck {
    match answer {
        Some(r) if r.starts_with("HTTP/1.") && r.contains(" 200 ") && r.ends_with("ok") => {
            check("kubelet-healthy", CheckStatus::Pass, "healthz ok")
        }
        Some(r) => check("kubelet-healthy", CheckStatus::Pending, r.lines().next().unwrap_or("").to_string()),
        None => check("kubelet-healthy", CheckStatus::Pending, "healthz not reachable"),
    }
}

/// Automatic restarts of kubelet after which a joined node's gate fails at once. kubelet.service has
/// Restart=always RestartSec=10, so a kubelet that dies at start reaches this in ~30-40 s; a healthy start after the
/// join has 0-1.
pub const KUBELET_MAX_RESTARTS: u32 = 3;

/// Fail-fast decision for kubelet (pure, for tests): Some(detail) when kubelet of a node that is already in the
/// cluster is failed, hit its start limit or keeps restarting. Before the join kubelet restarts until kubeadm writes
/// its configuration, so an unjoined node never fails here (a first boot must not roll back).
pub fn kubelet_crashloop(active: &str, result: &str, n_restarts: u32, joined: bool) -> Option<String> {
    if !joined {
        return None;
    }
    if active == "failed" || result == "start-limit-hit" || n_restarts >= KUBELET_MAX_RESTARTS {
        Some(format!("kubelet crash-looping on a joined node: ActiveState={active} Result={result} NRestarts={n_restarts}"))
    } else {
        None
    }
}

/// The node is in the cluster: kubeadm join wrote the kubelet kubeconfig (same condition as foil-kubeadm-join's
/// ConditionPathExists=!).
const KUBELET_CONF: &str = "/etc/kubernetes/kubelet.conf";

/// Joined before this boot (pure, for tests). A join during this boot does not count: kubelet restarted until the
/// join wrote its config, so NRestarts says nothing yet. Two signs, both required:
/// - foil-kubeadm-join.service was checked in this boot and skipped (ConditionResult=false, ConditionTimestamp!=0):
///   kubelet.conf already existed when it was evaluated; this does not depend on the clock;
/// - the kubeconfig is older than the boot (btime follows the clock: a slow RTC fixed by NTP after the join could make
///   a fresh file look old, hence not alone).
/// Anything unknown (unit not evaluated yet, no file, no btime) only disables the fail-fast (the gate then waits).
pub fn joined_before_boot(conf_mtime: Option<u64>, boot_time: Option<u64>, join_unit: Option<(bool, u64)>) -> bool {
    let unit_skipped = matches!(join_unit, Some((false, ts)) if ts != 0);
    unit_skipped && matches!((conf_mtime, boot_time), (Some(m), Some(b)) if m < b)
}

fn boot_time() -> Option<u64> {
    fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
}

fn mtime_secs(p: &str) -> Option<u64> {
    fs::metadata(p).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// kubelet-crashloop: evaluated only while kubelet-healthy is not passing; Fail is a hard failure of the boot gate.
async fn check_kubelet_crashloop(profile: Profile, healthy: bool) -> HealthCheck {
    const N: &str = "kubelet-crashloop";
    if profile != Profile::K8s {
        return check(N, CheckStatus::Skipped, "profile is not k8s-worker");
    }
    if healthy {
        return check(N, CheckStatus::Skipped, "kubelet healthy");
    }
    let conf = mtime_secs(KUBELET_CONF);
    if conf.is_none() {
        return check(N, CheckStatus::Skipped, "node not joined yet");
    }
    let conn = zbus::Connection::system().await.ok();
    let join_unit = async {
        let c = conn.as_ref()?;
        let r: bool = unit_prop(c, "foil-kubeadm-join.service", "org.freedesktop.systemd1.Unit", "ConditionResult").await?.try_into().ok()?;
        let t: u64 = unit_prop(c, "foil-kubeadm-join.service", "org.freedesktop.systemd1.Unit", "ConditionTimestamp").await?.try_into().ok()?;
        Some((r, t))
    }
    .await;
    let joined = joined_before_boot(conf, boot_time(), join_unit);
    if !joined {
        return check(N, CheckStatus::Skipped, format!("not joined before this boot (join unit condition {join_unit:?})"));
    }
    let st = async {
        let c = conn.as_ref()?;
        let a: String = unit_prop(c, "kubelet.service", "org.freedesktop.systemd1.Unit", "ActiveState").await?.try_into().ok()?;
        let r: String = unit_prop(c, "kubelet.service", "org.freedesktop.systemd1.Service", "Result").await?.try_into().ok()?;
        let n: u32 = unit_prop(c, "kubelet.service", "org.freedesktop.systemd1.Service", "NRestarts").await?.try_into().ok()?;
        Some((a, r, n))
    }
    .await;
    match st {
        Some((a, r, n)) => match kubelet_crashloop(&a, &r, n, joined) {
            Some(d) => check(N, CheckStatus::Fail, d),
            None => check(N, CheckStatus::Pass, format!("not crash-looping: ActiveState={a} Result={r} NRestarts={n}")),
        },
        None => check(N, CheckStatus::Pending, "kubelet.service state not readable over D-Bus"),
    }
}

/// gpu (pure over a root directory, for tests): every NVIDIA display/3D controller on PCI is driven by the loaded
/// nvidia module. No NVIDIA on PCI = Skipped (never Fail). Module missing: Pending until the driver had its chance
/// (`settled`: foil-nvidia-cdi finished, it runs nvidia-modprobe), then Fail - a hard failure of the gate.
pub fn gpu_status(root: &Path, settled: bool) -> (CheckStatus, String) {
    let nvidia_pci = fs::read_dir(root.join("sys/bus/pci/devices"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| read_trim(e.path().join("vendor")) == "0x10de" && read_trim(e.path().join("class")).starts_with("0x03"))
                .count()
        })
        .unwrap_or(0);
    if nvidia_pci == 0 {
        return (CheckStatus::Skipped, "no NVIDIA GPU on PCI".into());
    }
    if !root.join("sys/module/nvidia").exists() {
        let st = if settled { CheckStatus::Fail } else { CheckStatus::Pending };
        return (st, format!("{nvidia_pci} NVIDIA GPU, module nvidia not loaded"));
    }
    let seen = fs::read_dir(root.join("proc/driver/nvidia/gpus")).map(|r| r.count()).unwrap_or(0);
    let st = if seen == nvidia_pci { CheckStatus::Pass } else { CheckStatus::Fail };
    (st, format!("{seen}/{nvidia_pci} GPU visible to the driver"))
}

/// CDI spec foil-nvidia-cdi writes for containerd (a tmpfs: generated on every boot).
pub const NVIDIA_CDI_SPEC: &str = "var/run/cdi/nvidia.yaml";
/// The CDI generator: only images with the NVIDIA userspace carry it.
pub const CDI_UNIT: &str = "foil-nvidia-cdi.service";

/// What the gpu check knows about the CDI generator: not expected (not k8s-worker), absent from the image
/// (LoadState=not-found), or the state of the unit (a masked unit counts as skipped: no spec will be written).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cdi {
    NotExpected,
    Absent,
    Unit(CheckStatus),
}

/// The CDI generator on k8s-worker (pure, for tests) from systemd's LoadState of the unit (None = D-Bus did not
/// answer), the unit's state when loaded (None = not readable) and the uptime. Returns the status and detail of the
/// nvidia-cdi check, what the gpu check gets, and `settled` (the driver had its chance, the gpu check may end):
/// - not-found: not applicable, settled at once; masked: skipped (no spec), settled at once
/// - loaded: the unit's state; settled when it is no longer Pending (no time limit of its own: the unit's
///   TimeoutStartSec turns a hung start into failed)
/// - bad-setting, error, anything else: Fail (the unit is there but broken)
/// - not readable over D-Bus: Pending, and from 120 s after boot Fail (an unknown state never ends as green)
pub fn cdi_state(load: Option<&str>, unit: Option<(CheckStatus, String)>, uptime: i64) -> (CheckStatus, String, Cdi, bool) {
    let silent = |what: &str| {
        if uptime >= 120 {
            (CheckStatus::Fail, format!("{CDI_UNIT}: {what} not readable over D-Bus for {uptime} s"), Cdi::Unit(CheckStatus::Fail), true)
        } else {
            (CheckStatus::Pending, format!("{CDI_UNIT}: {what} not readable over D-Bus"), Cdi::Unit(CheckStatus::Pending), false)
        }
    };
    match load {
        None => silent("LoadState"),
        Some("not-found") => (CheckStatus::Skipped, format!("{CDI_UNIT}: not in this image (LoadState=not-found)"), Cdi::Absent, true),
        Some("masked") => (CheckStatus::Skipped, format!("{CDI_UNIT}: masked (LoadState=masked)"), Cdi::Unit(CheckStatus::Skipped), true),
        Some("loaded") => match unit {
            Some((st, d)) => (st, d, Cdi::Unit(st), st != CheckStatus::Pending),
            None => silent("state"),
        },
        Some(s) => (CheckStatus::Fail, format!("{CDI_UNIT}: LoadState={s}"), Cdi::Unit(CheckStatus::Fail), true),
    }
}

/// gpu on k8s-worker (pure, for tests): the GPUs are usable by pods only through the CDI spec. A GPU driven by the
/// module (Pass) while the image has no CDI unit, the unit was skipped or masked, or it finished without the spec is a
/// Fail: kubelet would offer no GPU to the pods. Every other gpu result is kept: a pending or failed unit is reported by
/// the nvidia-cdi check itself, and without a driven GPU (cp, a machine without GPU) no CDI is needed.
pub fn gpu_cdi_status(root: &Path, gpu: (CheckStatus, String), cdi: Cdi) -> (CheckStatus, String) {
    let (st, d) = gpu;
    match (st, cdi) {
        (CheckStatus::Pass, Cdi::Absent) => (CheckStatus::Fail, format!("{d}, but the image has no CDI unit ({CDI_UNIT} not-found): no CDI spec for containerd")),
        (CheckStatus::Pass, Cdi::Unit(CheckStatus::Skipped)) => (CheckStatus::Fail, format!("{d}, but {CDI_UNIT} was skipped: no CDI spec for containerd")),
        (CheckStatus::Pass, Cdi::Unit(CheckStatus::Pass)) if !root.join(NVIDIA_CDI_SPEC).exists() => (CheckStatus::Fail, format!("{d}, but /{NVIDIA_CDI_SPEC} is missing")),
        _ => (st, d),
    }
}

fn check_gpu(settled: bool, cdi: Cdi) -> HealthCheck {
    let root = Path::new("/");
    let (st, d) = gpu_cdi_status(root, gpu_status(root, settled), cdi);
    check("gpu", st, d)
}

pub async fn health(profile: Profile) -> Vec<HealthCheck> {
    health_in(profile, Path::new("/run/foilbird")).await
}

/// Name the local kube-apiserver is checked against. kubeadm always puts the DNS name `kubernetes` into the
/// apiserver certificate (with kubernetes.default, the service IP and the advertise address), but 127.0.0.1 only
/// when the operator lists it in certSANs: the probe connects to 127.0.0.1 and verifies this name.
pub const APISERVER_NAME: &str = "kubernetes";

/// GET https://`addr`/livez?verbose against the cluster CA `ca_pem`, the server certificate verified for
/// [`APISERVER_NAME`] whatever `addr` is. None: no connection, TLS failure (unknown CA, wrong name) or no response.
pub async fn apiserver_livez(addr: &str, ca_pem: &[u8]) -> Option<(u16, String)> {
    use http_body_util::BodyExt;
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem).flatten() {
        roots.add(c).ok()?;
    }
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(APISERVER_NAME).ok()?;
    let conn = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(name))
        .enable_http1()
        .build();
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(conn);
    let req = hyper::Request::get(format!("https://{addr}/livez?verbose")).body(http_body_util::Empty::<bytes::Bytes>::new()).ok()?;
    let resp = client.request(req).await.ok()?;
    let st = resp.status().as_u16();
    let body = resp.into_body().collect().await.ok()?.to_bytes();
    Some((st, String::from_utf8_lossy(&body).into_owned()))
}

/// apiserver check from a livez result (pure, for tests).
pub fn apiserver_status(r: Option<(u16, String)>) -> (CheckStatus, String) {
    match r {
        Some((200, b)) => (CheckStatus::Pass, format!("livez ok ({} checks{})", b.lines().filter(|l| l.starts_with("[+]")).count(), if b.contains("[+]etcd ok") { ", etcd ok" } else { "" })),
        Some((st, b)) => {
            let bad: Vec<&str> = b.lines().filter(|l| l.starts_with("[-]")).collect();
            (CheckStatus::Warn, format!("livez HTTP {st}: {}", bad.join(" ")))
        }
        None => (CheckStatus::Warn, format!("https://127.0.0.1:6443/livez not reachable or not verified as {APISERVER_NAME}")),
    }
}

/// apiserver (control plane v0 only, never gating): `/livez?verbose` of the local kube-apiserver over TLS against the
/// cluster CA; its verbose body includes the etcd check. WARN when not live, Skipped on a worker.
async fn check_apiserver(run_dir: &Path) -> HealthCheck {
    const N: &str = "apiserver";
    if !run_dir.join("config/k8s.init").exists() {
        return check(N, CheckStatus::Skipped, "not a control plane");
    }
    let Ok(pem) = fs::read("/etc/kubernetes/pki/ca.crt") else {
        return check(N, CheckStatus::Warn, "no /etc/kubernetes/pki/ca.crt yet (kubeadm init not done)");
    };
    let r = tokio::time::timeout(Duration::from_secs(5), apiserver_livez("127.0.0.1:6443", &pem)).await.ok().flatten();
    let (st, d) = apiserver_status(r);
    check(N, st, d)
}

/// The units of a profile (ListUnits profile_only, `foilctl services`), each with the GetHealth check that answers for
/// it ("" = none of its own). The one list of them: health_in checks these units under these names, foilctl only
/// prints what the agent sends.
pub fn profile_units(profile: Profile) -> Vec<(&'static str, &'static str)> {
    let mut u = vec![
        ("foil-agent.service", "agent"),
        ("foil-config.service", "foil-config"),
        ("foil-boot-check.service", ""),
        ("foil-boot-committed.service", ""),
        ("foil-repart.service", "var-mounted"),
        ("foil-var-unlock.service", "var-mounted"),
        ("foil-var-epoch@sync-booted.service", "var-key-slots"),
        ("systemd-networkd.service", "network-config"),
        ("systemd-networkd-wait-online.service", "network-online"),
        ("systemd-timesyncd.service", "time-synced"),
    ];
    if profile == Profile::K8s {
        u.extend([
            ("systemd-resolved.service", ""),
            ("containerd.service", "containerd"),
            ("foil-k8s-env.service", ""),
            ("foil-kubeadm-init.service", ""),
            ("foil-kubeadm-join.service", ""),
            ("kubelet.service", "kubelet-healthy"),
            ("foil-apiserver-proxy.service", "apiserver"),
            (CDI_UNIT, "nvidia-cdi"),
        ]);
    }
    u
}

/// The units ListUnits returns: with `profile_only` the profile's rows (`profile_rows`), else all of them sorted by name;
/// then, with `failed_only`, only those in the failed state (a profile unit systemd has not loaded is never failed).
pub fn select_units(mut all: Vec<UnitStatus>, profile: Profile, profile_only: bool, failed_only: bool) -> Vec<UnitStatus> {
    if profile_only {
        all = profile_rows(all, profile);
    } else {
        all.sort_by(|a, b| a.name.cmp(&b.name));
    }
    all.retain(|u| !failed_only || u.active_state == "failed");
    all
}

/// ListUnits profile_only: the profile's units in the order of `profile_units`, each with its health check; a unit not
/// among `all` (not loaded by systemd) as load_state "not-found"; every other unit dropped.
pub fn profile_rows(all: Vec<UnitStatus>, profile: Profile) -> Vec<UnitStatus> {
    let mut by: HashMap<String, UnitStatus> = all.into_iter().map(|u| (u.name.clone(), u)).collect();
    profile_units(profile)
        .into_iter()
        .map(|(unit, chk)| {
            let mut u = by.remove(unit).unwrap_or_else(|| UnitStatus { name: unit.into(), load_state: "not-found".into(), ..Default::default() });
            u.health_check = chk.into();
            u
        })
        .collect()
}

/// A Condition or Assert of a unit did not hold: its result "no" with a nonzero timestamp (a result without a check is
/// not one). The rule of `unit_state` (GetHealth) and of UnitStatus.condition_skipped.
pub fn condition_failed(cond: Option<bool>, cond_at: u64, asr: Option<bool>, asr_at: u64) -> bool {
    (cond == Some(false) && cond_at != 0) || (asr == Some(false) && asr_at != 0)
}

/// UnitStatus.condition_skipped of `unit` over D-Bus (`condition_failed`); false when the unit cannot be read.
pub async fn unit_condition_skipped(conn: &zbus::Connection, unit: &str) -> bool {
    const U: &str = "org.freedesktop.systemd1.Unit";
    let b = |v: Option<zbus::OwnedVariant>| -> Option<bool> { v.and_then(|v| v.try_into().ok()) };
    let t = |v: Option<zbus::OwnedVariant>| -> u64 { v.and_then(|v| v.try_into().ok()).unwrap_or(0) };
    let cond = b(unit_prop(conn, unit, U, "ConditionResult").await);
    let ct = t(unit_prop(conn, unit, U, "ConditionTimestamp").await);
    let asr = b(unit_prop(conn, unit, U, "AssertResult").await);
    let at = t(unit_prop(conn, unit, U, "AssertTimestamp").await);
    condition_failed(cond, ct, asr, at)
}

/// When `unit` last changed its state (StateChangeTimestamp, microseconds), Unix seconds; 0 when unknown.
pub async fn unit_state_change_unix(conn: &zbus::Connection, unit: &str) -> i64 {
    let us: u64 = unit_prop(conn, unit, "org.freedesktop.systemd1.Unit", "StateChangeTimestamp").await.and_then(|v| v.try_into().ok()).unwrap_or(0);
    (us / 1_000_000) as i64
}

pub async fn health_in(profile: Profile, run_dir: &Path) -> Vec<HealthCheck> {
    let mi = mountinfo();
    let conn = zbus::Connection::system().await.ok();
    let k8s = profile == Profile::K8s;
    let kubelet = check_kubelet(profile).await;
    // required units: the agent and its configuration; on k8s-worker also containerd and the CDI generator
    // without /var the agent runs as foil-agent-novar.service (diagnostics only); foil-agent.service is skipped
    let var_mounted = mi.iter().any(|m| m.1 == "/var");
    let agent_unit = if var_mounted { "foil-agent.service" } else { "foil-agent-novar.service" };
    let mut units = vec![check_agent_api(check_unit(conn.as_ref(), "agent", agent_unit).await).await, check_unit(conn.as_ref(), "foil-config", "foil-config.service").await];
    // the driver had its chance: on k8s-worker by the CDI unit (cdi_state: finished, absent, masked, broken, or D-Bus
    // silent for 120 s); elsewhere 2 minutes after boot
    let (cdi, settled) = if k8s {
        let load = match conn.as_ref() {
            Some(c) => unit_load_state(c, CDI_UNIT).await,
            None => None,
        };
        let unit = if load.as_deref() == Some("loaded") { unit_state(conn.as_ref(), CDI_UNIT).await } else { None };
        let (st, d, cdi, settled) = cdi_state(load.as_deref(), unit, uptime_seconds());
        units.push(check_unit(conn.as_ref(), "containerd", "containerd.service").await);
        units.push(check("nvidia-cdi", st, d));
        (cdi, settled)
    } else {
        (Cdi::NotExpected, uptime_seconds() >= 120)
    };
    let mut v = vec![check_usr_verity(&mi), check_var(&mi).await, check_var_selfenroll(&mi), check_var_slots(Path::new(VAR_SLOTS_REPORT)), check_esp()];
    v.extend(units);
    v.extend([
        check_network_config(conn.as_ref(), Path::new("/run/systemd/network")).await,
        check_default_route(),
        check_time(profile, run_dir, var_mounted).await,
        check_failed_units().await,
        kubelet.clone(),
        check_kubelet_crashloop(profile, kubelet.status == CheckStatus::Pass as i32).await,
        check_gpu(settled, cdi),
        check_apiserver(run_dir).await,
    ]);
    v
}

pub fn overall(checks: &[HealthCheck]) -> CheckStatus {
    let st = |s| checks.iter().any(|c| c.status == s as i32);
    if st(CheckStatus::Fail) {
        CheckStatus::Fail
    } else if st(CheckStatus::Pending) {
        CheckStatus::Pending
    } else if st(CheckStatus::Warn) {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    }
}

#[cfg(test)]
mod tests {
    /// Why /var was not opened, from the device links (foil-var-report): the code per cause, the report file round
    /// trip, and a console line with the class and the code only.
    #[test]
    fn var_unlock_cause_codes() {
        use super::{read_var_unlock, var_unlock_cause, var_unlock_report};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-varcause-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let touch = |p: &str| {
            let f = root.join(p);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b"").unwrap();
        };
        assert_eq!(var_unlock_cause(&root).0, 0, "no var partition link: other");
        touch("dev/disk/foilbird/var-luks");
        assert_eq!(var_unlock_cause(&root).0, 3, "LUKS2 without a TPM device");
        touch("dev/tpmrm0");
        let (code, class, detail) = var_unlock_cause(&root);
        assert_eq!((code, class), (2, "no-token"));
        touch("dev/mapper/var");
        assert_eq!(var_unlock_cause(&root).0, 0, "open but not mounted: other");
        // foil-var-bind verdict of this boot: unbound -> 4 (no sha256 bank -> 3); of another boot or bound -> ignored
        fs::remove_file(root.join("dev/mapper/var")).unwrap();
        touch("proc/sys/kernel/random/boot_id");
        fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
        touch("run/foilbird/var-bind");
        let vb = |t: &str| fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
        vb("boot_id=b1\nbinding=unbound\nreason=content\ndetail=binding differs\n");
        let (c4, k4, d4) = var_unlock_cause(&root);
        assert_eq!((c4, k4), (4, "var-unbound"));
        assert!(d4.starts_with("content: binding differs"));
        vb("boot_id=b1\nbinding=unbound\nreason=no-sha256-bank\ndetail=x\n");
        assert_eq!(var_unlock_cause(&root).0, 3, "no sha256 bank: no-tpm");
        vb("boot_id=b0\nbinding=unbound\nreason=content\ndetail=x\n");
        assert_eq!(var_unlock_cause(&root).0, 2, "a verdict of another boot is ignored");
        vb("boot_id=b1\nbinding=bound\nopen=no-token\ndetail=x\n");
        assert_eq!(var_unlock_cause(&root).0, 2, "bound, no token opened: no-token");
        fs::remove_file(root.join("dev/disk/foilbird/var-luks")).unwrap();
        vb("boot_id=b1\nbinding=unbound\nreason=index-without-var\ndetail=x\n");
        assert_eq!(var_unlock_cause(&root).0, 4, "binding without /var: var-unbound");
        fs::remove_file(root.join("dev/tpmrm0")).unwrap();
        assert_eq!(var_unlock_cause(&root).0, 3, "unbound without a TPM device: no-tpm");
        touch("dev/disk/foilbird/var-plain-refused");
        assert_eq!(var_unlock_cause(&root).1, "plain-refused");
        let f = root.join("var-unlock");
        fs::write(&f, var_unlock_report(code, class, &format!("{detail}\nsecond line"))).unwrap();
        let (c, k, d) = read_var_unlock(&f).unwrap();
        assert_eq!((c, k.as_str()), (2, "no-token"));
        assert!(d.starts_with(&detail) && !d.contains('\n'));
        assert!(read_var_unlock(&root.join("absent")).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    /// The console line of an unopened /var: the old prefix, state, reason token, the API or the security tail from
    /// novar_denied (the same decision as foil-agent-novar's ExecCondition), never the detail.
    #[test]
    fn var_unlock_line_forms() {
        use super::{var_unlock_console, var_unlock_line_with};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-varline-{}", std::process::id()));
        let api = "; diagnostics API :7443 (mTLS)";
        let set = |bind: Option<&str>, pcr: Option<&str>| {
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
            fs::create_dir_all(root.join("run/foilbird")).unwrap();
            fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
            fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
            fs::write(root.join(super::SECUREBOOT_EFIVAR), [6u8, 0, 0, 0, 1]).unwrap();
            if let Some(t) = bind {
                fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
            }
            if let Some(v) = pcr {
                fs::create_dir_all(root.join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
                fs::write(root.join("sys/class/tpm/tpm0/pcr-sha256/12"), v).unwrap();
            }
        };
        let zero = "0".repeat(64);
        let one = format!("{}01", "0".repeat(62));
        for (what, bind, pcr, code, class, want) in [
            ("absent, index-without-var", Some("boot_id=b1\nvar=absent\nbinding=unbound\nreason=index-without-var\ndetail=NV index 0x1500016 exists\n"), Some(zero.as_str()), 4, "var-unbound",
             format!("foilbird: /var not opened, code 4: state=absent reason=index-without-var{api}")),
            ("unknown, gpt-read", Some("boot_id=b1\nvar=unknown\nbinding=unbound\nreason=gpt-read\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             format!("foilbird: /var not opened, code 4: state=unknown reason=gpt-read{api}")),
            ("unbound at unlock, tpm-nv: Secure Boot unknown (r10)", Some("boot_id=b1\nbinding=unbound\nreason=tpm-nv\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=unbound reason=tpm-nv; security: no diagnostics API (untrusted boot inputs: tpm-unknown-bind)".to_string()),
            ("create refused pcr-sig, unlock no-index: the root and unlock= (r10, cell B)",
             Some("boot_id=b1\ncreated=this-boot\nvar=present\ncreate_reason=pcr-sig\nbinding=unbound\nreason=no-index\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             format!("foilbird: /var not opened, code 4: state=unbound reason=pcr-sig unlock=no-index{api}")),
            ("create_reason = reason: one token, no unlock=", Some("boot_id=b1\nvar=absent\ncreate_reason=index-without-var\nbinding=unbound\nreason=index-without-var\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             format!("foilbird: /var not opened, code 4: state=absent reason=index-without-var{api}")),
            ("create refused sb-off, unlock another reason: the root denies", Some("boot_id=b1\nvar=present\ncreate_reason=sb-off\nbinding=unbound\nreason=no-index\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=unbound reason=sb-off unlock=no-index; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: sb-off-bind)".to_string()),
            ("create refused pcr-sig, unlock bound but no token: the root, no unlock=", Some("boot_id=b1\nvar=present\ncreate_reason=pcr-sig\nbinding=bound\nopen=no-token\ndetail=x\n"), Some(zero.as_str()), 2, "no-token",
             format!("foilbird: /var not opened, code 2: state=unbound reason=pcr-sig{api}")),
            ("bound, no token: the class", Some("boot_id=b1\nbinding=bound\nopen=no-token\ndetail=x\n"), Some(zero.as_str()), 2, "no-token",
             format!("foilbird: /var not opened, code 2: state=unbound reason=no-token{api}")),
            ("no file, plain refused", None, None, 1, "plain-refused",
             format!("foilbird: /var not opened, code 1: state=unbound reason=plain-refused{api}")),
            ("pcr12 at create", Some("boot_id=b1\nvar=absent\nbinding=unbound\nreason=pcr12\npcr12=00ff\ndetail=x\n"), Some(one.as_str()), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=absent reason=pcr12; security: no diagnostics API (untrusted boot inputs: pcr12-sysfs, pcr12-bind)".to_string()),
            ("pcr12 bind only (no tpm0)", Some("boot_id=b1\nbinding=unbound\nreason=pcr12\ndetail=x\n"), None, 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=unbound reason=pcr12; security: no diagnostics API (untrusted boot inputs: pcr12-bind)".to_string()),
            ("pcr unreadable", Some("boot_id=b1\nbinding=unbound\nreason=content\ndetail=x\n"), Some("junk"), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=unbound reason=content; security: no diagnostics API (untrusted boot inputs: pcr12-unreadable)".to_string()),
            ("sb-off at create, PCR 12 not empty: both causes", Some("boot_id=b1\nvar=absent\nbinding=unbound\nreason=sb-off\npcr12=00ff\ndetail=x\n"), Some(one.as_str()), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=absent reason=sb-off; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: sb-off-bind, pcr12-sysfs)".to_string()),
            ("sb-off at unlock, PCR 12 empty", Some("boot_id=b1\nbinding=unbound\nreason=sb-off\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=unbound reason=sb-off; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: sb-off-bind)".to_string()),
            ("sb-log at create", Some("boot_id=b1\nvar=absent\nbinding=unbound\nreason=sb-log\ndetail=x\n"), Some(zero.as_str()), 4, "var-unbound",
             "foilbird: /var not opened, code 4: state=absent reason=sb-log; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: sb-log-bind)".to_string()),
        ] {
            set(bind, pcr);
            let l = var_unlock_line_with(&root, code, class, true);
            assert_eq!(l, want, "{what}");
            assert!(l.starts_with(&format!("foilbird: /var not opened, code {code}")), "{what}: the harness prefix");
            assert!(!l.contains("detail") && !l.contains("NV index") && !l.contains("exists"), "{what}: no detail");
        }
        assert_eq!(var_unlock_console(3, "unbound", "no-tpm", None, &[], true), format!("foilbird: /var not opened, code 3: state=unbound reason=no-tpm{api}"));
        assert_eq!(var_unlock_console(4, "unbound", "pcr-sig", Some("no-index"), &[], true), format!("foilbird: /var not opened, code 4: state=unbound reason=pcr-sig unlock=no-index{api}"));
        // tpm-unknown-bind is not sb-*: the Secure Boot phrase comes from the efivar here, not from the TPM
        assert_eq!(var_unlock_console(3, "absent", "no-tpm", None, &["tpm-unknown-bind"], true),
                   "foilbird: /var not opened, code 3: state=absent reason=no-tpm; security: no diagnostics API (untrusted boot inputs: tpm-unknown-bind)");
        assert_eq!(
            var_unlock_console(3, "absent", "no-tpm", None, &["tpm-unknown-bind", "sb-off-efivar"], true),
            "foilbird: /var not opened, code 3: state=absent reason=no-tpm; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: tpm-unknown-bind, sb-off-efivar)"
        );
        assert_eq!(
            var_unlock_console(4, "absent", "sb-off", None, &["sb-off-bind", "sb-off-efivar", "pcr12-sysfs"], true),
            "foilbird: /var not opened, code 4: state=absent reason=sb-off; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: sb-off-bind, sb-off-efivar, pcr12-sysfs)"
        );
        // the efivar alone (no bind refusal): Secure Boot phrase too
        set(Some("boot_id=b1\nbinding=unbound\nreason=content\ndetail=x\n"), Some(&zero));
        fs::remove_file(root.join(super::SECUREBOOT_EFIVAR)).unwrap();
        assert_eq!(var_unlock_line_with(&root, 4, "var-unbound", true),
                   "foilbird: /var not opened, code 4: state=unbound reason=content; security: Secure Boot is off, no diagnostics API (untrusted boot inputs: sb-off-efivar)");
        let _ = fs::remove_dir_all(&root);
    }

    /// foil-var-bind reasons of an unbound verdict (TPM device and LUKS2 link present): no-tpm and no-sha256-bank -> 3,
    /// every other reason -> 4, an unknown, empty, missing or non-UTF-8 one too (never 0); the detail starts with
    /// "<reason>: " and ends with " (foil-var-bind)".
    #[test]
    fn var_unlock_cause_bind_reasons() {
        use super::var_unlock_cause;
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-varreason-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for p in ["dev/disk/foilbird/var-luks", "dev/tpmrm0", "proc/sys/kernel/random/boot_id", "run/foilbird/var-bind"] {
            fs::create_dir_all(root.join(p).parent().unwrap()).unwrap();
            fs::write(root.join(p), b"").unwrap();
        }
        fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
        let vb = |t: &[u8]| fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
        for (reason, code, class) in [
            ("no-tpm", 3, "no-tpm"),
            ("no-sha256-bank", 3, "no-tpm"),
            ("sb-off", 4, "var-unbound"),
            ("sb-unknown", 4, "var-unbound"),
            ("sb-log", 4, "var-unbound"),
            ("pcr12", 4, "var-unbound"),
            ("pcr-sig", 4, "var-unbound"),
            ("pcr-key", 4, "var-unbound"),
            ("handle-in-use", 4, "var-unbound"),
            ("tpm-nv", 4, "var-unbound"),
            ("zzz", 4, "var-unbound"),
        ] {
            vb(format!("boot_id=b1\nbinding=unbound\nreason={reason}\ndetail=d of {reason}\n").as_bytes());
            let (c, k, d) = var_unlock_cause(&root);
            assert_eq!((c, k), (code, class), "reason {reason}");
            assert_eq!(d, format!("{reason}: d of {reason} (foil-var-bind)"), "reason {reason}");
        }
        for (what, t) in [
            ("empty reason", &b"boot_id=b1\nbinding=unbound\nreason=\ndetail=x\n"[..]),
            ("no reason line", &b"boot_id=b1\nbinding=unbound\ndetail=x\n"[..]),
            ("reason not UTF-8", &b"boot_id=b1\nbinding=unbound\nreason=\xff\xfe\ndetail=x\n"[..]),
        ] {
            vb(t);
            let (c, k, d) = var_unlock_cause(&root);
            assert_eq!((c, k), (4, "var-unbound"), "{what}");
            assert!(d.ends_with(": x (foil-var-bind)"), "{what}: {d}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// foil-var-absent: var=absent -> mask; var=unknown -> NO mask and the console line with the code and the reason token
    /// (no detail); present, no var= line, no file, another boot, anything else -> nothing.
    #[test]
    fn var_absent_action_from_var_bind() {
        use super::{var_absent_action, var_unknown_console, VarAbsent};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-varabsent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("run/foilbird")).unwrap();
        fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
        assert_eq!(var_absent_action(&root), VarAbsent::Nothing, "no file");
        let vb = |t: &[u8]| fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
        for (t, want) in [
            (&b"boot_id=b1\nvar=absent\nbinding=unbound\nreason=index-without-var\ndetail=x\n"[..], VarAbsent::Mask),
            (&b"boot_id=b1\nvar=absent \nbinding=unbound\nreason=pcr12\ndetail=x\n"[..], VarAbsent::Mask),
            (&b"boot_id=b1\nvar=unknown\nbinding=unbound\nreason=gpt-read\ndetail=x\n"[..], VarAbsent::Wait { code: 4, reason: "gpt-read".into() }),
            (&b"boot_id=b1\nvar=unknown\nbinding=unbound\nreason=repart\ndetail=x\n"[..], VarAbsent::Wait { code: 4, reason: "repart".into() }),
            (&b"boot_id=b1\nvar=unknown\nbinding=unbound\nreason=no-tpm\ndetail=x\n"[..], VarAbsent::Wait { code: 3, reason: "no-tpm".into() }),
            (&b"boot_id=b1\nvar=unknown\nbinding=unbound\nreason=Gpt Read;\xff\ndetail=x\n"[..], VarAbsent::Wait { code: 4, reason: "ptead".into() }),
            (&b"boot_id=b1\nvar=unknown\nbinding=unbound\ndetail=x\n"[..], VarAbsent::Wait { code: 4, reason: "-".into() }),
            (&b"boot_id=b1\nvar=present\nbinding=unbound\nreason=device\ndetail=x\n"[..], VarAbsent::Nothing),
            (&b"boot_id=b1\nbinding=bound\nopen=opened\ndetail=x\n"[..], VarAbsent::Nothing),
            (&b"boot_id=b1\nvar=\nbinding=unbound\n"[..], VarAbsent::Nothing),
            (&b"boot_id=b1\nvar=ABSENT\n"[..], VarAbsent::Nothing),
            (&b"boot_id=b0\nvar=absent\nbinding=unbound\nreason=index-without-var\n"[..], VarAbsent::Nothing),
            (&b"var=absent\n"[..], VarAbsent::Nothing),
        ] {
            vb(t);
            assert_eq!(var_absent_action(&root), want, "{}", String::from_utf8_lossy(t));
        }
        // unknown: no mask AND the line
        vb(b"boot_id=b1\nvar=unknown\nbinding=unbound\nreason=sysfs\ndetail=cannot list /sys/class/block\n");
        let VarAbsent::Wait { code, reason } = var_absent_action(&root) else { panic!("unknown must wait, not mask") };
        let line = var_unknown_console(code, &reason);
        assert_eq!(line, "foilbird: var state unknown, waiting: code=4 reason=sysfs");
        assert!(!line.contains("cannot list"), "no detail on the console");
        let _ = fs::remove_dir_all(&root);
    }

    /// The diagnostics API without /var (every bank): denied when any bank's PCR 12 is not
    /// zero, when tpm0 exists and no bank was read or one bank's file is garbage or of the wrong length, or when
    /// foil-var-bind refused for PCR 12 this boot; allowed when the banks read are all zero (one is enough) and for no
    /// tpm0 at all, both without that refusal.
    #[test]
    fn novar_denied_by_pcr12() {
        use super::{novar_allowed_with, novar_denied};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-novarok-{}", std::process::id()));
        let set = |tpm: bool, banks: &[(&str, &str)], bind: Option<&str>| {
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
            fs::create_dir_all(root.join("run/foilbird")).unwrap();
            fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
            fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
            fs::write(root.join(super::SECUREBOOT_EFIVAR), [6u8, 0, 0, 0, 1]).unwrap();
            if tpm {
                fs::create_dir_all(root.join("sys/class/tpm/tpm0")).unwrap();
                fs::write(root.join("sys/class/tpm/tpm0/dev"), "254:0\n").unwrap();
            }
            for (alg, v) in banks {
                let d = root.join(format!("sys/class/tpm/tpm0/pcr-{alg}"));
                fs::create_dir_all(&d).unwrap();
                fs::write(d.join("11"), "0".repeat(64)).unwrap();
                if *v != "-" {
                    fs::write(d.join("12"), v).unwrap();
                }
            }
            if let Some(t) = bind {
                fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
            }
        };
        let z = |n: usize| format!("{}\n", "0".repeat(n));
        let nz = |n: usize| format!("{}AB\n", "0".repeat(n - 2));
        let (z1, z256, z384, z512) = (z(40), z(64), z(96), z(128));
        let (n1, n256, n384) = (nz(40), nz(64), nz(96));
        let pcr12 = "boot_id=b1\nbinding=unbound\nreason=pcr12\ndetail=x\n";
        let other = "boot_id=b1\nbinding=unbound\nreason=index-without-var\ndetail=x\n";
        let low = format!("{}ab", "0".repeat(62));
        let cases: Vec<(&str, bool, Vec<(&str, &str)>, Option<&str>, Option<&str>)> = vec![
            ("sha256 zero", true, vec![("sha256", z256.as_str())], None, None),
            ("only sha1 zero", true, vec![("sha1", z1.as_str())], None, None),
            ("all four zero", true, vec![("sha1", z1.as_str()), ("sha256", z256.as_str()), ("sha384", z384.as_str()), ("sha512", z512.as_str())], None, None),
            ("unknown alg, zero of even length", true, vec![("sm4x", "0000\n")], None, None),
            ("zero, other refusal", true, vec![("sha256", z256.as_str())], Some(other), None),
            ("zero, pcr12 of another boot", true, vec![("sha256", z256.as_str())], Some("boot_id=b0\nbinding=unbound\nreason=pcr12\n"), None),
            ("sha1 not zero", true, vec![("sha1", n1.as_str())], None, Some("pcr12-sysfs")),
            ("sha256 not zero", true, vec![("sha256", n256.as_str())], None, Some("pcr12-sysfs")),
            ("sha256 not zero, lower case", true, vec![("sha256", low.as_str())], None, Some("pcr12-sysfs")),
            ("sha256 zero + sha384 not zero", true, vec![("sha256", z256.as_str()), ("sha384", n384.as_str())], None, Some("pcr12-sysfs")),
            ("zero + var-bind pcr12", true, vec![("sha256", z256.as_str())], Some(pcr12), Some("pcr12-bind")),
            ("tpm0, no bank", true, vec![], None, Some("pcr12-unreadable")),
            ("tpm0, bank without file 12", true, vec![("sha256", "-")], None, Some("pcr12-unreadable")),
            ("sha1 zero + sha256 without file 12", true, vec![("sha1", z1.as_str()), ("sha256", "-")], None, Some("pcr12-unreadable")),
            ("sha256 zero + sha1 garbage", true, vec![("sha256", z256.as_str()), ("sha1", "zzz\n")], None, Some("pcr12-unreadable")),
            ("sha256 of sha1 length", true, vec![("sha256", z1.as_str())], None, Some("pcr12-unreadable")),
            ("sha1 of sha256 length", true, vec![("sha1", z256.as_str())], None, Some("pcr12-unreadable")),
            ("unknown alg, odd length", true, vec![("sm4x", "000\n")], None, Some("pcr12-unreadable")),
            ("sha256 empty", true, vec![("sha256", "")], None, Some("pcr12-unreadable")),
            ("no tpm0", false, vec![], None, None),
            ("no tpm0 + var-bind pcr12", false, vec![], Some(pcr12), Some("pcr12-bind")),
            ("no tpm0, other refusal", false, vec![], Some(other), None),
        ];
        for (what, tpm, banks, bind, want) in cases {
            set(tpm, &banks, bind);
            assert_eq!(novar_denied(&root), want.into_iter().collect::<Vec<_>>(), "{what}");
            assert_eq!(novar_allowed_with(&root, true), want.is_none(), "{what}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// The Secure Boot sources of novar_denied (r9): foil-var-bind's sb-* refusal of this boot and the SecureBoot efivar
    /// (only ever a refusal); every source is listed, in order (sb-*-bind, sb-off-efivar, pcr12-*), and the list is
    /// empty exactly when the API may start (novar_allowed).
    #[test]
    fn novar_denied_secure_boot() {
        use super::{novar_allowed_with, novar_denied, SECUREBOOT_EFIVAR};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-novarsb-{}", std::process::id()));
        let set = |efi: Option<&[u8]>, bind: Option<&str>, pcr12: Option<&str>| {
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
            fs::create_dir_all(root.join("run/foilbird")).unwrap();
            fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
            if let Some(v) = efi {
                fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
                fs::write(root.join(SECUREBOOT_EFIVAR), v).unwrap();
            }
            if let Some(t) = bind {
                fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
            }
            if let Some(v) = pcr12 {
                fs::create_dir_all(root.join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
                fs::write(root.join("sys/class/tpm/tpm0/pcr-sha256/12"), v).unwrap();
            }
        };
        let on: &[u8] = &[6, 0, 0, 0, 1];
        let z = "0".repeat(64);
        let nz = format!("{}ab", "0".repeat(62));
        let vb = |r: &str| format!("boot_id=b1\nbinding=unbound\nreason={r}\ndetail=x\n");
        let (sboff, sbunk, sblog, pcr12) = (vb("sb-off"), vb("sb-unknown"), vb("sb-log"), vb("pcr12"));
        let (notpm, tpmnv, nobank, noidx) = (vb("no-tpm"), vb("tpm-nv"), vb("no-sha256-bank"), vb("no-index"));
        let cases: Vec<(&str, Option<&[u8]>, Option<&str>, Option<&str>, Vec<&str>)> = vec![
            ("efivar 1, nothing else: allowed (no causes)", Some(on), None, Some(z.as_str()), vec![]),
            ("efivar 1, no tpm0: allowed", Some(on), None, None, vec![]),
            ("bind sb-off", Some(on), Some(sboff.as_str()), Some(z.as_str()), vec!["sb-off-bind"]),
            ("bind sb-unknown", Some(on), Some(sbunk.as_str()), Some(z.as_str()), vec!["sb-unknown-bind"]),
            ("bind sb-log", Some(on), Some(sblog.as_str()), Some(z.as_str()), vec!["sb-log-bind"]),
            ("bind sb-off, efivar 1: efivar allows nothing", Some(on), Some(sboff.as_str()), None, vec!["sb-off-bind"]),
            ("efivar 0", Some(&[6u8, 0, 0, 0, 0][..]), None, Some(z.as_str()), vec!["sb-off-efivar"]),
            ("efivar missing", None, None, Some(z.as_str()), vec!["sb-off-efivar"]),
            ("efivar of 4 bytes", Some(&[6u8, 0, 0, 0][..]), None, Some(z.as_str()), vec!["sb-off-efivar"]),
            ("efivar of 6 bytes", Some(&[6u8, 0, 0, 0, 1, 0][..]), None, Some(z.as_str()), vec!["sb-off-efivar"]),
            ("efivar 2", Some(&[6u8, 0, 0, 0, 2][..]), None, Some(z.as_str()), vec!["sb-off-efivar"]),
            ("sb-off + efivar 0 + PCR 12 not empty: all, in order", Some(&[6u8, 0, 0, 0, 0][..]), Some(sboff.as_str()), Some(nz.as_str()), vec!["sb-off-bind", "sb-off-efivar", "pcr12-sysfs"]),
            ("sb-off + PCR 12 not empty: both", Some(on), Some(sboff.as_str()), Some(nz.as_str()), vec!["sb-off-bind", "pcr12-sysfs"]),
            ("sb-off + PCR 12 unreadable", Some(on), Some(sboff.as_str()), Some("junk"), vec!["sb-off-bind", "pcr12-unreadable"]),
            ("bind pcr12 + PCR 12 not empty: both pcr12 sources", Some(on), Some(pcr12.as_str()), Some(nz.as_str()), vec!["pcr12-sysfs", "pcr12-bind"]),
            ("sb-off of another boot: not counted", Some(on), Some("boot_id=b0\nbinding=unbound\nreason=sb-off\n"), Some(z.as_str()), vec![]),
            ("bound sb-off reason line ignored", Some(on), Some("boot_id=b1\nbinding=bound\nreason=sb-off\nopen=opened\n"), Some(z.as_str()), vec![]),
            // r10 (tc variant B): Secure Boot not judged -> tpm-unknown-bind, from the current reason or the root
            ("bind no-tpm", Some(on), Some(notpm.as_str()), None, vec!["tpm-unknown-bind"]),
            ("bind tpm-nv", Some(on), Some(tpmnv.as_str()), Some(z.as_str()), vec!["tpm-unknown-bind"]),
            ("bind no-sha256-bank", Some(on), Some(nobank.as_str()), Some(z.as_str()), vec!["tpm-unknown-bind"]),
            ("bind no-tpm + efivar missing: both", None, Some(notpm.as_str()), None, vec!["tpm-unknown-bind", "sb-off-efivar"]),
            ("create_reason no-tpm, unlock masked (reason the same)", Some(on), Some("boot_id=b1\nvar=absent\ncreate_reason=no-tpm\nbinding=unbound\nreason=no-tpm\n"), None, vec!["tpm-unknown-bind"]),
            ("create_reason sb-off, unlock no-index: the root counts", Some(on), Some("boot_id=b1\ncreate_reason=sb-off\nbinding=unbound\nreason=no-index\n"), Some(z.as_str()), vec!["sb-off-bind"]),
            ("create_reason tpm-nv, unlock sb-off: both", Some(on), Some("boot_id=b1\ncreate_reason=tpm-nv\nbinding=unbound\nreason=sb-off\n"), Some(z.as_str()), vec!["sb-off-bind", "tpm-unknown-bind"]),
            ("create_reason pcr12, unlock no-index: pcr12-bind", Some(on), Some("boot_id=b1\ncreate_reason=pcr12\nbinding=unbound\nreason=no-index\n"), Some(z.as_str()), vec!["pcr12-bind"]),
            ("create_reason pcr-sig, unlock no-index: release reasons, allowed", Some(on), Some("boot_id=b1\ncreate_reason=pcr-sig\nbinding=unbound\nreason=no-index\n"), Some(z.as_str()), vec![]),
            ("create_reason sb-off of another boot: not counted", Some(on), Some("boot_id=b0\ncreate_reason=sb-off\nbinding=unbound\nreason=no-index\n"), Some(z.as_str()), vec![]),
            // the r10 finding on the agent side: no-index with Secure Boot off leaves the efivar alone (the fix is the
            // order of foil-var-bind's unlock: sb-off before no-index, esystest "order")
            ("bind no-index, efivar 0: efivar only", Some(&[6u8, 0, 0, 0, 0][..]), Some(noidx.as_str()), Some(z.as_str()), vec!["sb-off-efivar"]),
        ];
        for (what, efi, bind, p12, want) in cases {
            set(efi, bind, p12);
            let got = novar_denied(&root);
            assert_eq!(got, want, "{what}");
            assert_eq!(novar_allowed_with(&root, true), want.is_empty(), "{what}: empty <=> allow");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Without TLS material for the API without /var (the product: never) nothing else changes in the
    /// decision but the API does not come up: novar_allowed false, an assessed entry never stays (each assessed boot
    /// rolls back), a committed one stays; the console line says so by its own tail, the security tail wins when the
    /// API is denied anyway. TLS without /var exists only in a lab build (the ESP bridge).
    #[test]
    fn novar_without_tls() {
        use super::{
            no_var_decide_with, no_var_stays_with, novar_allowed_with, novar_tls, var_unlock_console, var_unlock_line_with, NO_BLESS_FLAG,
            NO_TLS_TAIL,
        };
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-novartls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("run/foilbird")).unwrap();
        fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
        fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
        fs::write(root.join(super::SECUREBOOT_EFIVAR), [6u8, 0, 0, 0, 1]).unwrap();
        fs::create_dir_all(root.join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
        fs::write(root.join("sys/class/tpm/tpm0/pcr-sha256/12"), "0".repeat(64)).unwrap();
        fs::write(root.join("run/foilbird/var-bind"), "boot_id=b1\nvar=absent\nbinding=unbound\nreason=index-without-var\ndetail=x\n").unwrap();
        // the literal of the harness and the verdict, byte for byte
        assert_eq!(NO_TLS_TAIL, "no diagnostics API (no TLS material without /var)");
        assert_eq!(
            var_unlock_line_with(&root, 4, "var-unbound", false),
            "foilbird: /var not opened, code 4: state=absent reason=index-without-var; no diagnostics API (no TLS material without /var)"
        );
        assert_eq!(
            var_unlock_line_with(&root, 4, "var-unbound", true),
            "foilbird: /var not opened, code 4: state=absent reason=index-without-var; diagnostics API :7443 (mTLS)"
        );
        // denied anyway: the security tail, with or without TLS
        for tls in [false, true] {
            assert_eq!(
                var_unlock_console(4, "unbound", "pcr12", None, &["pcr12-bind"], tls),
                "foilbird: /var not opened, code 4: state=unbound reason=pcr12; security: no diagnostics API (untrusted boot inputs: pcr12-bind)"
            );
        }
        // the decision: nothing denied, no TLS -> no API; an assessed entry with a node reason fails (reboot, rollback)
        assert!(novar_allowed_with(&root, true) && !novar_allowed_with(&root, false));
        assert!(no_var_stays_with(&root, true, true), "assessed, node reason, TLS: stays");
        assert!(!no_var_stays_with(&root, true, false), "assessed, node reason, no TLS: fails");
        assert!(no_var_stays_with(&root, false, false), "committed, no TLS: stays");
        assert_eq!(no_var_decide_with(&root, true, false), Ok(false));
        assert!(!root.join(NO_BLESS_FLAG).exists(), "no flag when it fails");
        assert_eq!(no_var_decide_with(&root, false, false), Ok(true));
        // TLS without /var: the product never, a lab build only with agent.tls-cert of the ESP bridge
        assert!(!novar_tls(&root));
        fs::create_dir_all(root.join("boot/loader/foilbird")).unwrap();
        fs::write(root.join("boot/loader/foilbird/agent.tls-cert"), b"x").unwrap();
        assert_eq!(novar_tls(&root), cfg!(feature = "esp-bridge-tls"));
        let _ = fs::remove_dir_all(&root);
    }

    /// boot-check without /var: a committed entry always stays; an assessed one only for a node reason with the
    /// diagnostics API allowed; release reasons, no verdict, another boot, or the API denied -> fail (reboot).
    #[test]
    fn no_var_stays_by_reason() {
        use super::{no_var_decide_with, no_var_stays_with, NO_BLESS_FLAG};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-novarstay-{}", std::process::id()));
        let set = |bind: Option<&str>, pcr: Option<&str>| {
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
            fs::create_dir_all(root.join("run/foilbird")).unwrap();
            fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
            fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
            fs::write(root.join(super::SECUREBOOT_EFIVAR), [6u8, 0, 0, 0, 1]).unwrap();
            if let Some(t) = bind {
                fs::write(root.join("run/foilbird/var-bind"), t).unwrap();
            }
            if let Some(v) = pcr {
                fs::create_dir_all(root.join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
                fs::write(root.join("sys/class/tpm/tpm0/pcr-sha256/12"), v).unwrap();
            }
        };
        let zero = "0".repeat(64);
        let one = format!("{}01", "0".repeat(62));
        let vb = |r: &str| format!("boot_id=b1\nbinding=unbound\nreason={r}\ndetail=x\n");
        let flag = root.join(NO_BLESS_FLAG);
        for r in ["index-without-var", "handle-in-use"] {
            set(Some(&vb(r)), Some(&zero));
            assert!(no_var_stays_with(&root, true, true), "assessed, node reason {r}");
            assert!(no_var_stays_with(&root, false, true), "committed, {r}");
            assert_eq!(no_var_decide_with(&root, false, true), Ok(true), "committed {r}");
            assert!(!flag.exists(), "committed {r}: no flag");
            assert_eq!(no_var_decide_with(&root, true, true), Ok(true), "assessed {r}");
            assert!(flag.exists(), "assessed {r}: the no-bless flag is written");
            set(Some(&vb(r)), Some(&one));
            assert!(!no_var_stays_with(&root, true, true), "assessed, {r} but PCR 12 not zero: no API -> fail");
            assert_eq!(no_var_decide_with(&root, true, true), Ok(false), "assessed {r}, PCR 12 not zero");
            assert!(!flag.exists(), "assessed {r}, PCR 12 not zero: no flag");
        }
        for r in ["pcr12", "pcr-sig", "pcr-key", "tpm-nv", "content", "auth-policy", "device", ""] {
            set(Some(&vb(r)), Some(&zero));
            assert!(!no_var_stays_with(&root, true, true), "assessed, release or other reason '{r}'");
            assert_eq!(no_var_decide_with(&root, true, true), Ok(false), "assessed '{r}'");
            assert!(!flag.exists(), "assessed '{r}': no flag");
            assert!(no_var_stays_with(&root, false, true), "committed, '{r}'");
        }
        for (what, bind) in [
            ("no file", None),
            ("bound, no token", Some("boot_id=b1\nbinding=bound\nopen=no-token\ndetail=x\n")),
            ("node reason of another boot", Some("boot_id=b0\nbinding=unbound\nreason=no-tpm\ndetail=x\n")),
        ] {
            set(bind, Some(&zero));
            assert!(!no_var_stays_with(&root, true, true), "assessed, {what}");
            assert!(no_var_stays_with(&root, false, true), "committed, {what}");
        }
        // Secure Boot off: a node reason, but the API is denied for it -> an assessed entry fails (no flag), a
        // committed one stays without the API, as for any reason
        for r in ["sb-off", "sb-unknown", "sb-log"] {
            set(Some(&vb(r)), Some(&zero));
            assert!(super::VAR_NODE_REASONS.contains(&r), "{r} is a node reason");
            assert!(!no_var_stays_with(&root, true, true), "assessed, {r}: API denied -> fail");
            assert_eq!(no_var_decide_with(&root, true, true), Ok(false), "assessed {r}");
            assert!(!flag.exists(), "assessed {r}: no flag");
            assert!(no_var_stays_with(&root, false, true), "committed, {r}");
        }
        // Secure Boot not judged (r10, tc variant B): no longer node reasons, the API is denied (tpm-unknown-bind) -> an
        // assessed entry fails (no flag), a committed one stays without the API
        for r in ["no-tpm", "tpm-nv", "no-sha256-bank"] {
            set(Some(&vb(r)), Some(&zero));
            assert!(!super::VAR_NODE_REASONS.contains(&r), "{r} is not a node reason since r10");
            assert!(!no_var_stays_with(&root, true, true), "assessed, {r}: API denied -> fail");
            assert_eq!(no_var_decide_with(&root, true, true), Ok(false), "assessed {r}");
            assert!(!flag.exists(), "assessed {r}: no flag");
            assert!(no_var_stays_with(&root, false, true), "committed, {r}");
        }
        // the root of the boot (create_reason) counts with the current reason: both must be node reasons
        for (what, bind, stays) in [
            ("root pcr-sig, unlock no-index (cell B)", "boot_id=b1\ncreate_reason=pcr-sig\nbinding=unbound\nreason=no-index\ndetail=x\n", false),
            ("root pcr-sig, unlock handle-in-use", "boot_id=b1\ncreate_reason=pcr-sig\nbinding=unbound\nreason=handle-in-use\ndetail=x\n", false),
            ("root index-without-var = reason", "boot_id=b1\nvar=absent\ncreate_reason=index-without-var\nbinding=unbound\nreason=index-without-var\ndetail=x\n", true),
            ("root handle-in-use, unlock index-without-var", "boot_id=b1\ncreate_reason=handle-in-use\nbinding=unbound\nreason=index-without-var\ndetail=x\n", true),
            ("root no-tpm, unlock handle-in-use: API denied", "boot_id=b1\ncreate_reason=no-tpm\nbinding=unbound\nreason=handle-in-use\ndetail=x\n", false),
            ("root handle-in-use, bound no token", "boot_id=b1\ncreate_reason=handle-in-use\nbinding=bound\nopen=no-token\ndetail=x\n", false),
        ] {
            set(Some(bind), Some(&zero));
            assert_eq!(no_var_stays_with(&root, true, true), stays, "assessed, {what}");
            assert!(no_var_stays_with(&root, false, true), "committed, {what}");
        }
        // a node reason with the efivar missing: the API is denied -> an assessed entry fails
        set(Some(&vb("index-without-var")), Some(&zero));
        fs::remove_file(root.join(super::SECUREBOOT_EFIVAR)).unwrap();
        assert!(!no_var_stays_with(&root, true, true), "assessed, index-without-var but SecureBoot efivar missing -> fail");
        // the flag cannot be written (a directory in its place): Err, the caller fails (reboots) instead of staying
        set(Some(&vb("index-without-var")), Some(&zero));
        fs::create_dir_all(&flag).unwrap();
        assert!(no_var_decide_with(&root, true, true).is_err(), "flag not writable -> Err");
        let _ = fs::remove_dir_all(&root);
    }

    /// The units masked and the devices whose jobs are cancelled (names as systemd lists them), list-jobs and show
    /// parsing, the lines.
    #[test]
    fn var_absent_units_and_parsing() {
        use super::{jobs_of, load_and_fragment, var_absent_console, var_absent_unit_line, VAR_ABSENT_MASK, VAR_DEVICES};
        assert_eq!(VAR_ABSENT_MASK, ["var.mount", "foil-var-unlock.service", "foil-var-plain-refused.service"]);
        assert_eq!(VAR_DEVICES, [r"dev-disk-by\x2dpartlabel-var.device", r"dev-disk-foilbird-var\x2dfs.device"]);
        let list = "12 dev-disk-by\\x2dpartlabel-var.device start running\n\
                    13 var.mount start waiting\n\
                    14 dev-disk-foilbird-var\\x2dfs.device start running\n\
                    15 dev-disk-by\\x2dpartlabel-varx.device start running\n\
                    x dev-disk-by\\x2dpartlabel-var.device start running\n\
                    16\n";
        assert_eq!(jobs_of(list, &VAR_DEVICES), ["12", "14"]);
        assert!(jobs_of("", &VAR_DEVICES).is_empty());
        assert_eq!(load_and_fragment("LoadState=masked\nFragmentPath=/run/systemd/system/var.mount\n"), ("masked".into(), "/run/systemd/system/var.mount".into()));
        assert_eq!(load_and_fragment("FragmentPath=\nLoadState=loaded\n"), ("loaded".into(), String::new()));
        assert_eq!(var_absent_unit_line("var.mount", "masked", "/dev/null"), "foilbird: no var partition: var.mount LoadState=masked FragmentPath=/dev/null");
        assert_eq!(var_absent_unit_line("var.mount", "masked", ""), "foilbird: no var partition: var.mount LoadState=masked FragmentPath=-");
        assert!(var_absent_console(&[]).ends_with("device jobs cancelled: none"));
        assert!(var_absent_console(&["12".into(), "14".into()]).ends_with("device jobs cancelled: 12 14"));
    }

    /// GetInfo.agent_sha256 and foilctl's client sha: the file's sha256; a file that cannot be read gives "", not a failure.
    #[test]
    fn sha256_of_a_file_or_empty() {
        let d = std::env::temp_dir().join(format!("foil-sha-{}", std::process::id()));
        std::fs::write(&d, b"abc").unwrap();
        assert_eq!(super::sha256_file(&d), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let _ = std::fs::remove_file(&d);
        assert_eq!(super::sha256_file("/nonexistent-foil-sha"), "");
        assert_eq!(super::self_sha256().len(), 64);
    }

    /// A healthz answer whose first line is over 256 bytes with a multi-byte character (or a byte the lossy
    /// decoding turns into U+FFFD) across byte 256: PENDING with the line cut on a character boundary, no panic.
    #[test]
    fn kubelet_answer_cut_on_a_char_boundary() {
        use super::{CheckStatus, kubelet_verdict};
        let line = format!("HTTP/1.1 500 {}é{}", "a".repeat(255 - 13), "b".repeat(20));
        assert!(!line.is_char_boundary(256));
        let h = kubelet_verdict(Some(format!("{line}\r\n\r\nnot ok")));
        assert_eq!(h.status, CheckStatus::Pending as i32);
        assert_eq!(h.detail, line[..255]);
        let mut raw = format!("HTTP/1.1 500 {}", "a".repeat(255 - 13)).into_bytes();
        raw.extend_from_slice(&[0xff, b'z', b'\r', b'\n']);
        let h = kubelet_verdict(Some(String::from_utf8_lossy(&raw).into_owned()));
        assert_eq!(h.status, CheckStatus::Pending as i32);
        assert_eq!(h.detail.len(), 255);
        assert_eq!(kubelet_verdict(Some("HTTP/1.1 200 OK\r\n\r\nok".into())).status, CheckStatus::Pass as i32);
        assert_eq!(kubelet_verdict(None).detail, "healthz not reachable");
    }

    /// The profile's units (ListUnits profile_only): no unit twice, k8s-worker 10-20 units with kubelet and containerd,
    /// the container host without them; every named check is one health_in produces.
    #[test]
    fn profile_units_one_list() {
        use crate::pb::Profile;
        for p in [Profile::K8s, Profile::ContainerHost, Profile::Unspecified] {
            let u = super::profile_units(p);
            let mut names: Vec<&str> = u.iter().map(|x| x.0).collect();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), u.len(), "{p:?}: a unit twice");
            let known = ["agent", "foil-config", "var-mounted", "var-key-slots", "network-config", "network-online", "time-synced", "containerd", "kubelet-healthy", "apiserver", "nvidia-cdi"];
            assert!(u.iter().all(|x| x.1.is_empty() || known.contains(&x.1)), "{p:?}: {u:?}");
        }
        let k = super::profile_units(Profile::K8s);
        assert!((10..=20).contains(&k.len()), "{}", k.len());
        assert!(k.iter().any(|x| x.0 == "kubelet.service") && k.iter().any(|x| x.0 == "containerd.service"));
        let c = super::profile_units(Profile::ContainerHost);
        assert!(!c.iter().any(|x| x.0 == "kubelet.service" || x.0 == "containerd.service"), "{c:?}");
        assert_eq!(k[0], ("foil-agent.service", "agent"));
    }

    /// profile_rows: the list's order, a unit systemd has not loaded as not-found, every other unit dropped, the check set.
    #[test]
    fn profile_rows_order_missing_and_dropped() {
        use crate::pb::{Profile, UnitStatus};
        let u = |n: &str| UnitStatus { name: n.into(), load_state: "loaded".into(), active_state: "active".into(), sub_state: "running".into(), ..Default::default() };
        let all = vec![u("zzz-other.service"), u("systemd-timesyncd.service"), u("foil-agent.service")];
        let r = super::profile_rows(all, Profile::ContainerHost);
        let want: Vec<&str> = super::profile_units(Profile::ContainerHost).iter().map(|x| x.0).collect();
        assert_eq!(r.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), want);
        assert!(!r.iter().any(|x| x.name == "zzz-other.service"));
        let a = r.iter().find(|x| x.name == "foil-agent.service").unwrap();
        assert_eq!((a.active_state.as_str(), a.health_check.as_str()), ("active", "agent"));
        let m = r.iter().find(|x| x.name == "foil-config.service").unwrap();
        assert_eq!((m.load_state.as_str(), m.active_state.as_str(), m.health_check.as_str()), ("not-found", "", "foil-config"));
        assert_eq!(r.iter().find(|x| x.name == "systemd-timesyncd.service").unwrap().health_check, "time-synced");
    }

    /// The rule of a skipped unit (GetHealth and UnitStatus.condition_skipped): a result "no" counts only with its check.
    #[test]
    fn condition_failed_needs_a_check() {
        use super::condition_failed;
        assert!(condition_failed(Some(false), 5, None, 0));
        assert!(condition_failed(Some(true), 5, Some(false), 7));
        assert!(!condition_failed(Some(false), 0, Some(false), 0)); // no check yet
        assert!(!condition_failed(Some(true), 5, Some(true), 7));
        assert!(!condition_failed(None, 0, None, 0));
    }

    /// --failed with --profile (services): only the failed units of the profile's list, in its order; a unit systemd has
    /// not loaded is never failed. Without the profile: every failed unit, by name.
    #[test]
    fn select_units_failed_and_profile() {
        use crate::pb::{Profile, UnitStatus};
        let u = |n: &str, a: &str| UnitStatus { name: n.into(), load_state: "loaded".into(), active_state: a.into(), ..Default::default() };
        let all = || vec![u("zzz-other.service", "failed"), u("systemd-timesyncd.service", "failed"), u("foil-agent.service", "failed"), u("foil-config.service", "active")];
        let r = super::select_units(all(), Profile::ContainerHost, true, true);
        assert_eq!(r.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["foil-agent.service", "systemd-timesyncd.service"]);
        assert!(r.iter().all(|x| !x.health_check.is_empty()));
        let r = super::select_units(all(), Profile::ContainerHost, false, true);
        assert_eq!(r.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["foil-agent.service", "systemd-timesyncd.service", "zzz-other.service"]);
        let r = super::select_units(all(), Profile::ContainerHost, true, false);
        assert_eq!(r.len(), super::profile_units(Profile::ContainerHost).len());
    }

    #[test]
    fn a4_network_config() {
        use std::net::IpAddr;
        let f = parse_net_match("50-foil-0.network", "[Match]\nMACAddress=52:54:00:AA:BB:01\n\n[Network]\nAddress=192.0.2.15/24\nConfigureWithoutCarrier=yes\n");
        assert_eq!(f.mac.as_deref(), Some("52:54:00:aa:bb:01"));
        assert_eq!(f.addresses, vec!["192.0.2.15".parse::<IpAddr>().unwrap()]);
        assert!(!f.dhcp);
        let ip: Vec<IpAddr> = vec!["192.0.2.15".parse().unwrap()];
        let l = |n: &str, mac: &str, admin: Option<&str>, carrier: bool, addr: bool| LinkInfo {
            name: n.into(),
            mac: mac.into(),
            arphrd: 1,
            up: carrier,
            addr,
            admin: admin.map(String::from),
            carrier,
        };
        let m = "52:54:00:aa:bb:01";
        let lo = l("lo", "00:00:00:00:00:00", Some("unmanaged"), true, true);
        let st = |files: &[NetMatch], links: &[LinkInfo], host: &[IpAddr]| network_config_status(files, links, host).0;
        assert_eq!(st(&[], &[lo.clone()], &ip), CheckStatus::Skipped);
        assert_eq!(st(&[f.clone()], &[lo.clone()], &ip), CheckStatus::Pending, "no matching link");
        // networkd not done yet / not readable
        for a in [None, Some("pending"), Some("initialized"), Some("unmanaged")] {
            assert_eq!(st(&[f.clone()], &[l("ens3", m, a, true, true)], &ip), CheckStatus::Pending, "{a:?}");
        }
        // networkd failed to apply the config: a real failure
        for a in ["failed", "linger"] {
            let (s, d) = network_config_status(&[f.clone()], &[l("ens3", m, Some(a), true, true)], &ip);
            assert_eq!(s, CheckStatus::Fail);
            assert!(d.contains(a), "{d}");
        }
        // static address missing on the host -> pending, even when configured
        assert_eq!(st(&[f.clone()], &[l("ens3", m, Some("configured"), true, true)], &[]), CheckStatus::Pending);
        assert_eq!(st(&[f.clone()], &[l("ens3", m, Some("configured"), true, true)], &ip), CheckStatus::Pass);
        // no carrier (cable out) with the static address kept -> WARN, not gating
        let (s, d) = network_config_status(&[f.clone()], &[l("ens3", m, Some("configuring"), false, true)], &ip);
        assert_eq!(s, CheckStatus::Warn);
        assert!(d.contains("no carrier"), "{d}");
        // DHCP: no lease (DHCP server down) -> WARN; a default route is not needed
        let g = parse_net_match("50-foil-0.network", "[Match]\nType=ether\nKind=!*\n[Network]\nDHCP=ipv4\n");
        assert!(g.ether && g.mac.is_none() && g.dhcp && g.addresses.is_empty());
        let (s, d) = network_config_status(&[g.clone()], &[lo.clone(), l("enp1s0", "x", Some("configuring"), true, false)], &[]);
        assert_eq!(s, CheckStatus::Warn);
        assert!(d.contains("no DHCP address"), "{d}");
        assert_eq!(st(&[g.clone()], &[lo, l("enp1s0", "x", Some("configured"), true, true)], &[]), CheckStatus::Pass);
        let n = parse_net_match("50-foil-0.network", "[Match]\nName=en* eth0\n");
        assert_eq!(st(&[n.clone()], &[l("enp1s0", "x", Some("configured"), true, true)], &[]), CheckStatus::Pass);
        assert_eq!(st(&[n.clone()], &[l("wlan0", "x", Some("configured"), true, true)], &[]), CheckStatus::Pending);
        // two candidates: one applied is enough
        assert_eq!(st(&[n], &[l("en0", "x", Some("failed"), true, true), l("en1", "y", Some("configured"), true, true)], &[]), CheckStatus::Pass);
        // [Address] section and IPv6
        let v6 = parse_net_match("50-foil-1.network", "[Match]\nName=e*\n[Address]\nAddress=fd00::5/64\n");
        assert_eq!(v6.addresses, vec!["fd00::5".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn tries_left_from_names() {
        let d = std::env::temp_dir().join(format!("foil-tries-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for n in ["foilbird_2+2-1.efi", "foilbird_1.efi", "foilbird_3+3.efi"] {
            fs::write(d.join(n), b"").unwrap();
        }
        assert_eq!(tries_left_in(&d, "foilbird_2.efi"), 2);
        assert_eq!(tries_left_in(&d, "foilbird_1.efi"), -1);
        assert_eq!(tries_left_in(&d, "foilbird_3.efi"), 3);
        assert_eq!(tries_left_in(&d.join("missing"), "foilbird_2.efi"), -1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tries_cache_per_mount() {
        let c = |mount: Option<&str>| TriesCache { entry: "foilbird_2.efi".into(), left: 2, at: Instant::now(), mount: mount.map(str::to_string) };
        let s = Duration::from_secs;
        // at rest: the cached value until 10 min, no access
        assert!(tries_cache_hit(&c(Some("90")), s(30), "foilbird_2.efi", None));
        assert!(!tries_cache_hit(&c(Some("90")), s(601), "foilbird_2.efi", None));
        // still the mount instance it was read from: no access, so the idle timeout runs out
        assert!(tries_cache_hit(&c(Some("90")), s(30), "foilbird_2.efi", Some("90")));
        // a new mount instance (bless, sysupdate, foil-rollback@ mounted it) or a read at rest that did not mount: read again
        assert!(!tries_cache_hit(&c(Some("90")), s(30), "foilbird_2.efi", Some("97")));
        assert!(!tries_cache_hit(&c(None), s(30), "foilbird_2.efi", Some("97")));
        // another entry
        assert!(!tries_cache_hit(&c(Some("90")), s(30), "foilbird_3.efi", None));
        let mi = parse_mountinfo(
            "40 1 0:40 / /boot rw,relatime shared:20 - autofs systemd-1 rw,fd=50\n97 40 253:1 / /boot rw,relatime shared:50 - vfat /dev/vda1 rw",
        );
        assert_eq!(esp_mount_id(&mi).as_deref(), Some("97"));
        assert_eq!(esp_mount_id(&mi[..1]), None);
    }

    #[test]
    fn esp_writable() {
        use CheckStatus::*;
        let mi = |lines: &[&str]| parse_mountinfo(&lines.join("\n"));
        let auto = "40 1 0:40 / /boot rw,relatime shared:20 - autofs systemd-1 rw,fd=50,pgrp=1,timeout=60,minproto=5,maxproto=5,direct";
        let rw = "90 40 253:1 / /boot rw,nosuid,nodev,noexec,relatime shared:50 - vfat /dev/vda1 rw,fmask=0077,dmask=0077,errors=remount-ro";
        let sb_ro = "90 40 253:1 / /boot rw,nosuid,nodev,noexec,relatime shared:50 - vfat /dev/vda1 ro,fmask=0077,dmask=0077,errors=remount-ro";
        let mnt_ro = "90 40 253:1 / /boot ro,nosuid,nodev,noexec,relatime shared:50 - vfat /dev/vda1 rw,fmask=0077";
        let other = "30 1 253:2 / /var rw,relatime - ext4 /dev/mapper/var rw";
        assert_eq!(parse_mountinfo(rw)[0], MountEntry { id: "90".into(), point: "/boot".into(), opts: "rw,nosuid,nodev,noexec,relatime".into(), fstype: "vfat".into(), source: "/dev/vda1".into(), super_opts: "rw,fmask=0077,dmask=0077,errors=remount-ro".into() });
        // automount triggered, vfat on top of autofs, read-write
        let (s, d) = esp_status(&mi(&[other, auto, rw]), "/boot", None, true);
        assert_eq!((s, d.contains("/dev/vda1 vfat")), (Pass, true), "{d}");
        // FAT remounted read-only by the kernel (super block ro) -> CRITICAL
        let (s, d) = esp_status(&mi(&[auto, sb_ro]), "/boot", None, true);
        assert_eq!((s, d.starts_with("CRITICAL: ESP /dev/vda1 at /boot is read-only (ro,")), (Fail, true), "{d}");
        assert!(d.ends_with("reboot the node (fsck runs before the first mount)"), "{d}");
        // ro only per mount: the agent's own ProtectSystem=strict namespace, not the ESP
        assert_eq!(esp_status(&mi(&[auto, mnt_ro]), "/boot", None, true).0, Pass);
        // automount that did not mount (access failed) -> CRITICAL with the error
        let (s, d) = esp_status(&mi(&[auto]), "/boot", Some("No such device (os error 19)"), true);
        assert_eq!((s, d.contains("automount did not mount it") && d.contains("os error 19")), (Fail, true), "{d}");
        // no automount and nothing mounted although the loader booted from an ESP -> CRITICAL; no ESP at all -> Skipped
        assert_eq!(esp_status(&mi(&[other]), "/boot", None, true).0, Fail);
        assert_eq!(esp_status(&mi(&[other]), "/boot", None, false).0, Skipped);
    }

    #[test]
    fn var_slots_report() {
        use CheckStatus::*;
        let st = |t: &str| var_slots_status(Some(t));
        assert_eq!(var_slots_status(None).0, Skipped);
        let clean = "schema=1\nop=sync-booted\ntime_unix=1794800000\nunknown_tpm2_slots=\nwiped_unknown_slots=\ntokenless_slots=\ninterrupted_enroll_removed=\norphan_tokens_removed=6\n";
        let (s, d) = st(clean);
        assert_eq!(s, Pass);
        assert!(d.contains("orphan_tokens_removed=6") && d.contains("sync-booted"), "{d}");
        // unknown TPM2 slot and a tokenless slot -> CRITICAL, both named
        let (s, d) = st("schema=1\nop=sync-booted\nunknown_tpm2_slots=3,4\ntokenless_slots=2\n");
        assert_eq!(s, Fail);
        assert!(d.starts_with("CRITICAL: unknown LUKS key slot 3, 4 (TPM2") && d.contains("unknown LUKS key slot 2 (no token)"), "{d}");
        // epoch keys (same schema), "token N" vs "key slot N"
        for (k, want) in [
            ("foreign_tokens=3", "foreign LUKS token 3"),
            ("foreign_token_slots=5", "unknown LUKS key slot 5 (token of another type)"),
            ("tpm2_bad_tokens=0", "LUKS token 0 (systemd-tpm2 without"),
            ("duplicate_epoch_tokens=4", "LUKS token 4 (second"),
            ("epoch_keys_suspect=99", "epoch key file for epoch 99"),
        ] {
            let (s, d) = st(&format!("schema=1\n{k}\n"));
            assert_eq!((s, d.contains(want)), (Fail, true), "{k}: {d}");
        }
        // info only
        assert_eq!(st("schema=1\nwiped_extra_slots=5\nremoved_tokens=4\n").0, Pass);
        // T' of an open dbx update: one line, no alert, the status as without it
        let (s, d) = st("schema=1\nduplicate_epoch_tokens=\ndbx_update_token=0\ndbx_update_step=written\n");
        assert_eq!(s, Pass, "{d}");
        assert!(d.contains("dbx update at step written: token 0 is the next PCR 7's token until the commit"), "{d}");
        let (s, d) = st("schema=1\nduplicate_epoch_tokens=1\ndbx_update_token=0\ndbx_update_step=written\n");
        assert!(s == Fail && d.contains("LUKS token 1 (second") && d.contains("token 0 is the next PCR 7's token"), "another duplicate stays CRITICAL: {d}");
        let (s, d) = st("schema=1\ndbx_update_token=\ndbx_update_step=\n");
        assert!(s == Pass && !d.contains("dbx update"), "{d}");
        assert!(!st("schema=1\ndbx_update_token=0\ndbx_update_step=w\u{1b}[31m\n").1.contains('\u{1b}'));
        // unknown keys ignored; other schema or garbage -> WARN, nothing claimed
        assert_eq!(st("schema=1\nnew_key_from_m1=7\n").0, Pass);
        assert_eq!(st("schema=2\nunknown_tpm2_slots=3\n").0, Warn);
        assert_eq!(st("op=x\n").0, Warn);
        assert_eq!(st("schema=1\nunknown_tpm2_slots=3,x\n").0, Warn);
        // op is reduced to a safe character set
        assert!(!st("schema=1\nop=a\u{1b}[31mb\n").1.contains('\u{1b}'));
    }

    /// var-selfenroll: the record of the early phase and what boot-check does with the result.
    #[test]
    fn var_selfenroll_record() {
        use super::{selfenroll_status, SelfenrollDecision};
        use CheckStatus::*;
        let rec = |verdict: &str, reason: &str, sel: &str, added: &str| {
            format!("schema=1\nboot_id=b1\nepoch=2\nverdict={verdict}\nreason={reason}\nopened_token=0\nown_tokens=0,3\nown_opens=3\nown_ours=0,3\nown_slot_opens=\nown_slot_shut=\nselfenroll={sel}\nadded_token={added}\n")
        };
        let st = |t: &str| selfenroll_status(Some(t.as_bytes()), "b1\n");
        let class = |t: &str| st(t).1.split(": ").next().unwrap().to_string();
        // a token of the booted epoch present or added
        assert_eq!(st(&rec("ok", "", "present", "")), (Pass, "token of epoch 2 present".into()));
        assert_eq!(st(&rec("ok", "", "added", "3")), (Pass, "token of epoch 2 added (token 3)".into()));
        // refused: every refusal of the unit, the reason in the class
        for r in ["own-tokens-limit", "enroll-failed", "added-not-opening", "no-opening-token"] {
            let (s, d) = st(&rec("refused", r, "none", ""));
            assert_eq!((s, class(&rec("refused", r, "none", ""))), (Fail, format!("refused:{r}")), "{d}");
        }
        // a refused verdict decides whatever else the record says
        assert_eq!(class(&rec("refused", "enroll-failed", "present", "")), "refused:enroll-failed");
        assert_eq!(class(&rec("refused", "", "none", "")), "refused:-");
        // no record
        assert_eq!(selfenroll_status(None, "b1").0, Fail);
        assert!(selfenroll_status(None, "b1").1.starts_with("no-record: "));
        // a record of another boot; this boot unknown
        let other = rec("ok", "", "present", "").replace("boot_id=b1", "boot_id=b0");
        assert_eq!((st(&other).0, class(&other)), (Fail, "other-boot".into()));
        assert!(selfenroll_status(Some(rec("ok", "", "present", "").as_bytes()), "").1.starts_with("other-boot: "));
        // inconsistent: verdict=ok without present/added (the unit never writes it), added without a number, schema, keys, bytes
        for t in [
            rec("ok", "", "none", ""),
            rec("ok", "", "", ""),
            rec("ok", "", "added", ""),
            rec("ok", "", "added", "x"),
            rec("maybe", "", "present", ""),
            rec("ok", "", "present", "").replace("schema=1", "schema=2"),
            rec("ok", "", "present", "").replace("epoch=2", "epoch=two"),
            rec("ok", "", "present", "").replace("verdict=ok\n", ""),
            rec("ok", "", "present", "").replace("added_token=\n", ""),
            format!("{}selfenroll=present\n", rec("refused", "x", "none", "")),
            format!("{}verdict=refused\n", rec("ok", "", "present", "")),
            format!("{}garbage\n", rec("ok", "", "present", "")),
        ] {
            assert_eq!((st(&t).0, class(&t)), (Fail, "record-inconsistent".into()), "{t}");
        }
        assert_eq!(selfenroll_status(Some(b"schema=1\nboot_id=b1\xff\n"), "b1").1.split(": ").next(), Some("record-inconsistent"));
        // unknown keys are ignored (new keys come without a schema change); a value reaches the detail reduced
        assert_eq!(st(&format!("{}new_key=1\nnew_key=2\n", rec("ok", "", "present", ""))).0, Pass);
        assert!(!st(&rec("refused", "a\u{1b}[31mb c", "none", "")).1.contains('\u{1b}'));
        // boot-check: committed entry -> no reboot (exit 3), counted entry -> fail (FailureAction=reboot, rollback)
        let d = super::selfenroll_decide;
        assert_eq!(d(false, Fail, false), SelfenrollDecision::NoReboot, "committed + refused / no-record");
        assert_eq!(d(true, Fail, false), SelfenrollDecision::Fail, "counted + refused");
        assert_eq!(d(true, Pass, false), SelfenrollDecision::Pass, "counted + ok");
        assert_eq!(d(false, Pass, false), SelfenrollDecision::Pass, "committed + ok");
        // another hard failure in the same boot keeps its reboot, committed or not
        assert_eq!(d(false, Fail, true), SelfenrollDecision::Fail, "committed + refused + usr-verity");
        assert_eq!(d(true, Fail, true), SelfenrollDecision::Fail, "counted + refused + gpu");
    }

    /// var-selfenroll where foil-var-selfenroll.service runs (encrypted var, mounted) by a fixture root: link yes/no x /var from
    /// the mapper / plain / LUKS2 by dm uuid; and the record file itself.
    #[test]
    fn var_selfenroll_applies() {
        use super::selfenroll_check_in;
        use std::fs;
        use CheckStatus::*;
        let root = std::env::temp_dir().join(format!("foil-selfenroll-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(root.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
        let link = |on: bool| {
            let l = root.join("dev/disk/foilbird/var-luks");
            let _ = fs::remove_file(&l);
            if on {
                fs::create_dir_all(l.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink("../../vda3", &l).unwrap();
            }
        };
        let rec = |t: Option<&str>| {
            let f = root.join(super::VAR_EARLY_REPORT);
            let _ = fs::remove_file(&f);
            if let Some(t) = t {
                fs::create_dir_all(f.parent().unwrap()).unwrap();
                fs::write(f, t).unwrap();
            }
        };
        let ok = "schema=1\nboot_id=b1\nepoch=1\nverdict=ok\nreason=\nselfenroll=present\nadded_token=\n";
        let class = |v: Option<(&str, Option<&str>)>| {
            let (s, d) = selfenroll_check_in(&root, v);
            (s, d.split(": ").next().unwrap().to_string())
        };
        let marker = |on: bool| {
            let m = root.join(super::LAB_PLAIN_VAR);
            let _ = fs::remove_file(&m);
            if on {
                fs::create_dir_all(m.parent().unwrap()).unwrap();
                fs::write(&m, b"lab\n").unwrap();
            }
        };
        let mapper = Some(("/dev/mapper/var", Some("CRYPT-LUKS2-0123-var")));
        let plain = Some(("/dev/vda3", None));
        // a lab build with the plain /var allowance: /var not mounted -> n/a whatever else
        marker(true);
        link(true);
        rec(None);
        assert_eq!(class(None), (Pass, "n/a".into()));
        // lab, no link, plain /var -> n/a (a dangling link counts as one: the unit's condition follows it, the check is stricter)
        link(false);
        assert_eq!(class(plain), (Pass, "n/a".into()));
        assert_eq!(class(Some(("/dev/vda3", Some("")))), (Pass, "n/a".into()));
        // lab, LUKS2 /var: checked as in a product image
        assert_eq!(class(mapper), (Fail, "no-record".into()));
        // a product image (no allowance) declares an encrypted /var: no /var, or a /var with no sign of LUKS2, fails
        marker(false);
        assert_eq!(class(None), (Fail, "no-var".into()));
        assert_eq!(class(plain), (Fail, "not-luks".into()));
        assert_eq!(class(Some(("/dev/vda3", Some("")))), (Fail, "not-luks".into()));
        assert_eq!(class(Some(("/dev/dm-0", Some("CRYPT-VERITY-0123-var")))), (Fail, "not-luks".into()));
        // no link but /var from the mapper or from a LUKS2 dm device (the agent units run with PrivateDevices=yes)
        assert_eq!(class(mapper), (Fail, "no-record".into()));
        assert_eq!(class(Some(("/dev/dm-0", Some("CRYPT-LUKS2-0123-var")))), (Fail, "no-record".into()));
        assert_eq!(class(Some(("/dev/mapper/var", None))), (Fail, "no-record".into()));
        // link, any source: the record decides
        link(true);
        assert_eq!(class(plain), (Fail, "no-record".into()));
        rec(Some(ok));
        assert_eq!(class(plain).0, Pass);
        assert_eq!(class(mapper).0, Pass);
        link(false);
        assert_eq!(class(mapper).0, Pass);
        rec(Some(ok.replace("boot_id=b1", "boot_id=b0").as_str()));
        assert_eq!(class(mapper), (Fail, "other-boot".into()));
        // unreadable record (a directory) -> record-inconsistent
        rec(None);
        fs::create_dir_all(root.join(super::VAR_EARLY_REPORT)).unwrap();
        assert_eq!(class(mapper), (Fail, "record-inconsistent".into()));
        let _ = fs::remove_dir_all(&root);
    }

    /// The details of the two image failures are fixed and carry none of the strings the console matchers of a node
    /// without /var look for (they count the console lines of the unlock path, not of boot-check).
    #[test]
    fn var_selfenroll_image_details() {
        use super::selfenroll_check_in;
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-selfenrolldetail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let novar = selfenroll_check_in(&root, None);
        let plain = selfenroll_check_in(&root, Some(("/dev/vda3", None)));
        assert_eq!(
            novar,
            (CheckStatus::Fail, "no-var: the image declares an encrypted /var (repart.d/30-var.conf Encrypt=tpm2), /var is not mounted".into())
        );
        assert_eq!(
            plain,
            (CheckStatus::Fail, "not-luks: the image declares an encrypted /var (repart.d/30-var.conf Encrypt=tpm2), /var from /dev/vda3 is not LUKS2".into())
        );
        for d in [&novar.1, &plain.1] {
            for m in ["foilbird: /var not opened, code ", "no TPM2 token opened", "Failed to unseal", "foil-var-unlock.service: ", "foil-var-bind: ", "NV index"] {
                assert!(!d.contains(m), "{d} contains {m}");
            }
        }
        let m = root.join(super::LAB_PLAIN_VAR);
        fs::create_dir_all(m.parent().unwrap()).unwrap();
        fs::write(&m, b"lab\n").unwrap();
        assert_eq!(selfenroll_check_in(&root, Some(("/dev/vda3", None))), (CheckStatus::Pass, "n/a: lab plain /var (lab-plain-var)".into()));
        let _ = fs::remove_dir_all(&root);
    }

    /// /var as the agent sees it on a LUKS2 node (PrivateDevices=yes: no /dev/disk link): the mountinfo line of /var and the
    /// dm uuid of its device under /sys tell LUKS2, so a product image does not fail not-luks there (no record -> no-record).
    /// The parser's traps: 0, 1 or 2 optional fields before "-", an escaped space (\040) in a mount point, /var not the
    /// last line, /var mounted over /var (the last one counts).
    #[test]
    fn var_selfenroll_luks_from_mountinfo() {
        use super::{mountinfo_from, selfenroll_check_in, var_source_in};
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-selfenrollmi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sys/dev/block/253:2/dm")).unwrap();
        fs::write(root.join("sys/dev/block/253:2/dm/uuid"), "CRYPT-LUKS2-6c0bb06e0a1c4b2e9a7d3f1e2c5b8a90-var\n").unwrap();
        let class = |text: &str| {
            let var = var_source_in(&root, &mountinfo_from(text));
            let (st, d) = selfenroll_check_in(&root, var.as_ref().map(|(s, u)| (s.as_str(), u.as_deref())));
            (st, d.split(": ").next().unwrap().to_string(), var)
        };
        let luks = Some(("/dev/mapper/var".to_string(), Some("CRYPT-LUKS2-6c0bb06e0a1c4b2e9a7d3f1e2c5b8a90-var".to_string())));
        // /var from the opened device with 0, 1 and 2 optional fields, between the real lines, not the last line
        for opt in ["", "shared:12 ", "shared:12 master:3 "] {
            let v = format!("31 201 253:2 / /var rw,nosuid,nodev,relatime {opt}- ext4 /dev/mapper/var rw\n");
            let text = format!("{MI_REAL_2}{MI_REAL_0}{v}{MI_REAL_1}{MI_SPACE}");
            assert_eq!(class(&text), (CheckStatus::Fail, "no-record".into(), luks.clone()), "{opt}");
        }
        // /var over /var: the last line counts, whichever it is
        let plain = "30 201 8:3 / /var rw,relatime - ext4 /dev/vda3 rw\n";
        let opened = "31 30 253:2 / /var rw,nosuid,nodev,relatime shared:12 master:3 - ext4 /dev/mapper/var rw\n";
        assert_eq!(class(&format!("{MI_REAL_2}{plain}{opened}{MI_REAL_1}")).2, luks);
        let (st, c, v) = class(&format!("{MI_REAL_2}{opened}{plain}{MI_REAL_1}"));
        assert_eq!((st, c.as_str(), v), (CheckStatus::Fail, "not-luks", Some(("/dev/vda3".to_string(), None))));
        // a mount point with an escaped space that starts with /var is not /var: no /var
        let (st, c, v) = class(&format!("{MI_REAL_2}{MI_SPACE}{MI_REAL_0}"));
        assert_eq!((st, c.as_str(), v), (CheckStatus::Fail, "no-var", None));
        let _ = fs::remove_dir_all(&root);
    }

    /// Lines of real mountinfo files, byte for byte (one Ubuntu host, 2026-12-02): 2 optional fields from
    /// /proc/<pid>/mountinfo of polkitd (a sandboxed service), 0 from that of postgres in a container, 1 from
    /// /proc/self/mountinfo of a shell.
    const MI_REAL_2: &str = "201 46 8:1 / / ro,nosuid,relatime shared:20 master:1 - ext4 /dev/sda1 rw\n";
    const MI_REAL_0: &str = "508 506 0:78 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n";
    const MI_REAL_1: &str = "24 30 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n";
    /// A mount at "/var old": the kernel writes the space as \040.
    const MI_SPACE: &str = "40 201 8:5 / /var\\040old rw,relatime shared:30 - ext4 /dev/vda5 rw\n";

    #[test]
    fn host_addresses_from_proc() {
        let fib = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\nLocal:\n  +-- 192.0.2.0/24 2 0 2\n     |-- 192.0.2.0\n        /32 link BROADCAST\n        /24 link UNICAST\n     |-- 192.0.2.50\n        /32 host LOCAL\n  |-- 127.0.0.1\n     /32 host LOCAL\n";
        let v6 = "fd000000000000000000000000000005 02 40 00 80 ens3\nfe80000000000000505400fffe123456 02 40 20 80 ens3\n";
        let h = host_addresses(fib, v6);
        let has = |a: &str| h.contains(&a.parse().unwrap());
        assert!(has("192.0.2.50") && has("127.0.0.1") && has("fd00::5"));
        assert!(!has("192.0.2.0") && !has("0.0.0.0"));
    }

    #[test]
    fn a4_unit_status() {
        assert_eq!(unit_status("active", Some(true), None), CheckStatus::Pass);
        assert_eq!(unit_status("failed", Some(true), None), CheckStatus::Fail);
        // skipped only by a condition evaluated in this boot
        assert_eq!(unit_status("inactive", Some(false), None), CheckStatus::Skipped);
        assert_eq!(unit_status("inactive", None, None), CheckStatus::Pending);
        // condition met, no job yet (the queue, or the unit is in no target): waiting, not skipped
        assert_eq!(unit_status("inactive", Some(true), None), CheckStatus::Pending);
        assert_eq!(unit_status("activating", None, None), CheckStatus::Pending);
        // an assertion that failed is a failure, whatever the active state
        assert_eq!(unit_status("inactive", Some(true), Some(false)), CheckStatus::Fail);
    }

    #[test]
    fn a4_gpu_fail_fast() {
        let root = std::env::temp_dir().join(format!("foil-gpu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dev = |id: &str, vendor: &str, class: &str| {
            let d = root.join("sys/bus/pci/devices").join(id);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("vendor"), format!("{vendor}\n")).unwrap();
            fs::write(d.join("class"), format!("{class}\n")).unwrap();
        };
        // no NVIDIA on PCI (virtio GPU, NVIDIA audio function): never Fail, settled or not
        dev("0000:00:01.0", "0x1af4", "0x030000");
        dev("0000:00:02.1", "0x10de", "0x040300");
        assert_eq!(gpu_status(&root, false).0, CheckStatus::Skipped);
        assert_eq!(gpu_status(&root, true).0, CheckStatus::Skipped);
        // NVIDIA 3D controller, module not loaded: wait while the driver may still load, then hard Fail
        dev("0000:01:00.0", "0x10de", "0x030200");
        assert_eq!(gpu_status(&root, false).0, CheckStatus::Pending);
        let (st, d) = gpu_status(&root, true);
        assert_eq!(st, CheckStatus::Fail);
        assert!(d.contains("module nvidia not loaded"), "{d}");
        // module loaded, GPU not seen by the driver / seen
        fs::create_dir_all(root.join("sys/module/nvidia")).unwrap();
        assert_eq!(gpu_status(&root, true).0, CheckStatus::Fail);
        fs::create_dir_all(root.join("proc/driver/nvidia/gpus/0000:01:00.0")).unwrap();
        assert_eq!(gpu_status(&root, true).0, CheckStatus::Pass);

        // k8s-worker: GPU driven, but the CDI unit skipped or the spec missing -> Fail (pods get no GPU)
        let gpu = || gpu_status(&root, true);
        let (st, d) = gpu_cdi_status(&root, gpu(), Cdi::Unit(CheckStatus::Skipped));
        assert_eq!(st, CheckStatus::Fail);
        assert!(d.contains("foil-nvidia-cdi.service was skipped"), "{d}");
        let (st, d) = gpu_cdi_status(&root, gpu(), Cdi::Unit(CheckStatus::Pass));
        assert_eq!(st, CheckStatus::Fail);
        assert!(d.contains("/var/run/cdi/nvidia.yaml is missing"), "{d}");
        fs::create_dir_all(root.join("var/run/cdi")).unwrap();
        fs::write(root.join(NVIDIA_CDI_SPEC), "cdiVersion: 0.5.0\n").unwrap();
        assert_eq!(gpu_cdi_status(&root, gpu(), Cdi::Unit(CheckStatus::Pass)).0, CheckStatus::Pass);
        // a skipped unit stays Fail even with a spec file present
        assert_eq!(gpu_cdi_status(&root, gpu(), Cdi::Unit(CheckStatus::Skipped)).0, CheckStatus::Fail);
        // unit pending or failed: gpu unchanged (the nvidia-cdi check reports it); off k8s-worker: no CDI expected
        assert_eq!(gpu_cdi_status(&root, gpu(), Cdi::Unit(CheckStatus::Pending)).0, CheckStatus::Pass);
        assert_eq!(gpu_cdi_status(&root, gpu(), Cdi::Unit(CheckStatus::Fail)).0, CheckStatus::Pass);
        fs::remove_file(root.join(NVIDIA_CDI_SPEC)).unwrap();
        assert_eq!(gpu_cdi_status(&root, gpu(), Cdi::NotExpected).0, CheckStatus::Pass);
        // no NVIDIA GPU (QEMU): Skipped stays Skipped with the CDI unit skipped
        let none = (CheckStatus::Skipped, "no NVIDIA GPU on PCI".to_string());
        assert_eq!(gpu_cdi_status(&root, none, Cdi::Unit(CheckStatus::Skipped)).0, CheckStatus::Skipped);
        fs::remove_dir_all(&root).unwrap();
    }

    /// nvidia-cdi expected only where systemd loads the unit (LoadState over D-Bus), never Pending for good.
    #[test]
    fn cdi_optional() {
        use CheckStatus::*;
        let root = Path::new("/nonexistent-foil-cdi-test");
        let no_gpu = || (Skipped, "no NVIDIA GPU on PCI".to_string());
        let gpu = || (Pass, "1/1 GPU visible to the driver".to_string());
        // 1 cp, no unit in the image: not applicable, settled at once (uptime 0), gpu stays Skipped
        let (st, d, cdi, settled) = cdi_state(Some("not-found"), None, 0);
        assert_eq!((st, cdi, settled), (Skipped, Cdi::Absent, true));
        assert!(d.contains("not in this image"), "{d}");
        assert_eq!(gpu_cdi_status(root, no_gpu(), cdi).0, Skipped);
        // 2 gpu image with a GPU: the unit active
        let u = (unit_status("active", Some(true), None), "foil-nvidia-cdi.service: ActiveState=active Result=success".to_string());
        assert_eq!(cdi_state(Some("loaded"), Some(u), 0).2, Cdi::Unit(Pass));
        let (st, _, cdi, settled) = cdi_state(Some("loaded"), Some((Pass, String::new())), 0);
        assert_eq!((st, cdi, settled), (Pass, Cdi::Unit(Pass), true));
        // 3 gpu image on a machine without a GPU: skipped by its condition -> settled, neither Pending nor Fail
        let u = (unit_status("inactive", Some(false), None), "foil-nvidia-cdi.service: ActiveState=inactive Result=success ConditionResult=no".to_string());
        let (st, _, cdi, settled) = cdi_state(Some("loaded"), Some(u), 0);
        assert_eq!((st, cdi, settled), (Skipped, Cdi::Unit(Skipped), true));
        assert_eq!(gpu_cdi_status(root, no_gpu(), cdi).0, Skipped);
        // 4 a driven GPU, but no CDI unit in the image -> Fail, not a silent Pass
        let (_, _, cdi, _) = cdi_state(Some("not-found"), None, 0);
        let (st, d) = gpu_cdi_status(root, gpu(), cdi);
        assert_eq!(st, Fail);
        assert!(d.contains("the image has no CDI unit"), "{d}");
        // 5 masked: skipped for gpu - with a driven GPU Fail, without a GPU Skipped
        let (st, d, cdi, settled) = cdi_state(Some("masked"), None, 0);
        assert_eq!((st, cdi, settled), (Skipped, Cdi::Unit(Skipped), true));
        assert!(d.contains("masked"), "{d}");
        assert_eq!(gpu_cdi_status(root, gpu(), cdi).0, Fail);
        assert_eq!(gpu_cdi_status(root, no_gpu(), cdi).0, Skipped);
        // 6 loaded, its condition met, no job yet: Pending (not Skipped), and time does not settle it
        let u = (unit_status("inactive", Some(true), None), "foil-nvidia-cdi.service: ActiveState=inactive Result=success".to_string());
        assert_eq!(u.0, Pending);
        let (st, _, cdi, settled) = cdi_state(Some("loaded"), Some(u), 600);
        assert_eq!((st, cdi, settled), (Pending, Cdi::Unit(Pending), false));
        // D-Bus silent: Pending before 120 s, Fail "not readable" from 120 s (settled) - never a quiet green
        let (st, _, _, settled) = cdi_state(None, None, 119);
        assert_eq!((st, settled), (Pending, false));
        let (st, d, cdi, settled) = cdi_state(None, None, 120);
        assert_eq!((st, cdi, settled), (Fail, Cdi::Unit(Fail), true));
        assert!(d.contains("not readable over D-Bus"), "{d}");
        // loaded but its properties not readable: the same rule
        assert_eq!(cdi_state(Some("loaded"), None, 119).0, Pending);
        assert_eq!(cdi_state(Some("loaded"), None, 120).0, Fail);
        // a broken unit
        assert_eq!(cdi_state(Some("bad-setting"), None, 0).0, Fail);
        assert_eq!(cdi_state(Some("error"), None, 0).0, Fail);
        // off k8s-worker nothing changes
        assert_eq!(gpu_cdi_status(root, gpu(), Cdi::NotExpected).0, Pass);
    }

    #[test]
    fn time_policy() {
        use super::*;
        let s = "ntp system=[192.0.2.123] link=[] current=-";
        assert_eq!(time_check(true, true, None, s).0, CheckStatus::Pass);
        assert_eq!(time_check(true, false, Some("timeout 120s"), s).0, CheckStatus::Pass);
        assert_eq!(time_check(false, true, None, s).0, CheckStatus::Pending);
        let (st, d) = time_check(false, true, Some("timeout 120s"), s);
        assert_eq!(st, CheckStatus::Fail);
        assert!(d.contains("first join blocked") && d.contains("192.0.2.123"), "{d}");
        assert_eq!(time_check(false, false, None, s).0, CheckStatus::Warn);
        assert_eq!(time_check(false, false, Some("timeout 120s"), s).0, CheckStatus::Warn);
    }

    use super::*;

    #[test]
    fn var_protection_kinds() {
        let mi = vec![("253:1".to_string(), "/var".to_string(), "/dev/mapper/var".to_string())];
        assert_eq!(var_protection_from(&mi, |_| Some("CRYPT-LUKS2-0123-var".into())), VarProtection::Luks2Tpm2);
        assert_eq!(var_protection_from(&mi, |_| Some("CRYPT-VERITY-x".into())), VarProtection::Other);
        assert_eq!(var_protection_from(&mi, |_| None), VarProtection::None);
        assert_eq!(var_protection_from(&[], |_| None), VarProtection::Unspecified);
    }

    /// The state of a record: none, of another boot (no fields), of this boot (fields, "" for a missing key, error
    /// verdict reported as written), invalid with its reason; the first line of a key, the key whole, trimmed, capped.
    #[test]
    fn var_record_states() {
        const KEYS: [&str; 4] = ["boot_id", "verdict", "reason", "token_id"];
        let keys = KEYS;
        fn one(t: &[u8], now: Option<&str>) -> Record {
            record_fields(Some(t), now, Some("1"), &KEYS)
        }
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let bad = |why: &str| -> Record { (RecordState::Invalid, why.to_string(), vec![]) };
        assert_eq!(record_fields(None, Some("b1"), Some("1"), &keys), (RecordState::Absent, String::new(), vec![]));
        assert_eq!(one(b"schema=1\nboot_id=b0\nverdict=refused\n", Some("b1\n")), (RecordState::OtherBoot, String::new(), vec![]));
        assert_eq!(
            one(b"schema=1\nboot_id=b1\nverdict=refused\nreason=pcrsig-nomatch\ntoken_id=2\n", Some("b1\n")),
            (RecordState::Present, String::new(), s(&["b1", "refused", "pcrsig-nomatch", "2"]))
        );
        // verdict=error is a record, not an absent one; a missing key is ""
        assert_eq!(
            one(b"schema=1\nboot_id=b1\nverdict=error\nreason=no-token\n", Some("b1")),
            (RecordState::Present, String::new(), s(&["b1", "error", "no-token", ""]))
        );
        // a key is matched whole (token_id_x is not token_id); unknown keys are ignored
        assert_eq!(
            one(b"schema=1\nboot_id= b1 \nverdict=opens\ntoken_id_x=9\nreason=\nnewer=1\n", Some("b1")),
            (RecordState::Present, String::new(), s(&["b1", "opens", "", ""]))
        );
        // a key read here on two lines is INVALID (no "first line wins"), also boot_id and schema, also an empty value;
        // a duplicate of a key not read is ignored
        assert_eq!(one(b"schema=1\nboot_id=b1\nverdict=opens\nverdict=refused\n", Some("b1")), bad("duplicate: verdict"));
        assert_eq!(one(b"schema=1\nboot_id=b1\nboot_id=b1\n", Some("b1")), bad("duplicate: boot_id"));
        assert_eq!(one(b"schema=1\nschema=1\nboot_id=b1\n", Some("b1")), bad("duplicate: schema"));
        assert_eq!(one(b"schema=1\nboot_id=b1\ntoken_id=\ntoken_id=2\n", Some("b1")), bad("duplicate: token_id"));
        assert_eq!(one(b"schema=1\nboot_id=b1\ndetail=a\ndetail=b\n", Some("b1")).0, RecordState::Present);
        // a duplicate in a stale record is still INVALID (checked before the boot)
        assert_eq!(one(b"schema=1\nboot_id=b0\nreason=x\nreason=y\n", Some("b1")), bad("duplicate: reason"));
        assert_eq!(one(b"schema=1\nverdict=refused\n", Some("b1")), bad("no boot_id"));
        assert_eq!(one(b"schema=1\nboot_id=\n", Some("b1")), bad("no boot_id"));
        assert_eq!(one(b"schema=2\nboot_id=b1\n", Some("b1")), bad("schema 2"));
        assert_eq!(one(b"boot_id=b1\n", Some("b1")), bad("schema none"));
        assert_eq!(one(b"schema=1\nboot_id=b1\n", None), bad("node boot_id unreadable"));
        assert_eq!(one(b"schema=1\nboot_id=b1\n", Some(" \n")), bad("node boot_id unreadable"));
        // a line read here that is not UTF-8: INVALID with its key, nothing replaced; a line not read is not checked
        assert_eq!(one(b"schema=1\nboot_id=b1\nverdict=\xff\n", Some("b1")), bad("not utf-8: verdict"));
        assert_eq!(one(b"schema=1\nboot_id=b1\xc3\n", Some("b1")), bad("not utf-8: boot_id"));
        assert_eq!(one(b"schema=\xff\nboot_id=b1\n", Some("b1")), bad("not utf-8: schema"));
        assert_eq!(
            one(b"schema=1\nboot_id=b1\ndetail=on \xff\xfe disk\nverdict=refused\n", Some("b1")),
            (RecordState::Present, String::new(), s(&["b1", "refused", "", ""]))
        );
        assert_eq!(record_fields(Some(b"boot_id=b1\nverdict=ok\n"), Some("b1"), None, &keys).0, RecordState::Present);
        // a two-byte character across the cap is dropped whole
        let long = format!("schema=1\nboot_id=b1\nreason={}\u{e9}\n", "a".repeat(RECORD_VALUE_MAX - 1));
        let (st, why, v) = one(long.as_bytes(), Some("b1"));
        assert_eq!((st, why.as_str()), (RecordState::Present, ""));
        assert_eq!(v[2], "a".repeat(RECORD_VALUE_MAX - 1));
    }

    /// GetHealth var_protection under a root: no files (ABSENT), both records of this boot, stale ones, a record that
    /// cannot be read (INVALID with the read error) and one that is not UTF-8.
    #[test]
    fn var_protection_records_of_root() {
        use std::fs;
        let root = std::env::temp_dir().join(format!("foil-varrecords-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("run/foilbird/var-epoch")).unwrap();
        fs::write(root.join("proc/sys/kernel/random/boot_id"), "b1\n").unwrap();
        let r = var_protection_records(&root);
        assert_eq!((r.runtime_state, r.bind_state), (RecordState::Absent as i32, RecordState::Absent as i32));
        assert_eq!((r.runtime_error.as_str(), r.bind_error.as_str()), ("", ""));
        assert!(r.runtime.is_none() && r.bind.is_none());
        fs::write(
            root.join(VAR_RUNTIME_REPORT),
            "schema=1\nboot_id=b1\nverdict=refused\nreason=pcrsig-nomatch\ntoken_id=2\ntoken_key_epoch=2\ntoken_in_header=yes\n\
             token_ours=yes\nopened_by_this_token=yes\nprobe_rc=1\nprobe_err=Failed to unseal secret using TPM2: No such device or address\n",
        )
        .unwrap();
        fs::write(root.join(VAR_BIND_REPORT), format!("boot_id=b1\nbinding=bound\nopened_token=2\nopened_key={}\n", "ab".repeat(32))).unwrap();
        let r = var_protection_records(&root);
        assert_eq!((r.runtime_state, r.runtime_error.as_str()), (RecordState::Present as i32, ""));
        assert_eq!(
            r.runtime,
            Some(VarRuntimeRecord {
                boot_id: "b1".into(),
                verdict: "refused".into(),
                reason: "pcrsig-nomatch".into(),
                token_id: "2".into(),
                token_key_epoch: "2".into(),
                token_in_header: "yes".into(),
                token_ours: "yes".into(),
                opened_by_this_token: "yes".into(),
                probe_rc: "1".into(),
                probe_err: "Failed to unseal secret using TPM2: No such device or address".into(),
            })
        );
        assert_eq!((r.bind_state, r.bind_error.as_str()), (RecordState::Present as i32, ""));
        assert_eq!(r.bind, Some(VarBindRecord { boot_id: "b1".into(), opened_token: "2".into(), opened_key: "ab".repeat(32) }));
        // next boot: both records stale until their writers run again
        fs::write(root.join("proc/sys/kernel/random/boot_id"), "b2\n").unwrap();
        let r = var_protection_records(&root);
        assert_eq!((r.runtime_state, r.bind_state), (RecordState::OtherBoot as i32, RecordState::OtherBoot as i32));
        assert_eq!((r.runtime_error.as_str(), r.bind_error.as_str()), ("", ""));
        assert!(r.runtime.is_none() && r.bind.is_none());
        // a record that cannot be read is INVALID with the read error, not ABSENT (here a directory in its place, EISDIR)
        fs::remove_file(root.join(VAR_RUNTIME_REPORT)).unwrap();
        fs::create_dir(root.join(VAR_RUNTIME_REPORT)).unwrap();
        // a var-bind record with a key that is not UTF-8
        fs::write(root.join(VAR_BIND_REPORT), b"boot_id=b2\nopened_key=\xc3\n").unwrap();
        let r = var_protection_records(&root);
        assert_eq!(r.runtime_state, RecordState::Invalid as i32);
        assert!(r.runtime_error.starts_with("read: ") && r.runtime_error.ends_with("(os error 21)"), "{}", r.runtime_error);
        assert_eq!((r.bind_state, r.bind_error.as_str()), (RecordState::Invalid as i32, "not utf-8: opened_key"));
        assert!(r.runtime.is_none() && r.bind.is_none());
        // a free-text detail= that is not UTF-8 does not hide the fields
        fs::write(root.join(VAR_BIND_REPORT), b"boot_id=b2\nopened_token=1\ndetail=part \xff\nopened_key=cd\n").unwrap();
        let r = var_protection_records(&root);
        assert_eq!((r.bind_state, r.bind_error.as_str()), (RecordState::Present as i32, ""));
        assert_eq!(r.bind, Some(VarBindRecord { boot_id: "b2".into(), opened_token: "1".into(), opened_key: "cd".into() }));
        // a partition name with a key line in it, as foil-var-bind writes it (\xHH on the detail line), changes nothing;
        // the same name written raw (a new line opened_token=7) is a duplicate: INVALID, not token 7
        fs::write(root.join(VAR_BIND_REPORT), b"boot_id=b2\nopened_token=2\nopened_key=cd\ndetail=on va\\x0aopened_token=7\\xff\n").unwrap();
        let r = var_protection_records(&root);
        assert_eq!((r.bind_state, r.bind_error.as_str()), (RecordState::Present as i32, ""));
        assert_eq!(r.bind.map(|b| b.opened_token), Some("2".into()));
        fs::write(root.join(VAR_BIND_REPORT), b"boot_id=b2\nopened_token=2\nopened_key=cd\ndetail=on va\nopened_token=7\xff\n").unwrap();
        let r = var_protection_records(&root);
        assert_eq!((r.bind_state, r.bind_error.as_str(), r.bind), (RecordState::Invalid as i32, "duplicate: opened_token", None));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn kubelet_crashloop_decision() {
        // not joined: never fails (kubelet restarts until kubeadm join writes its config)
        assert_eq!(kubelet_crashloop("failed", "start-limit-hit", 9, false), None);
        assert_eq!(kubelet_crashloop("activating", "exit-code", 5, false), None);
        // joined, healthy start / short restarts
        assert_eq!(kubelet_crashloop("active", "success", 0, true), None);
        assert_eq!(kubelet_crashloop("activating", "exit-code", KUBELET_MAX_RESTARTS - 1, true), None);
        // joined, crash loop / failed / start limit
        assert!(kubelet_crashloop("activating", "exit-code", KUBELET_MAX_RESTARTS, true).unwrap().contains("NRestarts=3"));
        assert!(kubelet_crashloop("failed", "exit-code", 0, true).is_some());
        assert!(kubelet_crashloop("failed", "start-limit-hit", 1, true).unwrap().contains("start-limit-hit"));
    }

    #[test]
    fn joined_before_this_boot() {
        // first boot with a join: kubelet.conf written after the boot started -> not joined before, so even
        // NRestarts=9 (restarts before the join) never fails
        let boot = 1_800_000_000;
        let skipped = Some((false, 5_000_000)); // join unit evaluated, condition failed: kubelet.conf existed
        let ran = Some((true, 5_000_000)); // join unit ran in this boot
        assert!(!joined_before_boot(Some(boot + 40), Some(boot), ran));
        assert_eq!(kubelet_crashloop("activating", "exit-code", 9, joined_before_boot(Some(boot + 40), Some(boot), ran)), None);
        // slow RTC fixed by NTP after the join: the file looks older than the boot, the join unit says it ran
        assert!(!joined_before_boot(Some(boot - 3600), Some(boot), ran));
        assert_eq!(kubelet_crashloop("activating", "exit-code", 9, joined_before_boot(Some(boot - 3600), Some(boot), ran)), None);
        // joined in an earlier boot
        assert!(joined_before_boot(Some(boot - 3600), Some(boot), skipped));
        // unknown: no fail-fast
        assert!(!joined_before_boot(Some(boot - 3600), Some(boot), Some((false, 0)))); // join unit not evaluated yet
        assert!(!joined_before_boot(Some(boot - 3600), Some(boot), None));
        assert!(!joined_before_boot(None, Some(boot), skipped));
        assert!(!joined_before_boot(Some(boot - 1), None, skipped));
    }

    #[test]
    fn overall_status() {
        let p = check("a", CheckStatus::Pass, "");
        let s = check("b", CheckStatus::Skipped, "");
        let w = check("c", CheckStatus::Pending, "");
        let f = check("d", CheckStatus::Fail, "");
        assert_eq!(overall(&[p.clone(), s.clone()]), CheckStatus::Pass);
        assert_eq!(overall(&[p.clone(), w.clone()]), CheckStatus::Pending);
        let warn = check("e", CheckStatus::Warn, "");
        assert_eq!(overall(&[p.clone(), warn.clone()]), CheckStatus::Warn);
        assert_eq!(overall(&[warn, w.clone()]), CheckStatus::Pending);
        assert_eq!(overall(&[w, f, p]), CheckStatus::Fail);
    }

    /// One-thread HTTPS server answering every request with a kube-apiserver style livez body; the server certificate
    /// has `sans` and is signed by a CA whose PEM is returned.
    fn livez_server(sans: &[&str]) -> (String, String) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::io::{Read, Write};
        let mut cp = CertificateParams::new(vec![]).unwrap();
        cp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ck = KeyPair::generate().unwrap();
        let ca = cp.self_signed(&ck).unwrap();
        let issuer = Issuer::new(cp, ck);
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap().signed_by(&key, &issuer).unwrap();
        let cfg = std::sync::Arc::new(
            rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(cert.der().to_vec())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
                .unwrap(),
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg.clone()).unwrap(), s);
                let mut buf = [0u8; 4096];
                if t.read(&mut buf).is_err() {
                    continue; // handshake refused by the client (unknown CA, wrong name)
                }
                let body = "[+]ping ok\n[+]log ok\n[+]etcd ok\nlivez check passed\n";
                let _ = write!(t, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                t.conn.send_close_notify();
                let _ = t.flush();
            }
        });
        (addr, ca.pem())
    }

    /// kubeadm's default apiserver certificate has no 127.0.0.1 (only with certSANs); the probe connects to
    /// 127.0.0.1 and verifies the name `kubernetes`, so the check passes without certSANs.
    #[tokio::test]
    async fn r6_apiserver_livez_verifies_name_kubernetes() {
        // kubeadm default SANs (no 127.0.0.1)
        let (addr, ca) = livez_server(&["cp-1", "kubernetes", "kubernetes.default", "kubernetes.default.svc", "198.51.100.1", "192.0.2.10"]);
        let (st, d) = apiserver_status(apiserver_livez(&addr, ca.as_bytes()).await);
        assert_eq!((st, d.as_str()), (CheckStatus::Pass, "livez ok (3 checks, etcd ok)"));
        // a certificate for 127.0.0.1 only is not the cluster's apiserver name: not verified
        let (addr, ca) = livez_server(&["127.0.0.1"]);
        assert_eq!(apiserver_livez(&addr, ca.as_bytes()).await, None);
        // right name, foreign CA: not verified
        let (addr, _) = livez_server(&["kubernetes"]);
        let (_, other_ca) = livez_server(&["kubernetes"]);
        let r = apiserver_livez(&addr, other_ca.as_bytes()).await;
        assert_eq!(r, None);
        assert_eq!(apiserver_status(r).0, CheckStatus::Warn);
        // not live
        assert_eq!(apiserver_status(Some((500, "[+]ping ok\n[-]etcd failed: reason withheld\n".into()))), (CheckStatus::Warn, "livez HTTP 500: [-]etcd failed: reason withheld".into()));
    }
}
