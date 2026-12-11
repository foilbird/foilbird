//! The first-boot bridge on the ESP (`/boot/loader/foilbird/`): who may read it.
//!
//! The ESP is written offline, so its files are input from whoever had the disk. The product reads them in exactly one
//! boot: the one whose early phase created /var, wrote and locked its binding and then opened it, and only while /var
//! holds no registration state yet. Every other boot leaves the bridge unread and says so by class only.
//! The checks run in a fixed order (1 -> 2 -> 3); the first that fails is the answer and nothing on the ESP is read.
//!   1. this boot's early-phase report (/run/foilbird/var-bind, boot_id = this boot): created=this-boot and
//!      create=written,locked (the var partition and its binding were made in this boot);
//!   2. the same report: binding=bound and open=opened (the binding checked and /var opened in this boot), and /var is
//!      mounted;
//!   3. /var holds no registration state: no TLS directory, no persisted configuration, no consumed marker.
//!
//! The boot that may read it (`consume`, steps 1-5): read every bridge file once and validate it,
//! keep the TLS material in /var/lib/foilbird/tls and the configuration in /var/lib/foilbird/bridge (0600 files, 0700
//! directories, files and directories fsynced), write the marker /var/lib/foilbird/bridge-consumed (version, boot_id,
//! sha256 of each file read; 0600; file and directory fsynced) and only then unlink the files from the ESP (directory
//! fsynced, absence checked). The marker is the commit point: TLS and configuration on /var count only with it, so a
//! boot cut before it leaves a node without TLS (reinstall, §15.4), never a half-imported one.
//! Every other boot never imports. With the marker present, bridge files on the ESP are compared with it: all listed
//! with the same sha256 -> unlinked unread; one differs or is not listed -> nothing read, nothing removed, a class line.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::{self, Paths};
use crate::system::VAR_BIND_REPORT;

/// TLS material kept on /var after the bridge was read (under /var/lib/foilbird).
pub const TLS_DIR: &str = "tls";
/// The bridge configuration (node.*, k8s.*) kept on /var after the bridge was read (under /var/lib/foilbird).
pub const KEPT_DIR: &str = "bridge";
/// Written once the bridge was copied to /var; the bridge is never read again on this node (under /var/lib/foilbird).
pub const CONSUMED: &str = "bridge-consumed";
/// Format version of the marker.
pub const MARKER_VERSION: &str = "1";
/// The TLS files of the bridge (the names server::tls_config reads); all three are required.
pub const TLS_FILES: [&str; 3] = ["agent.tls-cert", "agent.tls-key", "agent.tls-ca"];
/// The configuration files of the bridge (config::read_bridge).
pub const CONFIG_FILES: [&str; 5] = [config::NODE_HOSTNAME, config::NODE_NETWORK, config::K8S_JOIN, config::K8S_LABELS, config::K8S_TAINTS];
/// The persisted configuration of the agent (under /var/lib/foil-agent), as config::save writes it.
const PERSISTED: &str = "config.pb";

/// Why the bridge was not read, in check order. `class()` is the only text that goes to the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRead {
    /// 1: no early-phase report, or one of another boot
    NoReportThisBoot,
    /// 1: /var was not created in this boot
    NotCreatedThisBoot,
    /// 1: /var was created but its binding was not written and locked in this boot
    NotWrittenLocked,
    /// 2: the binding was not checked bound in this boot
    NotBound,
    /// 2: /var was not opened in this boot
    NotOpened,
    /// 2: /var is not mounted
    VarNotMounted,
    /// 3: TLS material is already on /var
    TlsOnVar,
    /// 3: a configuration is already persisted on /var
    PersistedConfig,
    /// 3: the bridge was consumed before
    Consumed,
}

impl NotRead {
    pub fn class(self) -> &'static str {
        match self {
            NotRead::NoReportThisBoot => "no-report-this-boot",
            NotRead::NotCreatedThisBoot => "var-not-created-this-boot",
            NotRead::NotWrittenLocked => "binding-not-written",
            NotRead::NotBound => "binding-not-bound",
            NotRead::NotOpened => "var-not-opened",
            NotRead::VarNotMounted => "var-not-mounted",
            NotRead::TlsOnVar => "tls-on-var",
            NotRead::PersistedConfig => "persisted-config",
            NotRead::Consumed => "consumed",
        }
    }
}

/// What the gate looks at, gathered once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// this boot's early-phase report as key=value lines; None when absent, unreadable or of another boot
    pub report: Option<String>,
    pub var_mounted: bool,
    pub tls_on_var: bool,
    pub persisted: bool,
    pub consumed: bool,
}

fn get<'a>(report: &'a str, key: &str) -> Option<&'a str> {
    report.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(str::trim)
}

/// Ok when this boot may read the bridge; else the first failed check.
pub fn gate(f: &Facts) -> Result<(), NotRead> {
    let r = f.report.as_deref().ok_or(NotRead::NoReportThisBoot)?;
    if get(r, "created") != Some("this-boot") {
        return Err(NotRead::NotCreatedThisBoot);
    }
    if get(r, "create") != Some("written,locked") {
        return Err(NotRead::NotWrittenLocked);
    }
    if get(r, "binding") != Some("bound") {
        return Err(NotRead::NotBound);
    }
    if get(r, "open") != Some("opened") {
        return Err(NotRead::NotOpened);
    }
    if !f.var_mounted {
        return Err(NotRead::VarNotMounted);
    }
    if f.tls_on_var {
        return Err(NotRead::TlsOnVar);
    }
    if f.persisted {
        return Err(NotRead::PersistedConfig);
    }
    if f.consumed {
        return Err(NotRead::Consumed);
    }
    Ok(())
}

/// The root the paths were made under ("/" on the node).
pub fn root_of(paths: &Paths) -> PathBuf {
    paths.run_dir.parent().and_then(|p| p.parent()).unwrap_or(Path::new("/")).to_path_buf()
}

/// This boot's report under `root` as text: None when absent, unreadable or its boot_id is not this boot's.
pub fn report_this_boot(root: &Path) -> Option<String> {
    let t = String::from_utf8_lossy(&std::fs::read(root.join(VAR_BIND_REPORT)).ok()?).into_owned();
    let bid = std::fs::read_to_string(root.join("proc/sys/kernel/random/boot_id")).ok()?;
    let this_boot = get(&t, "boot_id")? == bid.trim();
    this_boot.then_some(t)
}

/// The facts on this node (`var_mounted` from the caller: mountinfo on the node, the test's choice under a test root).
pub fn facts(paths: &Paths, var_mounted: bool) -> Facts {
    Facts {
        report: report_this_boot(&root_of(paths)),
        var_mounted,
        tls_on_var: paths.foilbird_state.join(TLS_DIR).exists(),
        persisted: paths.state_dir.join(PERSISTED).exists(),
        consumed: paths.foilbird_state.join(CONSUMED).exists(),
    }
}

/// The console/journal line of a boot that leaves bridge files on the ESP unread: the class only.
pub fn not_read_line(why: NotRead) -> String {
    format!("foilbird: bridge on the ESP not read: {} (only the boot that created /var reads it)", why.class())
}

// ------------------------------------------------------------- consume (steps 1-5) and the later boots

/// The steps of the boot that reads the bridge, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// every bridge file read once from the ESP and validated; nothing written
    Read,
    /// TLS material in /var/lib/foilbird/tls, fsynced
    Tls,
    /// configuration in /var/lib/foilbird/bridge, fsynced
    Config,
    /// the marker written to its temporary file (.bridge-consumed.tmp) and fsynced, not yet renamed
    MarkerTmp,
    /// marker /var/lib/foilbird/bridge-consumed renamed into place, directory fsynced
    Marker,
    /// bridge files unlinked from the ESP, directory fsynced, absence checked
    Unlink,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Read => "read",
            Step::Tls => "tls",
            Step::Config => "config",
            Step::MarkerTmp => "marker-tmp",
            Step::Marker => "marker",
            Step::Unlink => "unlink",
        }
    }

    /// The lab crash point after this step (feature lab-crash-points; the lab VM cells name these two).
    pub fn crash_point(self) -> Option<&'static str> {
        match self {
            Step::Tls => Some("bridge-after-tls"),
            Step::MarkerTmp => Some("bridge-before-marker-rename"),
            Step::Marker => Some("bridge-after-marker"),
            _ => None,
        }
    }
}

/// The consuming boot stopped at `step`; nothing after it was done.
#[derive(Debug, PartialEq, Eq)]
pub struct Failed {
    pub step: Step,
    pub class: &'static str,
    /// for the journal only (may name a file of the bridge, never its content)
    pub detail: String,
}

/// Why a later boot left bridge files on the ESP in place although the bridge was consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mismatch {
    /// a file's sha256 is not the one the marker lists for it
    Differs,
    /// a file the marker does not list
    NotListed,
    /// the marker cannot be read or parsed
    MarkerUnreadable,
}

impl Mismatch {
    pub fn class(self) -> &'static str {
        match self {
            Mismatch::Differs => "differs-from-consumed",
            Mismatch::NotListed => "not-in-consumed",
            Mismatch::MarkerUnreadable => "marker-unreadable",
        }
    }
}

/// What this boot did with bridge files on the ESP.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// no bridge files on the ESP
    Absent,
    /// no marker and this boot may not read the bridge (`gate`): nothing read, nothing removed
    NotRead(NotRead),
    /// this boot read it: kept on /var, marked, removed from the ESP
    Consumed(Vec<&'static str>),
    /// the marker lists every file on the ESP with the same sha256: removed, not read
    RemovedUnread(Vec<&'static str>),
    /// the marker is present, but a file on the ESP is not the one consumed: nothing read, nothing removed
    Kept(Mismatch),
}

impl Outcome {
    /// The console/journal line, by class only (never a value of the bridge); None: nothing to say.
    pub fn line(&self) -> Option<String> {
        match self {
            Outcome::Absent => None,
            Outcome::NotRead(why) => Some(not_read_line(*why)),
            Outcome::Consumed(_) => Some("foilbird: bridge on the ESP read in the boot that created /var: kept on /var, removed from the ESP".into()),
            Outcome::RemovedUnread(_) => Some("foilbird: bridge files removed unread (the bridge was consumed before)".into()),
            Outcome::Kept(m) => Some(format!(
                "foilbird: bridge on the ESP not read and kept: {} (the bridge was consumed before; the files are left to the operator)",
                m.class()
            )),
        }
    }
}

/// The console/journal line of a consuming boot that stopped.
pub fn failed_line(f: &Failed) -> String {
    format!("foilbird: bridge on the ESP: {} at step {} (the bridge is read only in the boot that created /var)", f.class, f.step.name())
}

/// Bridge files on the ESP, TLS files first.
pub fn present(esp: &Path) -> Vec<&'static str> {
    TLS_FILES.into_iter().chain(CONFIG_FILES).filter(|n| fs::symlink_metadata(esp.join(n)).is_ok()).collect()
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// The marker: `version=1`, `boot_id=<this boot>`, then `sha256 <name> <hex>` for each file read, in reading order.
pub fn marker_text(boot_id: &str, files: &[(&'static str, Vec<u8>)]) -> String {
    let mut t = format!("version={MARKER_VERSION}\nboot_id={boot_id}\n");
    for (n, b) in files {
        t += &format!("sha256 {n} {}\n", sha256_hex(b));
    }
    t
}

/// name -> sha256 of a marker; None when its version is not 1, boot_id is missing, a name repeats or a line is malformed.
pub fn parse_marker(t: &str) -> Option<BTreeMap<String, String>> {
    let (mut version, mut boot_id, mut out) = (None, false, BTreeMap::new());
    for l in t.lines() {
        if let Some(v) = l.strip_prefix("version=") {
            version = Some(v);
        } else if l.strip_prefix("boot_id=").is_some_and(|b| !b.is_empty()) {
            boot_id = true;
        } else if let Some(r) = l.strip_prefix("sha256 ") {
            let (n, h) = r.split_once(' ')?;
            if h.len() != 64 || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
                return None;
            }
            if out.insert(n.to_string(), h.to_string()).is_some() {
                return None;
            }
        } else if !l.is_empty() {
            return None;
        }
    }
    (version == Some(MARKER_VERSION) && boot_id).then_some(out)
}

/// The bridge was consumed: the marker is there and parses (the commit point; it is written to a temporary file and
/// renamed, so a cut write leaves no marker, and an empty or damaged one does not count either).
pub fn committed(paths: &Paths) -> bool {
    fs::read_to_string(paths.foilbird_state.join(CONSUMED)).ok().as_deref().and_then(parse_marker).is_some()
}

/// The TLS directory on /var, only when the bridge was consumed (without a valid marker whatever is there was cut short
/// and does not count).
pub fn var_tls_dir(paths: &Paths) -> Option<PathBuf> {
    committed(paths).then(|| paths.foilbird_state.join(TLS_DIR))
}

/// The bridge configuration kept on /var, only when the bridge was consumed.
pub fn var_config_dir(paths: &Paths) -> Option<PathBuf> {
    committed(paths).then(|| paths.foilbird_state.join(KEPT_DIR))
}

fn read_capped(p: &Path, max: u64) -> io::Result<Vec<u8>> {
    use std::io::Read;
    // O_NOFOLLOW rejects symlinks at the leaf; O_NONBLOCK prevents blocking on a FIFO
    // before fstat (file.metadata()) rejects non-regular files without a TOCTOU window.
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut b = Vec::new();
    file.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        return Err(io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(b)
}

/// New directory `dir` under `state` (0700; it must not exist), the files in it (0600), each file, the directory and
/// `state` fsynced.
fn keep<'a>(state: &Path, dir: &str, files: impl Iterator<Item = &'a (&'static str, Vec<u8>)>) -> io::Result<()> {
    fs::create_dir_all(state)?;
    let d = state.join(dir);
    fs::DirBuilder::new().mode(0o700).create(&d)?;
    for (n, b) in files {
        config::write_synced(&d.join(n), b, 0o600)?;
    }
    config::sync_dir(&d)?;
    config::sync_dir(state)
}

/// Unlink `names` from the ESP directory, fsync it, check that none is left.
fn remove(esp: &Path, names: &[&'static str]) -> io::Result<()> {
    for n in names {
        match fs::remove_file(esp.join(n)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            r => r.map_err(|e| io::Error::new(e.kind(), format!("{n}: {e}")))?,
        }
    }
    config::sync_dir(esp)?;
    match names.iter().find(|n| fs::symlink_metadata(esp.join(n)).is_ok()) {
        Some(n) => Err(io::Error::other(format!("{n} still on the ESP"))),
        None => Ok(()),
    }
}

fn failed(step: Step, class: &'static str) -> impl Fn(String) -> Failed {
    move |detail| Failed { step, class, detail }
}

/// Steps 1-5 in the boot that passed the gate. `after` runs after each step (on the node: the lab crash points; in the
/// tests: the order is recorded and an error stops the work there, as a crash would).
fn consume(paths: &Paths, f: &Facts, names: &[&'static str], after: &mut dyn FnMut(Step) -> io::Result<()>) -> Result<(), Failed> {
    let stop = |s: Step, r: io::Result<()>| r.map_err(|e| Failed { step: s, class: "stopped", detail: e.to_string() });
    // 1. read every file once; the bytes validated are the bytes kept and hashed
    let mut files: Vec<(&'static str, Vec<u8>)> = Vec::new();
    for &n in names {
        let b = read_capped(&paths.esp_bridge.join(n), config::MAX_BRIDGE_TLS_FILE).map_err(|e| format!("{n}: {e}")).map_err(failed(Step::Read, "bridge-unreadable"))?;
        files.push((n, b));
    }
    let file = |n: &str| files.iter().find(|(name, _)| *name == n).map(|(_, b)| b.as_slice());
    let (Some(cert), Some(key), Some(ca)) = (file(TLS_FILES[0]), file(TLS_FILES[1]), file(TLS_FILES[2])) else {
        return Err(failed(Step::Read, "bridge-tls-missing")("agent.tls-cert, agent.tls-key and agent.tls-ca are all required".into()));
    };
    config::check_tls(cert, key, ca).map_err(failed(Step::Read, "bridge-invalid"))?;
    let config_files: Vec<(&str, Vec<u8>)> = files.iter().filter(|(n, _)| !TLS_FILES.contains(n)).map(|(n, b)| (*n, b.clone())).collect();
    config::parse_bridge_files(&config_files).map_err(failed(Step::Read, "bridge-invalid"))?;
    // the gate checked that the report is this boot's; a marker without a boot_id would not parse, so stop here instead
    let boot_id = f.report.as_deref().and_then(|r| get(r, "boot_id")).unwrap_or_default().to_string();
    if boot_id.is_empty() {
        return Err(failed(Step::Read, "boot-id-missing")("the report of this boot has no boot_id".into()));
    }
    stop(Step::Read, after(Step::Read))?;
    // 2. TLS, then the configuration, on /var
    let st = &paths.foilbird_state;
    let wr = |s: Step| move |e: io::Error| Failed { step: s, class: "var-write-failed", detail: e.to_string() };
    keep(st, TLS_DIR, files.iter().filter(|(n, _)| TLS_FILES.contains(n))).map_err(wr(Step::Tls))?;
    stop(Step::Tls, after(Step::Tls))?;
    keep(st, KEPT_DIR, files.iter().filter(|(n, _)| !TLS_FILES.contains(n))).map_err(wr(Step::Config))?;
    stop(Step::Config, after(Step::Config))?;
    // 3. the marker, atomically: a temporary file (fsync), renamed, the directory fsynced; on disk before anything leaves
    //    the ESP. A write cut before the rename leaves no marker (reinstall, as any cut before it).
    let m = st.join(CONSUMED);
    let tmp = config::tmp_of(&m);
    config::write_synced(&tmp, marker_text(&boot_id, &files).as_bytes(), 0o600).map_err(wr(Step::MarkerTmp))?;
    stop(Step::MarkerTmp, after(Step::MarkerTmp))?;
    fs::rename(&tmp, &m).and_then(|()| config::sync_dir(st)).map_err(wr(Step::Marker))?;
    stop(Step::Marker, after(Step::Marker))?;
    // 4. off the ESP
    remove(&paths.esp_bridge, names).map_err(|e| failed(Step::Unlink, "esp-remove-failed")(e.to_string()))?;
    stop(Step::Unlink, after(Step::Unlink))
}

/// A boot that may not read the bridge, with the marker present: every file on the ESP listed with the same sha256 ->
/// unlink only; otherwise leave everything in place.
fn compare_and_remove(paths: &Paths, names: &[&'static str]) -> Result<Outcome, Failed> {
    let text = fs::read_to_string(paths.foilbird_state.join(CONSUMED)).ok();
    let Some(list) = text.as_deref().and_then(parse_marker) else {
        return Ok(Outcome::Kept(Mismatch::MarkerUnreadable));
    };
    if names.iter().any(|n| !list.contains_key(*n)) {
        return Ok(Outcome::Kept(Mismatch::NotListed));
    }
    for n in names {
        let have = read_capped(&paths.esp_bridge.join(n), config::MAX_BRIDGE_TLS_FILE).map(|b| sha256_hex(&b)).unwrap_or_default();
        if list.get(*n) != Some(&have) {
            return Ok(Outcome::Kept(Mismatch::Differs));
        }
    }
    remove(&paths.esp_bridge, names).map_err(|e| failed(Step::Unlink, "esp-remove-failed")(e.to_string()))?;
    Ok(Outcome::RemovedUnread(names.to_vec()))
}

/// Bridge files on the ESP in this boot: the gate; the boot that may read them consumes them (steps 1-5); any other
/// boot never reads them, and with the marker present removes them only when they are exactly the consumed ones.
pub fn run(paths: &Paths, var_mounted: bool, after: &mut dyn FnMut(Step) -> io::Result<()>) -> Result<Outcome, Failed> {
    let names = present(&paths.esp_bridge);
    if names.is_empty() {
        return Ok(Outcome::Absent);
    }
    let f = facts(paths, var_mounted);
    match gate(&f) {
        Ok(()) => consume(paths, &f, &names, after).map(|()| Outcome::Consumed(names)),
        Err(why) if !f.consumed => Ok(Outcome::NotRead(why)),
        Err(_) => compare_and_remove(paths, &names),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = "boot_id=b1\ncreated=this-boot\ncreate=written,locked\nvar=present\npcr12=00\nbinding=bound\nopen=opened\ndetail=x\n";

    fn ok() -> Facts {
        Facts { report: Some(OK.into()), var_mounted: true, ..Default::default() }
    }

    fn with(r: &str) -> Facts {
        Facts { report: Some(r.into()), ..ok() }
    }

    #[test]
    fn gate_table() {
        // each condition false on its own -> not read, with that class; all true -> read
        let rows: Vec<(&str, Facts, Result<(), NotRead>)> = vec![
            ("all conditions", ok(), Ok(())),
            ("no report of this boot", Facts { report: None, ..ok() }, Err(NotRead::NoReportThisBoot)),
            // a later boot (create did not run: no created=/create= lines), bridge placed offline
            ("later boot, /var opened", with("boot_id=b2\npcr12=00\nbinding=bound\nopen=opened\ndetail=x\n"), Err(NotRead::NotCreatedThisBoot)),
            ("created= other value", with(&OK.replace("created=this-boot", "created=before")), Err(NotRead::NotCreatedThisBoot)),
            ("create refused", with("boot_id=b1\ncreated=this-boot\ncreate_reason=pcr-sig\nbinding=unbound\nreason=pcr-sig\ndetail=x\n"), Err(NotRead::NotWrittenLocked)),
            ("binding unbound at unlock", with(&OK.replace("binding=bound", "binding=unbound")), Err(NotRead::NotBound)),
            ("no token opened /var", with(&OK.replace("open=opened", "open=no-token")), Err(NotRead::NotOpened)),
            ("/var not mounted", Facts { var_mounted: false, ..ok() }, Err(NotRead::VarNotMounted)),
            ("TLS already on /var", Facts { tls_on_var: true, ..ok() }, Err(NotRead::TlsOnVar)),
            ("config persisted", Facts { persisted: true, ..ok() }, Err(NotRead::PersistedConfig)),
            ("marker present", Facts { consumed: true, ..ok() }, Err(NotRead::Consumed)),
        ];
        for (name, f, want) in rows {
            assert_eq!(gate(&f), want, "{name}");
        }
    }

    #[test]
    fn gate_order_first_failure_wins() {
        // several conditions false: the earliest in the order 1 -> 2 -> 3 is the answer
        let f = Facts { report: Some(OK.replace("open=opened", "open=no-token")), var_mounted: false, tls_on_var: true, persisted: true, consumed: true };
        assert_eq!(gate(&f), Err(NotRead::NotOpened));
        let f = Facts { var_mounted: false, consumed: true, ..ok() };
        assert_eq!(gate(&f), Err(NotRead::VarNotMounted));
        let f = Facts { tls_on_var: true, consumed: true, ..ok() };
        assert_eq!(gate(&f), Err(NotRead::TlsOnVar));
    }

    #[test]
    fn keys_are_exact() {
        // a key that only starts with the name does not count; values are exact
        assert_eq!(gate(&with(&OK.replace("created=this-boot", "created_x=this-boot"))), Err(NotRead::NotCreatedThisBoot));
        assert_eq!(gate(&with(&OK.replace("create=written,locked", "create=written"))), Err(NotRead::NotWrittenLocked));
        assert_eq!(gate(&with(&OK.replace("open=opened", "open=opened-not"))), Err(NotRead::NotOpened));
    }

    fn root(tag: &str) -> (PathBuf, Paths) {
        let d = std::env::temp_dir().join(format!("foil-bridge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("proc/sys/kernel/random")).unwrap();
        std::fs::create_dir_all(d.join("run/foilbird")).unwrap();
        std::fs::write(d.join("proc/sys/kernel/random/boot_id"), b"b1\n").unwrap();
        (d.clone(), Paths::with_root(d))
    }

    #[test]
    fn facts_from_the_tree() {
        let (d, p) = root("facts");
        assert_eq!(root_of(&p), d);
        // no report
        assert_eq!(gate(&facts(&p, true)), Err(NotRead::NoReportThisBoot));
        // a report of another boot does not count
        std::fs::write(d.join(VAR_BIND_REPORT), OK.replace("boot_id=b1", "boot_id=b0")).unwrap();
        assert_eq!(facts(&p, true).report, None);
        // this boot's report, nothing on /var -> read
        std::fs::write(d.join(VAR_BIND_REPORT), OK).unwrap();
        assert_eq!(gate(&facts(&p, true)), Ok(()));
        assert_eq!(gate(&facts(&p, false)), Err(NotRead::VarNotMounted));
        // registration state on /var, one at a time, in reverse order so each shows as the answer
        std::fs::create_dir_all(&p.foilbird_state).unwrap();
        std::fs::write(p.foilbird_state.join(CONSUMED), b"").unwrap();
        assert_eq!(gate(&facts(&p, true)), Err(NotRead::Consumed));
        std::fs::create_dir_all(&p.state_dir).unwrap();
        std::fs::write(p.state_dir.join(PERSISTED), b"").unwrap();
        assert_eq!(gate(&facts(&p, true)), Err(NotRead::PersistedConfig));
        std::fs::create_dir_all(p.foilbird_state.join(TLS_DIR)).unwrap();
        assert_eq!(gate(&facts(&p, true)), Err(NotRead::TlsOnVar));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn console_line_is_class_only() {
        let l = not_read_line(NotRead::NotCreatedThisBoot);
        assert_eq!(l, "foilbird: bridge on the ESP not read: var-not-created-this-boot (only the boot that created /var reads it)");
    }

    // ------------------------------------------------------------- consume, later boots (b2)

    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    type Files = Vec<(&'static str, Vec<u8>)>;

    /// Agent identity (self-signed, key in PEM) and a client CA.
    fn tls() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let k = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["node".to_string()]).unwrap().self_signed(&k).unwrap();
        let ck = rcgen::KeyPair::generate().unwrap();
        let mut cp = rcgen::CertificateParams::new(vec![]).unwrap();
        cp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = cp.self_signed(&ck).unwrap();
        (cert.pem().into_bytes(), k.serialize_pem().into_bytes(), ca.pem().into_bytes())
    }

    /// The boot that created /var (report of boot b1), a bridge on the ESP (in `present` order) and a lab.crash spec
    /// that is not a bridge file.
    fn node(tag: &str) -> (PathBuf, Paths, Files) {
        let (d, p) = root(tag);
        fs::write(d.join(VAR_BIND_REPORT), OK).unwrap();
        fs::create_dir_all(&p.esp_bridge).unwrap();
        let (c, k, a) = tls();
        let files: Files = vec![
            ("agent.tls-cert", c),
            ("agent.tls-key", k),
            ("agent.tls-ca", a),
            (config::NODE_HOSTNAME, b"gpu-01\n".to_vec()),
            (config::K8S_LABELS, b"a=b\n".to_vec()),
        ];
        put(&p, &files);
        fs::write(p.esp_bridge.join("lab.crash"), b"none:kill").unwrap();
        (d, p, files)
    }

    fn put(p: &Paths, files: &[(&'static str, Vec<u8>)]) {
        for (n, b) in files {
            fs::write(p.esp_bridge.join(n), b).unwrap();
        }
    }

    /// A later boot: its own boot_id, a report without create lines.
    fn later_boot(d: &Path) {
        fs::write(d.join("proc/sys/kernel/random/boot_id"), b"b2\n").unwrap();
        fs::write(d.join(VAR_BIND_REPORT), "boot_id=b2\npcr12=00\nbinding=bound\nopen=opened\ndetail=x\n").unwrap();
    }

    fn names(files: &Files) -> Vec<&'static str> {
        files.iter().map(|(n, _)| *n).collect()
    }

    fn on_esp(p: &Paths) -> Vec<&'static str> {
        present(&p.esp_bridge)
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn run_ok(p: &Paths) -> Outcome {
        run(p, true, &mut |_| Ok(())).unwrap()
    }

    #[test]
    fn consume_steps_in_order() {
        let (d, p, files) = node("consume");
        let mut seen = Vec::new();
        let o = run(&p, true, &mut |s| {
            seen.push(s);
            Ok(())
        });
        assert_eq!(o, Ok(Outcome::Consumed(names(&files))));
        assert_eq!(seen, vec![Step::Read, Step::Tls, Step::Config, Step::MarkerTmp, Step::Marker, Step::Unlink]);
        // TLS and configuration on /var: the bytes read, 0600 files, 0700 directories, owned by the agent's user (root on
        // the node, foil-config runs as root)
        let (tls_dir, kept) = (p.foilbird_state.join(TLS_DIR), p.foilbird_state.join(KEPT_DIR));
        assert_eq!((mode(&tls_dir), mode(&kept)), (0o700, 0o700));
        let me = unsafe { libc::geteuid() };
        for x in [&tls_dir, &kept, &tls_dir.join("agent.tls-key"), &p.foilbird_state.join(CONSUMED)] {
            assert_eq!(fs::metadata(x).unwrap().uid(), me, "{}", x.display());
        }
        for (n, b) in &files {
            let at = if TLS_FILES.contains(n) { tls_dir.join(n) } else { kept.join(n) };
            assert_eq!(&fs::read(&at).unwrap(), b, "{n}");
            assert_eq!(mode(&at), 0o600, "{n}");
        }
        // the marker: version, this boot, sha256 of each file read; 0600
        let m = p.foilbird_state.join(CONSUMED);
        assert_eq!(fs::read_to_string(&m).unwrap(), marker_text("b1", &files));
        assert!(fs::read_to_string(&m).unwrap().starts_with("version=1\nboot_id=b1\nsha256 agent.tls-cert "));
        assert_eq!(mode(&m), 0o600);
        let list = parse_marker(&fs::read_to_string(&m).unwrap()).unwrap();
        assert_eq!(list.len(), files.len());
        assert_eq!(list["agent.tls-key"], sha256_hex(&files[1].1));
        // off the ESP; lab.crash is not a bridge file
        assert!(on_esp(&p).is_empty());
        assert!(p.esp_bridge.join("lab.crash").exists());
        // from now on TLS and configuration come from /var
        assert_eq!(var_tls_dir(&p), Some(tls_dir));
        let b = config::read_bridge(&var_config_dir(&p).unwrap()).unwrap().unwrap();
        assert_eq!(b.hostname, "gpu-01");
        assert_eq!(
            Outcome::Consumed(vec![]).line().unwrap(),
            "foilbird: bridge on the ESP read in the boot that created /var: kept on /var, removed from the ESP"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn consume_stopped_after_each_step() {
        // a stop (crash) after each step, then a later boot: the outcome of §15.4 for that state
        for (i, stop) in [Step::Read, Step::Tls, Step::Config, Step::MarkerTmp, Step::Marker, Step::Unlink].into_iter().enumerate() {
            let (d, p, files) = node(&format!("stop{i}"));
            let r = run(&p, true, &mut |s| if s == stop { Err(io::Error::other("crash")) } else { Ok(()) });
            let f = r.unwrap_err();
            assert_eq!((f.step, f.class), (stop, "stopped"), "{stop:?}");
            later_boot(&d);
            let o = run_ok(&p);
            match stop {
                // before the marker is in place (also: written to the temporary, not renamed): never read again, no TLS
                // from /var -> reinstall
                Step::Read | Step::Tls | Step::Config | Step::MarkerTmp => {
                    assert_eq!(o, Outcome::NotRead(NotRead::NotCreatedThisBoot), "{stop:?}");
                    assert_eq!(on_esp(&p), names(&files), "{stop:?}: the ESP keeps the bridge");
                    assert_eq!(var_tls_dir(&p), None, "{stop:?}: TLS without the marker does not count");
                    assert_eq!(var_config_dir(&p), None, "{stop:?}");
                    assert!(!p.foilbird_state.join(CONSUMED).exists());
                }
                // marker written: the files are removed unread, TLS from /var
                Step::Marker => {
                    assert_eq!(o, Outcome::RemovedUnread(names(&files)));
                    assert!(on_esp(&p).is_empty());
                    assert!(var_tls_dir(&p).is_some());
                }
                Step::Unlink => {
                    assert_eq!(o, Outcome::Absent);
                    assert!(var_tls_dir(&p).is_some());
                }
            }
            // what was on /var is unchanged by the later boot
            if stop != Step::Read {
                assert_eq!(fs::read(p.foilbird_state.join(TLS_DIR).join("agent.tls-cert")).unwrap(), files[0].1, "{stop:?}");
            }
            let _ = fs::remove_dir_all(&d);
        }
        assert_eq!(Step::Tls.crash_point(), Some("bridge-after-tls"));
        assert_eq!(Step::MarkerTmp.crash_point(), Some("bridge-before-marker-rename"));
        assert_eq!(Step::Marker.crash_point(), Some("bridge-after-marker"));
        assert!([Step::Read, Step::Config, Step::Unlink].iter().all(|s| s.crash_point().is_none()));
    }

    #[test]
    fn later_boot_compares_with_the_marker() {
        let (d, p, files) = node("later");
        assert!(matches!(run_ok(&p), Outcome::Consumed(_)));
        later_boot(&d);
        let cert = fs::read(p.foilbird_state.join(TLS_DIR).join("agent.tls-cert")).unwrap();
        // SAME: every file listed with the same sha256 -> removed, not read
        put(&p, &files);
        assert_eq!(run_ok(&p), Outcome::RemovedUnread(names(&files)));
        assert!(on_esp(&p).is_empty());
        // a subset of the consumed files, the same -> removed
        put(&p, &files[3..]);
        assert_eq!(run_ok(&p), Outcome::RemovedUnread(names(&files)[3..].to_vec()));
        // DIFF: one file differs (a configuration file, then a TLS file) -> nothing read, nothing removed
        let mut other = files.clone();
        other[4].1 = b"a=c\n".to_vec();
        put(&p, &other);
        assert_eq!(run_ok(&p), Outcome::Kept(Mismatch::Differs));
        assert_eq!(on_esp(&p), names(&files));
        let mut other = files.clone();
        other[0].1 = tls().0;
        put(&p, &other);
        assert_eq!(run_ok(&p), Outcome::Kept(Mismatch::Differs));
        assert_eq!(on_esp(&p), names(&files));
        assert_eq!(fs::read(p.foilbird_state.join(TLS_DIR).join("agent.tls-cert")).unwrap(), cert, "not imported");
        // not in the list: a file the marker does not name, the others the same -> kept
        put(&p, &files);
        fs::write(p.esp_bridge.join(config::NODE_NETWORK), b"[Match]\nName=e*\n").unwrap();
        assert_eq!(run_ok(&p), Outcome::Kept(Mismatch::NotListed));
        assert_eq!(on_esp(&p).len(), files.len() + 1);
        // an unreadable marker -> kept
        fs::remove_file(p.esp_bridge.join(config::NODE_NETWORK)).unwrap();
        fs::write(p.foilbird_state.join(CONSUMED), b"version=2\nboot_id=b1\n").unwrap();
        assert_eq!(run_ok(&p), Outcome::Kept(Mismatch::MarkerUnreadable));
        assert_eq!(on_esp(&p), names(&files));
        assert_eq!((var_tls_dir(&p), var_config_dir(&p)), (None, None), "a damaged marker commits nothing");
        assert_eq!(
            Outcome::Kept(Mismatch::Differs).line().unwrap(),
            "foilbird: bridge on the ESP not read and kept: differs-from-consumed (the bridge was consumed before; the files are left to the operator)"
        );
        assert_eq!(Outcome::RemovedUnread(vec![]).line().unwrap(), "foilbird: bridge files removed unread (the bridge was consumed before)");
        // no marker at all: the class line of the gate (b1), nothing removed
        fs::remove_file(p.foilbird_state.join(CONSUMED)).unwrap();
        assert_eq!(run_ok(&p), Outcome::NotRead(NotRead::NotCreatedThisBoot));
        assert_eq!(on_esp(&p), names(&files));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn only_a_valid_marker_commits() {
        // the marker is written to .bridge-consumed.tmp and renamed: a write cut before the rename leaves only the temporary
        let (d, p, files) = node("commit");
        assert!(matches!(run_ok(&p), Outcome::Consumed(_)));
        assert!(var_tls_dir(&p).is_some() && committed(&p));
        assert!(!config::tmp_of(&p.foilbird_state.join(CONSUMED)).exists());
        let good = fs::read(p.foilbird_state.join(CONSUMED)).unwrap();
        later_boot(&d);
        put(&p, &files);
        // cut before the rename: no marker, a partial temporary -> nothing counts, the bridge is never read again
        fs::rename(p.foilbird_state.join(CONSUMED), config::tmp_of(&p.foilbird_state.join(CONSUMED))).unwrap();
        assert_eq!((var_tls_dir(&p), var_config_dir(&p)), (None, None));
        assert_eq!(run_ok(&p), Outcome::NotRead(NotRead::NotCreatedThisBoot));
        assert_eq!(on_esp(&p), names(&files));
        // an empty or partial marker (TLS on /var): not committed; the files stay
        for bad in [Vec::new(), good[..good.len() / 2].to_vec()] {
            fs::write(p.foilbird_state.join(CONSUMED), &bad).unwrap();
            assert!(p.foilbird_state.join(TLS_DIR).join("agent.tls-cert").exists());
            assert_eq!((var_tls_dir(&p), var_config_dir(&p)), (None, None), "{} bytes", bad.len());
            assert_eq!(run_ok(&p), Outcome::Kept(Mismatch::MarkerUnreadable));
            assert_eq!(on_esp(&p), names(&files));
        }
        // the whole marker back: committed again, the files removed unread
        fs::write(p.foilbird_state.join(CONSUMED), &good).unwrap();
        assert!(var_tls_dir(&p).is_some());
        assert_eq!(run_ok(&p), Outcome::RemovedUnread(names(&files)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn no_boot_id_no_marker() {
        // a report whose boot_id is empty (matching an empty boot_id): stop at read, nothing written
        let (d, p, files) = node("bootid");
        fs::write(d.join("proc/sys/kernel/random/boot_id"), b"\n").unwrap();
        fs::write(d.join(VAR_BIND_REPORT), OK.replace("boot_id=b1", "boot_id=")).unwrap();
        let f = run(&p, true, &mut |_| Ok(())).unwrap_err();
        assert_eq!((f.step, f.class), (Step::Read, "boot-id-missing"));
        for x in [TLS_DIR, KEPT_DIR, CONSUMED] {
            assert!(!p.foilbird_state.join(x).exists(), "{x}");
        }
        assert_eq!(on_esp(&p), names(&files));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn same_boot_again_never_imports() {
        // apply-boot run twice in the boot that created /var: the second run sees the state on /var
        let (d, p, files) = node("again");
        assert!(matches!(run_ok(&p), Outcome::Consumed(_)));
        assert_eq!(run_ok(&p), Outcome::Absent);
        put(&p, &files);
        assert_eq!(run_ok(&p), Outcome::RemovedUnread(names(&files)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn invalid_bridge_writes_nothing() {
        let cases: Vec<(&str, Box<dyn Fn(&mut Files)>, &str)> = vec![
            ("key of another certificate", Box::new(|f: &mut Files| f[1].1 = rcgen::KeyPair::generate().unwrap().serialize_pem().into_bytes()), "bridge-invalid"),
            ("certificate not PEM", Box::new(|f: &mut Files| f[0].1 = b"x".to_vec()), "bridge-invalid"),
            ("client CA not a certificate", Box::new(|f: &mut Files| f[2].1 = f[1].1.clone()), "bridge-invalid"),
            ("no client CA", Box::new(|f: &mut Files| { f.remove(2); }), "bridge-tls-missing"),
            ("invalid host name", Box::new(|f: &mut Files| f[3].1 = b"-x-\n".to_vec()), "bridge-invalid"),
            ("file too large", Box::new(|f: &mut Files| f[4].1 = vec![b'a'; config::MAX_BRIDGE_TLS_FILE as usize + 1]), "bridge-unreadable"),
        ];
        for (i, (name, change, class)) in cases.into_iter().enumerate() {
            let (d, p, mut files) = node(&format!("invalid{i}"));
            for (n, _) in &files {
                fs::remove_file(p.esp_bridge.join(n)).unwrap();
            }
            change(&mut files);
            put(&p, &files);
            let mut seen = Vec::new();
            let f = run(&p, true, &mut |s| {
                seen.push(s);
                Ok(())
            })
            .unwrap_err();
            assert_eq!((f.step, f.class), (Step::Read, class), "{name}: {}", f.detail);
            assert!(seen.is_empty(), "{name}");
            for x in [TLS_DIR, KEPT_DIR, CONSUMED] {
                assert!(!p.foilbird_state.join(x).exists(), "{name}: {x}");
            }
            assert_eq!(on_esp(&p), names(&files), "{name}: the ESP keeps the bridge");
            assert!(failed_line(&f).starts_with(&format!("foilbird: bridge on the ESP: {class} at step read")));
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn marker_format() {
        let files: Files = vec![("agent.tls-cert", b"c".to_vec()), ("node.hostname", b"h\n".to_vec())];
        let t = marker_text("b1", &files);
        assert_eq!(t, format!("version=1\nboot_id=b1\nsha256 agent.tls-cert {}\nsha256 node.hostname {}\n", sha256_hex(b"c"), sha256_hex(b"h\n")));
        let l = parse_marker(&t).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l["node.hostname"], sha256_hex(b"h\n"));
        // anything else is unreadable
        for bad in [
            t.replace("version=1", "version=2"),
            t.replace("boot_id=b1\n", ""),
            t.replace("boot_id=b1", "boot_id="),
            format!("{t}sha256 node.hostname {}\n", sha256_hex(b"h\n")),
            t.replace(&sha256_hex(b"c"), &sha256_hex(b"c").to_uppercase()),
            t.replace(&sha256_hex(b"c"), "00"),
            format!("{t}extra\n"),
            String::new(),
        ] {
            assert_eq!(parse_marker(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn non_regular_and_symlink_bridge_files_refused() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        enum Kind {
            SymlinkValid,
            SymlinkBroken,
            Directory,
            Fifo,
        }

        for (i, (label, kind)) in [
            ("symlink to valid file", Kind::SymlinkValid),
            ("broken symlink", Kind::SymlinkBroken),
            ("directory", Kind::Directory),
            ("fifo", Kind::Fifo),
        ]
        .into_iter()
        .enumerate()
        {
            let (d, p, files) = node(&format!("nonreg{i}"));
            let target_name = config::NODE_HOSTNAME;
            let orig = fs::read(p.esp_bridge.join(target_name)).unwrap();
            fs::remove_file(p.esp_bridge.join(target_name)).unwrap();
            let path = p.esp_bridge.join(target_name);
            match kind {
                Kind::SymlinkValid => {
                    let real = d.join("real-hostname");
                    fs::write(&real, &orig).unwrap();
                    symlink(&real, &path).unwrap();
                }
                Kind::SymlinkBroken => {
                    symlink(d.join("does-not-exist"), &path).unwrap();
                }
                Kind::Directory => {
                    fs::create_dir(&path).unwrap();
                }
                Kind::Fifo => {
                    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "{label}");
                }
            }
            let mut seen = Vec::new();
            let f = run(&p, true, &mut |s| {
                seen.push(s);
                Ok(())
            })
            .unwrap_err();
            assert_eq!((f.step, f.class), (Step::Read, "bridge-unreadable"), "{label}: {}", f.detail);
            assert!(seen.is_empty(), "{label}");
            for x in [TLS_DIR, KEPT_DIR, CONSUMED] {
                assert!(!p.foilbird_state.join(x).exists(), "{label}: {x}");
            }
            assert_eq!(on_esp(&p), names(&files), "{label}: ESP entry must remain detected and untouched");
            let _ = fs::remove_dir_all(&d);
        }

        // Later boot with a valid marker: a symlink replacing a consumed file must not be read or unlinked.
        let (d, p, files) = node("nonreg-later");
        assert!(matches!(run_ok(&p), Outcome::Consumed(_)));
        later_boot(&d);
        put(&p, &files);
        fs::remove_file(p.esp_bridge.join(config::NODE_HOSTNAME)).unwrap();
        let real = d.join("real-hostname");
        fs::write(&real, &files[3].1).unwrap();
        symlink(&real, p.esp_bridge.join(config::NODE_HOSTNAME)).unwrap();
        assert_eq!(run_ok(&p), Outcome::Kept(Mismatch::Differs));
        assert_eq!(on_esp(&p), names(&files));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn read_capped_enforces_exact_limit_and_regular_files() {
        let (d, _p, _files) = node("readcap");
        let exact = d.join("exact");
        fs::write(&exact, vec![b'a'; 16]).unwrap();
        assert_eq!(read_capped(&exact, 16).unwrap().len(), 16);
        let err = read_capped(&exact, 15).unwrap_err();
        assert!(err.to_string().contains("larger than 15 bytes"), "{err}");
        let _ = fs::remove_dir_all(&d);
    }
}
