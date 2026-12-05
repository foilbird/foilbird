// SPDX-License-Identifier: Apache-2.0
//! foil-agent — node agent (PoC, v0).
//!
//!   foil-agent serve [--listen ADDR]     gRPC API over mTLS
//!   foil-agent apply-boot                render configuration at boot
//!   foil-agent boot-check [--timeout S]  health gate for boot-complete.target
//!   foil-agent wait-time-sync [--timeout S]  before the first join: wait for the clock
//!   foil-agent var-report                why /var was not opened (foil-var-report.service)
//!   foil-agent serve --no-var            diagnostics only, when /var is not mounted (foil-agent-novar.service)
//!   foil-agent version

use foil_agent::config::{self, Paths};
use foil_agent::{bridge, pb, server, system, update};
use std::sync::Arc;
use pb::{CheckStatus, ConfigSource};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    foil_agent::logfmt::init();   // `<N>` priority prefix when stdout is the journal (audit WARN = priority 4)
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths = Paths::from_env();
    let r = match args.first().map(String::as_str) {
        Some("serve") => serve(&paths, &args).await,
        Some("apply-boot") => apply_boot(&paths).await,
        Some("boot-check") => return boot_check(&paths, &args).await,
        Some("wait-time-sync") => return wait_time_sync(&paths, &args).await,
        Some("var-report") => var_report(&paths),
        Some("var-absent") => return var_absent(&paths, &args),
        Some("novar-allowed") => return novar_allowed(&paths),
        Some("version") => {
            let f: Vec<&str> = [(ESP_BRIDGE_TLS, "esp-bridge-tls"), (config::LAB_CRASH_POINTS, "lab-crash-points")].iter().filter(|(on, _)| *on).map(|(_, n)| *n).collect();
            println!("foil-agent {} features: {}", env!("CARGO_PKG_VERSION"), if f.is_empty() { "-".to_string() } else { f.join(",") });
            Ok(())
        }
        _ => Err("usage: foil-agent serve|apply-boot|boot-check|wait-time-sync|var-report|var-absent|novar-allowed|version (serve --no-var: diagnostics only, /var not mounted)".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

type Res = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const TLS_CERT: &str = "agent.tls-cert";
/// Lab build only (feature `esp-bridge-tls`): TLS material may also come from the ESP bridge.
const ESP_BRIDGE_TLS: bool = cfg!(feature = "esp-bridge-tls");

/// Directory with agent.tls-cert, agent.tls-key and agent.tls-ca: --tls-dir (serve passes the bridge's TLS on /var here
/// once the bridge was consumed), the ESP bridge directory only in a lab build. Never systemd credentials: the units
/// import none and the kernel command line forbids importing them.
fn tls_dir(arg: Option<PathBuf>, esp: &std::path::Path) -> Result<PathBuf, String> {
    let esp_dir = ESP_BRIDGE_TLS.then(|| esp.to_path_buf());
    if let Some(d) = [arg, esp_dir].into_iter().flatten().find(|d| d.join(TLS_CERT).exists()) {
        return Ok(d);
    }
    if !ESP_BRIDGE_TLS && esp.join(TLS_CERT).exists() {
        return Err(format!(
            "no TLS material: {} on the ESP is not read here, this build has no ESP fallback (lab feature esp-bridge-tls); \
             the bridge is read only in the boot that created /var",
            esp.join(TLS_CERT).display()
        ));
    }
    Err(if ESP_BRIDGE_TLS {
        format!("no TLS material: --tls-dir, the bridge on /var or {}", esp.display())
    } else {
        "no TLS material: --tls-dir or the bridge on /var".into()
    })
}

/// Bridge configuration files read by apply-boot when nothing is persisted.
const BRIDGE_FILES: [&str; 5] = [config::NODE_HOSTNAME, config::NODE_NETWORK, config::K8S_JOIN, config::K8S_LABELS, config::K8S_TAINTS];

/// Where apply-boot reads the bridge configuration when the bridge was not consumed (none on /var). Lab build (`lab`,
/// feature esp-bridge-tls): the ESP bridge directory, as before. Product build: nowhere (None); bridge files on the ESP
/// are returned as ignored (for the journal): outside the boot that created /var they are never read.
fn bridge_source(esp: &std::path::Path, lab: bool) -> (Option<PathBuf>, Vec<&'static str>) {
    if lab {
        return (Some(esp.to_path_buf()), Vec::new());
    }
    (None, BRIDGE_FILES.into_iter().filter(|n| esp.join(n).exists()).collect())
}

/// Bridge files on the ESP (bridge::run): the boot that created /var reads them, keeps them on /var, writes the marker and
/// removes them from the ESP; any other boot never reads them, and with the marker present removes them only when they
/// are exactly the consumed ones. One console line by class. Lab build (esp-bridge-tls): the same, and where the product
/// leaves the bridge unread the lab still reads the ESP in every boot, as before.
fn esp_bridge(paths: &Paths) {
    let var_mounted = paths.live && system::var_mounted();
    let mut after = |s: bridge::Step| {
        if let Some(point) = s.crash_point() {
            config::lab_crash(paths, point);
        }
        Ok::<(), std::io::Error>(())
    };
    match bridge::run(paths, var_mounted, &mut after) {
        Ok(bridge::Outcome::NotRead(why)) if ESP_BRIDGE_TLS => {
            tracing::info!(class = why.class(), "lab build: the ESP bridge is read in every boot; the product would not read it")
        }
        Ok(o) => {
            if let Some(line) = o.line() {
                println!("{line}");
                tracing::info!(outcome = ?o, "bridge on the ESP");
            }
        }
        Err(f) => {
            println!("{}", bridge::failed_line(&f));
            tracing::error!(step = f.step.name(), class = f.class, detail = %f.detail, "bridge on the ESP: stopped");
        }
    }
}

/// At boot: the configuration applied through the API (persisted in /var)
/// wins; otherwise the temporary bridge credentials are used as is.
async fn apply_boot(paths: &Paths) -> Res {
    // before anything else: the bridge of the boot that created /var is kept on /var and leaves the ESP; any other boot
    // leaves an offline-placed bridge unread, with the class line
    esp_bridge(paths);
    if let Some(p) = config::load(paths, false) {
        let errs = config::validate(&p.config);
        if !errs.is_empty() {
            return Err(format!("persisted config invalid: {} errors", errs.len()).into());
        }
        server::apply_live(paths, &p.config, p.generation, true).await?;
        config::write_atomic(&paths.config_dir.join("source"), b"api\n", 0o644)?;
        server::record_booted_k8s(paths, p.config.k8s.as_ref())?;
        tracing::info!(generation = p.generation, "applied persisted config");
        return Ok(());
    }
    // The bridge: kept on /var by the boot that created it (bridge::run); plain files on the ESP in
    // /boot/loader/foilbird/<name> in every boot only in a lab build. No systemd credentials.
    // the k8s section of a bridge boot counts as none, as before (the first Apply with k8s asks for a reboot)
    server::record_booted_k8s(paths, None)?;
    // the bridge consumed in the boot that created /var (kept on /var, marker present) wins over every other source
    let (src, ignored) = match bridge::var_config_dir(paths) {
        Some(d) => (Some(d), Vec::new()),
        None => bridge_source(&paths.esp_bridge, ESP_BRIDGE_TLS),
    };
    if !ignored.is_empty() {
        tracing::warn!(
            dir = %paths.esp_bridge.display(),
            files = %ignored.join(","),
            "bridge configuration on the ESP not read: only the boot that created /var reads it (lab feature esp-bridge-tls: every boot)"
        );
    }
    let bridge = match &src {
        Some(d) => {
            tracing::info!(source = %d.display(), "bridge source");
            config::read_bridge(d)?
        }
        None => None,
    };
    match bridge {
        Some(b) => {
            config::install(paths, &b.files, 1, &[])?;
            config::install_hosts(paths, &[])?;
            config::set_hostname_syscall(paths, &b.hostname)?;
            config::write_atomic(&paths.config_dir.join("source"), b"bridge\n", 0o644)?;
            tracing::info!(files = b.files.len(), "applied bridge credentials");
        }
        None => {
            config::install_hosts(paths, &[])?;
            tracing::info!("no configuration: neither persisted nor bridge");
        }
    }
    Ok(())
}

fn load_state(paths: &Paths) -> server::State {
    if let Some(p) = config::load(paths, true) {
        let booted_k8s = server::booted_k8s(paths, Some(&p.config));
        return server::State { generation: p.generation, config: Some(p.config), source: ConfigSource::Api, booted_k8s };
    }
    let booted_k8s = server::booted_k8s(paths, None);
    if system::read_trim(paths.config_dir.join("source")) == "bridge" {
        return server::State { generation: 1, config: None, source: ConfigSource::Bridge, booted_k8s };
    }
    server::State { generation: 0, config: None, source: ConfigSource::None, booted_k8s }
}

/// Release channel, release key and version floor come from the image (and
/// the agent's own state), never from the API caller.
fn stager(paths: &Paths) -> Arc<update::Stager> {
    let osr = system::os_release();
    // Floor: max(/var/lib/foilbird/min_version written by the image's raise unit, FOILBIRD_MIN_VERSION), read on every
    // use (update::Policy::floor). The agent never writes it.
    let min_version = osr.get("FOILBIRD_MIN_VERSION").cloned().unwrap_or_default();
    Arc::new(update::Stager {
        channel: update::channel_from_image(std::path::Path::new("/usr/lib/foil-agent/channel")),
        channel_override: Default::default(),
        platform: Arc::new(server::LivePlatform { run_dir: paths.run_dir.clone() }),
        policy: update::Policy {
            image_id: osr.get("IMAGE_ID").cloned().unwrap_or_default(),
            booted: osr.get("IMAGE_VERSION").cloned().unwrap_or_default(),
            min_version: if min_version.is_empty() { "0".into() } else { min_version },
            foilbird_state: Some(paths.foilbird_state.clone()),
            // systemd 257 reads import-pubring.gpg, 259 also .pgp; the image ships both
            keyring: Arc::new(
                std::fs::read("/usr/lib/systemd/import-pubring.gpg")
                    .or_else(|_| std::fs::read("/usr/lib/systemd/import-pubring.pgp"))
                    .unwrap_or_default(),
            ),
            max_file: 8 << 30,
            download_deadline: update::DOWNLOAD_DEADLINE,
            booted_epoch: osr.get("FOILBIRD_PCR_EPOCH").and_then(|e| e.parse().ok()),
            // the same sign as var-selfenroll (the link is not visible here: PrivateDevices=yes), or a LUKS2 dm uuid
            var_luks2: system::var_luks() || system::var_protection() == pb::VarProtection::Luks2Tpm2,
            header_report: Some(PathBuf::from(update::HEADER_REPORT)),
            boot_id: system::read_trim("/proc/sys/kernel/random/boot_id"),
        },
        staging_root: paths.state_dir.join("staging"),
        state: Default::default(),
    })
}

/// foil-var-report.service (only when /var is not mounted): the cause into /run/foilbird/var-unlock (root only, for
/// GetHealth), the class and the code on stdout (journal and console).
fn var_report(paths: &Paths) -> Res {
    let root = paths.run_dir.parent().and_then(|p| p.parent()).unwrap_or(std::path::Path::new("/")).to_path_buf();
    let (code, class, detail) = system::var_unlock_cause(&root);
    config::write_atomic(&paths.run_dir.join("var-unlock"), system::var_unlock_report(code, class, &detail).as_bytes(), 0o600)?;
    println!("{}", system::var_unlock_line(&root, code, class));
    Ok(())
}

/// foil-var-absent.service (after foil-repart, before sysinit), from create's var= of this boot (system::var_absent_action):
///   absent   no var partition this boot: runtime mask of var.mount, foil-var-unlock and foil-var-plain-refused, then
///            daemon-reload, then cancel the pending jobs of the two var devices (this order: without the reload the mask
///            does not apply and a new device job is queued; the reload re-runs the generators and re-pulls var.mount,
///            which is masked by then). Prints LoadState and FragmentPath of each masked unit; a unit not masked after
///            the reload fails the service.
///   unknown  create could not count the var partitions: no mask, the boot waits as before; one console line.
///   else     nothing.
/// `--check` (ExecCondition): exit 0 for absent and unknown, 1 otherwise (the service is skipped).
fn var_absent(paths: &Paths, args: &[String]) -> ExitCode {
    let root = paths.run_dir.parent().and_then(|p| p.parent()).unwrap_or(std::path::Path::new("/")).to_path_buf();
    let a = system::var_absent_action(&root);
    if args.iter().any(|x| x == "--check") {
        return if a == system::VarAbsent::Nothing { ExitCode::from(1) } else { ExitCode::SUCCESS };
    }
    match a {
        system::VarAbsent::Nothing => ExitCode::SUCCESS,
        system::VarAbsent::Wait { code, reason } => {
            println!("{}", system::var_unknown_console(code, &reason));
            ExitCode::SUCCESS
        }
        system::VarAbsent::Mask => match var_absent_mask() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!("{e}");
                ExitCode::FAILURE
            }
        },
    }
}

/// foil-agent-novar.service ExecCondition: exit 0 when the diagnostics API may start this boot, 1 when foil-var-bind
/// refused for PCR 12 (system::novar_allowed); the unit is then skipped.
fn novar_allowed(paths: &Paths) -> ExitCode {
    let root = paths.run_dir.parent().and_then(|p| p.parent()).unwrap_or(std::path::Path::new("/")).to_path_buf();
    // silent: the console line of this case is foil-var-report's (one place)
    if system::novar_allowed(&root) { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

/// systemctl <args>; its stdout, or an error with the status and stderr.
fn systemctl(args: &[&str]) -> Result<String, String> {
    let o = std::process::Command::new("/usr/bin/systemctl").args(args).output().map_err(|e| format!("systemctl {}: {e}", args.join(" ")))?;
    if !o.status.success() {
        return Err(format!("systemctl {}: {}: {}", args.join(" "), o.status, String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn var_absent_mask() -> Res {
    let mut mask = vec!["--runtime", "--no-reload", "mask"];
    mask.extend(system::VAR_ABSENT_MASK);
    systemctl(&mask)?;
    systemctl(&["daemon-reload"])?;
    // a job may finish between the listing and its cancel: each cancel on its own, a failure is printed, not fatal
    let jobs = system::jobs_of(&systemctl(&["list-jobs", "--no-legend", "--plain"])?, &system::VAR_DEVICES);
    let mut cancelled = Vec::new();
    for j in jobs {
        match systemctl(&["cancel", &j]) {
            Ok(_) => cancelled.push(j),
            Err(e) => println!("foilbird: no var partition: cancel of job {j}: {e}"),
        }
    }
    let mut bad = Vec::new();
    for u in system::VAR_ABSENT_MASK {
        let (load, frag) = system::load_and_fragment(&systemctl(&["show", "-p", "LoadState", "-p", "FragmentPath", u])?);
        println!("{}", system::var_absent_unit_line(u, &load, &frag));
        if load != "masked" {
            bad.push(u);
        }
    }
    println!("{}", system::var_absent_console(&cancelled));
    if bad.is_empty() { Ok(()) } else { Err(format!("not masked after daemon-reload: {}", bad.join(" ")).into()) }
}

async fn serve(paths: &Paths, args: &[String]) -> Res {
    // Without /var (foil-agent-novar.service): diagnostics only; the agent's state lives under /run, nothing on /var is
    // read or written, and every RPC but GetInfo, GetHealth, ReadJournal, ReadKernelLog and Reboot is refused.
    if args.iter().any(|a| a == "--no-var") {
        server::set_no_var();
        let mut p = paths.clone();
        p.state_dir = paths.run_dir.join("novar/foil-agent");
        p.foilbird_state = paths.run_dir.join("novar/foilbird");
        std::fs::create_dir_all(&p.state_dir)?;
        let listen = arg_value(args, "--listen").unwrap_or_else(|| "[::]:7443".into()).parse()?;
        // the bridge's TLS lives on /var: without it only --tls-dir or (lab) the ESP; foil-agent-novar does not start without
        // TLS (novar-allowed), so this is reached on a node only in a lab build
        let dir = tls_dir(arg_value(args, "--tls-dir").map(PathBuf::from), &p.esp_bridge)?;
        tracing::warn!(tls = %dir.display(), "/var is not mounted: serving diagnostics only");
        let shutdown = async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
            tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        };
        let state = server::State { generation: 0, config: None, source: ConfigSource::None, booted_k8s: server::booted_k8s(&p, None) };
        return server::run(p.clone(), state, stager(&p), None, listen, &dir, shutdown).await;
    }
    let listen = arg_value(args, "--listen").unwrap_or_else(|| "[::]:7443".into()).parse()?;
    // --tls-dir, then the TLS material the bridge left on /var (only with the marker), then (lab) the ESP
    let arg = arg_value(args, "--tls-dir").map(PathBuf::from).or_else(|| bridge::var_tls_dir(paths));
    let dir = tls_dir(arg, &paths.esp_bridge)?;
    tracing::info!(tls = %dir.display(), "TLS material");
    let shutdown = async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    };
    let st = stager(paths);
    st.remove_unfinished();
    let (p, id, booted) = (paths.clone(), st.policy.image_id.clone(), st.policy.booted.clone());
    let rb = tokio::task::spawn_blocking(move || {
        let boot_id = system::read_trim("/proc/sys/kernel/random/boot_id");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        foil_agent::rollback::evaluate(&p, &id, &booted, &boot_id, now)
    })
    .await?;
    server::run(paths.clone(), load_state(paths), st, rb, listen, &dir, shutdown).await
}

/// Reported by GetHealth but not part of the boot gate: they depend on the
/// environment, not on the booted image. An unreachable NTP server, a missing
/// router or a unit that has nothing to do with the image must not roll back
/// every node that updates meanwhile. Their checks return WARN, never FAIL,
/// so this list only keeps the PENDING states of time-synced out of the gate.
/// The control plane's apiserver (CP v0) is reported too: it depends on etcd and the cluster, not only on the image.
// var-key-slots: unknown key material on /var is an incident, not a broken release
// esp-writable: a read-only or unmountable ESP is the node's disk, not the booted release
const NOT_GATING: &[&str] = &["time-synced", "network-online", "no-failed-units", "apiserver", "var-key-slots", "esp-writable"];

/// ExecStartPre of the first join (owner policy: the first join needs a
/// synchronized clock; certificates and the bootstrap token have validity
/// windows). Exit 0 once the kernel clock is synchronized; after the timeout
/// record the reason for GetHealth (time-synced FAIL) and exit non-zero, so
/// the join unit retries (Restart=on-failure).
async fn wait_time_sync(paths: &Paths, args: &[String]) -> ExitCode {
    let timeout = arg_value(args, "--timeout").and_then(|s| s.parse().ok()).unwrap_or(120u64);
    let result = paths.run_dir.join(system::TIME_WAIT_RESULT);
    let start = Instant::now();
    let mut logged = false;
    loop {
        if system::clock_synced() {
            let _ = std::fs::remove_file(&result);
            tracing::info!("time-sync: clock synchronized after {}s; {}", start.elapsed().as_secs(), system::ntp_servers().await);
            return ExitCode::SUCCESS;
        }
        if !logged {
            tracing::info!("time-sync: first join waits up to {timeout}s for the clock; {}", system::ntp_servers().await);
            logged = true;
        }
        if start.elapsed() >= Duration::from_secs(timeout) {
            let servers = system::ntp_servers().await;
            let _ = config::write_atomic(&result, format!("not synchronized within {timeout}s\n").as_bytes(), 0o644);
            tracing::error!("time-sync: clock not synchronized within {timeout}s, first join blocked; {servers}");
            return ExitCode::FAILURE;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Exit status of boot-check on a committed entry without /var, or with var-selfenroll failed: `SuccessExitStatus=3` in
/// foil-boot-check.service.
const BOOT_CHECK_NO_VAR: u8 = 3;

/// A counted boot (systemd-boot boot counting): the LoaderBootCountPath EFI variable, as in
/// systemd-bless-boot.service.d/50-foil-counted-only.conf.
fn boot_counted() -> bool {
    std::path::Path::new("/sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f").exists()
}

/// Failures that waiting cannot fix: the image itself is wrong (or its kubelet crash-loops on a joined node;
/// or an NVIDIA GPU is on PCI and the driver did not load; or the early boot phase left no token of the booted epoch
/// opening /var: the record is written once per boot, before sysinit).
fn hard_failure(checks: &[pb::HealthCheck]) -> bool {
    hard_failure_except(checks, "")
}

/// A hard failure of a check other than `but`.
fn hard_failure_except(checks: &[pb::HealthCheck], but: &str) -> bool {
    checks.iter().any(|c| {
        c.status == CheckStatus::Fail as i32 && c.name != but && matches!(c.name.as_str(), "usr-verity" | "var-mounted" | "var-selfenroll" | "kubelet-crashloop" | "gpu")
    })
}

/// Exit 0 when every required check passes; non-zero on a failure or when
/// the timeout expires with checks still pending. The unit maps a failure
/// to FailureAction=reboot, so boot counting eventually rolls back.
async fn boot_check(paths: &Paths, args: &[String]) -> ExitCode {
    let timeout = arg_value(args, "--timeout").and_then(|s| s.parse().ok()).unwrap_or(300u64);
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let profile = {
        let has_k8s = paths.config_dir.join(config::K8S_JOIN).exists() || paths.config_dir.join(config::K8S_INIT).exists();
        system::profile(&system::os_release(), has_k8s)
    };
    let result = |s: &str| {
        let _ = config::write_atomic(&paths.run_dir.join("boot-check.result"), format!("{s}\n").as_bytes(), 0o644);
    };
    let _ = std::fs::remove_file(paths.run_dir.join("boot-check.result"));
    let mut last: Option<String> = None;
    loop {
        let all = system::health_in(profile, &paths.run_dir).await;
        // First join blocked by the clock (wait timed out): kubelet cannot come up, and
        // that is the environment, not the image; rebooting would not fix NTP.
        let join_blocked = all.iter().any(|c| c.name == "time-synced" && c.status == CheckStatus::Fail as i32);
        let checks: Vec<_> = all
            .into_iter()
            .filter(|c| !NOT_GATING.contains(&c.name.as_str()) && !(join_blocked && c.name == "kubelet-healthy"))
            .collect();
        if join_blocked {
            tracing::warn!("boot-check: kubelet-healthy not gated, first join blocked by time sync");
        }
        let overall = system::overall(&checks);
        let summary: Vec<String> = checks
            .iter()
            .map(|c| format!("{}={}", c.name, CheckStatus::try_from(c.status).map(|s| s.as_str_name()).unwrap_or("?")))
            .collect();
        match overall {
            // WARN never gates the boot
            CheckStatus::Pass | CheckStatus::Warn => {
                tracing::info!("boot-check PASS: {}", summary.join(" "));
                result("PASS");
                return ExitCode::SUCCESS;
            }
            CheckStatus::Fail if hard_failure(&checks) || Instant::now() >= deadline => {
                // /var not opened (foil-var-report wrote why): the console gets the class and the code only, the
                // detail is in GetHealth
                let var = system::read_var_unlock(&paths.run_dir.join("var-unlock")).filter(|_| {
                    checks.iter().any(|c| c.name == "var-mounted" && c.status == CheckStatus::Fail as i32)
                });
                for c in checks.iter().filter(|c| c.status == CheckStatus::Fail as i32) {
                    match &var {
                        Some((code, class, _)) if c.name == "var-mounted" => {
                            let root = paths.run_dir.parent().and_then(|p| p.parent()).unwrap_or(std::path::Path::new("/"));
                            tracing::error!("boot-check FAIL var-mounted: {}", system::var_unlock_line(root, *code, class))
                        }
                        _ => tracing::error!("boot-check FAIL {}: {}", c.name, c.detail),
                    }
                }
                result("FAIL");
                // without /var a reboot would not open it on a committed entry (no boot counter), nor on an assessed one
                // for a node reason of foil-var-bind: exit status 3 (success for the unit, no FailureAction), the node
                // stays up for diagnostics. On an assessed entry the no-bless flag is written first, so systemd-bless-boot
                // is skipped and the entry is not marked good; if the flag cannot be written, fail (reboot) instead
                if let Some((code, _, _)) = &var {
                    let root = paths.run_dir.parent().and_then(|p| p.parent()).unwrap_or(std::path::Path::new("/"));
                    let counted = boot_counted();
                    match system::no_var_decide(root, counted) {
                        Ok(true) if !counted => {
                            tracing::error!("boot-check: committed entry, /var not opened (code {code}): no reboot, diagnostics only");
                            return ExitCode::from(BOOT_CHECK_NO_VAR);
                        }
                        Ok(true) => {
                            tracing::error!("boot-check: assessed entry, /var not opened for a node reason (code {code}): no reboot, not blessed, diagnostics only");
                            return ExitCode::from(BOOT_CHECK_NO_VAR);
                        }
                        Ok(false) => {}
                        Err(e) => tracing::error!("boot-check: no-bless flag not written ({e}): failing instead"),
                    }
                }
                // var-selfenroll (docs/disk-encryption.md, /run/foilbird/var-epoch/early): on a counted entry
                // the failure rolls back (the previous release's token is not wiped: raise did not run); on a committed
                // entry there is no previous release to go back to and a reboot would loop: exit status 3, an incident;
                // only when it is the only hard failure of this boot (with another one, that one's way: failing)
                if let Some(c) = checks.iter().find(|c| c.name == "var-selfenroll" && c.status == CheckStatus::Fail as i32) {
                    let class = c.detail.split(": ").next().unwrap_or("");
                    let other = hard_failure_except(&checks, "var-selfenroll");
                    if system::selfenroll_decide(boot_counted(), CheckStatus::Fail, other) == system::SelfenrollDecision::NoReboot {
                        tracing::error!("boot-check: committed entry, var-selfenroll {class}: no reboot, incident");
                        return ExitCode::from(BOOT_CHECK_NO_VAR);
                    }
                    if other {
                        tracing::error!("boot-check: var-selfenroll {class} with another hard failure: failing");
                    } else {
                        tracing::error!("boot-check: counted entry, var-selfenroll {class}: failing, the tries roll back");
                    }
                }
                return ExitCode::FAILURE;
            }
            _ if Instant::now() >= deadline => {
                tracing::error!("boot-check timeout after {timeout}s: {}", summary.join(" "));
                result("FAIL");
                return ExitCode::FAILURE;
            }
            _ => {
                if last.as_deref() != Some(summary.join(" ").as_str()) {
                    tracing::info!("boot-check waiting: {}", summary.join(" "));
                    last = Some(summary.join(" "));
                }
                tokio::time::sleep(Duration::from_secs(5)).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_with_cert(root: &std::path::Path, name: &str) -> PathBuf {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(TLS_CERT), "x").unwrap();
        d
    }

    #[test]
    fn tls_dir_sources() {
        let root = std::env::temp_dir().join(format!("foil-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let esp = dir_with_cert(&root, "esp");
        let var = dir_with_cert(&root, "var");
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        // --tls-dir (or the bridge's TLS on /var, which serve passes the same way) wins over the ESP in both builds
        assert_eq!(tls_dir(Some(var.clone()), &esp).unwrap(), var);
        // no credentials any more: only the ESP of a lab build is left
        let r = tls_dir(None, &esp);
        if ESP_BRIDGE_TLS {
            assert_eq!(r.unwrap(), esp);
        } else {
            let e = r.unwrap_err();
            assert!(e.contains("not read here") && e.contains("this build has no ESP fallback"), "{e}");
            assert!(!e.contains("ImportCredential"), "{e}");
        }
        let r = tls_dir(Some(empty.clone()), &esp);
        assert_eq!(r.is_ok(), ESP_BRIDGE_TLS, "an argument without a certificate does not count");
        let e = tls_dir(None, &empty).unwrap_err();
        assert!(e.starts_with("no TLS material") && e.contains("the bridge on /var") && !e.contains("ImportCredential"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_source_by_build() {
        let root = std::env::temp_dir().join(format!("foil-bridge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (esp, empty) = (root.join("esp"), root.join("empty"));
        for d in [&esp, &empty] {
            std::fs::create_dir_all(d).unwrap();
        }
        for n in [config::NODE_HOSTNAME, config::K8S_JOIN] {
            std::fs::write(esp.join(n), "x").unwrap();
        }
        // lab build: the ESP in every boot
        assert_eq!(bridge_source(&esp, true), (Some(esp.clone()), vec![]));
        assert_eq!(bridge_source(&empty, true), (Some(empty.clone()), vec![]));
        // product build: nowhere (no credentials), files on the ESP reported as ignored
        assert_eq!(bridge_source(&esp, false), (None, vec![config::NODE_HOSTNAME, config::K8S_JOIN]));
        assert_eq!(bridge_source(&empty, false), (None, vec![]));
        // this build
        assert_eq!(bridge_source(&esp, ESP_BRIDGE_TLS).0.is_some(), ESP_BRIDGE_TLS);
        let _ = std::fs::remove_dir_all(&root);
    }
}
