// SPDX-License-Identifier: Apache-2.0
//! The default output of `foilctl` (`-o table`): a table whose first column is NODE, the host of `--addr`, as talosctl
//! prints `get` and `services`; a reply that is one object with many fields (`info`, `config`) is a card of `KEY value`
//! lines with NODE first, as talosctl prints `service <id>`.
//!
//! Columns are aligned with spaces: every column but the last as wide as its widest cell plus 3 spaces (talosctl's
//! tabwriter), the last one not padded. Headers are upper case, a header of several words is joined by `-`, so a line
//! splits on whitespace into its columns (only the last column may hold spaces). An empty value is `-`; a control
//! character in a value (a newline in a detail) is a space, so a row is always one line. Enums print their name
//! without the enum's prefix (`CHECK_STATUS_PASS` -> `PASS`), an unknown value its number. Errors are not printed here:
//! they stay `Error: Status { .. }` on stderr whatever `-o`.
use crate::pb;

/// One cell: `-` when empty (or only spaces), every control character a space.
pub fn cell(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if t.trim().is_empty() {
        "-".into()
    } else {
        t
    }
}

/// Rows under a header (or, with no header, a card), aligned as described at the top of this module.
pub fn render(header: Option<&[&str]>, rows: &[Vec<String>]) -> String {
    let mut all: Vec<Vec<String>> = Vec::new();
    if let Some(h) = header {
        all.push(h.iter().map(|s| s.to_string()).collect());
    }
    all.extend(rows.iter().map(|r| r.iter().map(|c| cell(c)).collect::<Vec<String>>()));
    let n = all.iter().map(Vec::len).max().unwrap_or(0);
    let mut w = vec![0usize; n];
    for r in &all {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let mut out = String::new();
    for r in &all {
        for (i, c) in r.iter().enumerate() {
            out.push_str(c);
            if i + 1 < r.len() {
                out.push_str(&" ".repeat(w[i] - c.chars().count() + 3));
            }
        }
        out.push('\n');
    }
    out
}

/// A card: `KEY value` lines, NODE first.
fn card(node: &str, rows: Vec<(&str, String)>) -> String {
    let mut all = vec![vec!["NODE".to_string(), node.to_string()]];
    all.extend(rows.into_iter().map(|(k, v)| vec![k.to_string(), v]));
    render(None, &all)
}

/// The node of `--addr`: its host, without scheme, user, port and path (`https://[fd00::1]:7443` -> `fd00::1`).
pub fn node_of(addr: &str) -> String {
    let a = addr.split_once("://").map(|(_, r)| r).unwrap_or(addr);
    let a = a.split(|c: char| c == '/' || c == '?').next().unwrap_or(a);
    let a = a.rsplit_once('@').map(|(_, h)| h).unwrap_or(a);
    if let Some(r) = a.strip_prefix('[') {
        return r.split(']').next().unwrap_or(r).to_string();
    }
    a.rsplit_once(':').map(|(h, _)| h).unwrap_or(a).to_string()
}

/// Seconds as talosctl prints a duration: `4m24s`, `1h0m5s`, `2d3h0m0s`.
pub fn dur(s: i64) -> String {
    if s < 0 {
        return s.to_string();
    }
    let (d, h, m, x) = (s / 86400, s % 86400 / 3600, s % 3600 / 60, s % 60);
    let mut o = String::new();
    if d > 0 {
        o += &format!("{d}d");
    }
    if d > 0 || h > 0 {
        o += &format!("{h}h");
    }
    if d > 0 || h > 0 || m > 0 {
        o += &format!("{m}m");
    }
    o + &format!("{x}s")
}

/// An enum field by name without the enum's prefix, an unknown value by number.
macro_rules! en {
    ($t:ty, $v:expr, $p:literal) => {{
        let v: i32 = $v;
        match <$t>::try_from(v) {
            Ok(e) => e.as_str_name().strip_prefix($p).unwrap_or(e.as_str_name()).to_string(),
            Err(_) => v.to_string(),
        }
    }};
}

fn ver(v: &Option<pb::Version>) -> String {
    v.as_ref().map(|x| x.image_version.clone()).unwrap_or_default()
}

/// The table (or card) of a reply for the node `node`.
pub trait Table {
    fn table(&self, node: &str) -> String;
}

/// foilctl itself, for `info`: its version, the lab features it was built with, the sha256 of its binary.
pub struct Client {
    pub version: String,
    pub features: Vec<&'static str>,
    pub sha256: String,
}

/// This foilctl (the crate's version and features; the sha256 of /proc/self/exe, empty when it cannot be read).
pub fn client() -> Client {
    let mut features = Vec::new();
    if cfg!(feature = "esp-bridge-tls") {
        features.push("esp-bridge-tls");
    }
    if cfg!(feature = "lab-crash-points") {
        features.push("lab-crash-points");
    }
    Client { version: env!("CARGO_PKG_VERSION").into(), features, sha256: crate::system::self_sha256() }
}

/// The one WARNING line of `info` (stderr) when the agent's version is not the client's; none when they are equal or
/// one of them is unknown (empty). The exit status does not change.
pub fn version_warning(node: &str, agent: &str, client: &str) -> Option<String> {
    (!agent.is_empty() && !client.is_empty() && agent != client)
        .then(|| format!("WARNING: {node}: agent version {agent} is not the client version {client}"))
}

/// The card of `info`: the agent's facts and, beside its version and sha256, the client's (CLIENT: version and lab
/// features in parentheses).
pub fn info_card(r: &pb::GetInfoResponse, node: &str, me: &Client) -> String {
    let client = if me.features.is_empty() { me.version.clone() } else { format!("{} ({})", me.version, me.features.join(",")) };
    card(
        node,
        vec![
            ("HOSTNAME", r.hostname.clone()),
            ("VERSION", ver(&r.booted)),
            ("OS", r.os_id.clone()),
            ("KERNEL", r.kernel_release.clone()),
            ("AGENT", r.agent_version.clone()),
            ("AGENT-SHA256", r.agent_sha256.clone()),
            ("CLIENT", client),
            ("CLIENT-SHA256", me.sha256.clone()),
            ("API", r.api.clone()),
            ("PROFILE", en!(pb::Profile, r.profile, "PROFILE_")),
            ("MODE", en!(pb::AgentMode, r.mode, "AGENT_MODE_")),
            ("SECURE-BOOT", r.secure_boot.to_string()),
            ("TPM", r.tpm_present.to_string()),
            ("VAR", en!(pb::VarProtection, r.var_protection, "VAR_PROTECTION_")),
            ("CONFIG-GENERATION", r.config_generation.to_string()),
            ("UPTIME", dur(r.uptime_seconds)),
            ("MACHINE-ID", r.machine_id.clone()),
            ("BOOT-ID", r.boot_id.clone()),
        ],
    )
}

impl Table for pb::GetConfigResponse {
    fn table(&self, node: &str) -> String {
        let c = self.config.clone().unwrap_or_default();
        let ifaces: Vec<String> = c
            .network
            .map(|n| n.interfaces)
            .unwrap_or_default()
            .iter()
            .map(|i| {
                let id = match &i.r#match {
                    Some(pb::interface::Match::MacAddress(m)) => m.clone(),
                    Some(pb::interface::Match::Name(n)) => n.clone(),
                    None => "-".into(),
                };
                let mut s = format!("{id} {}", if i.dhcp4 { "dhcp".to_string() } else { i.addresses.join(",") });
                if !i.gateway4.is_empty() {
                    s += &format!(" via {}", i.gateway4);
                }
                s
            })
            .collect();
        let channel = c.update_channel.as_ref().map(|u| format!("{}{}", u.endpoint, u.prefix)).unwrap_or_default();
        let registries: Vec<String> = c
            .registries
            .iter()
            .map(|r| {
                let m: Vec<String> = r.mirrors.iter().map(|m| format!("{}{}", m.endpoint, m.prefix)).collect();
                format!("{}={}", r.registry, m.join("|"))
            })
            .collect();
        let hosts: Vec<String> = c.extra_host_entries.iter().map(|h| format!("{}={}", h.ip, h.hostnames.join("|"))).collect();
        let role = if self.config.is_some() { en!(pb::NodeRole, c.role, "NODE_ROLE_") } else { String::new() };
        card(
            node,
            vec![
                ("GENERATION", self.generation.to_string()),
                ("SOURCE", en!(pb::ConfigSource, self.source, "CONFIG_SOURCE_")),
                ("HOSTNAME", c.hostname.clone()),
                ("ROLE", role),
                ("INTERFACES", ifaces.join("; ")),
                ("K8S-ENDPOINT", c.k8s.as_ref().map(|k| k.api_server_endpoint.clone()).unwrap_or_default()),
                ("CHANNEL", channel),
                ("NTP", c.time.as_ref().map(|t| t.servers.join(",")).unwrap_or_default()),
                ("REGISTRIES", registries.join(",")),
                ("HOSTS", hosts.join(",")),
            ],
        )
    }
}

/// The boot of a health or update-status reply in one cell: confirmation, entry, tries left, rollback.
fn boot_cell(b: &Option<pb::BootState>) -> String {
    let Some(b) = b else { return String::new() };
    let mut s = format!("boot {}", en!(pb::BootConfirmation, b.confirmation, "BOOT_CONFIRMATION_"));
    if !b.entry.is_empty() {
        s += &format!(", entry {}", b.entry);
    }
    if b.tries_left >= 0 {
        s += &format!(", tries left {}", b.tries_left);
    }
    if let Some(r) = &b.rollback {
        s += &format!(", rolled back from {} to {}", cell(&ver(&r.from)), cell(&ver(&r.to)));
    }
    s
}

impl Table for pb::GetHealthResponse {
    /// One row per check, then the row `overall` with the boot in its DETAIL.
    fn table(&self, node: &str) -> String {
        let mut rows: Vec<Vec<String>> = self
            .checks
            .iter()
            .map(|c| vec![node.to_string(), c.name.clone(), en!(pb::CheckStatus, c.status, "CHECK_STATUS_"), c.detail.clone()])
            .collect();
        rows.push(vec![node.to_string(), "overall".into(), en!(pb::CheckStatus, self.overall, "CHECK_STATUS_"), boot_cell(&self.boot)]);
        render(Some(&["NODE", "NAME", "STATUS", "DETAIL"]), &rows)
    }
}

impl Table for pb::GetUpdateStatusResponse {
    /// PHASE is the stage phase, with its error when there is one (`FAILED:BAD_SIGNATURE`).
    fn table(&self, node: &str) -> String {
        let staged = self.slots.iter().find(|s| s.state == pb::SlotState::Staged as i32).map(|s| ver(&s.version)).unwrap_or_default();
        let phase = self
            .stage
            .as_ref()
            .map(|s| {
                let p = en!(pb::StagePhase, s.phase, "STAGE_PHASE_");
                if s.error == pb::StageError::None as i32 || s.error == pb::StageError::Unspecified as i32 {
                    p
                } else {
                    format!("{p}:{}", en!(pb::StageError, s.error, "STAGE_ERROR_"))
                }
            })
            .unwrap_or_default();
        let conf = self.boot.as_ref().map(|b| en!(pb::BootConfirmation, b.confirmation, "BOOT_CONFIRMATION_")).unwrap_or_default();
        render(
            Some(&["NODE", "BOOTED", "STAGED", "PHASE", "CONFIRMATION", "MIN-VERSION"]),
            &[vec![node.to_string(), ver(&self.booted), staged, phase, conf, ver(&self.min_version)]],
        )
    }
}

impl Table for pb::ApplyConfigResponse {
    fn table(&self, node: &str) -> String {
        render(Some(&["NODE", "GENERATION", "REBOOT-REQUIRED"]), &[vec![node.to_string(), self.generation.to_string(), self.reboot_required.to_string()]])
    }
}

impl Table for pb::RebootResponse {
    fn table(&self, node: &str) -> String {
        render(Some(&["NODE", "BOOT-ID"]), &[vec![node.to_string(), self.boot_id.clone()]])
    }
}

impl Table for pb::RollbackResponse {
    fn table(&self, node: &str) -> String {
        render(
            Some(&["NODE", "FROM", "TO", "BOOT-ID", "WARNING"]),
            &[vec![node.to_string(), ver(&self.from), ver(&self.to), self.boot_id.clone(), self.warning.clone()]],
        )
    }
}

impl Table for pb::RaiseMinVersionResponse {
    fn table(&self, node: &str) -> String {
        let (phase, detail) = self
            .raise
            .as_ref()
            .map(|k| (en!(pb::KeyOpPhase, k.phase, "KEY_OP_PHASE_"), k.detail.clone()))
            .unwrap_or_default();
        render(Some(&["NODE", "MIN-VERSION", "RAISE", "DETAIL"]), &[vec![node.to_string(), ver(&self.min_version), phase, detail]])
    }
}

impl Table for pb::PostSecureBootUpdateResponse {
    fn table(&self, node: &str) -> String {
        let (version, phase, detail) = self
            .post
            .as_ref()
            .map(|k| (ver(&k.version), en!(pb::KeyOpPhase, k.phase, "KEY_OP_PHASE_"), k.detail.clone()))
            .unwrap_or_default();
        render(Some(&["NODE", "BOOTED", "POST", "DETAIL"]), &[vec![node.to_string(), version, phase, detail]])
    }
}

impl Table for pb::StageUpdateResponse {
    fn table(&self, node: &str) -> String {
        render(Some(&["NODE", "OPERATION-ID"]), &[vec![node.to_string(), self.operation_id.clone()]])
    }
}

impl Table for pb::ListUnitsResponse {
    /// One row per unit; no units: the header alone.
    fn table(&self, node: &str) -> String {
        let rows: Vec<Vec<String>> = self
            .units
            .iter()
            .map(|u| vec![node.to_string(), u.name.clone(), u.load_state.clone(), u.active_state.clone(), u.sub_state.clone(), u.description.clone()])
            .collect();
        render(Some(&["NODE", "UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"]), &rows)
    }
}

/// `foilctl services` (`units --profile`): NODE SERVICE STATE HEALTH LAST-CHANGE, one row per unit of the profile in the
/// agent's order. STATE is `active/sub`, `skipped` when systemd skipped the unit by a Condition (condition_skipped), a
/// unit systemd has not loaded its load state; HEALTH the status of the
/// GetHealth check named by the unit's health_check (`-` without one, `?` when health could not be read); LAST-CHANGE
/// how long ago the state changed (`4m24s ago`, relative to `now`, Unix seconds; the last column, so it may hold a space).
pub fn services_table(r: &pb::ListUnitsResponse, health: Option<&pb::GetHealthResponse>, node: &str, now: i64) -> String {
    let rows: Vec<Vec<String>> = r
        .units
        .iter()
        .map(|u| {
            let state = if u.condition_skipped {
                "skipped".to_string()
            } else if u.active_state.is_empty() {
                u.load_state.clone()
            } else {
                format!("{}/{}", u.active_state, u.sub_state)
            };
            let h = if u.health_check.is_empty() {
                String::new()
            } else {
                match health {
                    None => "?".into(),
                    Some(h) => h.checks.iter().find(|c| c.name == u.health_check).map(|c| en!(pb::CheckStatus, c.status, "CHECK_STATUS_")).unwrap_or_default(),
                }
            };
            let last = if u.state_change_unix > 0 { format!("{} ago", dur((now - u.state_change_unix).max(0))) } else { String::new() };
            vec![node.to_string(), u.name.clone(), state, h, last]
        })
        .collect();
    render(Some(&["NODE", "SERVICE", "STATE", "HEALTH", "LAST-CHANGE"]), &rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_pads_by_three_and_marks_empty() {
        // the widest cell plus 3 spaces; the last column not padded; empty = "-"; a header row of its own
        assert_eq!(render(Some(&["A", "BB"]), &[vec!["xyz".into(), "".into()]]), "A     BB\nxyz   -\n");
        // widths count characters, not bytes
        assert_eq!(render(None, &[vec!["ä".into(), "1".into()], vec!["ab".into(), "2".into()]]), "ä    1\nab   2\n");
        // a control character is a space, so one row is one line; only spaces = empty
        assert_eq!(render(None, &[vec!["k".into(), "a\nb\tc".into()], vec!["k2".into(), "  ".into()]]), "k    a b c\nk2   -\n");
        assert_eq!(render(Some(&["NODE"]), &[]), "NODE\n");
    }

    #[test]
    fn node_is_the_host_of_addr() {
        assert_eq!(node_of("https://127.0.0.1:7443"), "127.0.0.1");
        assert_eq!(node_of("https://node1.example:7443/"), "node1.example");
        assert_eq!(node_of("https://[fd00::1]:7443"), "fd00::1");
        assert_eq!(node_of("https://192.0.2.5"), "192.0.2.5");
        assert_eq!(node_of("192.0.2.5:7443"), "192.0.2.5");
    }

    #[test]
    fn durations_as_talosctl() {
        assert_eq!(dur(0), "0s");
        assert_eq!(dur(264), "4m24s");
        assert_eq!(dur(3605), "1h0m5s");
        assert_eq!(dur(2 * 86400 + 3 * 3600), "2d3h0m0s");
    }

    #[test]
    fn health_one_row_per_check_then_overall() {
        let h = pb::GetHealthResponse {
            overall: pb::CheckStatus::Warn as i32,
            checks: vec![
                pb::HealthCheck { name: "usr-verity".into(), status: pb::CheckStatus::Pass as i32, detail: "/dev/mapper/usr dm-verity".into() },
                pb::HealthCheck { name: "time-synced".into(), status: pb::CheckStatus::Warn as i32, detail: String::new() },
                pb::HealthCheck { name: "x".into(), status: 99, detail: "unknown status".into() },
            ],
            boot: Some(pb::BootState { confirmation: pb::BootConfirmation::Confirmed as i32, entry: "foilbird_2.efi".into(), tries_left: -1, rollback: None }),
            var_protection: None,
        };
        let want = [
            "NODE        NAME          STATUS   DETAIL",
            "192.0.2.1   usr-verity    PASS     /dev/mapper/usr dm-verity",
            "192.0.2.1   time-synced   WARN     -",
            "192.0.2.1   x             99       unknown status",
            "192.0.2.1   overall       WARN     boot CONFIRMED, entry foilbird_2.efi",
        ];
        assert_eq!(h.table("192.0.2.1"), want.join("\n") + "\n");
    }

    #[test]
    fn update_status_row() {
        let u = pb::GetUpdateStatusResponse {
            booted: Some(pb::Version { image_version: "1".into() }),
            slots: vec![
                pb::Slot { version: Some(pb::Version { image_version: "1".into() }), state: pb::SlotState::Booted as i32, tries_left: -1 },
                pb::Slot { version: Some(pb::Version { image_version: "2".into() }), state: pb::SlotState::Staged as i32, tries_left: 3 },
            ],
            stage: Some(pb::StageStatus { phase: pb::StagePhase::Staged as i32, error: pb::StageError::None as i32, ..Default::default() }),
            boot: Some(pb::BootState { confirmation: pb::BootConfirmation::Confirmed as i32, ..Default::default() }),
            min_version: None,
            ..Default::default()
        };
        assert_eq!(u.table("n1"), "NODE   BOOTED   STAGED   PHASE    CONFIRMATION   MIN-VERSION\nn1     1        2        STAGED   CONFIRMED      -\n");
        // a failed stage names its error; nothing staged is "-"
        let f = pb::GetUpdateStatusResponse {
            stage: Some(pb::StageStatus { phase: pb::StagePhase::Failed as i32, error: pb::StageError::BadSignature as i32, ..Default::default() }),
            ..Default::default()
        };
        let t = f.table("n1");
        let row: Vec<&str> = t.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(row, ["n1", "-", "-", "FAILED:BAD_SIGNATURE", "-", "-"], "{t}");
    }

    #[test]
    fn cards_start_with_node() {
        let c = pb::GetConfigResponse { generation: 0, config: None, source: pb::ConfigSource::None as i32 };
        let t = c.table("n1");
        let keys: Vec<&str> = t.lines().map(|l| l.split_whitespace().next().unwrap()).collect();
        assert_eq!(keys, ["NODE", "GENERATION", "SOURCE", "HOSTNAME", "ROLE", "INTERFACES", "K8S-ENDPOINT", "CHANNEL", "NTP", "REGISTRIES", "HOSTS"]);
        assert!(t.starts_with("NODE           n1\nGENERATION     0\nSOURCE         NONE\nHOSTNAME       -\nROLE           -\n"), "{t}");
        let i = pb::GetInfoResponse {
            hostname: "w1".into(),
            agent_version: "1.2.3".into(),
            agent_sha256: "a".repeat(64),
            uptime_seconds: 264,
            var_protection: pb::VarProtection::Luks2Tpm2 as i32,
            ..Default::default()
        };
        let me = Client { version: "1.2.4".into(), features: vec!["lab-crash-points"], sha256: "b".repeat(64) };
        let t = info_card(&i, "n1", &me);
        assert!(t.starts_with("NODE                n1\nHOSTNAME            w1\nVERSION             -\n"), "{t}");
        assert!(t.contains("\nVAR                 LUKS2_TPM2\n") && t.contains("\nUPTIME              4m24s\n"), "{t}");
        // the agent's version and sha256, then the client's beside them (features in parentheses)
        let want = format!(
            "\nAGENT               1.2.3\nAGENT-SHA256        {}\nCLIENT              1.2.4 (lab-crash-points)\nCLIENT-SHA256       {}\nAPI ",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert!(t.contains(&want), "{t}");
        // an agent that could not read its binary: "-"; a client without lab features: the version alone
        let i = pb::GetInfoResponse { agent_version: "1.2.3".into(), ..Default::default() };
        let t = info_card(&i, "n1", &Client { version: "1.2.3".into(), features: vec![], sha256: String::new() });
        assert!(t.contains("\nAGENT-SHA256        -\nCLIENT              1.2.3\nCLIENT-SHA256       -\n"), "{t}");
    }

    #[test]
    fn version_warning_only_when_both_known_and_different() {
        assert_eq!(
            version_warning("n1", "1.2.3", "1.2.4").as_deref(),
            Some("WARNING: n1: agent version 1.2.3 is not the client version 1.2.4")
        );
        assert_eq!(version_warning("n1", "1.2.3", "1.2.3"), None);
        assert_eq!(version_warning("n1", "", "1.2.3"), None);
        assert_eq!(version_warning("n1", "1.2.3", ""), None);
    }

    #[test]
    fn lists_and_single_rows() {
        assert_eq!(pb::ListUnitsResponse { units: vec![] }.table("n1"), "NODE   UNIT   LOAD   ACTIVE   SUB   DESCRIPTION\n");
        let u = pb::ListUnitsResponse {
            units: vec![pb::UnitStatus {
                name: "kubelet.service".into(),
                description: "kubelet: The Kubernetes Node Agent".into(),
                load_state: "loaded".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                ..Default::default()
            }],
        };
        assert_eq!(
            u.table("n1"),
            "NODE   UNIT              LOAD     ACTIVE   SUB       DESCRIPTION\nn1     kubelet.service   loaded   active   running   kubelet: The Kubernetes Node Agent\n"
        );
        assert_eq!(
            pb::ApplyConfigResponse { generation: 2, reboot_required: true }.table("n1"),
            "NODE   GENERATION   REBOOT-REQUIRED\nn1     2            true\n"
        );
        let r = pb::RollbackResponse {
            from: Some(pb::Version { image_version: "2".into() }),
            to: Some(pb::Version { image_version: "1".into() }),
            boot_id: "b".into(),
            warning: String::new(),
        };
        assert_eq!(r.table("n1"), "NODE   FROM   TO   BOOT-ID   WARNING\nn1     2      1    b         -\n");
    }

    #[test]
    fn services_rows_with_health_and_last_change() {
        let u = |n: &str, a: &str, s: &str, h: &str, t: i64| pb::UnitStatus {
            name: n.into(),
            load_state: if a.is_empty() { "not-found".into() } else { "loaded".into() },
            active_state: a.into(),
            sub_state: s.into(),
            state_change_unix: t,
            health_check: h.into(),
            ..Default::default()
        };
        let r = pb::ListUnitsResponse {
            units: vec![
                u("foil-agent.service", "active", "running", "agent", 1000),
                u("foil-boot-check.service", "active", "exited", "", 900),
                u("containerd.service", "", "", "containerd", 0),
                u("kubelet.service", "activating", "auto-restart", "kubelet-healthy", 1260),
                // skipped by a Condition (the worker's kubeadm-init) and merely stopped: only the first is "skipped"
                pb::UnitStatus { condition_skipped: true, ..u("foil-kubeadm-init.service", "inactive", "dead", "", 1000) },
                u("foil-kubeadm-join.service", "inactive", "dead", "", 1000),
            ],
        };
        let h = pb::GetHealthResponse {
            checks: vec![
                pb::HealthCheck { name: "agent".into(), status: pb::CheckStatus::Pass as i32, detail: String::new() },
                pb::HealthCheck { name: "kubelet-healthy".into(), status: pb::CheckStatus::Pending as i32, detail: String::new() },
            ],
            ..Default::default()
        };
        let want = [
            "NODE   SERVICE                     STATE                     HEALTH    LAST-CHANGE",
            "n1     foil-agent.service          active/running            PASS      4m24s ago",
            "n1     foil-boot-check.service     active/exited             -         6m4s ago",
            "n1     containerd.service          not-found                 -         -",
            "n1     kubelet.service             activating/auto-restart   PENDING   4s ago",
            "n1     foil-kubeadm-init.service   skipped                   -         4m24s ago",
            "n1     foil-kubeadm-join.service   inactive/dead             -         4m24s ago",
        ];
        assert_eq!(services_table(&r, Some(&h), "n1", 1264), want.join("\n") + "\n");
        // health not readable: "?" for a unit with a check, "-" without one
        let t = services_table(&r, None, "n1", 1264);
        let rows: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
        assert_eq!(rows[1][3], "?");
        assert_eq!(rows[2][3], "-");
    }
}
