// SPDX-License-Identifier: Apache-2.0
//! `foilctl events [-f]` on the client, with no new RPC: foilctl polls GetInfo, GetUpdateStatus and GetHealth every
//! `--interval` seconds, turns each answer into a [`Snapshot`] and prints what changed between two of them ([`diff`]):
//! the stage phase, a reboot (another boot_id), a rollback, the boot confirmation, the overall health and the
//! anti-rollback floor. The first answer prints one `state` event (without `-f` the only one).
//!
//! A reboot does not end `-f`: while the agent does not answer (Unavailable, a deadline, a connection that fails)
//! foilctl prints one `unreachable` event and connects again after 1, 2, 4… seconds, never more than `--backoff-max`
//! (15), for at most `--timeout` (300 s) in a row; the next answer prints `reboot` when the boot_id changed. Any other
//! error (a role, another API) ends at once.
use crate::pb;
use crate::protojson::J;
use std::time::Duration;

/// An enum field by name without the enum's prefix, an unknown value by number (as table.rs prints them).
macro_rules! en {
    ($t:ty, $v:expr, $p:literal) => {{
        let v: i32 = $v;
        match <$t>::try_from(v) {
            Ok(e) => e.as_str_name().strip_prefix($p).unwrap_or(e.as_str_name()).to_string(),
            Err(_) => v.to_string(),
        }
    }};
}

/// What foilctl compares between two polls.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub boot_id: String,
    pub booted: String,
    pub stage_phase: i32,
    pub stage_target: String,
    pub stage_detail: String,
    pub confirmation: i32,
    /// RollbackInfo of this boot: from, to.
    pub rollback: Option<(String, String)>,
    pub min_version: String,
    pub health: i32,
}

fn ver(v: &Option<pb::Version>) -> String {
    v.as_ref().map(|x| x.image_version.clone()).unwrap_or_default()
}

impl Snapshot {
    /// One poll: GetInfo (boot_id, booted), GetUpdateStatus (stage, boot state, floor), GetHealth (overall; its boot
    /// state when GetUpdateStatus has none).
    pub fn of(info: &pb::GetInfoResponse, st: &pb::GetUpdateStatusResponse, h: &pb::GetHealthResponse) -> Snapshot {
        let stage = st.stage.clone().unwrap_or_default();
        let boot = st.boot.as_ref().or(h.boot.as_ref()).cloned().unwrap_or_default();
        let booted = if info.booted.is_some() { ver(&info.booted) } else { ver(&st.booted) };
        Snapshot {
            boot_id: info.boot_id.clone(),
            booted,
            stage_phase: stage.phase,
            stage_target: ver(&stage.target),
            stage_detail: stage.detail,
            confirmation: boot.confirmation,
            rollback: boot.rollback.map(|r| (ver(&r.from), ver(&r.to))),
            min_version: ver(&st.min_version),
            health: h.overall,
        }
    }
}

/// One event: its name (the EVENT column) and its detail.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub kind: &'static str,
    pub detail: String,
}

fn ev(kind: &'static str, detail: String) -> Event {
    Event { kind, detail }
}

fn short(id: &str) -> &str {
    crate::text::prefix(id, 8)
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

fn phase(s: &Snapshot) -> String {
    let mut d = en!(pb::StagePhase, s.stage_phase, "STAGE_PHASE_");
    if !s.stage_target.is_empty() {
        d += &format!(" {}", s.stage_target);
    }
    if !s.stage_detail.is_empty() {
        d += &format!(": {}", s.stage_detail);
    }
    d
}

fn confirmation(s: &Snapshot) -> String {
    en!(pb::BootConfirmation, s.confirmation, "BOOT_CONFIRMATION_")
}

fn health(s: &Snapshot) -> String {
    en!(pb::CheckStatus, s.health, "CHECK_STATUS_")
}

/// The first poll: one `state` event with everything compared later.
pub fn first(s: &Snapshot) -> Vec<Event> {
    vec![ev(
        "state",
        format!(
            "booted {} boot {} stage {} confirmation {} health {} min-version {}",
            or_dash(&s.booted),
            or_dash(short(&s.boot_id)),
            phase(s),
            confirmation(s),
            health(s),
            or_dash(&s.min_version)
        ),
    )]
}

/// `a` < `b` as image versions: dot-separated parts, numbers by value, other parts as text.
pub fn older(a: &str, b: &str) -> bool {
    let key = |v: &str| -> Vec<(u64, String)> { v.split('.').map(|p| (p.parse::<u64>().unwrap_or(u64::MAX), p.to_string())).collect() };
    key(a) < key(b)
}

/// What changed from `p` to `n`, in this order: reboot, rollback, stage, confirmation, health, min-version. After a
/// reboot the confirmation of the new boot is always printed (it may already be CONFIRMED, as before the reboot).
pub fn diff(p: &Snapshot, n: &Snapshot) -> Vec<Event> {
    let mut out = Vec::new();
    let rebooted = !n.boot_id.is_empty() && n.boot_id != p.boot_id;
    if rebooted {
        let v = if n.booted == p.booted { format!("booted {}", or_dash(&n.booted)) } else { format!("booted {} (was {})", or_dash(&n.booted), or_dash(&p.booted)) };
        out.push(ev("reboot", format!("boot {} -> {}, {v}", or_dash(short(&p.boot_id)), short(&n.boot_id))));
    }
    if n.rollback.is_some() && n.rollback != p.rollback {
        let (from, to) = n.rollback.clone().unwrap_or_default();
        out.push(ev("rollback", format!("{} -> {}", or_dash(&from), or_dash(&to))));
    } else if rebooted && n.rollback.is_none() && !p.booted.is_empty() && !n.booted.is_empty() && older(&n.booted, &p.booted) {
        out.push(ev("rollback", format!("{} -> {}", p.booted, n.booted)));
    }
    if (n.stage_phase, &n.stage_target, &n.stage_detail) != (p.stage_phase, &p.stage_target, &p.stage_detail) {
        out.push(ev("stage", phase(n)));
    }
    if rebooted || n.confirmation != p.confirmation {
        out.push(ev("confirmation", confirmation(n)));
    }
    if n.health != p.health {
        out.push(ev("health", health(n)));
    }
    if n.min_version != p.min_version {
        out.push(ev("min-version", format!("{} (was {})", or_dash(&n.min_version), or_dash(&p.min_version))));
    }
    out
}

/// The `unreachable` event: the agent stopped answering (the error, one line).
pub fn unreachable(err: &str) -> Event {
    ev("unreachable", err.to_string())
}

/// `--timeout` and `--backoff-max` of `events -f`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Opts {
    /// How long the agent may not answer in a row before foilctl gives up (status 1).
    pub timeout: Duration,
    /// The longest wait between two connection attempts.
    pub backoff_max: Duration,
}

fn secs(name: &str, v: Option<&str>, default: f64) -> Result<Duration, String> {
    let s = match v {
        None => default,
        Some(t) => t.parse::<f64>().map_err(|_| format!("{name} {t}: seconds expected"))?,
    };
    if !(s > 0.0 && s.is_finite()) {
        return Err(format!("{name} {s}: more than 0 seconds"));
    }
    Ok(Duration::from_secs_f64(s))
}

/// `--timeout S` (default 300) and `--backoff-max S` (default 15), seconds, fractions allowed, more than 0.
pub fn opts(timeout: Option<&str>, backoff_max: Option<&str>) -> Result<Opts, String> {
    Ok(Opts { timeout: secs("--timeout", timeout, 300.0)?, backoff_max: secs("--backoff-max", backoff_max, 15.0)? })
}

/// The wait before connection attempt `n` (0, 1, 2…): 1, 2, 4… seconds, at most `max`.
pub fn backoff(n: u32, max: Duration) -> Duration {
    Duration::from_secs(1u64 << n.min(20)).min(max)
}

/// An error `events -f` waits out (the agent restarts or the node reboots); any other code ends it.
pub fn retryable(code: tonic::Code) -> bool {
    matches!(code, tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Unknown | tonic::Code::Cancelled)
}

const TIME_W: usize = 20; // 2026-11-28T13:23:08Z
const EVENT_W: usize = 12; // confirmation

fn pad(s: &str, w: usize) -> String {
    format!("{s}{}", " ".repeat(w.saturating_sub(s.chars().count()) + 3))
}

/// The header of the table stream: TIME NODE EVENT DETAIL, columns as wide as their longest value plus 3 (the widths
/// are fixed: a stream cannot measure its later rows).
pub fn header(node: &str) -> String {
    let nw = node.chars().count().max(4);
    format!("{}{}{}DETAIL", pad("TIME", TIME_W), pad("NODE", nw), pad("EVENT", EVENT_W))
}

/// One event as a row of the table stream.
pub fn line(time: &str, node: &str, e: &Event) -> String {
    let nw = node.chars().count().max(4);
    format!("{}{}{}{}", pad(time, TIME_W), pad(node, nw), pad(e.kind, EVENT_W), crate::table::cell(&e.detail))
}

/// One event as JSON (`-o json`: one object per line) or YAML (`-o yaml`: a document each).
pub fn j(time: &str, node: &str, e: &Event) -> J {
    J::Obj(vec![
        ("time".into(), J::Str(time.into())),
        ("node".into(), J::Str(node.into())),
        ("event".into(), J::Str(e.kind.into())),
        ("detail".into(), J::Str(e.detail.clone())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAGED: i32 = pb::StagePhase::Staged as i32;
    const CONFIRMED: i32 = pb::BootConfirmation::Confirmed as i32;
    const PENDING: i32 = pb::BootConfirmation::Pending as i32;
    const PASS: i32 = pb::CheckStatus::Pass as i32;

    fn s(boot_id: &str, booted: &str, phase: i32, target: &str, conf: i32) -> Snapshot {
        Snapshot {
            boot_id: boot_id.into(),
            booted: booted.into(),
            stage_phase: phase,
            stage_target: target.into(),
            confirmation: conf,
            health: PASS,
            min_version: "1".into(),
            ..Default::default()
        }
    }

    /// The events of a run of polls, `EVENT DETAIL` each.
    fn run(polls: &[Snapshot]) -> Vec<String> {
        let mut out: Vec<String> = first(&polls[0]).iter().map(|e| format!("{} {}", e.kind, e.detail)).collect();
        for w in polls.windows(2) {
            out.extend(diff(&w[0], &w[1]).iter().map(|e| format!("{} {}", e.kind, e.detail)));
        }
        out
    }

    #[test]
    fn stage_reboot_confirm_golden() {
        let idle = pb::StagePhase::Idle as i32;
        let dl = pb::StagePhase::Downloading as i32;
        let inst = pb::StagePhase::Installing as i32;
        let polls = [
            s("aaaaaaaa11", "2026.1.1.1", idle, "", CONFIRMED),
            s("aaaaaaaa11", "2026.1.1.1", idle, "", CONFIRMED), // nothing
            s("aaaaaaaa11", "2026.1.1.1", dl, "2026.1.1.2", CONFIRMED),
            s("aaaaaaaa11", "2026.1.1.1", inst, "2026.1.1.2", CONFIRMED),
            s("aaaaaaaa11", "2026.1.1.1", STAGED, "2026.1.1.2", CONFIRMED),
            s("bbbbbbbb22", "2026.1.1.2", idle, "", PENDING),
            s("bbbbbbbb22", "2026.1.1.2", idle, "", CONFIRMED),
        ];
        assert_eq!(
            run(&polls),
            [
                "state booted 2026.1.1.1 boot aaaaaaaa stage IDLE confirmation CONFIRMED health PASS min-version 1",
                "stage DOWNLOADING 2026.1.1.2",
                "stage INSTALLING 2026.1.1.2",
                "stage STAGED 2026.1.1.2",
                "reboot boot aaaaaaaa -> bbbbbbbb, booted 2026.1.1.2 (was 2026.1.1.1)",
                "stage IDLE",
                "confirmation PENDING",
                "confirmation CONFIRMED",
            ]
        );
    }

    #[test]
    fn a_reboot_prints_the_confirmation_of_the_new_boot_even_unchanged() {
        let a = s("a1", "5", STAGED, "6", CONFIRMED);
        let mut b = s("b2", "6", STAGED, "6", CONFIRMED);
        assert_eq!(
            diff(&a, &b),
            [ev("reboot", "boot a1 -> b2, booted 6 (was 5)".into()), ev("confirmation", "CONFIRMED".into())]
        );
        b.boot_id = "a1".into();
        b.booted = "5".into();
        assert!(diff(&a, &b).is_empty());
    }

    #[test]
    fn rollback_health_and_floor() {
        // the new release did not confirm: the node came back on the old one, the agent reports RollbackInfo
        let a = s("a1", "2026.1.1.10", 0, "", CONFIRMED);
        let mut b = s("b2", "2026.1.1.9", 0, "", CONFIRMED);
        b.rollback = Some(("2026.1.1.10".into(), "2026.1.1.9".into()));
        let d = diff(&a, &b);
        assert_eq!(d[1], ev("rollback", "2026.1.1.10 -> 2026.1.1.9".into()), "{d:?}");
        // without RollbackInfo an older booted version after a reboot is a rollback too (10 > 9 by value, not text)
        b.rollback = None;
        assert_eq!(diff(&a, &b)[1], ev("rollback", "2026.1.1.10 -> 2026.1.1.9".into()));
        // a newer one is not
        assert!(diff(&b, &a).iter().all(|e| e.kind != "rollback"));
        // health and min-version, no reboot
        let mut c = a.clone();
        c.health = pb::CheckStatus::Fail as i32;
        c.min_version = "2026.1.1.10".into();
        assert_eq!(diff(&a, &c), [ev("health", "FAIL".into()), ev("min-version", "2026.1.1.10 (was 1)".into())]);
        // an unknown enum value prints its number
        c.health = 99;
        assert_eq!(diff(&a, &c)[0], ev("health", "99".into()));
    }

    #[test]
    fn snapshot_of_the_three_replies() {
        let info = pb::GetInfoResponse { boot_id: "b1".into(), booted: Some(pb::Version { image_version: "7".into() }), ..Default::default() };
        let st = pb::GetUpdateStatusResponse {
            stage: Some(pb::StageStatus { phase: STAGED, target: Some(pb::Version { image_version: "8".into() }), ..Default::default() }),
            min_version: Some(pb::Version { image_version: "6".into() }),
            ..Default::default()
        };
        let h = pb::GetHealthResponse {
            overall: PASS,
            boot: Some(pb::BootState { confirmation: CONFIRMED, ..Default::default() }),
            ..Default::default()
        };
        let x = Snapshot::of(&info, &st, &h);
        assert_eq!(x, Snapshot { boot_id: "b1".into(), booted: "7".into(), stage_phase: STAGED, stage_target: "8".into(), confirmation: CONFIRMED, min_version: "6".into(), health: PASS, ..Default::default() });
    }

    #[test]
    fn options_defaults_and_limits() {
        assert_eq!(opts(None, None), Ok(Opts { timeout: Duration::from_secs(300), backoff_max: Duration::from_secs(15) }));
        assert_eq!(opts(Some("3"), Some("0.2")), Ok(Opts { timeout: Duration::from_secs(3), backoff_max: Duration::from_millis(200) }));
        assert!(opts(Some("0"), None).unwrap_err().contains("more than 0"));
        assert!(opts(None, Some("x")).unwrap_err().contains("seconds expected"));
        assert!(opts(Some("-1"), None).is_err());
        let max = Duration::from_secs(15);
        let waits: Vec<u64> = (0..7).map(|n| backoff(n, max).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 15, 15, 15]);
        assert_eq!(backoff(100, max), max);
        assert_eq!(backoff(0, Duration::from_millis(200)), Duration::from_millis(200));
        assert!(retryable(tonic::Code::Unavailable) && retryable(tonic::Code::DeadlineExceeded));
        assert!(!retryable(tonic::Code::PermissionDenied) && !retryable(tonic::Code::Unimplemented));
    }

    #[test]
    fn table_stream_rows() {
        // widths: TIME 20+3, NODE max(4, node)+3, EVENT 12+3, DETAIL not padded; an empty detail is "-"
        assert_eq!(header("127.0.0.1"), "TIME                   NODE        EVENT          DETAIL");
        let e = ev("reboot", "boot a -> b\nx".into());
        assert_eq!(line("2026-11-28T13:23:08Z", "127.0.0.1", &e), "2026-11-28T13:23:08Z   127.0.0.1   reboot         boot a -> b x");
        assert_eq!(line("2026-11-28T13:23:08Z", "n1", &ev("stage", String::new())), "2026-11-28T13:23:08Z   n1     stage          -");
        let js = crate::protojson::json(&j("t", "n", &e), false);
        assert_eq!(js, r#"{"time":"t","node":"n","event":"reboot","detail":"boot a -> b\nx"}"#);
    }
}
