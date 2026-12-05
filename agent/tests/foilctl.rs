// SPDX-License-Identifier: Apache-2.0
//! foilctl whose stdout reader went away (`foilctl ... info | head -1`) ends
//! quietly - killed by SIGPIPE (shell status 141) or exit 0 - with no panic and
//! no core dump (main sets SIGPIPE to SIG_DFL). The same for a closed
//! stderr when foilctl reports an error. Real agent over mTLS on localhost,
//! certificates from a throw-away CA, the foilctl binary of this build.
mod common;
use foil_agent::config::Paths;
use foil_agent::pb;
use foil_agent::server::{self, State};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

fn leaf(issuer: &Issuer<'static, KeyPair>, san: &str, ou: Option<&str>, eku: ExtendedKeyUsagePurpose) -> (String, String) {
    let mut p = CertificateParams::new(vec![san.to_string()]).unwrap();
    p.distinguished_name.push(DnType::CommonName, san);
    if let Some(ou) = ou {
        p.distinguished_name.push(DnType::OrganizationalUnitName, ou);
    }
    p.extended_key_usages = vec![eku];
    let key = KeyPair::generate().unwrap();
    let c = p.signed_by(&key, issuer).unwrap();
    (c.pem(), key.serialize_pem())
}

fn foilctl(port: u16, tls_dir: &std::path::Path, cmd: &str, close_stdout: bool) -> std::process::Output {
    foilctl_args(port, tls_dir, &[cmd], close_stdout)
}

fn foilctl_args(port: u16, tls_dir: &std::path::Path, extra: &[&str], close_stdout: bool) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_foilctl"));
    c.args(["--addr", &format!("https://127.0.0.1:{port}"), "--tls-dir", tls_dir.to_str().unwrap(), "--server-name", "localhost"]);
    c.args(extra);
    let mut ch = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    if close_stdout {
        drop(ch.stdout.take());
    }
    ch.wait_with_output().unwrap()
}

/// Ended quietly: exit 0 (or `ok_code`) or killed by SIGPIPE; never a panic (101, or SIGABRT under panic = "abort"), never a core.
fn quiet(out: &std::process::Output, ok_code: i32, what: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(ok_code) || out.status.signal() == Some(libc::SIGPIPE), "{what}: status {:?}, stderr: {err}", out.status);
    assert!(out.status.signal() != Some(libc::SIGABRT) && !out.status.core_dumped(), "{what}: {:?}", out.status);
    assert!(!err.contains("panicked"), "{what}: {err}");
}

/// A real agent (mock platform, no configuration) on a free localhost port; a reader client certificate in `cli`.
struct Agent {
    port: u16,
    mock: std::sync::Arc<common::Mock>,
    cli: std::path::PathBuf,
    root: std::path::PathBuf,
    stop: tokio::sync::oneshot::Sender<()>,
    srv: tokio::task::JoinHandle<()>,
}

impl Agent {
    async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.srv.await;
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn agent(name: &str) -> Agent {
    agent_ou(name, "reader").await
}

/// As [`agent`], the client certificate with role `ou`; the agent's state has release 1 committed.
async fn agent_ou(name: &str, ou: &str) -> Agent {
    let root = common::tmp(name);
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, "test ca");
    let key = KeyPair::generate().unwrap();
    let ca_pem = p.self_signed(&key).unwrap().pem();
    let issuer = Issuer::new(p, key);

    let tls = root.join("tls");
    std::fs::create_dir_all(&tls).unwrap();
    let (scrt, skey) = leaf(&issuer, "localhost", None, ExtendedKeyUsagePurpose::ServerAuth);
    std::fs::write(tls.join("agent.tls-cert"), scrt).unwrap();
    std::fs::write(tls.join("agent.tls-key"), skey).unwrap();
    std::fs::write(tls.join("agent.tls-ca"), &ca_pem).unwrap();
    let cli = root.join("cli");
    std::fs::create_dir_all(&cli).unwrap();
    let (ccrt, ckey) = leaf(&issuer, "client", Some(ou), ExtendedKeyUsagePurpose::ClientAuth);
    std::fs::write(cli.join("client.crt"), ccrt).unwrap();
    std::fs::write(cli.join("client.key"), ckey).unwrap();
    std::fs::write(cli.join("ca.crt"), &ca_pem).unwrap();

    // bound now and served as is: no window in which a parallel test could take the port
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let paths = Paths::with_root(root.clone());
    let state = State { generation: 0, config: None, source: pb::ConfigSource::None, booted_k8s: "none".into() };
    let mock = std::sync::Arc::new(common::Mock::default());
    std::fs::create_dir_all(paths.foilbird_state.join("committed")).unwrap();
    std::fs::write(paths.foilbird_state.join("committed/1"), "").unwrap();
    let stager = common::stager_with(common::fixtures().join("channel"), root.join("staging"), "0", mock.clone(), Some(paths.foilbird_state.clone()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server::run_incoming(paths, state, stager, None, l, &tls, async {
            let _ = rx.await;
        })
        .await
        .unwrap()
    });
    Agent { port, mock, cli, root, stop: tx, srv }
}

/// secureboot-post: without --expect-booted (the operator's confirmation), or with a variable other than dbx / db, a
/// usage error, nothing sent; a refusal of the image (a stray keyslot of a failed enroll) reaches the operator with
/// its literal; done prints the table.
#[tokio::test(flavor = "multi_thread")]
async fn secureboot_post() {
    let a = agent_ou("foilctl-sbpost", "operator").await;
    let (port, cli, mock) = (a.port, a.cli.clone(), a.mock.clone());
    let sha = "ab".repeat(32);
    let (c, s) = (cli.clone(), sha.clone());
    let o = tokio::task::spawn_blocking(move || foilctl_args(port, &c, &["--variable", "dbx", "--sha256", &s, "secureboot-post"], false)).await.unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--expect-booted VERSION required"));
    assert!(mock.key_ops.lock().unwrap().is_empty(), "nothing sent");
    let (c, s) = (cli.clone(), sha.clone());
    let o = tokio::task::spawn_blocking(move || foilctl_args(port, &c, &["--variable", "kek", "--sha256", &s, "--expect-booted", "1", "secureboot-post"], false)).await.unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--variable kek: expected one of dbx, db"));
    assert!(mock.key_ops.lock().unwrap().is_empty(), "nothing sent");
    *mock.key_fail.lock().unwrap() = Some(("dbx".into(), "refused: stray-keyslot 4: a keyslot a failed enroll left".into()));
    let (c, s) = (cli.clone(), sha.clone());
    let o = tokio::task::spawn_blocking(move || foilctl_args(port, &c, &["--variable", "dbx", "--sha256", &s, "--expect-booted", "1", "secureboot-post"], false)).await.unwrap();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.code() == Some(1) && err.contains("FailedPrecondition") && err.contains("stray-keyslot 4"), "{:?} {err}", o.status);
    *mock.key_fail.lock().unwrap() = None;
    let (c, s) = (cli.clone(), sha.clone());
    let o = tokio::task::spawn_blocking(move || foilctl_args(port, &c, &["--variable", "dbx", "--sha256", &s, "--expect-booted", "1", "--reason", "dbx 2026-12", "secureboot-post"], false)).await.unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(o.status.success() && out.contains("NODE") && out.contains("POST") && out.contains("DONE"), "{:?} {out} {}", o.status, String::from_utf8_lossy(&o.stderr));
    assert_eq!(mock.key_ops.lock().unwrap().last(), Some(&("dbx".to_string(), sha)));
    a.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn r7_closed_stdout_is_not_a_panic() {
    let a = agent("foilctl-epipe").await;
    let (port, cli) = (a.port, a.cli.clone());
    for (cmd, want) in [("info", "GetInfoResponse"), ("config", "GetConfigResponse")] {
        // control: the same call with a reader prints the answer and exits 0 (-o debug: read as before)
        let c = cli.clone();
        let ok = tokio::task::spawn_blocking(move || foilctl_args(port, &c, &["-o", "debug", cmd], false)).await.unwrap();
        assert!(ok.status.success(), "{cmd}: {:?} {}", ok.status, String::from_utf8_lossy(&ok.stderr));
        assert!(String::from_utf8_lossy(&ok.stdout).contains(want), "{cmd}");
        // the reader is gone before foilctl prints (the default output; stdout is not read)
        let c = cli.clone();
        let out = tokio::task::spawn_blocking(move || foilctl(port, &c, cmd, true)).await.unwrap();
        quiet(&out, 0, cmd);
    }
    // the same with -o json (one object) and -o debug, the reader gone
    for o in ["json", "debug"] {
        let c = cli.clone();
        let out = tokio::task::spawn_blocking(move || foilctl_args(port, &c, &["-o", o, "info"], true)).await.unwrap();
        quiet(&out, 0, o);
    }
    a.stop().await;
}

fn run(port: u16, cli: &std::path::Path, extra: &[&str]) -> (String, String) {
    let o = foilctl_args(port, cli, extra, false);
    assert!(o.status.success(), "{extra:?}: {:?} {}", o.status, String::from_utf8_lossy(&o.stderr));
    (String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// `-o`: without it the reply is the table (`-o table`, src/table.rs) with NODE = the host of --addr; `-o debug` prints it
/// byte for byte as before (`{:#?}`); json is one proto3 JSON object (json_name keys, enums by name, 64-bit integers as
/// strings), lists inside it; yaml the same tree as block YAML.
#[tokio::test(flavor = "multi_thread")]
async fn output_formats() {
    let a = agent("foilctl-output").await;
    let (port, cli) = (a.port, a.cli.clone());
    let res = tokio::task::spawn_blocking(move || {
        // Debug: {:#?} of the reply, as before -o existed (config: no clock in it)
        let want = pb::GetConfigResponse { generation: 0, config: None, source: pb::ConfigSource::None as i32 };
        let (d1, _) = run(port, &cli, &["-o", "debug", "config"]);
        assert_eq!(d1, format!("{want:#?}\n"));
        // -o table is the table of the same reply for the node of --addr (its layout: the golden tests of src/table.rs);
        // without -o the same bytes as -o table, compared only, not read
        let (t1, _) = run(port, &cli, &["-o", "table", "config"]);
        assert_eq!(t1, foil_agent::table::Table::table(&want, "127.0.0.1"));
        // intentionally without -o: pins the default format
        let (t0, _) = run(port, &cli, &["config"]);
        assert_eq!(t0, t1);
        // update-status: one row under its header (health and units read the host's D-Bus here: their tables are the
        // unit tests of src/table.rs)
        let (u, _) = run(port, &cli, &["-o", "table", "update-status"]);
        let rows: Vec<Vec<&str>> = u.lines().map(|l| l.split_whitespace().collect()).collect();
        assert_eq!(rows[0], ["NODE", "BOOTED", "STAGED", "PHASE", "CONFIRMATION", "MIN-VERSION"], "{u}");
        assert!(rows.len() == 2 && rows[1].len() == 6 && rows[1][0] == "127.0.0.1", "{u}");
        // json: one object
        let (j, _) = run(port, &cli, &["-o", "json", "config"]);
        assert_eq!(j, "{\n  \"generation\": \"0\",\n  \"config\": null,\n  \"source\": \"CONFIG_SOURCE_NONE\"\n}\n");
        let (j, _) = run(port, &cli, &["-o", "json", "info"]);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert!(v.is_object(), "{j}");
        assert_eq!(v["api"], foil_agent::API, "{j}");
        assert!(v["bootId"].is_string() && v["configGeneration"] == "0" && v["uptimeSeconds"].is_string(), "{j}");
        assert!(v["varProtection"].as_str().unwrap().starts_with("VAR_PROTECTION_"), "{j}");
        assert!(v.get("boot_id").is_none() && v.get("config_generation").is_none(), "{j}");
        // info: the agent's sha256 is the sha256 of its binary (the agent runs in this test's process); the same agent
        // version as foilctl's, so no WARNING
        let agent_sha = foil_agent::system::sha256_file(std::env::current_exe().unwrap());
        assert_eq!(v["agentSha256"], agent_sha.as_str(), "{j}");
        let (t, e) = run(port, &cli, &["-o", "table", "info"]);
        let val = |k: &str| t.lines().find_map(|l| l.split_once(' ').filter(|(a, _)| *a == k).map(|(_, b)| b.trim().to_string()));
        assert_eq!(val("AGENT-SHA256").as_deref(), Some(agent_sha.as_str()), "{t}");
        assert_eq!(val("CLIENT-SHA256"), Some(foil_agent::system::sha256_file(env!("CARGO_BIN_EXE_foilctl"))), "{t}");
        assert!(val("CLIENT").unwrap().starts_with(env!("CARGO_PKG_VERSION")), "{t}");
        assert_eq!(val("AGENT").as_deref(), Some(env!("CARGO_PKG_VERSION")), "{t}");
        assert!(!e.contains("WARNING"), "{e}");
        // yaml: the same tree
        let (y, _) = run(port, &cli, &["-o", "yaml", "config"]);
        assert_eq!(y, "generation: \"0\"\nconfig: null\nsource: \"CONFIG_SOURCE_NONE\"\n");
        // --output is -o
        let (j2, _) = run(port, &cli, &["--output", "json", "config"]);
        assert!(j2.starts_with("{\n  \"generation\""), "{j2}");
    })
    .await;
    a.stop().await;
    res.unwrap();
}

/// A wrong -o, and -o json|yaml with collect (its dump goes only to --out), fail in the client before any TLS file is
/// read or a connection is made: the error is the first line of stderr (the usage follows it) and no line is a TLS
/// file error (`ca.crt: ...`).
#[test]
fn output_refused_before_connecting() {
    let run = |extra: &[&str]| {
        let mut a = vec!["--addr", "https://127.0.0.1:1", "--tls-dir", "/nonexistent-foil-tls"];
        a.extend_from_slice(extra);
        let o = Command::new(env!("CARGO_BIN_EXE_foilctl")).args(&a).output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stderr).to_string())
    };
    let (rc, err) = run(&["-o", "xml", "info"]);
    assert!(rc == Some(2) && err.lines().next().unwrap_or("").contains("-o xml: expected table, debug, json or yaml") && !err.lines().any(|l| l.contains("ca.crt:")), "{err}");
    let (rc, err) = run(&["-o", "json", "--out", "/nonexistent-dump", "collect"]);
    assert!(rc == Some(2) && err.lines().next().unwrap_or("").contains("collect: no -o json|yaml") && !err.lines().any(|l| l.contains("ca.crt:")), "{err}");
    // -o debug and -o table go on to the TLS material, and so does collect with the default (table) or -o debug
    let cases: [&[&str]; 4] =
        [&["-o", "debug", "info"], &["-o", "table", "info"], &["--out", "/nonexistent-dump", "collect"], &["-o", "debug", "--out", "/nonexistent-dump", "collect"]];
    for extra in cases {
        let (rc, err) = run(extra);
        assert!(rc == Some(1) && err.contains("ca.crt"), "{extra:?}: {err}");
    }
}

/// A refusal of the agent prints the same stderr whatever `-o`: `Error: Status { code: .., message: ".." ..` (lib codes of
/// the test harness read it). Here: a reader asks for Rollback (DESTRUCTIVE), PermissionDenied.
#[tokio::test(flavor = "multi_thread")]
async fn refusal_stderr_is_the_same_for_every_output() {
    let a = agent("foilctl-refusal").await;
    let (port, cli) = (a.port, a.cli.clone());
    let res = tokio::task::spawn_blocking(move || {
        // the line up to its metadata (headers such as date may differ between two calls)
        let head = |o: &std::process::Output| {
            let e = String::from_utf8_lossy(&o.stderr).into_owned();
            e.split(", metadata").next().unwrap_or("").to_string()
        };
        let base = foilctl_args(port, &cli, &["--expect-booted", "1", "rollback"], false);
        assert_eq!(base.status.code(), Some(1), "{:?}", base.status);
        assert!(base.stdout.is_empty(), "{}", String::from_utf8_lossy(&base.stdout));
        let want = head(&base);
        assert!(want.starts_with("Error: Status { code: PermissionDenied, message: \"") && want.contains("is not allowed for role reader"), "{want}");
        for o in ["table", "debug", "json", "yaml"] {
            let r = foilctl_args(port, &cli, &["-o", o, "--expect-booted", "1", "rollback"], false);
            assert_eq!(r.status.code(), Some(1), "-o {o}: {:?}", r.status);
            assert!(r.stdout.is_empty(), "-o {o}: {}", String::from_utf8_lossy(&r.stdout));
            assert_eq!(head(&r), want, "-o {o}");
        }
    })
    .await;
    a.stop().await;
    res.unwrap();
}

/// An error with stderr closed (`foilctl ... 2>&-`, or a reader of `2>&1 |` gone): foilctl ends with its error status 1 or
/// SIGPIPE, never a panic. No agent needed: the missing TLS directory is the error, reported before any connection.
#[test]
fn r7_closed_stderr_on_error_is_not_a_panic() {
    let args = ["--addr", "https://127.0.0.1:1", "--tls-dir", "/nonexistent-foil-tls", "info"];
    // control: with a reader the error is printed and the status is 1
    let o = Command::new(env!("CARGO_BIN_EXE_foilctl")).args(args).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{:?}", o.status);
    assert!(String::from_utf8_lossy(&o.stderr).contains("ca.crt"), "{}", String::from_utf8_lossy(&o.stderr));
    // stderr is a pipe whose reader is gone before foilctl writes the error
    let mut ch = Command::new(env!("CARGO_BIN_EXE_foilctl")).args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop(ch.stderr.take());
    quiet(&ch.wait_with_output().unwrap(), 1, "closed stderr");
}

/// `foilctl apply` with k8s flags and no `--role` (or an unknown one) fails in the client, before any TLS file is
/// read or a connection is made (here: no TLS directory, nothing listening).
#[test]
fn r2_apply_needs_role_with_k8s_flags() {
    let run = |extra: &[&str]| {
        // --expected-generation: required by apply, checked in the same command line (K15)
        let mut a = vec!["--addr", "https://127.0.0.1:1", "--tls-dir", "/nonexistent-foil-tls", "--hostname", "n1", "--k8s-endpoint", "192.0.2.1:6443", "--expected-generation", "1"];
        a.extend_from_slice(extra);
        a.push("apply");
        let o = Command::new(env!("CARGO_BIN_EXE_foilctl")).args(&a).output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stderr).to_string())
    };
    let (rc, err) = run(&[]);
    assert!(rc == Some(2) && err.contains("--role worker|control-plane is required"), "{err}");
    let (rc, err) = run(&["--role", "master"]);
    assert!(rc == Some(2) && err.contains("--role master: expected worker or control-plane"), "{err}");
    // with a role the client goes on: the next error is the missing TLS material, not the role
    let (rc, err) = run(&["--role", "worker"]);
    assert!(rc == Some(1) && err.contains("ca.crt") && !err.contains("--role"), "{err}");
}

/// A localhost TCP port that counts the connections made to it (no TLS: each is closed at once). A usage error must
/// leave it at 0: foilctl stopped before reading TLS material or connecting, so it sent no RPC.
struct Counter {
    port: u16,
    n: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

fn counter() -> Counter {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let m = n.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            m.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(s);
        }
    });
    Counter { port, n }
}

/// A client TLS directory that foilctl can read (so that a valid command line goes on to connect).
fn tls_dir(name: &str) -> std::path::PathBuf {
    let d = common::tmp(name);
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let ca_pem = p.self_signed(&key).unwrap().pem();
    let issuer = Issuer::new(p, key);
    let (ccrt, ckey) = leaf(&issuer, "client", Some("reader"), ExtendedKeyUsagePurpose::ClientAuth);
    std::fs::write(d.join("client.crt"), ccrt).unwrap();
    std::fs::write(d.join("client.key"), ckey).unwrap();
    std::fs::write(d.join("ca.crt"), &ca_pem).unwrap();
    d
}

fn cli_run(c: &Counter, dir: &std::path::Path, extra: &[&str]) -> (Option<i32>, String, String) {
    let addr = format!("https://127.0.0.1:{}", c.port);
    let mut a = vec!["--addr", addr.as_str(), "--tls-dir", dir.to_str().unwrap()];
    a.extend_from_slice(extra);
    let o = Command::new(env!("CARGO_BIN_EXE_foilctl")).args(&a).output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// K15: an unknown global flag, an unknown flag of the command, a flag after the command that the command does not take,
/// an unsupported value, a flag without its value, a missing flag the command needs, an unknown or a second command:
/// status 2, the error and the usage on stderr, and no connection at all. Control: a valid command line on the same
/// port connects (and fails there, status 1: the port speaks no TLS).
#[test]
fn usage_errors_exit_2_without_a_connection() {
    let c = counter();
    let dir = tls_dir("foilctl-usage");
    let cases: &[(&[&str], &str)] = &[
        (&["--adress", "x", "info"], "unknown flag --adress"),
        (&["--target", "1", "info"], "--target is not a flag of info"),
        (&["info", "--failed"], "--failed is not a flag of info"),
        (&["journal", "--unit", "kubelet.service", "--bogus"], "unknown flag --bogus"),
        (&["-o", "xml", "info"], "-o xml: expected table, debug, json or yaml"),
        (&["--limit", "-1", "journal"], "--limit -1: an integer"),
        (&["--boot", "x", "dmesg"], "--boot x: an integer"),
        (&["--interval", "0", "-f", "events"], "--interval 0: an integer"),
        (&["reboot", "--reason"], "--reason needs a value"),
        (&["rollback"], "--expect-booted VERSION required"),
        (&["--hostname", "n1", "--dhcp", "apply"], "--expected-generation required"),
        (&["infoo"], "unknown command infoo"),
        (&["info", "health"], "one command, got also health"),
        (&[], "no command"),
    ];
    for (extra, want) in cases {
        let (rc, out, err) = cli_run(&c, &dir, extra);
        assert_eq!(rc, Some(2), "{extra:?}: {err}");
        assert!(err.starts_with(&format!("foilctl: {want}")) && err.contains("\nusage: foilctl --addr"), "{extra:?}: {err}");
        assert!(out.is_empty(), "{extra:?}: {out}");
    }
    assert_eq!(c.n.load(std::sync::atomic::Ordering::SeqCst), 0, "a usage error connected");
    // control: the counter sees a valid command line; a known flag after the command is taken
    for extra in [&["info"][..], &["units", "--failed"], &["journal", "-o", "json", "--limit", "5"]] {
        let before = c.n.load(std::sync::atomic::Ordering::SeqCst);
        let (rc, _, err) = cli_run(&c, &dir, extra);
        assert_eq!(rc, Some(1), "{extra:?}: {err}");
        assert!(!err.contains("usage: foilctl"), "{extra:?}: {err}");
        assert!(c.n.load(std::sync::atomic::Ordering::SeqCst) > before, "{extra:?}: no connection");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--help` and `-h`: the usage on stdout, status 0, without --addr or --tls-dir and without a connection, wherever
/// they stand.
#[test]
fn help_without_a_connection() {
    let c = counter();
    let addr = format!("https://127.0.0.1:{}", c.port);
    for a in [&["--help"][..], &["-h"], &["--addr", addr.as_str(), "--tls-dir", "/nonexistent-foil-tls", "info", "--help"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_foilctl")).args(a).output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{a:?}");
        assert!(String::from_utf8_lossy(&o.stdout).starts_with("usage: foilctl --addr"), "{a:?}");
        assert!(o.stderr.is_empty(), "{a:?}: {}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(c.n.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Every form in which the test harness calls foilctl (tests/lib/*.sh, tests/scenarios/*.sh: `ctl` and `ctl0` put
/// --addr --server-name --tls-dir [-o debug] first) passes the command line: K15 changes no harness call.
#[test]
fn harness_forms_pass_the_parse() {
    use foil_agent::cli::{Parsed, parse};
    let ctl = ["--addr", "https://127.0.0.1:7443", "--server-name", "agent", "--tls-dir", "/k/pki/reader"];
    let forms: &[(&[&str], &str)] = &[
        // tests/lib/vm.sh ctl: -o debug
        (&["-o", "debug", "info"], "info"),
        (&["-o", "debug", "health"], "health"),
        (&["-o", "debug", "config"], "config"),
        (&["-o", "debug", "update-status"], "update-status"),
        (&["-o", "debug", "--failed", "units"], "units"),
        (&["-o", "debug", "--limit", "2000", "journal"], "journal"),
        (&["-o", "debug", "--limit", "500", "dmesg"], "dmesg"),
        (&["-o", "debug", "--boot", "-1", "--limit", "20000", "journal"], "journal"),
        (&["-o", "debug", "--boot", "-1", "--unit", "init.scope", "--limit", "2000", "journal"], "journal"),
        (&["-o", "debug", "--priority", "3", "--limit", "1000", "journal"], "journal"),
        (&["-o", "debug", "--unit", "foil-agent.service", "--limit", "300", "journal"], "journal"),
        (&["-o", "debug", "--limit", "300", "--unit", "foil-var-epoch@enroll-2.service", "journal"], "journal"),
        (&["-o", "debug", "--target", "2", "stage"], "stage"),
        (&["-o", "debug", "--expect-booted", "1", "--reason", "harness: negative", "rollback"], "rollback"),
        (&["-o", "debug", "--expect-booted", "2", "raise"], "raise"),
        (&["-o", "debug", "--expect-staged", "3", "--reason", "harness: T7 broken release", "reboot"], "reboot"),
        // tests/lib/node.sh:103 apply with channel_args (tests/lib/channel.sh:55)
        (
            &["-o", "debug", "--hostname", "harness-a", "--mac", "52:54:00:12:34:56", "--dhcp", "--ntp", "192.0.2.1", "--channel", "192.0.2.1:8443/", "--channel-ca", "/k/pki/ca.crt", "--expected-generation", "1", "apply"],
            "apply",
        ),
        // tests/lib/smoke.sh: ctl0 without -o, events in the background with -o table -f
        (&["info"], "info"),
        (&["services"], "services"),
        (&["-f", "--interval", "2", "journal"], "journal"),
        (&["-o", "table", "-f", "events"], "events"),
    ];
    for (extra, cmd) in forms {
        let a: Vec<String> = ctl.iter().chain(extra.iter()).map(|s| s.to_string()).collect();
        match parse(&a) {
            Ok(Parsed::Run(c)) => assert_eq!(c.cmd, *cmd, "{a:?}"),
            other => panic!("{a:?}: {other:?}"),
        }
    }
}
