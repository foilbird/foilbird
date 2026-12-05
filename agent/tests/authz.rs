// SPDX-License-Identifier: Apache-2.0
//! Authorization and Rollback end to end: real server over mTLS on localhost (authorization
//! layer in front of the router), a test root instead of /.
//!  * T12 ext: every RPC x every role (and a certificate without a role or
//!    without clientAuth) against the table generated from the .proto;
//!  * T20 (logic): Rollback of a committed release -> unit started, operator
//!    record written, reboot; T20b: previous release below the floor ->
//!    BELOW_MIN_VERSION before anything is touched.
mod common;
#[path = "common/authz_calls.rs"]
mod authz_calls;
use foil_agent::authz;
use foil_agent::config::Paths;
use foil_agent::pb::{self, node_agent_client::NodeAgentClient};
use foil_agent::rollback;
use foil_agent::server::{self, State};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use std::sync::Arc;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

struct Pki {
    ca_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl Pki {
    fn new() -> Self {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, "test ca");
        let key = KeyPair::generate().unwrap();
        let ca = p.self_signed(&key).unwrap();
        Pki { ca_pem: ca.pem(), issuer: Issuer::new(p, key) }
    }
    fn leaf(&self, cn: &str, ous: &[&str], eku: Vec<ExtendedKeyUsagePurpose>) -> (String, String) {
        let mut p = CertificateParams::new(vec![cn.to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        for ou in ous {
            p.distinguished_name.push(DnType::OrganizationalUnitName, *ou);
        }
        p.extended_key_usages = eku;
        let key = KeyPair::generate().unwrap();
        let c = p.signed_by(&key, &self.issuer).unwrap();
        (c.pem(), key.serialize_pem())
    }
}

async fn client(pki: &Pki, port: u16, ous: &[&str], eku: Vec<ExtendedKeyUsagePurpose>) -> NodeAgentClient<Channel> {
    let (crt, key) = pki.leaf("probe", ous, eku);
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&pki.ca_pem))
        .identity(Identity::from_pem(crt, key))
        .domain_name("localhost");
    let ch = Channel::from_shared(format!("https://127.0.0.1:{port}")).unwrap().tls_config(tls).unwrap().connect().await.unwrap();
    NodeAgentClient::new(ch)
}

struct Srv {
    port: u16,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(pki: &Pki, root: &std::path::Path, stager: Arc<foil_agent::update::Stager>) -> Srv {
    let state = State { generation: 0, config: None, source: pb::ConfigSource::None, booted_k8s: "none".into() };
    start_with(pki, root, stager, state).await
}

async fn start_with(pki: &Pki, root: &std::path::Path, stager: Arc<foil_agent::update::Stager>, state: State) -> Srv {
    let tls = root.join("tls");
    std::fs::create_dir_all(&tls).unwrap();
    let (scrt, skey) = pki.leaf("localhost", &[], vec![ExtendedKeyUsagePurpose::ServerAuth]);
    std::fs::write(tls.join("agent.tls-cert"), scrt).unwrap();
    std::fs::write(tls.join("agent.tls-key"), skey).unwrap();
    std::fs::write(tls.join("agent.tls-ca"), &pki.ca_pem).unwrap();
    // bound now and served as is: no window in which a parallel test could take the port
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let paths = Paths::with_root(root.to_path_buf());
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server::run_incoming(paths, state, stager, None, l, &tls, async {
            let _ = rx.await;
        })
        .await
        .unwrap()
    });
    Srv { port, stop, task }
}

#[tokio::test(flavor = "multi_thread")]
async fn t12_ext_matrix_from_proto() {
    let root = common::tmp("authz-matrix");
    let pki = Pki::new();
    let mock = Arc::new(common::Mock::default());
    let stager = common::stager(common::fixtures().join("channel"), root.join("staging"), "0", mock.clone());
    let srv = start(&pki, &root, stager).await;
    let table: Vec<_> = authz::table().collect();
    // every rpc of service NodeAgent in the .proto, not a literal count
    let proto = include_str!("../../api/proto/foilbird/agent/v1alpha1/agent.proto");
    let svc = proto.split("\nservice NodeAgent {\n").nth(1).expect("service NodeAgent").split("\n}\n").next().unwrap();
    let rpcs = svc.lines().filter(|l| l.trim_start().starts_with("rpc ")).count();
    assert_eq!(table.len(), rpcs);
    let ca = || vec![ExtendedKeyUsagePurpose::ClientAuth];
    for role in ["reader", "diag", "updater", "configurer", "controller", "operator"] {
        let mut c = client(&pki, srv.port, &[role], ca()).await;
        let got = authz_calls::probe(&mut c).await;
        assert_eq!(got.len(), table.len());
        for (m, o) in got {
            let (_, _, allowed) = table.iter().find(|(p, _, _)| p.ends_with(&format!("/{m}"))).unwrap_or_else(|| panic!("{m} not in table"));
            let want = allowed.contains(&authz::role_from_ou(role).unwrap());
            assert!(o != authz_calls::Outcome::Error, "{role} {m}: transport error is not an authorization result");
            assert_eq!(matches!(o, authz_calls::Outcome::Allow(_)), want, "{role} {m}: {o:?}");
        }
    }
    // no known OU, no OU, no EKU extension at all (rustls accepts it; the layer does not), even with OU=operator:
    // PermissionDenied everywhere
    for (ous, eku) in [(vec!["workload"], ca()), (vec![], ca()), (vec!["operator"], vec![])] {
        let mut c = client(&pki, srv.port, &ous, eku).await;
        for (m, o) in authz_calls::probe(&mut c).await {
            assert_eq!(o, authz_calls::Outcome::Deny(Code::PermissionDenied), "{ous:?} {m}");
        }
    }
    // EKU without clientAuth (serverAuth only): refused already by rustls in the handshake
    let mut c = client(&pki, srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ServerAuth]).await;
    for (m, o) in authz_calls::probe(&mut c).await {
        assert_eq!(o, authz_calls::Outcome::Error, "serverAuth-only {m}: {o:?}");
    }
    // the on-behalf-of metadata never adds a role
    let mut c = client(&pki, srv.port, &["diag"], ca()).await;
    let mut req = tonic::Request::new(pb::RebootRequest { reason: "x".into(), expect_staged: None });
    req.metadata_mut().insert("x-foilbird-on-behalf-of", "operator".parse().unwrap());
    assert_eq!(c.reboot(req).await.unwrap_err().code(), Code::PermissionDenied);
    // nothing destructive happened
    assert_eq!(mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(mock.abandons.lock().unwrap().is_empty());
    let _ = srv.stop.send(());
    srv.task.await.unwrap();
}

/// Minimal signed-looking PE32+ UKI (the agent's structural check).
fn uki(version: &str) -> Vec<u8> {
    uki_signed(version, None)
}

/// PCR keys of foil-var-bind-esystest.c (KEY_S6, KEY_B) and their systemd pkfp: the keys of epochs 1 and 2 here.
const SPKI_E1: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvbCBYw6xmuE6T5BZxL2W2LInYoZkRImug279aElE+e9VhOkOv82Oi+Pn16l6h5CnUi47DvgY+hFB932e5DsyuAHRwfT+QGFc4HsuWEsfK6Bkeic1gPuLHRichoJft/CvbDQ9uL28Fe9rI/WOgjgyRrCypR31T0+1NvgQ82PwuihOFH8egVNO1IJ6ymMzJk1Iy9ovz7nY5VU6wwAMRCr1d6t/K1FUUIBmcGG0FiIWG2luGUdxrg75alun22ELHVgXtfa5E2wB/yzJwNDPWa7XDB5+IfKwNcx5DPbtNZLR5BRnU5Ofzyy6Nb5Kd4VRvF4lWDrpidTXPlc78oEoHP3s4wIDAQAB";
const SPKI_E2: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsUVLfJWuoWMeQcsrPDFoouSs89ngTdj0zTlUXen+0lKTmVIYgvELc82hlEFZbYOYAn8EX+Cz7zrQbs309NhXteyLW/P5BQyTk/Po5zQYXSvlsb0b2nRECHT6vi7E0BNF+CagGD5VZAWVm3p8cvqO3r0ePJsCh+BGxW2CPYL0pXb2TnYKYd4nzlQKt/AYlVjvDbhxkYP6SvBHsWOhAiZ174f+EIiZOqZFZ9THw+iI7UTJ1lLiPJph34PjzYg2DvucrUdqQ+hKBv2xs3KYbfi4Le2vvAqsmB9E0ekmwNcVzZ0yr48Ts1V0iyr3wSOITtZIOAMKE5W+Ls+k0pCXMcu+EwIDAQAB";
const FP_E1: &str = "8465c283955d691a26254bbad95578fb7dded53045872496429f826940f4617f";

/// A UKI with a .pcrsig: PCR 11 signatures (sha256 bank) by the key `pkfp` for two boot phases.
fn uki_signed(version: &str, pkfp: Option<&str>) -> Vec<u8> {
    let mut secs: Vec<(&str, Vec<u8>)> = vec![
        (".osrel", format!("ID=foilbird\nIMAGE_VERSION={version}\nFOILBIRD_PCR_EPOCH=1\n").into_bytes()),
        (".cmdline", b"usrhash=00 ro".to_vec()),
        (".linux", vec![1; 16]),
        (".initrd", vec![2; 16]),
    ];
    if let Some(fp) = pkfp {
        let sig = |pol: &str| format!("{{\"pcrs\":[11],\"pkfp\":\"{fp}\",\"pol\":\"{pol}\",\"sig\":\"AA==\"}}");
        secs.push((".pcrsig", format!("{{\"sha256\":[{},{}]}}", sig("p1"), sig("p2")).into_bytes()));
    }
    let (pe, opt_size) = (0x80usize, 240usize);
    let mut b = vec![0u8; pe + 24 + opt_size + 40 * secs.len()];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    b[pe + 6..pe + 8].copy_from_slice(&(secs.len() as u16).to_le_bytes());
    b[pe + 20..pe + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = pe + 24;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 148..opt + 152].copy_from_slice(&8u32.to_le_bytes());
    for (i, (n, d)) in secs.iter().enumerate() {
        let h = opt + opt_size + 40 * i;
        let off = b.len();
        b[h..h + n.len()].copy_from_slice(n.as_bytes());
        b[h + 8..h + 12].copy_from_slice(&(d.len() as u32).to_le_bytes());
        b[h + 16..h + 20].copy_from_slice(&(d.len() as u32).to_le_bytes());
        b[h + 20..h + 24].copy_from_slice(&(off as u32).to_le_bytes());
        b.extend_from_slice(d);
    }
    b
}

#[tokio::test(flavor = "multi_thread")]
async fn t20_rollback_logic() {
    let root = common::tmp("authz-rollback");
    let pki = Pki::new();
    let paths = Paths::with_root(root.clone());
    let foilbird = paths.foilbird_state.clone();
    std::fs::create_dir_all(foilbird.join("committed")).unwrap();
    let esp = paths.esp_linux();
    std::fs::create_dir_all(&esp).unwrap();
    // booted "1" (common::stager), committed; previous "0.9" on the ESP and on disk
    // the booted, committed entry: no counter (bless removed it)
    std::fs::write(esp.join("foilbird_1.efi"), uki("1")).unwrap();
    // 0.9: a release of epoch 1, its UKI signed by the key of epoch 1; /var is LUKS2 (header report below)
    std::fs::write(esp.join("foilbird_0.9+3.efi"), uki_signed("0.9", Some(FP_E1))).unwrap();
    std::fs::write(esp.join(rollback::RECOVERY_UKI), b"MZ").unwrap();
    for (d, n) in [("vda2", "usr_0.9"), ("vda3", "usr-verity_0.9"), ("vda4", "usr-verity-sig_0.9")] {
        std::fs::create_dir_all(paths.sys_block.join(d)).unwrap();
        std::fs::write(paths.sys_block.join(d).join("uevent"), format!("DEVTYPE=partition\nPARTNAME={n}\n")).unwrap();
    }
    let report = root.join("header-report");
    let tokens = |keys: &str| std::fs::write(&report, format!("schema=1\nboot_id=b1\nour_token_keys={keys}\n")).unwrap();
    tokens(&format!("0:{SPKI_E1},1:{SPKI_E2}"));
    let mock = Arc::new(common::Mock::default());
    let stager = common::stager_var(common::fixtures().join("channel"), root.join("staging"), "0", mock.clone(), Some(foilbird.clone()), true, Some(report.clone()));
    let srv = start(&pki, &root, stager.clone()).await;
    let mut c = client(&pki, srv.port, &["controller"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let rb = |v: &str| pb::RollbackRequest { expect_booted: Some(pb::Version { image_version: v.into() }), reason: "t20".into() };

    // not committed yet -> refused, nothing started
    let e = c.rollback(rb("1")).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert!(e.message().contains("not committed"), "{}", e.message());
    std::fs::write(foilbird.join("committed/1"), b"").unwrap();
    // wrong expect_booted
    assert_eq!(c.rollback(rb("2")).await.unwrap_err().code(), Code::FailedPrecondition);

    // T20b: floor above the previous release -> BELOW_MIN_VERSION, slot untouched
    std::fs::write(foilbird.join("min_version"), "1\n").unwrap();
    let e = c.rollback(rb("1")).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert!(e.message().contains("BELOW_MIN_VERSION"), "{}", e.message());
    assert!(mock.abandons.lock().unwrap().is_empty());
    assert_eq!(mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 0);
    std::fs::remove_file(foilbird.join("min_version")).unwrap();

    // previous UKI damaged -> refused
    let good = std::fs::read(esp.join("foilbird_0.9+3.efi")).unwrap();
    std::fs::write(esp.join("foilbird_0.9+3.efi"), &good[..good.len() / 2]).unwrap();
    let e = c.rollback(rb("1")).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    std::fs::write(esp.join("foilbird_0.9+3.efi"), &good).unwrap();

    let refused = |e: tonic::Status, what: &str| {
        assert_eq!(e.code(), Code::FailedPrecondition, "{what}: {e:?}");
        assert!(e.message().contains(what), "{what}: {}", e.message());
    };
    // no recovery UKI -> refused
    std::fs::remove_file(esp.join(rollback::RECOVERY_UKI)).unwrap();
    refused(c.rollback(rb("1")).await.unwrap_err(), "no recovery UKI");
    std::fs::write(esp.join(rollback::RECOVERY_UKI), b"MZ").unwrap();
    // a newer good release on the ESP -> refused; a bad one (abandoned earlier) is ignored below
    std::fs::write(esp.join("foilbird_2+3-0.efi"), uki("2")).unwrap();
    refused(c.rollback(rb("1")).await.unwrap_err(), "foilbird_2+3-0.efi");
    std::fs::rename(esp.join("foilbird_2+3-0.efi"), esp.join("foilbird_2+0.efi")).unwrap();
    // a staged release -> refused
    stager.state.lock().await.stage = Some(pb::StageStatus {
        operation_id: "op".into(),
        target: Some(pb::Version { image_version: "3".into() }),
        phase: pb::StagePhase::Staged as i32,
        error: pb::StageError::None as i32,
        detail: String::new(),
    });
    refused(c.rollback(rb("1")).await.unwrap_err(), "release 3 is staged");
    stager.state.lock().await.stage = None;
    // after a raise the token of epoch 1 is gone from the header: the previous release (signed by epoch 1 only) is
    // refused; no header report of this boot -> refused with its own class; with the token -> allowed
    tokens(&format!("1:{SPKI_E2}"));
    refused(c.rollback(rb("1")).await.unwrap_err(), "EPOCH_NOT_ENROLLED: previous release 0.9 is signed for every boot phase by none");
    std::fs::remove_file(&report).unwrap();
    refused(c.rollback(rb("1")).await.unwrap_err(), "HEADER_REPORT: missing");
    tokens(&format!("0:{SPKI_E1},1:{SPKI_E2}"));
    assert!(mock.abandons.lock().unwrap().is_empty(), "no unit started by a refusal");

    // T20: committed, previous present -> unit, record, reboot
    let r = c.rollback(rb("1")).await.unwrap().into_inner();
    assert_eq!(r.to.unwrap().image_version, "0.9");
    assert!(r.warning.is_empty(), "{}", r.warning);
    assert_eq!(*mock.abandons.lock().unwrap(), vec!["1".to_string()]);
    assert_eq!(mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1);
    // next start on 0.9 (another boot): reported as OPERATOR
    let info = rollback::evaluate(&paths, "foilbird", "0.9", "next-boot", 1000).expect("rollback reported");
    assert_eq!(info.reason_code, pb::RollbackReason::Operator as i32);
    assert!(info.reason.contains("operator rollback by probe"), "{}", info.reason);

    // the reader may not roll back
    let mut rd = client(&pki, srv.port, &["reader"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    assert_eq!(rd.rollback(rb("1")).await.unwrap_err().code(), Code::PermissionDenied);
    let _ = srv.stop.send(());
    srv.task.await.unwrap();
}

/// rpc-cancel: a node ready for an operator rollback 1 -> 0.9 (as t20), and a server on it.
struct RbNode {
    paths: Paths,
    esp: std::path::PathBuf,
    mock: Arc<common::Mock>,
    srv: Srv,
    pki: Pki,
}

async fn rb_node(tag: &str, booted_entry: Option<&str>) -> RbNode {
    let root = common::tmp(tag);
    let pki = Pki::new();
    let paths = Paths::with_root(root.clone());
    let foilbird = paths.foilbird_state.clone();
    std::fs::create_dir_all(foilbird.join("committed")).unwrap();
    std::fs::write(foilbird.join("committed/1"), b"").unwrap();
    std::fs::write(foilbird.join("var-epochs"), "1\n").unwrap();
    let esp = paths.esp_linux();
    std::fs::create_dir_all(&esp).unwrap();
    if let Some(n) = booted_entry {
        std::fs::write(esp.join(n), uki("1")).unwrap();
    }
    std::fs::write(esp.join("foilbird_0.9+3.efi"), uki("0.9")).unwrap();
    std::fs::write(esp.join(rollback::RECOVERY_UKI), b"MZ").unwrap();
    for (d, n) in [("vda2", "usr_0.9"), ("vda3", "usr-verity_0.9"), ("vda4", "usr-verity-sig_0.9")] {
        std::fs::create_dir_all(paths.sys_block.join(d)).unwrap();
        std::fs::write(paths.sys_block.join(d).join("uevent"), format!("DEVTYPE=partition\nPARTNAME={n}\n")).unwrap();
    }
    let mock = Arc::new(common::Mock::default());
    *mock.abandon_esp.lock().unwrap() = Some(("foilbird".into(), esp.clone()));
    let stager = common::stager_with(common::fixtures().join("channel"), root.join("staging"), "0", mock.clone(), Some(foilbird));
    let srv = start(&pki, &root, stager).await;
    RbNode { paths, esp, mock, srv, pki }
}

fn rb(v: &str, why: &str) -> pb::RollbackRequest {
    pb::RollbackRequest { expect_booted: Some(pb::Version { image_version: v.into() }), reason: why.into() }
}

async fn operation(n: &RbNode) -> Option<pb::OperatorOperation> {
    let mut c = client(&n.pki, n.srv.port, &["reader"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    c.get_update_status(pb::GetUpdateStatusRequest {}).await.unwrap().into_inner().operation
}

/// The caller's connection drops while the rollback unit runs: the operation still records the rollback and reboots;
/// GetUpdateStatus shows it running (mid-operation, the caller gone) and a repeat of the same Rollback then joins it,
/// then done; the next boot reports an operator rollback.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_cancel_rollback_completes_without_its_caller() {
    let n = rb_node("rc-drop", Some("foilbird_1.efi")).await;
    *n.mock.unit_delay.lock().unwrap() = Some(std::time::Duration::from_millis(1500));
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    assert!(tokio::time::timeout(std::time::Duration::from_millis(300), c.rollback(rb("1", "drop"))).await.is_err(), "the call must still run");
    drop(c);
    let o = operation(&n).await.expect("operation shown");
    assert_eq!((o.kind.as_str(), o.phase), ("rollback", pb::OperationPhase::Running as i32), "{o:?}");
    // mid-operation, its caller gone: the same Rollback joins it and gets its answer; the unit runs once
    let mut again = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let joined = again.rollback(rb("1", "repeat while running")).await.expect("joins the running rollback").into_inner();
    assert_eq!(joined.to.unwrap().image_version, "0.9");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(*n.mock.abandons.lock().unwrap(), vec!["1".to_string()]);
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1, "rebooted although the caller was gone");
    assert!(n.esp.join("foilbird_1+0.efi").is_file());
    let o = operation(&n).await.unwrap();
    assert_eq!(o.phase, pb::OperationPhase::Done as i32, "{o:?}");
    let info = rollback::evaluate(&n.paths, "foilbird", "0.9", "next-boot", 1000).expect("rollback reported");
    assert_eq!(info.reason_code, pb::RollbackReason::Operator as i32, "{info:?}");
    let _ = n.srv.stop.send(());
}

/// The same call while the rollback runs waits for it and gets the same answer; the unit runs once. Another
/// operation meanwhile is refused.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_cancel_repeat_joins_the_running_rollback() {
    let n = rb_node("rc-join", Some("foilbird_1.efi")).await;
    *n.mock.unit_delay.lock().unwrap() = Some(std::time::Duration::from_millis(1000));
    let (mut a, mut b) = (
        client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await,
        client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await,
    );
    let first = tokio::spawn(async move { a.rollback(rb("1", "first")).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let mut r = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = r.raise_min_version(pb::RaiseMinVersionRequest { expect_booted: Some(pb::Version { image_version: "1".into() }) }).await.unwrap_err();
    assert!(e.code() == Code::FailedPrecondition && e.message().contains("a rollback of 1 is running"), "{e:?}");
    let second = b.rollback(rb("1", "second")).await.unwrap().into_inner();
    let first = first.await.unwrap().unwrap().into_inner();
    assert_eq!(first.to, second.to);
    assert_eq!(first.boot_id, second.boot_id);
    assert_eq!(n.mock.abandons.lock().unwrap().len(), 1, "one unit for both calls");
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1);
    let _ = n.srv.stop.send(());
}

/// The unit had finished but the agent never recorded it (call gone, agent restarted; in the release build also a panic:
/// panic = "abort", systemd restarts the agent): <N>+0.efi without <N>.efi. A new agent shows REBOOT_PENDING and
/// completes the rollback without the unit (record, reboot); a counted name (the boot counter's own rollback) is not
/// touched.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_cancel_rollback_resumes_after_an_agent_restart() {
    let n = rb_node("rc-resume", Some("foilbird_1+0.efi")).await;
    // a fresh agent: nothing of its own yet, the ESP says REBOOT_PENDING
    let o = operation(&n).await.expect("REBOOT_PENDING from the ESP");
    assert_eq!((o.kind.as_str(), o.phase), ("rollback", pb::OperationPhase::RebootPending as i32), "{o:?}");
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let r = c.rollback(rb("1", "again")).await.unwrap().into_inner();
    assert_eq!(r.to.unwrap().image_version, "0.9");
    assert!(n.mock.abandons.lock().unwrap().is_empty(), "the unit is not started again");
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1);
    let info = rollback::evaluate(&n.paths, "foilbird", "0.9", "next-boot", 1000).expect("rollback reported");
    assert!(info.reason.contains("completed after an interrupted rollback"), "{info:?}");
    assert_eq!(operation(&n).await.unwrap().phase, pb::OperationPhase::Done as i32);
    let _ = n.srv.stop.send(());

    // committed, a counted +0-k name and no <N>.efi: not REBOOT_PENDING (operation() reads the same files as resume,
    // not tries_left, which is 0 for +0-k as well)
    let n = rb_node("rc-counted", Some("foilbird_1+0-3.efi")).await;
    assert_eq!(operation(&n).await, None, "a counted name is not an interrupted rollback");
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = c.rollback(rb("1", "counted")).await.unwrap_err();
    assert!(e.code() == Code::FailedPrecondition && e.message().contains("nothing to abandon"), "{e:?}");
    assert!(n.mock.abandons.lock().unwrap().is_empty());
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(n.esp.join("foilbird_1+0-3.efi").is_file(), "untouched");
    let _ = n.srv.stop.send(());
}

/// The reboot fails after the unit and the record: REBOOT_PENDING is shown; the same call again (the entry is now +0)
/// completes it without the unit.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_cancel_reboot_pending_is_shown_and_completed_by_a_repeat() {
    let n = rb_node("rc-reboot", Some("foilbird_1.efi")).await;
    *n.mock.reboot_fail.lock().unwrap() = Some("logind: no".into());
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = c.rollback(rb("1", "first")).await.unwrap_err();
    assert!(e.message().starts_with("reboot: "), "{e:?}");
    let o = operation(&n).await.unwrap();
    assert_eq!(o.phase, pb::OperationPhase::RebootPending as i32, "{o:?}");
    *n.mock.reboot_fail.lock().unwrap() = None;
    c.rollback(rb("1", "again")).await.unwrap();
    assert_eq!(n.mock.abandons.lock().unwrap().len(), 1, "the unit ran once");
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(operation(&n).await.unwrap().phase, pb::OperationPhase::Done as i32);
    let _ = n.srv.stop.send(());
}

/// RaiseMinVersion: the caller drops while the unit runs; the raise ends Done (not Running for good) and a repeat is
/// allowed.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_cancel_raise_completes_and_is_not_stuck_running() {
    let n = rb_node("rc-raise", Some("foilbird_1.efi")).await;
    *n.mock.unit_delay.lock().unwrap() = Some(std::time::Duration::from_millis(1000));
    let raise = || pb::RaiseMinVersionRequest { expect_booted: Some(pb::Version { image_version: "1".into() }) };
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    assert!(tokio::time::timeout(std::time::Duration::from_millis(200), c.raise_min_version(raise())).await.is_err());
    drop(c);
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let mut rd = client(&n.pki, n.srv.port, &["reader"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let us = rd.get_update_status(pb::GetUpdateStatusRequest {}).await.unwrap().into_inner();
    let k = us.var_keys.unwrap().raise.unwrap();
    assert_eq!(k.phase, pb::KeyOpPhase::Done as i32, "{k:?}");
    assert_eq!(us.operation.unwrap().phase, pb::OperationPhase::Done as i32);
    *n.mock.unit_delay.lock().unwrap() = None;
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    c.raise_min_version(raise()).await.expect("a repeat is allowed");
    let _ = n.srv.stop.send(());
}

/// The rollback task panics (mock abandon), before the unit touched anything or after its rename: the call fails, the
/// slot is free (StageUpdate and Reboot are not refused as "running"), GetUpdateStatus shows FAILED "operation task
/// panicked", and the same Rollback again completes without harm: the usual path when the unit did not run, the resume
/// path (<N>+0.efi, no <N>.efi) when it did; the unit never runs twice.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_cancel_panicked_rollback_frees_the_slot() {
    for (tag, at) in [("rc-panic-before", common::PanicAt::Before), ("rc-panic-after", common::PanicAt::After)] {
        let n = rb_node(tag, Some("foilbird_1.efi")).await;
        *n.mock.abandon_panic.lock().unwrap() = Some(at);
        let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
        let e = c.rollback(rb("1", "panic")).await.unwrap_err();
        assert!(e.code() == Code::Internal && e.message().contains("operation task panicked"), "{at:?}: {e:?}");
        let o = operation(&n).await.expect("operation shown");
        assert_eq!((o.kind.as_str(), o.phase), ("rollback", pb::OperationPhase::Failed as i32), "{at:?}: {o:?}");
        assert!(o.detail.contains("operation task panicked") && o.finished_unix > 0, "{at:?}: {o:?}");
        assert_eq!(n.esp.join("foilbird_1+0.efi").is_file(), at == common::PanicAt::After, "{at:?}");
        assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 0, "{at:?}");

        // the slot is free: StageUpdate reaches its own checks (0 is below the booted release), Reboot runs
        let e = c.stage_update(pb::StageUpdateRequest { target: Some(pb::Version { image_version: "0".into() }) }).await.unwrap_err();
        assert!(!e.message().contains("is running") && e.message().contains("older than the booted"), "{at:?}: {e:?}");
        c.reboot(pb::RebootRequest { reason: "after a panicked rollback".into(), expect_staged: None }).await.expect("reboot accepted");
        assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1, "{at:?}");

        // the same Rollback again: completes, the unit ran at most once in all
        let r = c.rollback(rb("1", "again")).await.unwrap().into_inner();
        assert_eq!(r.to.unwrap().image_version, "0.9", "{at:?}");
        assert_eq!(n.mock.abandons.lock().unwrap().len(), 1, "{at:?}: one unit run");
        assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 2, "{at:?}");
        assert!(n.esp.join("foilbird_1+0.efi").is_file() && !n.esp.join("foilbird_1.efi").exists(), "{at:?}");
        assert_eq!(operation(&n).await.unwrap().phase, pb::OperationPhase::Done as i32, "{at:?}");
        let info = rollback::evaluate(&n.paths, "foilbird", "0.9", "next-boot", 1000).expect("rollback reported");
        assert_eq!(info.reason.contains("completed after an interrupted rollback"), at == common::PanicAt::After, "{at:?}: {info:?}");
        let _ = n.srv.stop.send(());
    }
}

/// A reason over 200 bytes in a non-Latin script, with byte 200 inside a character, is cut on a character
/// boundary; the Rollback runs (the agent does not abort) and the next start reports it with the cut reason.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_reason_cut_on_a_char_boundary() {
    let n = rb_node("rb-utf8", Some("foilbird_1.efi")).await;
    let reason = format!("x{}", "я".repeat(150)); // 301 bytes, byte 200 inside a character
    assert!(!reason.is_char_boundary(200));
    let mut c = client(&n.pki, n.srv.port, &["controller"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let r = c.rollback(rb("1", &reason)).await.expect("rollback with a long non-ASCII reason").into_inner();
    assert_eq!(r.to.unwrap().image_version, "0.9");
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1);
    let info = rollback::evaluate(&n.paths, "foilbird", "0.9", "next-boot", 1000).expect("rollback reported");
    assert_eq!(info.reason_code, pb::RollbackReason::Operator as i32, "{info:?}");
    assert!(info.reason.ends_with(&format!(": x{}", "я".repeat(99))), "{}", info.reason);
    let _ = n.srv.stop.send(());
}

/// The same reason on Reboot: accepted, the node reboots (the agent does not abort before the audit line).
#[tokio::test(flavor = "multi_thread")]
async fn reboot_reason_cut_on_a_char_boundary() {
    let n = rb_node("reboot-utf8", Some("foilbird_1.efi")).await;
    let reason = format!("x{}", "я".repeat(150));
    let mut c = client(&n.pki, n.srv.port, &["updater"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    c.reboot(pb::RebootRequest { reason, expect_staged: None }).await.expect("reboot with a long non-ASCII reason");
    assert_eq!(n.mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 1);
    let _ = n.srv.stop.send(());
}

/// A writer for a scoped log subscriber in the format of the agent's journal (logfmt): the audit lines of a test.
#[derive(Clone)]
struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The agent's journal format (with `<N>`) into a buffer, for this thread (a current-thread runtime: the server too).
fn log_capture() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let buf = LogBuf(Arc::new(std::sync::Mutex::new(Vec::new())));
    let w = buf.clone();
    let base = tracing_subscriber::fmt::format().with_ansi(false).without_time().with_target(false);
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || w.clone())
        .event_format(foil_agent::logfmt::JournalPriority(base))
        .finish();
    (buf.clone(), tracing::subscriber::set_default(sub))
}

fn log_text(b: &LogBuf) -> String {
    String::from_utf8_lossy(&b.0.lock().unwrap()).into_owned()
}

/// A client string that looks like another audit line stays in its own line and field: Reboot (CR/LF become spaces, as
/// in Rollback; the value is quoted), a refused Rollback and a refused RaiseMinVersion (expect_booted with a line feed:
/// escaped as \n, in the audit line and in the INFO line "operation finished" of the raise).
#[tokio::test]
async fn audit_line_injection_stays_one_line() {
    let (buf, _g) = log_capture();
    let n = rb_node("audit-inject", Some("foilbird_1.efi")).await;
    let evil = "x\n<4> WARN audit cn=x denied";
    let mut c = client(&n.pki, n.srv.port, &["controller"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = c.rollback(rb(evil, "t")).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    let mut u = client(&n.pki, n.srv.port, &["updater"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    u.reboot(pb::RebootRequest { reason: evil.into(), expect_staged: None }).await.expect("reboot");
    let mut o = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = o.raise_min_version(pb::RaiseMinVersionRequest { expect_booted: Some(pb::Version { image_version: evil.into() }) }).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    let _ = n.srv.stop.send(());
    let out = log_text(&buf);
    assert!(!out.lines().any(|l| l.starts_with("<4> WARN audit")), "{out}");
    // the audit lines of the refused Rollback and of the refused RaiseMinVersion
    let rb_lines: Vec<&str> = out.lines().filter(|l| l.contains(r#"expect_booted="x\n<4> WARN audit cn=x denied""#)).collect();
    assert_eq!(rb_lines.len(), 2, "{out}");
    assert!(rb_lines.iter().all(|l| l.starts_with("<4>")), "{out}");
    let reboot: Vec<&str> = out.lines().filter(|l| l.contains(r#"reason="x <4> WARN audit cn=x denied""#)).collect();
    assert_eq!(reboot.len(), 1, "{out}");
    assert!(reboot[0].starts_with("<4>") && reboot[0].contains("reboot") && reboot[0].contains(r#"roles="updater""#), "{out}");
    let fin: Vec<&str> = out.lines().filter(|l| l.contains("operation finished")).collect();
    assert_eq!(fin.len(), 1, "{out}");
    assert!(fin[0].starts_with("<6>") && fin[0].contains(r#"version="x\n<4> WARN audit cn=x denied""#), "{out}");
    assert!(fin[0].contains(r#"detail="booted version is 1, expected x\n<4> WARN audit cn=x denied""#), "{out}");
}

/// expect_booted is cut to 64 bytes only where it is shown (audit line, GetUpdateStatus.operation); the comparison with
/// the booted release uses the whole value: a value whose first 64 bytes are the booted version is still refused.
#[tokio::test]
async fn long_expect_booted_compared_whole_shown_cut() {
    let (buf, _g) = log_capture();
    let root = common::tmp("expect-64");
    let pki = Pki::new();
    let paths = Paths::with_root(root.clone());
    std::fs::create_dir_all(paths.foilbird_state.join("committed")).unwrap();
    let booted = "1".repeat(64);
    std::fs::write(paths.foilbird_state.join("committed").join(&booted), b"").unwrap();
    let mock = Arc::new(common::Mock::default());
    let s = common::stager_with(common::fixtures().join("channel"), root.join("staging"), "0", mock.clone(), Some(paths.foilbird_state.clone()));
    let mut st = Arc::try_unwrap(s).ok().expect("the only owner");
    st.policy.booted = booted.clone();
    let srv = start(&pki, &root, Arc::new(st)).await;
    let long = format!("{booted}9");
    let ver = |v: &str| Some(pb::Version { image_version: v.into() });
    let mut c = client(&pki, srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = c.rollback(pb::RollbackRequest { expect_booted: ver(&long), reason: "t".into() }).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    assert!(e.message().starts_with("booted version is "), "{}", e.message());
    let e = c.raise_min_version(pb::RaiseMinVersionRequest { expect_booted: ver(&long) }).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    assert!(mock.abandons.lock().unwrap().is_empty());
    assert_eq!(mock.reboots.load(std::sync::atomic::Ordering::SeqCst), 0);
    let o = c.get_update_status(pb::GetUpdateStatusRequest {}).await.unwrap().into_inner().operation.expect("the refused raise");
    assert_eq!(o.kind, "raise-min-version");
    assert_eq!(o.phase, pb::OperationPhase::Failed as i32, "{o:?}");
    assert_eq!(o.version.unwrap().image_version, booted, "shown cut to 64 bytes");
    let _ = srv.stop.send(());
    let out = log_text(&buf);
    let shown = format!(r#"expect_booted="{booted}""#);
    assert_eq!(out.lines().filter(|l| l.contains(&shown)).count(), 2, "{out}");
    assert!(!out.contains(&format!(r#"expect_booted="{long}""#)), "{out}");
}

const CP_INIT: &str = "apiVersion: kubeadm.k8s.io/v1beta4\nkind: InitConfiguration\nbootstrapTokens:\n- token: \"abcdef.0123456789abcdef\"\n  ttl: 2h\n---\napiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n  - {name: audit-policy-file, value: /usr/lib/foilbird/kubernetes/audit-policy.yaml}\n  - {name: audit-log-path, value: /var/log/kubernetes/audit/audit.log}\n  extraVolumes:\n  - {name: audit-policy, hostPath: /usr/lib/foilbird/kubernetes/audit-policy.yaml, mountPath: /usr/lib/foilbird/kubernetes/audit-policy.yaml, readOnly: true, pathType: File}\n  - {name: audit-log, hostPath: /var/log/kubernetes/audit, mountPath: /var/log/kubernetes/audit, pathType: DirectoryOrCreate}\n---\napiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nshutdownGracePeriod: 60s\nshutdownGracePeriodCriticalPods: 20s\n";

/// CP_INIT with a key outside the allowlist (as accepted before it): controllerManager.extraArgs.
fn init_outside_allowlist() -> String {
    CP_INIT.replace(
        "pathType: DirectoryOrCreate}\n---",
        "pathType: DirectoryOrCreate}\ncontrollerManager:\n  extraArgs:\n  - {name: bind-address, value: 0.0.0.0}\n---",
    )
}

fn node_config(role: pb::NodeRole, k8s: pb::K8sConfig) -> pb::NodeConfig {
    pb::NodeConfig {
        schema: 1,
        hostname: "node-01".into(),
        network: Some(pb::NetworkConfig {
            interfaces: vec![pb::Interface { r#match: Some(pb::interface::Match::Name("enp1s0".into())), dhcp4: true, ..Default::default() }],
        }),
        role: role as i32,
        k8s: Some(k8s),
        ..Default::default()
    }
}

fn cp_config(init: &str) -> pb::NodeConfig {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = p.self_signed(&key).unwrap();
    let secret = |v: String| Some(pb::SecretString { value: v, sha256: String::new() });
    node_config(
        pb::NodeRole::ControlPlane,
        pb::K8sConfig { init: secret(init.into()), cluster_ca_crt: ca.pem(), cluster_ca_key: secret(key.serialize_pem()), ..Default::default() },
    )
}

fn worker_config() -> pb::NodeConfig {
    node_config(
        pb::NodeRole::Worker,
        pb::K8sConfig {
            api_server_endpoint: "192.0.2.1:6443".into(),
            bootstrap_token: Some(pb::SecretString { value: "abcdef.0123456789abcdef".into(), sha256: String::new() }),
            ca_cert_hashes: vec![format!("sha256:{}", "0".repeat(64))],
            ..Default::default()
        },
    )
}

fn with_ntp(mut c: pb::NodeConfig, server: &str) -> pb::NodeConfig {
    c.time = Some(pb::TimeConfig { servers: vec![server.into()] });
    c
}

fn apply(c: &pb::NodeConfig, generation: u64) -> pb::ApplyConfigRequest {
    pb::ApplyConfigRequest { config: Some(c.clone()), expected_generation: generation }
}

/// K13b (b): the first CONTROL_PLANE configuration of a node without a role needs the operator: from configurer and
/// controller PERMISSION_DENIED with an audit line, nothing written; from operator applied, and then a controller may
/// change the control plane. A WORKER needs no operator.
#[tokio::test]
async fn first_control_plane_needs_the_operator() {
    let (buf, _g) = log_capture();
    let root = common::tmp("first-cp");
    let pki = Pki::new();
    let mock = Arc::new(common::Mock::default());
    let srv = start(&pki, &root, common::stager(common::fixtures().join("channel"), root.join("staging"), "0", mock.clone())).await;
    let paths = Paths::with_root(root.clone());
    let cp = cp_config(CP_INIT);
    let ca = || vec![ExtendedKeyUsagePurpose::ClientAuth];
    for role in ["configurer", "controller"] {
        let mut c = client(&pki, srv.port, &[role], ca()).await;
        let e = c.apply_config(apply(&cp, 0)).await.unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{role}: {e:?}");
        assert!(e.message().contains("first CONTROL_PLANE configuration of a node needs the operator role"), "{}", e.message());
    }
    assert!(!paths.state_dir.join("config.pb").exists(), "nothing written after the refusals");
    let mut o = client(&pki, srv.port, &["operator"], ca()).await;
    assert_eq!(o.apply_config(apply(&cp, 0)).await.expect("operator").into_inner().generation, 1);
    let mut c = client(&pki, srv.port, &["controller"], ca()).await;
    let r = c.apply_config(apply(&with_ntp(cp.clone(), "192.0.2.123"), 1)).await.expect("controller changes a control plane");
    assert_eq!(r.into_inner().generation, 2);
    let _ = srv.stop.send(());
    srv.task.await.unwrap();
    let out = log_text(&buf);
    let audit: Vec<&str> = out.lines().filter(|l| l.contains("apply-config") && l.contains("needs the operator role")).collect();
    assert_eq!(audit.len(), 2, "{out}");
    assert!(audit.iter().all(|l| l.starts_with("<4>")), "{out}");
    assert!(audit[0].contains(r#"roles="configurer""#) && audit[1].contains(r#"roles="controller""#), "{out}");

    // a worker on a fresh node: configurer, as before
    let root = common::tmp("first-worker");
    let srv = start(&pki, &root, common::stager(common::fixtures().join("channel"), root.join("staging"), "0", mock)).await;
    let mut c = client(&pki, srv.port, &["configurer"], ca()).await;
    assert_eq!(c.apply_config(apply(&worker_config(), 0)).await.expect("worker").into_inner().generation, 1);
    let _ = srv.stop.send(());
    srv.task.await.unwrap();
}

/// K13b (c): a control plane whose init was accepted before the allowlist (outside it) takes another ApplyConfig with
/// the same init (here a new NTP server), from a controller; a changed init is checked in full (INVALID_ARGUMENT).
#[tokio::test]
async fn init_in_force_outside_the_allowlist_is_taken_unchanged() {
    let root = common::tmp("init-in-force");
    let pki = Pki::new();
    let mock = Arc::new(common::Mock::default());
    let old = cp_config(&init_outside_allowlist());
    let state = State { generation: 1, config: Some(old.clone()), source: pb::ConfigSource::Api, booted_k8s: "none".into() };
    let srv = start_with(&pki, &root, common::stager(common::fixtures().join("channel"), root.join("staging"), "0", mock), state).await;
    let mut c = client(&pki, srv.port, &["controller"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let v = c.validate_config(pb::ValidateConfigRequest { config: Some(old.clone()) }).await.unwrap().into_inner();
    assert!(v.valid, "{:?}", v.errors);
    let r = c.apply_config(apply(&with_ntp(old.clone(), "192.0.2.123"), 1)).await.expect("the same init");
    assert_eq!(r.into_inner().generation, 2);
    let mut changed = old.clone();
    changed.k8s.as_mut().unwrap().init.as_mut().unwrap().value = init_outside_allowlist().replace("ttl: 2h", "ttl: 3h");
    let e = c.apply_config(apply(&changed, 2)).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e:?}");
    assert!(e.message().contains("k8s.init: ClusterConfiguration.controllerManager: not allowed"), "{}", e.message());
    let _ = srv.stop.send(());
    srv.task.await.unwrap();
}

/// The refusal literals of the image unit foil-var-epoch@dbx-<sha256> / db-<sha256>, one per group.
const POST_LITERALS: &[&str] = &[
    "db-not-in-alpha5",
    "payload-not-in-image",
    "not-in-previous-history",
    "other-slot-unknown",
    "other-slot-newer",
    "rollback-slot-other-epoch",
    "epoch-transition-pending",
    "not-committed",
    "dbx-pending",
    "stray-keyslot 4",
    "revokes-boot-chain",
    "revokes-boot-chain-unchecked",
    "replay-mismatch",
];

fn post(v: &str, var: pb::SecureBootVariable, sha: &str, reason: &str) -> pb::PostSecureBootUpdateRequest {
    pb::PostSecureBootUpdateRequest { expect_booted: Some(pb::Version { image_version: v.into() }), variable: var as i32, payload_sha256: sha.into(), reason: reason.into() }
}

/// PostSecureBootUpdate as the operator, end to end: the request's shape is refused before anything (INVALID_ARGUMENT,
/// no unit); the facts of the node (booted, committed) are FAILED_PRECONDITION, no unit; the unit gets only the sha256
/// (dbx or db) and its refusal reaches the caller as FAILED_PRECONDITION with its literal, one per group; a unit error
/// is INTERNAL; done = the intent recorded.
#[tokio::test(flavor = "multi_thread")]
async fn post_secure_boot_update() {
    use pb::SecureBootVariable::{Db, Dbx, Unspecified};
    let n = rb_node("post-sb", Some("foilbird_1.efi")).await;
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let sha = "0123456789abcdef".repeat(4);
    let ops = || n.mock.key_ops.lock().unwrap().clone();
    let (upper, short, nothex) = (sha.to_uppercase(), sha[..63].to_string(), format!("{}g", &sha[..63]));
    let long = "x".repeat(257);
    for (r, what) in [
        (post("1", Dbx, &upper, ""), "upper-case sha256"),
        (post("1", Dbx, &short, ""), "63 hex digits"),
        (post("1", Dbx, &nothex, ""), "not hex"),
        (post("1", Unspecified, &sha, ""), "variable UNSPECIFIED"),
        (post("1", Dbx, &sha, &long), "reason of 257 bytes"),
        (post("1", Dbx, &sha, "bell \u{7}"), "reason with BEL"),
        (post("1", Dbx, &sha, "two\nlines"), "reason with a line feed"),
    ] {
        let e = c.post_secure_boot_update(r).await.unwrap_err();
        assert_eq!(e.code(), Code::InvalidArgument, "{what}: {e:?}");
    }
    assert!(ops().is_empty(), "the shape refused before any unit: {:?}", ops());
    let e = c.post_secure_boot_update(post("2", Dbx, &sha, "")).await.unwrap_err();
    assert!(e.code() == Code::FailedPrecondition && e.message().contains("booted version is 1"), "{e:?}");
    assert!(ops().is_empty(), "not booted: no unit");
    // a reason of 256 printable bytes is taken; the unit gets dbx and the sha256 only
    let r = c.post_secure_boot_update(post("1", Dbx, &sha, &"x".repeat(256))).await.expect("posted").into_inner();
    assert_eq!(r.post.map(|p| p.phase), Some(pb::KeyOpPhase::Done as i32));
    assert_eq!(ops(), vec![("dbx".to_string(), sha.clone())]);
    // every refusal group of the unit: FAILED_PRECONDITION, the literal first
    for lit in POST_LITERALS {
        let var = if *lit == "db-not-in-alpha5" { Db } else { Dbx };
        let op = if var == Db { "db" } else { "dbx" };
        *n.mock.key_fail.lock().unwrap() = Some((op.into(), format!("refused: {lit}: detail of the unit")));
        let e = c.post_secure_boot_update(post("1", var, &sha, "")).await.unwrap_err();
        assert!(e.code() == Code::FailedPrecondition && e.message().starts_with(lit), "{lit}: {e:?}");
    }
    assert_eq!(ops().last(), Some(&("dbx".to_string(), sha.clone())));
    assert!(ops().contains(&("db".to_string(), sha.clone())), "db reaches the unit, which refuses it");
    // a unit error (not a refusal of its checks) is INTERNAL
    *n.mock.key_fail.lock().unwrap() = Some(("dbx".into(), "error: cannot write the journal".into()));
    let e = c.post_secure_boot_update(post("1", Dbx, &sha, "")).await.unwrap_err();
    assert_eq!(e.code(), Code::Internal, "{e:?}");
    // not committed: no unit
    *n.mock.key_fail.lock().unwrap() = None;
    std::fs::remove_file(n.paths.foilbird_state.join("committed/1")).unwrap();
    let before = ops().len();
    let e = c.post_secure_boot_update(post("1", Dbx, &sha, "")).await.unwrap_err();
    assert!(e.code() == Code::FailedPrecondition && e.message().contains("not committed"), "{e:?}");
    assert_eq!(ops().len(), before, "not committed: no unit");
    // the controller may not call it (EMERGENCY: operator only)
    let mut ctl = client(&n.pki, n.srv.port, &["controller"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    let e = ctl.post_secure_boot_update(post("1", Dbx, &sha, "")).await.unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e:?}");
}

/// StageUpdate starts the image's dbx gate before anything else: an open dbx update refuses it (FAILED_PRECONDITION
/// with the literal, nothing staged); with none open the stage reaches its own checks.
#[tokio::test(flavor = "multi_thread")]
async fn stage_update_dbx_gate() {
    let n = rb_node("stage-dbxgate", Some("foilbird_1.efi")).await;
    let mut c = client(&n.pki, n.srv.port, &["operator"], vec![ExtendedKeyUsagePurpose::ClientAuth]).await;
    *n.mock.key_fail.lock().unwrap() = Some(("dbxgate".into(), "refused: dbx-pending: a dbx update is at step written".into()));
    let e = c.stage_update(pb::StageUpdateRequest { target: Some(pb::Version { image_version: "2".into() }) }).await.unwrap_err();
    assert!(e.code() == Code::FailedPrecondition && e.message().starts_with("dbx-pending"), "{e:?}");
    let st = c.get_update_status(pb::GetUpdateStatusRequest {}).await.unwrap().into_inner();
    assert!(st.stage.is_none(), "nothing staged: {:?}", st.stage);
    assert_eq!(n.mock.key_ops.lock().unwrap().clone(), vec![("dbxgate".to_string(), "booted".to_string())]);
    assert!(n.mock.installs.lock().unwrap().is_empty());
    // closed or absent: the stage goes on to its own checks (0 is older than the booted release)
    *n.mock.key_fail.lock().unwrap() = None;
    let e = c.stage_update(pb::StageUpdateRequest { target: Some(pb::Version { image_version: "0".into() }) }).await.unwrap_err();
    assert!(e.message().contains("older than the booted"), "{e:?}");
    assert_eq!(n.mock.key_ops.lock().unwrap().len(), 2, "the gate ran again");
}
