// SPDX-License-Identifier: Apache-2.0
//! Agent and foilctl of different API versions (proto packages) say so.
//! The agent reports its API in GetInfo.api and in the header x-foilbird-api of
//! every response; a path of another package is Unimplemented naming the
//! agent's API; foilctl turns that into "the agent speaks X, foilctl speaks Y".
//! Real agent over mTLS on localhost, plus two stand-ins for an agent of
//! another API: one that reports it (header) and one that does not (an agent
//! before the version report: plain Unimplemented).
mod common;
use foil_agent::compat::{self, ApiHeaderLayer};
use foil_agent::config::Paths;
use foil_agent::pb::{self, node_agent_client::NodeAgentClient};
use foil_agent::server::{self, State};
use foil_agent::API;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use std::path::{Path, PathBuf};
use std::process::Command;
use tonic::Code;
use tonic::codegen::http;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity, Server, ServerTlsConfig};

struct Pki {
    root: PathBuf,
    ca: String,
    issuer: Issuer<'static, KeyPair>,
}

impl Pki {
    fn new(name: &str) -> Pki {
        let root = common::tmp(name);
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, "test ca");
        let key = KeyPair::generate().unwrap();
        let ca = p.self_signed(&key).unwrap().pem();
        Pki { root, ca, issuer: Issuer::new(p, key) }
    }
    fn leaf(&self, san: &str, ou: Option<&str>, eku: ExtendedKeyUsagePurpose) -> (String, String) {
        let mut p = CertificateParams::new(vec![san.to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, san);
        if let Some(ou) = ou {
            p.distinguished_name.push(DnType::OrganizationalUnitName, ou);
        }
        p.extended_key_usages = vec![eku];
        let key = KeyPair::generate().unwrap();
        (p.signed_by(&key, &self.issuer).unwrap().pem(), key.serialize_pem())
    }
    /// agent.tls-* for the server
    fn server_dir(&self) -> PathBuf {
        let d = self.root.join("tls");
        std::fs::create_dir_all(&d).unwrap();
        let (c, k) = self.leaf("localhost", None, ExtendedKeyUsagePurpose::ServerAuth);
        std::fs::write(d.join("agent.tls-cert"), c).unwrap();
        std::fs::write(d.join("agent.tls-key"), k).unwrap();
        std::fs::write(d.join("agent.tls-ca"), &self.ca).unwrap();
        d
    }
    /// client.crt/key + ca.crt for foilctl, role `ou` ("" = a certificate of the CA without a role)
    fn client_dir(&self, ou: &str) -> PathBuf {
        let d = self.root.join(format!("cli-{}", if ou.is_empty() { "norole" } else { ou }));
        std::fs::create_dir_all(&d).unwrap();
        let (c, k) = self.leaf("client", (!ou.is_empty()).then_some(ou), ExtendedKeyUsagePurpose::ClientAuth);
        std::fs::write(d.join("client.crt"), c).unwrap();
        std::fs::write(d.join("client.key"), k).unwrap();
        std::fs::write(d.join("ca.crt"), &self.ca).unwrap();
        d
    }
}

/// A localhost listener on a port the kernel picks, bound and listening NOW, and the server is given this very socket:
/// no window between choosing a port and binding it in which a parallel test could take it (a port picked by a probe
/// bind, released and bound again later raced with parallel tests).
/// Connections made before the server's accept loop runs wait in the listen backlog, so no sleep is needed after spawn.
async fn listen_local() -> (u16, TcpIncoming) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    (l.local_addr().unwrap().port(), TcpIncoming::from(l))
}

async fn channel(port: u16, cli: &Path) -> Channel {
    let rd = |n: &str| std::fs::read(cli.join(n)).unwrap();
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(rd("ca.crt")))
        .identity(Identity::from_pem(rd("client.crt"), rd("client.key")))
        .domain_name("localhost");
    Channel::from_shared(format!("https://127.0.0.1:{port}")).unwrap().tls_config(tls).unwrap().connect().await.unwrap()
}

fn foilctl(port: u16, cli: &Path, cmd: &str) -> std::process::Output {
    foilctl_args(port, cli, &[cmd])
}

/// foilctl with arguments before the command (its last one); a test that reads stdout passes `-o` itself.
fn foilctl_args(port: u16, cli: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_foilctl"))
        .args(["--addr", &format!("https://127.0.0.1:{port}"), "--tls-dir", cli.to_str().unwrap(), "--server-name", "localhost"])
        .args(extra)
        .output()
        .unwrap()
}

/// Stand-in for an agent of another API: serves only `<api>.NodeAgent`, every call Unimplemented.
#[derive(Clone)]
struct Other(&'static str);

impl tonic::server::NamedService for Other {
    const NAME: &'static str = "foilbird.agent.v0.NodeAgent";
}

impl tower_service::Service<http::Request<tonic::body::Body>> for Other {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;
    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: http::Request<tonic::body::Body>) -> Self::Future {
        std::future::ready(Ok(tonic::Status::unimplemented(format!("stand-in for {}", self.0)).into_http()))
    }
}

/// Serve the stand-in on a free port (bound before it returns); with `report`, every response carries
/// x-foilbird-api: foilbird.agent.v0. The port and the sender that stops it.
async fn serve_other(tls_dir: &Path, report: bool) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let (port, incoming) = listen_local().await;
    let rd = |n: &str| std::fs::read(tls_dir.join(n)).unwrap();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(rd("agent.tls-cert"), rd("agent.tls-key")))
        .client_ca_root(Certificate::from_pem(rd("agent.tls-ca")));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let stop = async {
        let _ = rx.await;
    };
    let mut b = Server::builder().tls_config(tls).unwrap();
    if report {
        let f = b.layer(ApiHeaderLayer("foilbird.agent.v0")).add_service(Other("foilbird.agent.v0")).serve_with_incoming_shutdown(incoming, stop);
        tokio::spawn(async move { f.await.unwrap() });
    } else {
        let f = b.add_service(Other("foilbird.agent.v0")).serve_with_incoming_shutdown(incoming, stop);
        tokio::spawn(async move { f.await.unwrap() });
    }
    (port, tx)
}

#[tokio::test(flavor = "multi_thread")]
async fn r1_agent_reports_its_api() {
    let pki = Pki::new("api-compat-agent");
    let tls = pki.server_dir();
    let (reader, op) = (pki.client_dir("reader"), pki.client_dir("operator"));
    // bound now and served as is: no window in which a parallel test could take the port
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let paths = Paths::with_root(pki.root.clone());
    let state = State { generation: 0, config: None, source: pb::ConfigSource::None, booted_k8s: "none".into() };
    let stager = common::stager(common::fixtures().join("channel"), pki.root.join("staging"), "0", Default::default());
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server::run_incoming(paths, state, stager, None, l, &tls, async {
            let _ = rx.await;
        })
        .await
        .unwrap()
    });
    let ch = channel(port, &reader).await;

    // Discovery (ADR 0016): any client of the CA, also one without a role; the agent's own version, no features; served
    // APIs = the agent's; the agent runs without a configuration and without /var (a temporary root)
    for ou in ["", "reader", "operator"] {
        let d = compat::discover(channel(port, &pki.client_dir(ou)).await).await.unwrap().expect("the agent serves Discovery");
        assert_eq!(d.agent_version, env!("CARGO_PKG_VERSION"), "role {ou:?}");
        assert!(!d.agent_version.contains("lab") && !d.agent_version.contains("esp"), "{}", d.agent_version);
        assert_eq!(d.served_apis, vec![API.to_string()], "role {ou:?}");
        assert!(compat::served(&d, API).is_ok());
        assert!(compat::served(&d, "foilbird.agent.v9").unwrap_err().contains(&format!("the agent speaks API {API}, foilctl speaks API foilbird.agent.v9")));
    }
    // a role-less certificate gets Discovery only
    let mut c = NodeAgentClient::new(channel(port, &pki.client_dir("")).await);
    assert_eq!(c.get_info(pb::GetInfoRequest {}).await.unwrap_err().code(), Code::PermissionDenied);

    // the one mode the agent serves in (ADR 0016): BRIDGE
    let r = compat::get_info(ch.clone(), API).await.unwrap();
    assert_eq!(r.get_ref().mode, pb::AgentMode::Bridge as i32);

    // own package: GetInfo.api and the header name the agent's API
    let r = compat::get_info(ch.clone(), API).await.unwrap();
    assert_eq!(compat::api_of(r.metadata()).as_deref(), Some(API));
    let i = r.into_inner();
    assert_eq!(i.api, API);
    // GetInfo.agent_sha256: the sha256 of the agent's binary (here the agent runs in this test's process)
    assert_eq!(i.agent_sha256, foil_agent::system::sha256_file(std::env::current_exe().unwrap()));
    assert_eq!(i.agent_sha256.len(), 64);

    // another package: Unimplemented naming the agent's API (body and header), and foilctl's explanation
    let e = compat::get_info(ch.clone(), "foilbird.agent.v9").await.unwrap_err();
    assert_eq!(e.code(), Code::Unimplemented, "{e:?}");
    assert!(e.message().contains(&format!("agent API {API}")), "{}", e.message());
    assert_eq!(compat::api_of(e.metadata()).as_deref(), Some(API));
    let m = compat::explain(&ch, &e, "foilbird.agent.v9").await.unwrap();
    assert!(m.contains(&format!("the agent speaks API {API}, foilctl speaks API foilbird.agent.v9")), "{m}");

    // a denied call carries the header too; it is not a version problem
    let mut c = NodeAgentClient::new(ch.clone());
    let e = c.reboot(pb::RebootRequest::default()).await.unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
    assert_eq!(compat::api_of(e.metadata()).as_deref(), Some(API));
    assert!(compat::explain(&ch, &e, API).await.is_none());
    // the operator's call works and is unchanged
    let mut c = NodeAgentClient::new(channel(port, &op).await);
    let r = c.get_update_status(pb::GetUpdateStatusRequest {}).await.unwrap();
    assert_eq!(compat::api_of(r.metadata()).as_deref(), Some(API));

    // foilctl of the same API: prints the API with the info (-o json: the test does not depend on the default output)
    let (p, r2) = (port, reader.clone());
    let out = tokio::task::spawn_blocking(move || foilctl_args(p, &r2, &["-o", "json", "info"])).await.unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let j = String::from_utf8_lossy(&out.stdout).into_owned();
    let v: serde_json::Value = serde_json::from_str(&j).unwrap_or_else(|e| panic!("{e}: {j}"));
    assert_eq!(v["api"], API, "{j}");

    let _ = tx.send(());
    let _ = srv.await;
    let _ = std::fs::remove_dir_all(&pki.root);
}

#[tokio::test(flavor = "multi_thread")]
async fn r1_foilctl_names_both_versions() {
    let pki = Pki::new("api-compat-other");
    let tls = pki.server_dir();
    let reader = pki.client_dir("reader");

    // agent of another API that reports it
    let (port, stop) = serve_other(&tls, true).await;
    let r = reader.clone();
    let out = tokio::task::spawn_blocking(move || foilctl(port, &r, "info")).await.unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success());
    assert!(err.contains(&format!("API version mismatch: the agent speaks API foilbird.agent.v0, foilctl speaks API {API}")), "{err}");
    let _ = stop.send(());

    // agent of another API that does not report it (before the version report): plain Unimplemented, no header
    let (port, stop) = serve_other(&tls, false).await;
    let r = reader.clone();
    let out = tokio::task::spawn_blocking(move || foilctl(port, &r, "health")).await.unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success());
    assert!(err.contains(&format!("API version mismatch: the agent does not serve API {API} and does not report its own")), "{err}");
    assert!(err.contains(&format!("foilctl speaks API {API}")), "{err}");
    assert!(err.contains("Unimplemented"), "{err}");
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&pki.root);
}

/// Stand-in agent with Discovery that serves another API only (foilbird.agent.v0), release 9.9.9.
#[derive(Clone, Copy)]
struct OtherDiscovery;

#[tonic::async_trait]
impl foil_agent::discovery_pb::discovery_server::Discovery for OtherDiscovery {
    async fn get_api_versions(
        &self,
        _: tonic::Request<foil_agent::discovery_pb::GetApiVersionsRequest>,
    ) -> Result<tonic::Response<foil_agent::discovery_pb::GetApiVersionsResponse>, tonic::Status> {
        Ok(tonic::Response::new(foil_agent::discovery_pb::GetApiVersionsResponse { agent_version: "9.9.9".into(), served_apis: vec!["foilbird.agent.v0".into()] }))
    }
}

/// An agent whose Discovery does not list foilctl's API: refused from Discovery, before any NodeAgent call.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_without_own_api_is_refused_first() {
    let pki = Pki::new("api-compat-discovery");
    let tls = pki.server_dir();
    let reader = pki.client_dir("reader");
    let rd = |n: &str| std::fs::read(tls.join(n)).unwrap();
    let stls = ServerTlsConfig::new()
        .identity(Identity::from_pem(rd("agent.tls-cert"), rd("agent.tls-key")))
        .client_ca_root(Certificate::from_pem(rd("agent.tls-ca")));
    let (port, incoming) = listen_local().await;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let f = Server::builder()
        .tls_config(stls)
        .unwrap()
        .add_service(foil_agent::discovery_pb::discovery_server::DiscoveryServer::new(OtherDiscovery))
        .add_service(Other("foilbird.agent.v0"))
        .serve_with_incoming_shutdown(incoming, async {
            let _ = rx.await;
        });
    tokio::spawn(async move { f.await.unwrap() });
    let r = reader.clone();
    let out = tokio::task::spawn_blocking(move || foilctl(port, &r, "info")).await.unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success());
    assert!(err.contains(&format!("API version mismatch: the agent speaks API foilbird.agent.v0, foilctl speaks API {API}")), "{err}");
    // from Discovery (it names the agent's release), not from a failed NodeAgent call (that would say Unimplemented)
    assert!(err.contains("(agent 9.9.9)") && !err.contains("Unimplemented"), "{err}");
    let _ = tx.send(());
    let _ = std::fs::remove_dir_all(&pki.root);
}

/// Discovery does not depend on the configuration or /var (ADR 0016): an agent without a configuration whose root has
/// no /var at all, and one whose /var is read-only, both answer GetApiVersions.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_without_config_or_writable_var() {
    use std::os::unix::fs::PermissionsExt;
    let pki = Pki::new("api-compat-novar");
    let tls = pki.server_dir();
    let norole = pki.client_dir("");
    let missing = pki.root.join("root-without-var");
    let ro = pki.root.join("root-ro-var");
    std::fs::create_dir_all(ro.join("var/lib")).unwrap();
    std::fs::set_permissions(ro.join("var"), std::fs::Permissions::from_mode(0o555)).unwrap();
    for root in [missing, ro.clone()] {
        // bound now and served as is: no window in which a parallel test could take the port
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let paths = Paths::with_root(root.clone());
        let state = State { generation: 0, config: None, source: pb::ConfigSource::None, booted_k8s: "none".into() };
        let stager = common::stager(common::fixtures().join("channel"), pki.root.join(format!("staging-{port}")), "0", Default::default());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let t = tls.clone();
        let srv = tokio::spawn(async move {
            server::run_incoming(paths, state, stager, None, l, &t, async {
                let _ = rx.await;
            })
            .await
            .unwrap()
        });
        let d = compat::discover(channel(port, &norole).await).await.unwrap().expect("Discovery answers");
        assert_eq!(d.served_apis, vec![API.to_string()], "{}", root.display());
        assert_eq!(d.agent_version, env!("CARGO_PKG_VERSION"));
        let _ = tx.send(());
        let _ = srv.await;
    }
    std::fs::set_permissions(ro.join("var"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&pki.root);
}

/// A broken TLS identity makes run_incoming fail before it serves, and so before a live agent's boot-confirmation task
/// (spawned only after the identity is parsed, server.rs): a key file that is not a key, and a key of another
/// certificate. A server that started instead runs until the timeout.
#[tokio::test(flavor = "multi_thread")]
async fn broken_tls_identity_fails_before_serving() {
    let pki = Pki::new("api-compat-badtls");
    let tls = pki.server_dir();
    let (_, other_key) = pki.leaf("localhost", None, ExtendedKeyUsagePurpose::ServerAuth);
    let cases = [("a key file that is not a key", "not a key\n".to_string()), ("the key of another certificate", other_key)];
    for (i, (case, key)) in cases.into_iter().enumerate() {
        std::fs::write(tls.join("agent.tls-key"), key).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let paths = Paths::with_root(pki.root.clone());
        let state = State { generation: 0, config: None, source: pb::ConfigSource::None, booted_k8s: "none".into() };
        let stager = common::stager(common::fixtures().join("channel"), pki.root.join(format!("staging-{i}")), "0", Default::default());
        let run = server::run_incoming(paths, state, stager, None, l, &tls, std::future::pending::<()>());
        let r = tokio::time::timeout(std::time::Duration::from_secs(10), run).await.unwrap_or_else(|_| panic!("{case}: the agent served"));
        assert!(r.is_err(), "{case}: run_incoming returned Ok");
    }
    let _ = std::fs::remove_dir_all(&pki.root);
}

/// An agent of foilctl's own API that reports another release (9.9.9): GetInfo and GetUpdateStatus answer; ReadJournal
/// and ReadKernelLog answer the scripted `polls` one by one (then Unavailable) and record each since_unix; every other
/// call is Unimplemented. It serves no Discovery: foilctl goes on as with an older agent.
#[derive(Default)]
struct OtherRelease {
    polls: std::sync::Mutex<std::collections::VecDeque<Vec<pb::JournalEntry>>>,
    since: std::sync::Arc<std::sync::Mutex<Vec<i64>>>,
    node: std::sync::Arc<std::sync::Mutex<NodeState>>,
}

/// What GetInfo, GetUpdateStatus and GetHealth of the stand-in report (`events`); `fail`: every one of them fails with
/// this code instead (Unavailable = the node is away, rebooting).
#[derive(Clone, Default)]
struct NodeState {
    fail: Option<Code>,
    boot_id: String,
    booted: String,
    phase: i32,
    confirmation: i32,
}

impl OtherRelease {
    fn state(&self) -> Result<NodeState, tonic::Status> {
        let n = self.node.lock().unwrap().clone();
        match n.fail {
            Some(code) => Err(tonic::Status::new(code, "stand-in: away")),
            None => Ok(n),
        }
    }
    fn next(&self) -> Result<tonic::Response<pb::ReadJournalResponse>, tonic::Status> {
        match self.polls.lock().unwrap().pop_front() {
            Some(entries) => Ok(tonic::Response::new(pb::ReadJournalResponse { entries, ..Default::default() })),
            None => Err(tonic::Status::unavailable("stand-in: no more polls")),
        }
    }
}

#[tonic::async_trait]
impl pb::node_agent_server::NodeAgent for OtherRelease {
    async fn get_info(&self, _: tonic::Request<pb::GetInfoRequest>) -> Result<tonic::Response<pb::GetInfoResponse>, tonic::Status> {
        let n = self.state()?;
        let booted = (!n.booted.is_empty()).then(|| pb::Version { image_version: n.booted.clone() });
        Ok(tonic::Response::new(pb::GetInfoResponse { agent_version: "9.9.9".into(), api: API.into(), boot_id: n.boot_id, booted, ..Default::default() }))
    }
    async fn get_update_status(
        &self,
        _: tonic::Request<pb::GetUpdateStatusRequest>,
    ) -> Result<tonic::Response<pb::GetUpdateStatusResponse>, tonic::Status> {
        let n = self.state()?;
        Ok(tonic::Response::new(pb::GetUpdateStatusResponse {
            stage: Some(pb::StageStatus { phase: n.phase, ..Default::default() }),
            boot: Some(pb::BootState { confirmation: n.confirmation, ..Default::default() }),
            ..Default::default()
        }))
    }
    async fn get_health(&self, _: tonic::Request<pb::GetHealthRequest>) -> Result<tonic::Response<pb::GetHealthResponse>, tonic::Status> {
        self.state()?;
        Ok(tonic::Response::new(pb::GetHealthResponse { overall: pb::CheckStatus::Pass as i32, ..Default::default() }))
    }
    async fn get_config(&self, _: tonic::Request<pb::GetConfigRequest>) -> Result<tonic::Response<pb::GetConfigResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn validate_config(
        &self,
        _: tonic::Request<pb::ValidateConfigRequest>,
    ) -> Result<tonic::Response<pb::ValidateConfigResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn apply_config(&self, _: tonic::Request<pb::ApplyConfigRequest>) -> Result<tonic::Response<pb::ApplyConfigResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn stage_update(&self, _: tonic::Request<pb::StageUpdateRequest>) -> Result<tonic::Response<pb::StageUpdateResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn raise_min_version(
        &self,
        _: tonic::Request<pb::RaiseMinVersionRequest>,
    ) -> Result<tonic::Response<pb::RaiseMinVersionResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn post_secure_boot_update(
        &self,
        _: tonic::Request<pb::PostSecureBootUpdateRequest>,
    ) -> Result<tonic::Response<pb::PostSecureBootUpdateResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn list_units(&self, _: tonic::Request<pb::ListUnitsRequest>) -> Result<tonic::Response<pb::ListUnitsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn read_journal(&self, req: tonic::Request<pb::ReadJournalRequest>) -> Result<tonic::Response<pb::ReadJournalResponse>, tonic::Status> {
        self.since.lock().unwrap().push(req.into_inner().since_unix);
        self.next()
    }
    async fn read_kernel_log(&self, _: tonic::Request<pb::ReadKernelLogRequest>) -> Result<tonic::Response<pb::ReadJournalResponse>, tonic::Status> {
        self.next()
    }
    async fn collect_diagnostics(
        &self,
        _: tonic::Request<pb::CollectDiagnosticsRequest>,
    ) -> Result<tonic::Response<pb::CollectDiagnosticsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn rollback(&self, _: tonic::Request<pb::RollbackRequest>) -> Result<tonic::Response<pb::RollbackResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
    async fn reboot(&self, _: tonic::Request<pb::RebootRequest>) -> Result<tonic::Response<pb::RebootResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("stand-in"))
    }
}

/// Another agent version: `info` prints exactly one WARNING line on stderr and keeps exit status 0; with -o json stdout is
/// one JSON object without it. Another command (update-status) prints no WARNING.
/// Serve `agent` on a free port with the TLS of `pki`; the port and the sender that stops it.
async fn serve_release(pki: &Pki, agent: OtherRelease) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let tls = pki.server_dir();
    let (port, incoming) = listen_local().await;
    let rd = |n: &str| std::fs::read(tls.join(n)).unwrap();
    let stls = ServerTlsConfig::new()
        .identity(Identity::from_pem(rd("agent.tls-cert"), rd("agent.tls-key")))
        .client_ca_root(Certificate::from_pem(rd("agent.tls-ca")));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let f = Server::builder()
        .tls_config(stls)
        .unwrap()
        .add_service(pb::node_agent_server::NodeAgentServer::new(agent))
        .serve_with_incoming_shutdown(incoming, async {
            let _ = rx.await;
        });
    tokio::spawn(async move { f.await.unwrap() });
    (port, tx)
}

#[tokio::test(flavor = "multi_thread")]
async fn info_warns_once_about_another_agent_version() {
    let pki = Pki::new("api-compat-release");
    let reader = pki.client_dir("reader");
    let (port, tx) = serve_release(&pki, OtherRelease::default()).await;
    let res = tokio::task::spawn_blocking(move || {
        let warn = format!("WARNING: 127.0.0.1: agent version 9.9.9 is not the client version {}", env!("CARGO_PKG_VERSION"));
        let lines = |o: &std::process::Output| -> Vec<String> { String::from_utf8_lossy(&o.stderr).lines().filter(|l| l.contains("WARNING")).map(str::to_string).collect() };
        for o in ["table", "debug", "json"] {
            let out = foilctl_args(port, &reader, &["-o", o, "info"]);
            assert_eq!(out.status.code(), Some(0), "-o {o}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(lines(&out), [warn.clone()], "-o {o}");
            let so = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(!so.contains("WARNING"), "-o {o}: {so}");
            if o == "json" {
                let v: serde_json::Value = serde_json::from_str(&so).unwrap_or_else(|e| panic!("{e}: {so}"));
                assert_eq!(v["agentVersion"], "9.9.9", "{so}");
            }
        }
        let out = foilctl_args(port, &reader, &["-o", "json", "update-status"]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(lines(&out).is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    })
    .await;
    let _ = tx.send(());
    let _ = std::fs::remove_dir_all(&pki.root);
    res.unwrap();
}

fn entry(t: i64, msg: &str) -> pb::JournalEntry {
    pb::JournalEntry { realtime_usec: t, priority: 6, unit: "foil-agent.service".into(), identifier: "foil-agent".into(), pid: 7, message: msg.into() }
}

/// journal -f: polls that overlap print each entry once, in order; the next poll asks from the second of the last printed
/// entry; an RPC error ends the follow with status 1 and the error on stderr.
#[tokio::test(flavor = "multi_thread")]
async fn journal_follow_prints_each_entry_once() {
    let pki = Pki::new("api-compat-follow");
    let reader = pki.client_dir("reader");
    let s = 1_764_300_000_000_000i64; // a second, in microseconds
    let agent = OtherRelease::default();
    agent.polls.lock().unwrap().extend([
        vec![entry(s + 100, "a"), entry(s + 200, "b")],
        vec![entry(s + 200, "b"), entry(s + 1_500_000, "c")],
        vec![entry(s + 1_500_000, "c"), entry(s + 2_000_001, "d")],
    ]);
    let since = agent.since.clone();
    let (port, tx) = serve_release(&pki, agent).await;
    let r = reader.clone();
    let out = tokio::task::spawn_blocking(move || foilctl_args(port, &r, &["-o", "table", "-f", "--interval", "1", "journal"])).await.unwrap();
    let so = String::from_utf8_lossy(&out.stdout).into_owned();
    let se = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{se}");
    let got: Vec<&str> = so.lines().map(|l| l.rsplit(": ").next().unwrap()).collect();
    assert_eq!(got, ["a", "b", "c", "d"], "{so}");
    assert!(so.lines().all(|l| l.contains(" <6> foil-agent[7]: ")), "{so}");
    assert!(se.contains("Error: Status { code: Unavailable"), "{se}");
    assert_eq!(*since.lock().unwrap(), [0, s / 1_000_000, s / 1_000_000 + 1, s / 1_000_000 + 2]);

    // dmesg -f -o json: the kernel log has no since, every poll returns its last entries; one JSON object per line
    let agent = OtherRelease::default();
    agent.polls.lock().unwrap().extend([vec![entry(s, "k1"), entry(s + 1, "k2")], vec![entry(s + 1, "k2"), entry(s + 2, "k3")]]);
    let (port2, tx2) = serve_release(&pki, agent).await;
    let r = reader.clone();
    let out = tokio::task::spawn_blocking(move || foilctl_args(port2, &r, &["-o", "json", "-f", "--interval", "1", "dmesg"])).await.unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    let so = String::from_utf8_lossy(&out.stdout).into_owned();
    let msgs: Vec<String> = so
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap_or_else(|e| panic!("{e}: {l}"))["message"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(msgs, ["k1", "k2", "k3"], "{so}");

    // a closed stdout ends the follow quietly (SIGPIPE), never a panic
    let agent = OtherRelease::default();
    agent.polls.lock().unwrap().extend([vec![entry(s, "x")], vec![entry(s + 1, "y")]]);
    let (port3, tx3) = serve_release(&pki, agent).await;
    let r = reader.clone();
    let st = tokio::task::spawn_blocking(move || {
        let mut ch = Command::new(env!("CARGO_BIN_EXE_foilctl"))
            .args(["--addr", &format!("https://127.0.0.1:{port3}"), "--tls-dir", r.to_str().unwrap(), "--server-name", "localhost"])
            .args(["-o", "table", "-f", "--interval", "1", "journal"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(ch.stdout.take());
        ch.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    use std::os::unix::process::ExitStatusExt;
    let err = String::from_utf8_lossy(&st.stderr);
    assert!(st.status.signal() == Some(libc::SIGPIPE) || st.status.code() == Some(1), "{:?} {err}", st.status);
    assert!(!err.contains("panicked") && !st.status.core_dumped(), "{err}");
    for t in [tx, tx2, tx3] {
        let _ = t.send(());
    }
    let _ = std::fs::remove_dir_all(&pki.root);
}

/// events -f over a reboot of the stand-in: the node goes away (Unavailable) and comes back with another boot_id ->
/// exactly one reboot event and no exit; away for longer than --timeout -> status 1 and the timeout on stderr. Short
/// --timeout and --backoff-max keep the test at seconds; each step waits for the line foilctl prints, not for a time.
/// Also: events without -f prints the header and one state row; a refused call (not the node being away) ends -f at once.
#[test]
fn events_follow_survives_a_reboot() {
    use std::io::BufRead;
    use std::time::{Duration, Instant};
    let rt = tokio::runtime::Runtime::new().unwrap();
    let pki = Pki::new("api-compat-events");
    let reader = pki.client_dir("reader");
    let agent = OtherRelease::default();
    let node = agent.node.clone();
    *node.lock().unwrap() = NodeState {
        boot_id: "1111aaaa-boot-one".into(),
        booted: "2026.1.1.1".into(),
        phase: pb::StagePhase::Idle as i32,
        confirmation: pb::BootConfirmation::Confirmed as i32,
        ..Default::default()
    };
    let (port, tx) = rt.block_on(serve_release(&pki, agent));
    let set = |f: &dyn Fn(&mut NodeState)| f(&mut *node.lock().unwrap());

    // without -f: the header and one state row, status 0
    let out = foilctl_args(port, &reader, &["-o", "table", "events"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let so = String::from_utf8_lossy(&out.stdout).into_owned();
    let rows: Vec<&str> = so.lines().collect();
    assert_eq!(rows.len(), 2, "{so}");
    assert!(rows[0].starts_with("TIME ") && rows[0].ends_with(" EVENT          DETAIL"), "{so}");
    assert!(rows[1].contains(" 127.0.0.1   state          booted 2026.1.1.1 boot 1111aaaa stage IDLE confirmation CONFIRMED health PASS"), "{so}");

    // -f, -o json: one object per line, read as foilctl prints them
    let mut ch = Command::new(env!("CARGO_BIN_EXE_foilctl"))
        .args(["--addr", &format!("https://127.0.0.1:{port}"), "--tls-dir", reader.to_str().unwrap(), "--server-name", "localhost"])
        .args(["-o", "json", "-f", "--interval", "1", "--timeout", "3", "--backoff-max", "0.2", "events"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let (ltx, lrx) = std::sync::mpsc::channel::<serde_json::Value>();
    let stdout = ch.stdout.take().unwrap();
    std::thread::spawn(move || {
        for l in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
            let v: serde_json::Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
            if ltx.send(v).is_err() {
                break;
            }
        }
    });
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut wait_for = |kind: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let v = lrx.recv_timeout(end.saturating_duration_since(Instant::now())).unwrap_or_else(|e| panic!("no {kind} event ({e}): {seen:?}"));
            assert_eq!(v["node"], "127.0.0.1", "{v}");
            let k = v["event"].as_str().unwrap().to_string();
            seen.push((k.clone(), v["detail"].as_str().unwrap().to_string()));
            if k == kind {
                return;
            }
        }
    };
    wait_for("state");
    set(&|n: &mut NodeState| n.phase = pb::StagePhase::Staged as i32);
    wait_for("stage");
    set(&|n: &mut NodeState| n.fail = Some(Code::Unavailable)); // the node reboots
    wait_for("unreachable");
    std::thread::sleep(Duration::from_millis(800)); // a few attempts, 0.2 s apart
    set(&|n: &mut NodeState| {
        *n = NodeState {
            boot_id: "2222bbbb-boot-two".into(),
            booted: "2026.1.1.2".into(),
            phase: pb::StagePhase::Idle as i32,
            confirmation: pb::BootConfirmation::Confirmed as i32,
            ..Default::default()
        }
    });
    wait_for("confirmation");
    set(&|n: &mut NodeState| n.fail = Some(Code::Unavailable)); // and does not come back
    wait_for("unreachable");
    let gone = Instant::now();
    let st = ch.wait_with_output().unwrap();
    let waited = gone.elapsed();
    let se = String::from_utf8_lossy(&st.stderr).into_owned();
    assert_eq!(st.status.code(), Some(1), "{se}");
    assert!(se.contains("did not answer for 3s (--timeout)"), "{se}");
    assert!(waited >= Duration::from_secs(2) && waited < Duration::from_secs(10), "{waited:?}");
    seen.extend(lrx.try_iter().map(|v| (v["event"].as_str().unwrap().to_string(), v["detail"].as_str().unwrap().to_string())));
    let kinds: Vec<&str> = seen.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(kinds, ["state", "stage", "unreachable", "reboot", "stage", "confirmation", "unreachable"], "{seen:?}");
    assert_eq!(seen[1].1, "STAGED", "{seen:?}");
    assert_eq!(seen[3].1, "boot 1111aaaa -> 2222bbbb, booted 2026.1.1.2 (was 2026.1.1.1)", "{seen:?}");
    assert_eq!(seen[5].1, "CONFIRMED", "{seen:?}");

    // a refused call is not the node being away: -f ends at once with the error
    set(&|n: &mut NodeState| n.fail = Some(Code::PermissionDenied));
    let t = Instant::now();
    let out = foilctl_args(port, &reader, &["-o", "table", "-f", "--timeout", "30", "events"]);
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("PermissionDenied"), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    let _ = tx.send(());
    let _ = std::fs::remove_dir_all(&pki.root);
}
