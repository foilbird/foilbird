// SPDX-License-Identifier: Apache-2.0
//! foilctl — minimal client for the node agent (diagnostics and lab tests).
//!
//! The command line, every command and flag, and the exit status: `foil_agent::cli` (`cli::USAGE`, what
//! `foilctl --help` prints). The command line is read before any file or connection: a usage error is status 2.
//! Output (`-o table|debug|json|yaml`): table, the default, is columns with the node first, or a KEY value card for
//! info and config (src/table.rs); info also prints the client's version and sha256 beside the agent's, and a WARNING
//! line on stderr when the two versions differ; journal and dmesg print their lines; debug = Rust Debug of the reply,
//! the form the test harness reads; json = the reply as proto3 JSON, one object, lists inside it; yaml = the same as
//! block YAML (src/protojson.rs). events: src/events.rs.
use foil_agent::cli::{self, Cli};
use foil_agent::pb::{self, node_agent_client::NodeAgentClient};
use foil_agent::protojson::{self, ToJ};
use foil_agent::table::{self, Table};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

/// `-o` (or `--output`): how a reply is printed.
#[derive(Clone, Copy, PartialEq)]
enum Out {
    Table,
    Debug,
    Json,
    Yaml,
}

/// `-o` (checked by `cli::parse`).
fn out_arg(c: &Cli) -> Out {
    match c.get("-o").as_deref() {
        Some("debug") => Out::Debug,
        Some("json") => Out::Json,
        Some("yaml") => Out::Yaml,
        _ => Out::Table,
    }
}

/// One reply on stdout: the table of `node`, Debug exactly as before `-o` existed (`{:#?}`), one JSON object or one YAML
/// document.
fn show<T: std::fmt::Debug + ToJ + Table>(o: Out, node: &str, v: &T) {
    match o {
        Out::Table => print!("{}", v.table(node)),
        _ => data(o, v),
    }
}

/// A reply with no table (journal, dmesg: they print their lines instead): Debug, JSON or YAML as in `show`.
fn data<T: std::fmt::Debug + ToJ>(o: Out, v: &T) {
    match o {
        Out::Table | Out::Debug => println!("{v:#?}"),
        Out::Json => println!("{}", protojson::json(&v.to_j(), true)),
        Out::Yaml => print!("{}", protojson::yaml(&v.to_j())),
    }
}

/// The role is explicit; with any --k8s-* flag it is required (`cli::parse`, before connecting to the agent).
fn role_arg(c: &Cli) -> pb::NodeRole {
    match c.get("--role").as_deref() {
        Some("worker") => pb::NodeRole::Worker,
        Some("control-plane") => pb::NodeRole::ControlPlane,
        _ => pb::NodeRole::Unspecified,
    }
}

/// `--on-behalf-of`: the header x-foilbird-on-behalf-of on every call (audit only, never grants anything).
#[derive(Clone)]
struct Obo(Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>);

impl tonic::service::Interceptor for Obo {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(v) = &self.0 {
            req.metadata_mut().insert("x-foilbird-on-behalf-of", v.clone());
        }
        Ok(req)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A CLI dies quietly when its reader goes away (`foilctl ... | head -1`): the Rust runtime ignores SIGPIPE, so
    // println! on a closed pipe panicked (exit 101 and a panic message). Default action: killed by SIGPIPE (shell
    // status 141), no core. Sockets are unaffected: the gRPC connection writes with MSG_NOSIGNAL.
    // SAFETY: first statement of main, no thread of ours runs yet (current_thread runtime).
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let args: Vec<String> = std::env::args().skip(1).collect();
    // the whole command line first: a usage error is status 2, before any file is read or a connection is made
    let args = match cli::parse(&args) {
        Ok(cli::Parsed::Help) => {
            print!("{}", cli::USAGE);
            return Ok(());
        }
        Ok(cli::Parsed::Run(c)) => c,
        Err(e) => {
            eprint!("foilctl: {e}\n\n{}", cli::USAGE);
            std::process::exit(2);
        }
    };
    let addr = args.get("--addr").ok_or("--addr required")?;
    let node = table::node_of(&addr); // NODE of the table
    let dir = std::path::PathBuf::from(args.get("--tls-dir").ok_or("--tls-dir required")?);
    let cmd = args.cmd.clone();
    let out = out_arg(&args);
    let rd = |n: &str| std::fs::read(dir.join(n)).map_err(|e| format!("{n}: {e}"));
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(rd("ca.crt")?))
        .identity(Identity::from_pem(rd("client.crt")?, rd("client.key")?));
    if let Some(n) = args.get("--server-name") {
        tls = tls.domain_name(n);
    }
    let ep = Channel::from_shared(addr)?.tls_config(tls)?;
    let ch = ep.connect().await?;
    // x-foilbird-on-behalf-of: audit only (the gateway's human/ticket); roles come from the certificate
    let obo = Obo(args.get("--on-behalf-of").map(|v| v.parse()).transpose().map_err(|_| "--on-behalf-of: printable ASCII")?);
    let mut c = NodeAgentClient::with_interceptor(ch.clone(), obo.clone());
    // ADR 0016: ask Discovery first; an agent that does not serve foilctl's API is refused before any call. An agent
    // without Discovery (older) goes on: its Unimplemented is explained below (header, earlier packages)
    if let Some(d) = foil_agent::compat::discover(ch.clone()).await? {
        foil_agent::compat::served(&d, foil_agent::API)?;
    }
    // a call the agent does not serve (another API version) is reported as "agent API X, foilctl API Y"
    let r: Result<(), Box<dyn std::error::Error>> = async {
        match cmd.as_str() {
            // the card with the client's version and sha256 beside the agent's; another agent version: one WARNING line on
            // stderr before the reply (every -o; the exit status does not change), only here
            "info" => {
                let r = c.get_info(pb::GetInfoRequest {}).await?.into_inner();
                let me = table::client();
                if let Some(w) = table::version_warning(&node, &r.agent_version, &me.version) {
                    eprintln!("{w}");
                }
                match out {
                    Out::Table => print!("{}", table::info_card(&r, &node, &me)),
                    _ => data(out, &r),
                }
            }
            "health" => show(out, &node, &c.get_health(pb::GetHealthRequest {}).await?.into_inner()),
            "config" => show(out, &node, &c.get_config(pb::GetConfigRequest {}).await?.into_inner()),
            "update-status" => show(out, &node, &c.get_update_status(pb::GetUpdateStatusRequest {}).await?.into_inner()),
            "apply" => {
                let a = |n: &str| args.get(n).unwrap_or_default();
                let many = |n: &str| -> Vec<String> { args.get(n).map(|s| s.split(',').map(str::to_string).collect()).unwrap_or_default() };
                let rd = |n: &str| -> Result<String, String> {
                    match args.get(n) {
                        Some(f) => std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}")),
                        None => Ok(String::new()),
                    }
                };
                // worker: --k8s-endpoint/--k8s-token/--k8s-ca-hash; control plane v0: --k8s-init FILE --k8s-ca-crt FILE --k8s-ca-key FILE
                let init = rd("--k8s-init")?;
                let secret = |v: String| (!v.is_empty()).then(|| pb::SecretString { value: v, sha256: String::new() });
                let k8s = args.get("--k8s-endpoint").or_else(|| (!init.is_empty()).then(String::new)).map(|ep| pb::K8sConfig {
                    api_server_endpoint: ep,
                    bootstrap_token: secret(a("--k8s-token")),
                    ca_cert_hashes: many("--k8s-ca-hash"),
                    init: secret(init.clone()),
                    node_ip: a("--k8s-node-ip"),
                    cluster_ca_crt: rd("--k8s-ca-crt").unwrap_or_default(),
                    cluster_ca_key: secret(rd("--k8s-ca-key").unwrap_or_default()),
                    // --k8s-labels k=v,k2=v2  --k8s-taints key=value:Effect,key:Effect (bridge formats)
                    node_labels: args.get("--k8s-labels")
                        .map(|s| s.split(',').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect())
                        .unwrap_or_default(),
                    node_taints: args.get("--k8s-taints")
                        .map(|s| {
                            s.split(',')
                                .filter_map(|t| {
                                    let (kv, eff) = t.rsplit_once(':')?;
                                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                                    let effect = match eff {
                                        "NoSchedule" => pb::TaintEffect::NoSchedule,
                                        "PreferNoSchedule" => pb::TaintEffect::PreferNoSchedule,
                                        "NoExecute" => pb::TaintEffect::NoExecute,
                                        _ => pb::TaintEffect::Unspecified,
                                    } as i32;
                                    Some(pb::Taint { key: k.into(), value: v.into(), effect })
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                });
                let role = role_arg(&args);
                let cfg = pb::NodeConfig {
                    schema: 1,
                    role: role as i32,
                    hostname: a("--hostname"),
                    network: Some(pb::NetworkConfig {
                        // second interface (lab: private L2 between QEMU guests): --mac2 MAC --address2 CIDR
                        interfaces: [pb::Interface {
                            r#match: Some(pb::interface::Match::MacAddress(a("--mac"))),
                            dhcp4: args.has("--dhcp"),
                            addresses: many("--address"),
                            gateway4: a("--gateway"),
                            dns: many("--dns"),
                            ..Default::default()
                        }]
                        .into_iter()
                        .chain(args.get("--mac2").map(|m| pb::Interface {
                            r#match: Some(pb::interface::Match::MacAddress(m)),
                            addresses: many("--address2"),
                            ..Default::default()
                        }))
                        .collect(),
                    }),
                    k8s,
                    // --channel HOST[:PORT][/prefix/] --channel-ca FILE (always https)
                    update_channel: match args.get("--channel") {
                        None => None,
                        Some(ch) => {
                            let (endpoint, prefix) = match ch.split_once('/') {
                                Some((e, p)) => (e.to_string(), format!("/{p}")),
                                None => (ch.clone(), String::new()),
                            };
                            let ca = args.get("--channel-ca").ok_or("--channel-ca required with --channel")?;
                            Some(pb::UpdateChannel { endpoint, prefix, ca_pem: std::fs::read_to_string(&ca).map_err(|e| format!("{ca}: {e}"))? })
                        }
                    },
                    // --mirror REGISTRY=HOST[:PORT][/v2/prefix] [--mirror-ca FILE] [--registry-ca FILE] (one registry)
                    registries: match args.get("--mirror") {
                        None => vec![],
                        // several registries: --mirror REGISTRY=HOST/prefix,REGISTRY=HOST/prefix (same --mirror-ca/--registry-ca for all)
                        Some(m) => {
                            let rd = |n: &str| -> Result<String, String> {
                                args.get(n).map(|f| std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))).transpose().map(Option::unwrap_or_default)
                            };
                            let (mca, rca) = (rd("--mirror-ca")?, rd("--registry-ca")?);
                            let mut out = Vec::new();
                            for one in m.split(',') {
                                let (registry, target) = one.split_once('=').ok_or("--mirror REGISTRY=HOST[:PORT][/prefix][,...]")?;
                                let (endpoint, prefix) = match target.split_once('/') {
                                    Some((e, p)) => (e.to_string(), format!("/{p}")),
                                    None => (target.to_string(), String::new()),
                                };
                                out.push(pb::RegistryHost {
                                    registry: registry.to_string(),
                                    mirrors: vec![pb::RegistryMirror { endpoint, prefix, ca_pem: mca.clone() }],
                                    ca_pem: rca.clone(),
                                });
                            }
                            out
                        }
                    },
                    // --host IP=NAME[,NAME...] (one entry)
                    extra_host_entries: match args.get("--host") {
                        None => vec![],
                        Some(h) => {
                            let (ip, names) = h.split_once('=').ok_or("--host IP=NAME[,NAME]")?;
                            vec![pb::HostEntry { ip: ip.into(), hostnames: names.split(',').map(str::to_string).collect() }]
                        }
                    },
                    // --ntp SERVER[,SERVER...]
                    time: args.get("--ntp").map(|_| pb::TimeConfig { servers: many("--ntp") }),
                    ..Default::default()
                };
                let expected_generation = args.get("--expected-generation").ok_or("--expected-generation required")?.parse()?;
                show(out, &node, &c.apply_config(pb::ApplyConfigRequest { config: Some(cfg), expected_generation }).await?.into_inner());
            }
            "reboot" => {
                let expect_staged = args.get("--expect-staged").map(|v| pb::Version { image_version: v });
                let reason = args.get("--reason").unwrap_or_else(|| "foilctl".into());
                show(out, &node, &c.reboot(pb::RebootRequest { reason, expect_staged }).await?.into_inner());
            }
            // DESTRUCTIVE: the booted, committed release is abandoned and the node reboots into the previous one
            "rollback" => {
                let v = args.get("--expect-booted").ok_or("--expect-booted VERSION required")?;
                let reason = args.get("--reason").unwrap_or_else(|| "foilctl".into());
                show(out, &node, &c.rollback(pb::RollbackRequest { expect_booted: Some(pb::Version { image_version: v }), reason }).await?.into_inner());
            }
            // DESTRUCTIVE: wipes the /var key slots of older PCR epochs (image unit), raises the floor
            "raise" => {
                let v = args.get("--expect-booted").ok_or("--expect-booted VERSION required")?;
                let r = c.raise_min_version(pb::RaiseMinVersionRequest { expect_booted: Some(pb::Version { image_version: v }) }).await?.into_inner();
                show(out, &node, &r);
            }
            // EMERGENCY: a dbx update the booted image carries, by its sha256; the image checks it, the next boot applies it
            "secureboot-post" => {
                let v = args.get("--expect-booted").ok_or("--expect-booted VERSION required")?;
                let variable = match args.get("--variable").as_deref() {
                    Some("dbx") => pb::SecureBootVariable::Dbx,
                    Some("db") => pb::SecureBootVariable::Db,
                    _ => return Err("--variable dbx|db required".into()),
                };
                let payload_sha256 = args.get("--sha256").ok_or("--sha256 required")?;
                let reason = args.get("--reason").unwrap_or_else(|| "foilctl".into());
                let r = c
                    .post_secure_boot_update(pb::PostSecureBootUpdateRequest {
                        expect_booted: Some(pb::Version { image_version: v }),
                        variable: variable as i32,
                        payload_sha256,
                        reason,
                    })
                    .await?
                    .into_inner();
                show(out, &node, &r);
            }
            "stage" => {
                let v = args.get("--target").ok_or("--target required")?;
                show(out, &node, &c.stage_update(pb::StageUpdateRequest { target: Some(pb::Version { image_version: v }) }).await?.into_inner());
            }
            "units" | "services" => {
                let profile_only = cmd == "services" || args.has("--profile");
                let failed_only = args.has("--failed");
                let r = c.list_units(pb::ListUnitsRequest { failed_only, profile_only }).await?.into_inner();
                // services table: NODE SERVICE STATE HEALTH LAST-CHANGE, HEALTH from GetHealth by the unit's health_check
                // ("?" when health cannot be read), LAST-CHANGE against this machine's clock
                if profile_only && out == Out::Table {
                    let h = c.get_health(pb::GetHealthRequest {}).await.ok().map(|x| x.into_inner());
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                    print!("{}", table::services_table(&r, h.as_ref(), &node, now));
                    return Ok(());
                }
                // table: NODE UNIT LOAD ACTIVE SUB DESCRIPTION; json|yaml: one object, the units inside it; debug: the lines of before
                if out != Out::Debug {
                    show(out, &node, &r);
                    return Ok(());
                }
                for u in r.units {
                    println!("{:<50} {:<10} {:<10} {:<10} {}", u.name, u.load_state, u.active_state, u.sub_state, u.description);
                }
            }
            "journal" | "dmesg" => {
                let num = |n: &str| args.get(n).map(|s| s.parse::<i64>()).transpose();
                let boot = num("--boot")?.unwrap_or(0) as i32;
                let limit = num("--limit")?.unwrap_or(0) as u32;
                let max_priority = num("--priority")?.map(|p| p as u32);
                let (unit, since0, until) = (args.get("--unit").unwrap_or_default(), num("--since")?.unwrap_or(0), num("--until")?.unwrap_or(0));
                // -f: poll every --interval seconds (the journal from the second of the last printed entry), print each
                // entry once (src/follow.rs); ends on an RPC error (status 1), Ctrl-C or a closed stdout (SIGPIPE)
                let follow = args.has("-f");
                let every = foil_agent::follow::interval(num("--interval")?)?;
                let mut fol = foil_agent::follow::Follow::default();
                let mut since = since0;
                for poll in 0u64.. {
                    if poll > 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(every)).await;
                    }
                    let r = if cmd == "dmesg" {
                        c.read_kernel_log(pb::ReadKernelLogRequest { boot, max_priority, limit }).await?.into_inner()
                    } else {
                        let q = pb::ReadJournalRequest { unit: unit.clone(), max_priority, boot, since_unix: since, until_unix: until, limit };
                        c.read_journal(q).await?.into_inner()
                    };
                    let boots: Vec<String> = r.boots.iter().map(|b| format!("{}={}", b.offset, foil_agent::text::prefix(&b.boot_id, 8))).collect();
                    let summary = format!("-- {} entries{}, {} redactions; boots: {}", r.entries.len(), if r.truncated { " (truncated)" } else { "" }, r.redactions, boots.join(" "));
                    if !follow {
                        let lines = matches!(out, Out::Table | Out::Debug); // table and debug: one line per entry, as before
                        if !lines {
                            data(out, &r); // one object, the entries inside it
                        }
                        for e in r.entries.iter().filter(|_| lines) {
                            println!("{}", entry_line(e));
                        }
                        eprintln!("{summary}");
                        break;
                    }
                    if poll == 0 {
                        eprintln!("{summary}");
                    } else if r.truncated {
                        eprintln!("-- more entries than --limit since the last poll: some may be missing");
                    }
                    // a stream: table and debug one line per entry, json one object per line, yaml one document each
                    for e in fol.take(r.entries) {
                        match out {
                            Out::Table | Out::Debug => println!("{}", entry_line(&e)),
                            Out::Json => println!("{}", protojson::json(&e.to_j(), false)),
                            Out::Yaml => print!("---\n{}", protojson::yaml(&e.to_j())),
                        }
                    }
                    since = since0.max(fol.since_unix());
                }
            }
            // events: what changed between two polls of GetInfo, GetUpdateStatus and GetHealth (src/events.rs); -f goes on
            // over a reboot: an agent that does not answer is asked again after 1, 2, 4.. s (at most --backoff-max) for at
            // most --timeout in a row, then status 1. Each poll and connection attempt is bounded (10 s, at most --timeout)
            "events" => {
                use foil_agent::events;
                use std::time::{Duration, Instant};
                let follow = args.has("-f");
                let every = foil_agent::follow::interval(args.get("--interval").map(|s| s.parse::<i64>()).transpose()?)?;
                let o = events::opts(args.get("--timeout").as_deref(), args.get("--backoff-max").as_deref())?;
                let bound = o.timeout.min(Duration::from_secs(10));
                let ep = ep.clone().connect_timeout(bound).timeout(bound);
                let emit = |e: &events::Event| {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                    let t = utc(now);
                    match out {
                        Out::Table | Out::Debug => println!("{}", events::line(&t, &node, e)),
                        Out::Json => println!("{}", protojson::json(&events::j(&t, &node, e), false)),
                        Out::Yaml => print!("---\n{}", protojson::yaml(&events::j(&t, &node, e))),
                    }
                };
                if out == Out::Table {
                    println!("{}", events::header(&node));
                }
                let mut cl = None; // a new connection after each failure (a rebooted node leaves the old one dead)
                let mut prev: Option<events::Snapshot> = None;
                let (mut down, mut tries): (Option<Instant>, u32) = (None, 0);
                loop {
                    let got: Result<events::Snapshot, Box<dyn std::error::Error>> = async {
                        if cl.is_none() {
                            cl = Some(NodeAgentClient::with_interceptor(ep.connect().await?, obo.clone()));
                        }
                        let c = cl.as_mut().ok_or("no connection")?;
                        let info = c.get_info(pb::GetInfoRequest {}).await?.into_inner();
                        let st = c.get_update_status(pb::GetUpdateStatusRequest {}).await?.into_inner();
                        let h = c.get_health(pb::GetHealthRequest {}).await?.into_inner();
                        Ok(events::Snapshot::of(&info, &st, &h))
                    }
                    .await;
                    match got {
                        Ok(s) => {
                            let evs = match &prev {
                                None => events::first(&s),
                                Some(p) => events::diff(p, &s),
                            };
                            evs.iter().for_each(&emit);
                            (prev, down, tries) = (Some(s), None, 0);
                            if !follow {
                                break;
                            }
                            tokio::time::sleep(Duration::from_secs(every)).await;
                        }
                        Err(e) => {
                            // without -f, and on an error that is not the node being away (a role, another API): the error
                            let code = e.downcast_ref::<tonic::Status>().map(|s| s.code());
                            if !follow || code.is_some_and(|c| !events::retryable(c)) {
                                return Err(e);
                            }
                            cl = None;
                            let since = *down.get_or_insert_with(|| {
                                emit(&events::unreachable(&errtext(&*e)));
                                Instant::now()
                            });
                            let left = o.timeout.saturating_sub(since.elapsed());
                            if left.is_zero() {
                                let m = format!("events: {node} did not answer for {:?} (--timeout); last error: {}", o.timeout, errtext(&*e));
                                return Err(m.into());
                            }
                            tokio::time::sleep(events::backoff(tries, o.backoff_max).min(left)).await;
                            tries += 1;
                        }
                    }
                }
            }
            // EMERGENCY: the unredacted journal goes only to --out (mode 0600), never to
            // stdout; stdout gets metadata (counts, bytes, sha256 of the file).
            "collect" => {
                let out = args.get("--out").ok_or("--out FILE required (the dump is not printed)")?;
                let boot = args.get("--boot").map(|s| s.parse::<i32>()).transpose()?.unwrap_or(0);
                let max_entries = args.get("--limit").map(|s| s.parse::<u32>()).transpose()?.unwrap_or(0);
                let r = c.collect_diagnostics(pb::CollectDiagnosticsRequest { boot, max_entries }).await?.into_inner();
                let boots: Vec<String> = r.boots.iter().map(|b| format!("{}={}", b.offset, foil_agent::text::prefix(&b.boot_id, 8))).collect();
                let header = format!(
                    "# foilbird CollectDiagnostics boot={boot} entries={} message_bytes={} truncated={} boots: {}\n",
                    r.entries.len(),
                    r.message_bytes,
                    r.truncated,
                    boots.join(" ")
                );
                let mut body = header.clone();
                for e in &r.entries {
                    let who = if e.identifier.is_empty() { e.unit.clone() } else { e.identifier.clone() };
                    body += &format!("{} <{}> {}[{}]: {}\n", utc(e.realtime_usec / 1_000_000), e.priority, who, e.pid, e.message);
                }
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&out).map_err(|e| format!("{out}: {e}"))?;
                f.write_all(body.as_bytes())?;
                use sha2::Digest;
                print!("{header}");
                println!("file={out} bytes={} sha256={}", body.len(), hex::encode(sha2::Sha256::digest(body.as_bytes())));
            }
            _ => return Err("command: info|health|config|update-status|stage|apply|reboot|rollback|units|services|journal|dmesg|events|collect|raise".into()),
        }
        Ok(())
    }
    .await;
    if let Some(st) = r.as_ref().err().and_then(|e| e.downcast_ref::<tonic::Status>()) {
        if let Some(m) = foil_agent::compat::explain(&ch, st, foil_agent::API).await {
            return Err(m.into());
        }
    }
    r
}

/// One journal entry as journal, dmesg and collect print it: time, priority, identifier (else unit), pid, message.
fn entry_line(e: &pb::JournalEntry) -> String {
    let who = if e.identifier.is_empty() { e.unit.clone() } else { e.identifier.clone() };
    format!("{} <{}> {}[{}]: {}", utc(e.realtime_usec / 1_000_000), e.priority, who, e.pid, e.message)
}

/// An error and its sources on one line (a transport error says little without them).
fn errtext(e: &(dyn std::error::Error + 'static)) -> String {
    let mut t = e.to_string();
    let mut s = e.source();
    while let Some(x) = s {
        t += &format!(": {x}");
        s = x.source();
    }
    t
}

/// Unix seconds -> "YYYY-MM-DDTHH:MM:SSZ" (civil-from-days, no time zone).
fn utc(secs: i64) -> String {
    let (d, s) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = d + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}
