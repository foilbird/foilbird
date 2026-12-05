// SPDX-License-Identifier: Apache-2.0
//! StageUpdate (decision 0002): the complete release is downloaded into a
//! staging directory independent of the sysupdate slots and verified there
//! — signed manifest, every file hash, version policy, completeness — before
//! anything touches the inactive slot. Only then the platform installer
//! writes the slot from the staging copy.
//!
//! The default channel location and the release key are part of the image;
//! StageUpdate only names a version. NodeConfig.update_channel (ApplyConfig,
//! DESTRUCTIVE) may replace the location with an https server and its CA, never
//! the key. Trust comes only from the SHA256SUMS signature by the image's
//! release key, never from the channel URL or its scheme (http:// is accepted
//! for lab builds in the image only).

use crate::pb::{ChannelInfo, ChannelOrigin, KeyOpPhase, KeyOperation, Slot, StageError, StagePhase, StageStatus, UpdateChannel, Version};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;

pub const MANIFEST: &str = "SHA256SUMS";
pub const MANIFEST_SIG: &str = "SHA256SUMS.gpg";
const MAX_MANIFEST: u64 = 1 << 20;

/// F-010: bounds of the network part of a stage (manifest, signature, release files), in one place; NodeConfig does not
/// set them. The whole download of one operation ends after DOWNLOAD_DEADLINE; an attempt that receives less than
/// MIN_RATE bytes per second over a RATE_WINDOW is retried like a stalled one (resumed with Range, same retry limit).
/// Both end the stage as FAILED with STAGE_ERROR_DEADLINE; nothing outside staging has been touched by then.
pub const DOWNLOAD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(4 * 3600);
pub const MIN_RATE: u64 = 64 * 1024;
pub const RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(120);
const BELOW_MIN_RATE: &str = "below minimum rate";

/// At least `min_rate` bytes per second over `elapsed`.
pub fn rate_ok(bytes: u64, elapsed: std::time::Duration, min_rate: u64) -> bool {
    bytes as u128 * 1000 >= min_rate as u128 * elapsed.as_millis()
}

/// Parts a release must contain (file name after "<image-id>_<version>").
const PARTS: &[(&str, &str)] = &[
    ("uki", ".efi"),
    ("usr", ".usr-x86-64."),
    ("usr-verity", ".usr-x86-64-verity."),
    ("usr-verity-sig", ".usr-x86-64-verity-sig."),
];

// ------------------------------------------------------------- versions

/// Version comparison in the spirit of systemd's strverscmp_improved():
/// runs of digits compare numerically, other runs lexically; '~' sorts
/// before everything (pre-release).
pub fn vercmp(a: &str, b: &str) -> Ordering {
    fn segs(s: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut digit = None;
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() && c != '~' {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                digit = None;
                continue;
            }
            let d = c.is_ascii_digit();
            if digit.is_some_and(|x| x != d) || c == '~' {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            cur.push(c);
            digit = Some(d);
            if c == '~' {
                out.push(std::mem::take(&mut cur));
                digit = None;
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    }
    let (sa, sb) = (segs(a), segs(b));
    for i in 0..sa.len().max(sb.len()) {
        let (x, y) = (sa.get(i), sb.get(i));
        let o = match (x, y) {
            (None, None) => Ordering::Equal,
            (Some(x), None) => if x == "~" { Ordering::Less } else { Ordering::Greater },
            (None, Some(y)) => if y == "~" { Ordering::Greater } else { Ordering::Less },
            (Some(x), Some(y)) if x == "~" || y == "~" => {
                if x == y { Ordering::Equal } else if x == "~" { Ordering::Less } else { Ordering::Greater }
            }
            (Some(x), Some(y)) => {
                let nx = x.bytes().all(|c| c.is_ascii_digit());
                let ny = y.bytes().all(|c| c.is_ascii_digit());
                match (nx, ny) {
                    (true, true) => {
                        let (tx, ty) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                        tx.len().cmp(&ty.len()).then_with(|| tx.cmp(ty))
                    }
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    _ => x.cmp(y),
                }
            }
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// systemd-escape for a unit instance: everything outside [A-Za-z0-9:_.-]
/// (and a leading '.') becomes \xNN; `%i` in the unit gives the original.
pub fn systemd_escape(s: &str) -> String {
    let mut o = String::new();
    for (i, b) in s.bytes().enumerate() {
        let ok = b.is_ascii_alphanumeric() || b":_-".contains(&b) || (b == b'.' && i > 0);
        if ok {
            o.push(b as char)
        } else {
            o.push_str(&format!("\\x{b:02x}"))
        }
    }
    o
}

pub fn valid_version(v: &str) -> bool {
    !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~+-".contains(&b))
        && v.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
}

// ------------------------------------------------------------- manifest

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub sha256: String,
    pub name: String,
}

/// `sha256sum` output: "<64 hex>  <name>" (also " *<name>" binary mode).
pub fn parse_manifest(text: &str) -> Result<Vec<Entry>, String> {
    let mut v = Vec::new();
    for (n, l) in text.lines().enumerate() {
        if l.trim().is_empty() {
            continue;
        }
        let (h, rest) = l.split_once(' ').ok_or_else(|| format!("line {}: malformed", n + 1))?;
        let name = rest.trim_start_matches([' ', '*']);
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("line {}: bad hash", n + 1));
        }
        let safe = !name.is_empty()
            && name.len() <= 255
            && !name.starts_with('.')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~+-".contains(&b));
        if !safe {
            return Err(format!("line {}: unsafe file name", n + 1));
        }
        v.push(Entry { sha256: h.to_ascii_lowercase(), name: name.to_string() });
    }
    Ok(v)
}

/// Files of one release: exactly one per part.
pub fn select(entries: &[Entry], image_id: &str, version: &str) -> Result<Vec<Entry>, StageError> {
    let prefix = format!("{image_id}_{version}");
    let mine: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.name.strip_prefix(&prefix).is_some_and(|r| r.starts_with('.')))
        .collect();
    if mine.is_empty() {
        return Err(StageError::NotInChannel);
    }
    let mut out = Vec::new();
    for (_, marker) in PARTS {
        let m: Vec<_> = mine
            .iter()
            .filter(|e| {
                let r = &e.name[prefix.len()..];
                if *marker == ".efi" { r == ".efi" } else { r.starts_with(marker) }
            })
            .collect();
        if m.len() != 1 {
            return Err(StageError::Incomplete);
        }
        out.push((*m[0]).clone());
    }
    Ok(out)
}

/// Versions announced in the manifest (by their UKI).
pub fn versions(entries: &[Entry], image_id: &str) -> Vec<String> {
    let p = format!("{image_id}_");
    entries.iter().filter_map(|e| e.name.strip_prefix(&p)?.strip_suffix(".efi").map(str::to_string)).collect()
}

// ------------------------------------------------------------- signature

/// Verifies a detached OpenPGP signature against the release keyring built
/// into the image (binary or armored, primary keys and signing subkeys).
pub fn verify_signature(keyring: &[u8], data: &[u8], sig: &[u8]) -> Result<(), String> {
    use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
    let keys: Vec<SignedPublicKey> = if keyring.starts_with(b"-----BEGIN") {
        SignedPublicKey::from_armor_many(std::io::Cursor::new(keyring))
            .map_err(|e| format!("keyring: {e}"))?
            .0
            .collect::<Result<_, _>>()
            .map_err(|e| format!("keyring: {e}"))?
    } else {
        SignedPublicKey::from_bytes_many(std::io::Cursor::new(keyring))
            .map_err(|e| format!("keyring: {e}"))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("keyring: {e}"))?
    };
    if keys.is_empty() {
        return Err("keyring: no keys".into());
    }
    let sig = if sig.starts_with(b"-----BEGIN") {
        DetachedSignature::from_armor_single(std::io::Cursor::new(sig)).map_err(|e| format!("signature: {e}"))?.0
    } else {
        DetachedSignature::from_bytes(std::io::Cursor::new(sig)).map_err(|e| format!("signature: {e}"))?
    };
    for k in &keys {
        if sig.verify(k, data).is_ok() {
            return Ok(());
        }
        for sk in &k.public_subkeys {
            if sig.verify(sk, data).is_ok() {
                return Ok(());
            }
        }
    }
    Err("signature does not verify with the release key".into())
}

// ------------------------------------------------------------- channel

/// Where releases come from. Fixed by the image, never by the caller.
#[tonic::async_trait]
pub trait Channel: Send + Sync {
    /// Copy `name` into `dest`, at most `limit` bytes.
    async fn fetch(&self, name: &str, dest: &Path, limit: u64) -> Result<(), String>;
    /// For status and audit only.
    fn location(&self) -> String {
        String::new()
    }
}

/// A directory (local mirror, or tests).
pub struct DirChannel(pub PathBuf);

#[tonic::async_trait]
impl Channel for DirChannel {
    async fn fetch(&self, name: &str, dest: &Path, limit: u64) -> Result<(), String> {
        let src = self.0.join(name);
        let len = tokio::fs::metadata(&src).await.map_err(|e| format!("{name}: {e}"))?.len();
        if len > limit {
            return Err(format!("{name}: {len} bytes, limit {limit}"));
        }
        tokio::fs::copy(&src, dest).await.map(|_| ()).map_err(|e| format!("{name}: {e}"))
    }
    fn location(&self) -> String {
        self.0.display().to_string()
    }
}

/// Trust comes only from the SHA256SUMS signature by the image's release key, never from the channel URL or its scheme.
/// HTTP(S) channel. The URL gives no trust: the release is accepted only
/// if SHA256SUMS verifies with the release key built into the image.
pub struct HttpChannel {
    base: String,
    client: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Empty<bytes::Bytes>,
    >,
    pub retries: u32,
    pub idle_timeout: std::time::Duration,
    /// minimum rate over every `rate_window` of a response body (F-010)
    pub min_rate: u64,
    pub rate_window: std::time::Duration,
}

enum Fail {
    Fatal(String),
    Retry(String),
}

impl HttpChannel {
    /// `ca_pem`: trust anchors for https (the image's channel CA or the system bundle).
    pub fn new(url: &str, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        let ok_scheme = url.starts_with("http://") || url.starts_with("https://");
        let rest = url.split_once("://").map(|x| x.1).unwrap_or("");
        let authority = rest.split('/').next().unwrap_or("");
        if !ok_scheme || authority.is_empty() || authority.contains('@') || url.bytes().any(|b| b <= b' ' || b == b'?' || b == b'#') {
            return Err(format!("channel URL: expected http(s)://host[:port]/path/, got {url:?}"));
        }
        let mut roots = rustls::RootCertStore::empty();
        if let Some(pem) = ca_pem {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            for c in CertificateDer::pem_slice_iter(pem) {
                let c = c.map_err(|e| format!("channel CA: {e}"))?;
                roots.add(c).map_err(|e| format!("channel CA: {e}"))?;
            }
        }
        if url.starts_with("https://") && roots.is_empty() {
            return Err("https channel without a CA".into());
        }
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(std::time::Duration::from_secs(10)));
        let conn = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(conn);
        let base = if url.ends_with('/') { url.to_string() } else { format!("{url}/") };
        Ok(HttpChannel { base, client, retries: 3, idle_timeout: std::time::Duration::from_secs(30), min_rate: MIN_RATE, rate_window: RATE_WINDOW })
    }

    async fn try_fetch(&self, url: &str, dest: &Path, limit: u64) -> Result<(), Fail> {
        use http_body_util::BodyExt;
        use tokio::io::AsyncWriteExt;
        let have = tokio::fs::metadata(dest).await.map(|m| m.len()).unwrap_or(0);
        let mut req = hyper::Request::get(url).header("user-agent", concat!("foil-agent/", env!("CARGO_PKG_VERSION")));
        if have > 0 {
            req = req.header("range", format!("bytes={have}-"));
        }
        let req = req.body(http_body_util::Empty::new()).map_err(|e| Fail::Fatal(e.to_string()))?;
        let resp = tokio::time::timeout(self.idle_timeout, self.client.request(req))
            .await
            .map_err(|_| Fail::Retry("timeout waiting for response".into()))?
            .map_err(|e| request_failure(&e))?;
        let status = resp.status().as_u16();
        let append = match status {
            200 => false,
            206 if have > 0 => true,
            404 | 410 => return Err(Fail::Fatal(format!("HTTP {status}"))),
            s if (400..500).contains(&s) => return Err(Fail::Fatal(format!("HTTP {s}"))),
            s => return Err(Fail::Retry(format!("HTTP {s}"))),
        };
        let start = if append { have } else { 0 };
        if let Some(len) = resp.headers().get("content-length").and_then(|v| v.to_str().ok()?.parse::<u64>().ok()) {
            if start + len > limit {
                return Err(Fail::Fatal(format!("{} bytes, limit {limit}", start + len)));
            }
        }
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(append)
            .truncate(!append)
            .open(dest)
            .await
            .map_err(|e| Fail::Fatal(e.to_string()))?;
        let mut total = start;
        let mut body = resp.into_body();
        let (mut window_at, mut window_bytes) = (tokio::time::Instant::now(), 0u64);
        loop {
            let frame = tokio::time::timeout(self.idle_timeout, body.frame())
                .await
                .map_err(|_| Fail::Retry(format!("stalled at {total} bytes")))?;
            let Some(frame) = frame else { break };
            let frame = frame.map_err(|e| Fail::Retry(format!("at {total} bytes: {e}")))?;
            if let Ok(data) = frame.into_data() {
                total += data.len() as u64;
                window_bytes += data.len() as u64;
                if total > limit {
                    return Err(Fail::Fatal(format!("more than {limit} bytes")));
                }
                f.write_all(&data).await.map_err(|e| Fail::Fatal(e.to_string()))?;
            }
            let elapsed = window_at.elapsed();
            if elapsed >= self.rate_window {
                if !rate_ok(window_bytes, elapsed, self.min_rate) {
                    return Err(Fail::Retry(format!(
                        "{BELOW_MIN_RATE} {} B/s at {total} bytes ({window_bytes} bytes in {} ms)",
                        self.min_rate,
                        elapsed.as_millis()
                    )));
                }
                (window_at, window_bytes) = (tokio::time::Instant::now(), 0);
            }
        }
        f.flush().await.map_err(|e| Fail::Fatal(e.to_string()))?;
        Ok(())
    }
}

/// How a failed request (connect, TLS handshake, request, response head) is retried. Strict, fail-closed:
/// - anything the TLS layer said (a rustls error anywhere in the chain: certificate not vouched for by the channel CA,
///   expired, wrong name, revoked; an alert from the server; protocol, version or cipher mismatch) is Fatal: it will
///   not get better by trying again;
/// - Retry only for the transport before or during the handshake and before the response: refused, reset or aborted
///   connection, end of stream before the handshake (or the response head) completed, a connect or handshake timeout,
///   and every name resolution error (availability, not trust: a temporary failure and "no such name" are not told
///   apart reliably through the resolver). The backoff and the number of tries are those of every other network retry
///   (HttpChannel::retries); the kind is named in the message ("[transport: <kind>]");
/// - every other error is Fatal (an unknown kind of error is not retried).
/// An attacker who can reset connections gains only the delay up to the retry limit: a denial of service, never a
/// bypass of the certificate check.
fn request_failure(e: &(dyn std::error::Error + 'static)) -> Fail {
    if let Some(t) = tls_rejected(e) {
        return Fail::Fatal(format!("TLS: {t}"));
    }
    if let Some(k) = transport_interrupted(e) {
        return Fail::Retry(format!("{e} [transport: {k}]"));
    }
    Fail::Fatal(format!("unclassified: {e}"))
}

/// The kind of an interrupted transport anywhere in the chain: an io error kind (refused, reset, aborted, early end of
/// stream, timeout), hyper's "connection closed before message completed", or the connector's name resolution error
/// (hyper-util's HttpConnector reports it as "dns error", the resolver's own error below it).
fn transport_interrupted(e: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    use std::io::ErrorKind as K;
    let mut cur = Some(e);
    while let Some(x) = cur {
        if let Some(io) = x.downcast_ref::<std::io::Error>() {
            match io.kind() {
                K::ConnectionRefused => return Some("ConnectionRefused"),
                K::ConnectionReset => return Some("ConnectionReset"),
                K::ConnectionAborted => return Some("ConnectionAborted"),
                K::UnexpectedEof => return Some("UnexpectedEof"),
                K::TimedOut => return Some("TimedOut"),
                _ => {}
            }
        }
        if x.downcast_ref::<hyper::Error>().is_some_and(|h| h.is_incomplete_message()) {
            return Some("incomplete message");
        }
        if x.to_string() == "dns error" {
            return Some("dns");
        }
        cur = match x.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => x.source(),
        };
    }
    None
}

/// rustls error anywhere in the source chain (certificate refused etc.).
fn tls_rejected(e: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cur = Some(e);
    while let Some(x) = cur {
        if let Some(t) = x.downcast_ref::<rustls::Error>() {
            return Some(t.to_string());
        }
        // io::Error::source() skips its payload; descend into it explicitly
        cur = match x.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => x.source(),
        };
    }
    None
}

#[tonic::async_trait]
impl Channel for HttpChannel {
    async fn fetch(&self, name: &str, dest: &Path, limit: u64) -> Result<(), String> {
        let url = format!("{}{name}", self.base);
        let _ = tokio::fs::remove_file(dest).await;
        let mut last = String::new();
        for attempt in 0..=self.retries {
            match self.try_fetch(&url, dest, limit).await {
                Ok(()) => return Ok(()),
                Err(Fail::Fatal(e)) => return Err(format!("{name}: {e}")),
                Err(Fail::Retry(e)) => {
                    tracing::warn!(name, attempt, "download interrupted: {e}");
                    last = e;
                    tokio::time::sleep(std::time::Duration::from_millis(500 << attempt.min(4))).await;
                }
            }
        }
        Err(format!("{name}: {last} (after {} retries)", self.retries))
    }
    fn location(&self) -> String {
        self.base.clone()
    }
}

/// Base URL of a configured channel (validated by config::validate).
pub fn override_url(u: &UpdateChannel) -> String {
    let p = u.prefix.trim_matches('/');
    if p.is_empty() { format!("https://{}/", u.endpoint) } else { format!("https://{}/{p}/", u.endpoint) }
}

/// Channel from NodeConfig: https only, trusting exactly its own CA.
pub fn channel_from_config(u: &UpdateChannel) -> Result<Arc<dyn Channel>, String> {
    if u.ca_pem.trim().is_empty() {
        return Err("update_channel.ca_pem required".into());
    }
    HttpChannel::new(&override_url(u), Some(u.ca_pem.as_bytes())).map(|c| Arc::new(c) as Arc<dyn Channel>)
}

/// Channel configured in the image: `/usr/lib/foil-agent/channel`, one line —
/// an absolute directory path (local mirror) or an http(s) URL. For https the
/// CA is `/usr/lib/foil-agent/channel-ca.pem`, else the system bundle.
pub fn channel_from_image(path: &Path) -> Option<Arc<dyn Channel>> {
    let s = std::fs::read_to_string(path).ok()?;
    let s = s.lines().next().unwrap_or("").trim().to_string();
    if s.starts_with('/') {
        return Some(Arc::new(DirChannel(PathBuf::from(s))));
    }
    let ca = std::fs::read(path.with_file_name("channel-ca.pem"))
        .or_else(|_| std::fs::read("/etc/ssl/certs/ca-certificates.crt"))
        .ok();
    match HttpChannel::new(&s, ca.as_deref()) {
        Ok(c) => Some(Arc::new(c)),
        Err(e) => {
            tracing::error!("release channel: {e}");
            None
        }
    }
}

// ------------------------------------------------------------- platform

/// What the stager needs from the node; mocked in tests.
#[tonic::async_trait]
pub trait Platform: Send + Sync {
    /// Current boot confirmed (boot-complete) — decision 0002 rule 2.
    async fn boot_confirmed(&self) -> bool;
    /// Write the verified release from `staging` into the inactive slot.
    async fn install(&self, staging: &Path, version: &str) -> Result<(), String>;
    async fn slots(&self) -> Vec<Slot>;
    async fn reboot(&self) -> Result<(), String>;
    /// Image unit `foil-var-epoch@<op>-<version>` (op: enroll | raise |
    /// dbxgate with "booted"; dbx | db with a payload's sha256 in place of the
    /// version): the unit does all key work and checks the release itself; the
    /// agent passes only the version or the sha256. Never Running.
    async fn var_epoch(&self, op: &str, version: &str) -> KeyOutcome;
    /// Image unit `foil-rollback@<version>`: takes the booted, committed
    /// release out of systemd-boot's choice (Rollback RPC). Ok = job "done".
    async fn abandon(&self, version: &str) -> Result<(), String>;
}

/// Result of one var-epoch unit run.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyOutcome {
    pub phase: KeyOpPhase,
    pub detail: String,
}

/// Map the unit's job result (JobRemoved) and its result file
/// (`result=ok|noop|refused|error`, `detail=...`) to an outcome. Pure, for tests.
pub fn key_outcome(job: &str, file: Option<&str>) -> KeyOutcome {
    let (mut res, mut detail) = (String::new(), String::new());
    for l in file.unwrap_or("").lines() {
        if let Some(v) = l.strip_prefix("result=") {
            res = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("detail=") {
            detail = v.chars().filter(|c| !c.is_control()).take(512).collect();
        }
    }
    let phase = match (job, res.as_str()) {
        ("done", "ok") => KeyOpPhase::Done,
        ("done", "noop") => KeyOpPhase::Skipped,
        ("done", "") => {
            detail = "unit done, no result file".into();
            KeyOpPhase::Done
        }
        ("done", other) => {
            detail = format!("unit done but result={other}: {detail}");
            KeyOpPhase::Failed
        }
        (j, r) => {
            if detail.is_empty() {
                detail = format!("job {j}");
            } else if !r.is_empty() {
                detail = format!("{r}: {detail}");
            }
            KeyOpPhase::Failed
        }
    };
    KeyOutcome { phase, detail }
}

#[derive(Clone)]
pub struct Policy {
    pub image_id: String,
    pub booted: String,
    /// Floor built into the booted image (os-release FOILBIRD_MIN_VERSION).
    pub min_version: String,
    /// The image's node state (/var/lib/foilbird): `min_version` written by the
    /// raise unit, `committed/<v>`, `var-epochs`. None in unit tests without it.
    pub foilbird_state: Option<PathBuf>,
    pub keyring: Arc<Vec<u8>>,
    /// Upper bound of one release file.
    pub max_file: u64,
    /// The whole download of one stage (F-010): DOWNLOAD_DEADLINE in the agent, short in tests.
    pub download_deadline: std::time::Duration,
    /// FOILBIRD_PCR_EPOCH of the booted release (os-release); None = not set.
    pub booted_epoch: Option<u32>,
    /// /var is a LUKS2 device (GetInfo.var_protection). With no `var-epochs`
    /// this tells "not encrypted" from "encrypted before var-epoch".
    pub var_luks2: bool,
    /// The image's report of the /var LUKS2 header (`HEADER_REPORT` on the node); None = none (unit tests).
    pub header_report: Option<PathBuf>,
    /// This boot's id (/proc/sys/kernel/random/boot_id): a header report of another boot is not used.
    pub boot_id: String,
}

/// The image's report of the /var LUKS2 header (foil-var-epoch rewrites it from the header at the end of every run and
/// removes it when a run starts): `boot_id=`, and `our_token_keys=` = `<token>:<base64 DER SPKI>` of each systemd-tpm2
/// token with one live key slot and our policy, ascending by token.
pub const HEADER_REPORT: &str = "/run/foilbird/var-epoch/slots";

/// StageUpdate's check of the staged UKI against the /var LUKS2 header (no TPM, nothing enrolled).
#[derive(Debug, PartialEq)]
pub enum HeaderGuard {
    /// One of our tokens opens with a key that signs every PCR 11 policy of the release (or /var is not LUKS2).
    Pass(String),
    Refuse(StageError, String),
}

/// Standard base64, padding only at the end; None for anything else.
fn b64(s: &str) -> Option<Vec<u8>> {
    let v = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let t = s.as_bytes();
    if t.is_empty() || t.len() % 4 != 0 {
        return None;
    }
    let pad = t.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &t[..t.len() - pad];
    if body.contains(&b'=') {
        return None;
    }
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::with_capacity(t.len() / 4 * 3));
    for &c in body {
        acc = acc << 6 | v(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One DER element at the start of `d`: (tag, contents, its whole length); definite, shortest-form lengths only.
fn der(d: &[u8]) -> Option<(u8, &[u8], usize)> {
    let (&tag, rest) = d.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, hl) = if l0 < 0x80 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 2 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let l = rest[..n].iter().fold(0usize, |a, &b| a << 8 | b as usize);
        if l < 0x80 || (n == 2 && l < 0x100) {
            return None;
        }
        (l, 2 + n)
    };
    let body = d.get(hl..hl + len)?;
    Some((tag, body, hl + len))
}

/// systemd's fingerprint of a PCR key (the `pkfp` of a `.pcrsig` signature): hex SHA-256 of the key bits of a DER
/// SubjectPublicKeyInfo (what i2d_PublicKey writes), as foil-var-bind computes it.
pub fn spki_pkfp(spki: &[u8]) -> Result<String, String> {
    let (t, body, n) = der(spki).ok_or("not DER")?;
    if t != 0x30 || n != spki.len() {
        return Err("not one DER SEQUENCE".into());
    }
    let (t1, _, n1) = der(body).ok_or("no AlgorithmIdentifier")?;
    let (t2, bits, n2) = der(&body[n1..]).ok_or("no key bits")?;
    if t1 != 0x30 || t2 != 0x03 || n1 + n2 != body.len() || bits.first() != Some(&0) || bits.len() < 2 {
        return Err("not a SubjectPublicKeyInfo".into());
    }
    Ok(hex::encode(Sha256::digest(&bits[1..])))
}

/// Our tokens on /var by the header report of this boot: (token, pkfp of its key). Err = why the report is not used,
/// its class first: `missing`, `other-boot`, `bad`.
pub fn header_tokens(report: Option<&str>, boot_id: &str) -> Result<Vec<(u32, String)>, String> {
    let Some(text) = report else { return Err("missing: no report of the /var LUKS2 header (foil-var-epoch did not finish a run in this boot)".into()) };
    let mut kv: std::collections::HashMap<&str, &str> = Default::default();
    for l in text.lines().filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once('=').ok_or("bad: a line without '='")?;
        if kv.insert(k, v).is_some() && matches!(k, "schema" | "boot_id" | "our_token_keys") {
            return Err(format!("bad: {k}= twice"));
        }
    }
    if kv.get("schema") != Some(&"1") {
        return Err("bad: schema not 1".into());
    }
    let bid = boot_id.trim();
    if bid.is_empty() || kv.get("boot_id").map(|b| b.trim()) != Some(bid) {
        return Err("other-boot: the report of the /var LUKS2 header is not of this boot".into());
    }
    let keys = kv.get("our_token_keys").ok_or("bad: no our_token_keys= (written by an older image)")?;
    let mut out: Vec<(u32, String)> = vec![];
    for pair in keys.split(',').filter(|_| !keys.is_empty()) {
        let (id, k) = pair.split_once(':').ok_or("bad: a token without ':'")?;
        let id: u32 = id.parse().map_err(|_| "bad: a token id not a number".to_string())?;
        if out.last().is_some_and(|(p, _)| *p >= id) {
            return Err("bad: tokens not ascending".into());
        }
        let der = b64(k).ok_or_else(|| format!("bad: token {id}: key not base64"))?;
        out.push((id, spki_pkfp(&der).map_err(|e| format!("bad: token {id}: {e}"))?));
    }
    Ok(out)
}

/// Largest `.pcrsig` read (systemd-measure writes some 8 KiB per key for four banks and four boot phases).
pub const PCRSIG_MAX: usize = 64 * 1024;

/// A `.pcrsig` (systemd-measure): the signatures per bank. Banks other than sha256 and unknown fields are skipped;
/// a field given twice is an error.
#[derive(serde::Deserialize)]
struct PcrSigBanks {
    #[serde(default)]
    sha256: Vec<PcrSig>,
}

/// One signature: every field is required, of its type.
#[derive(serde::Deserialize)]
struct PcrSig {
    pcrs: Vec<u32>,
    pkfp: String,
    pol: String,
}

/// The PCR 11 signatures of a `.pcrsig` in the sha256 bank (pcrs exactly [11]): pkfp -> the policies it signs.
pub fn pcrsig_keys(json: &str) -> Result<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>, String> {
    let json = json.trim_end_matches('\0');
    if json.len() > PCRSIG_MAX {
        return Err(format!(".pcrsig is {} bytes, more than {PCRSIG_MAX}", json.len()));
    }
    // serde also reads a struct from a JSON list of its fields: only an object is a .pcrsig
    if !json.trim_start_matches([' ', '\t', '\n', '\r']).starts_with('{') {
        return Err(".pcrsig not understood: not a JSON object".into());
    }
    let v: PcrSigBanks = serde_json::from_str(json).map_err(|e| format!(".pcrsig not understood: {e}"))?;
    let mut m: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> = Default::default();
    for s in v.sha256 {
        if s.pcrs == [11] {
            m.entry(s.pkfp.to_ascii_lowercase()).or_default().insert(s.pol.to_ascii_lowercase());
        }
    }
    Ok(m)
}

/// StageUpdate (pure, for tests): will `what` open /var? On a LUKS2 /var one of our tokens (header report of this boot)
/// must be of a key that signs, in the sha256 bank for PCR 11, every policy the release signs at all (each of its
/// boot phases). A report missing, of another boot or not understood -> HeaderReport; no such token -> EpochNotEnrolled.
/// `pcrsig` is read only when the check applies.
pub fn header_guard(what: &str, luks: bool, report: Option<&str>, boot_id: &str, pcrsig: impl FnOnce() -> Result<String, String>) -> HeaderGuard {
    if !luks {
        return HeaderGuard::Pass(String::new());
    }
    let toks = match header_tokens(report, boot_id) {
        Ok(t) => t,
        Err(e) => return HeaderGuard::Refuse(StageError::HeaderReport, format!("HEADER_REPORT: {e}")),
    };
    let sigs = match pcrsig().and_then(|j| pcrsig_keys(&j)) {
        Ok(s) => s,
        Err(e) => return HeaderGuard::Refuse(StageError::EpochNotEnrolled, format!("EPOCH_NOT_ENROLLED: {what}: {e}")),
    };
    let all: std::collections::BTreeSet<&String> = sigs.values().flatten().collect();
    if all.is_empty() {
        return HeaderGuard::Refuse(StageError::EpochNotEnrolled, format!("EPOCH_NOT_ENROLLED: {what} has no PCR 11 signature in the sha256 bank"));
    }
    for (id, fp) in &toks {
        if sigs.get(fp).is_some_and(|p| all.iter().all(|x| p.contains(*x))) {
            return HeaderGuard::Pass(format!("{what}: token {id} on /var is of a key that signs every PCR 11 policy of it"));
        }
    }
    let have = toks.iter().map(|(i, f)| format!("{i}:{}", &f[..12.min(f.len())])).collect::<Vec<_>>().join(" ");
    let keys = sigs.keys().map(|k| k[..12.min(k.len())].to_string()).collect::<Vec<_>>().join(" ");
    HeaderGuard::Refuse(
        StageError::EpochNotEnrolled,
        format!("EPOCH_NOT_ENROLLED: {what} is signed for every boot phase by none of the keys of our tokens on /var (tokens {have}; release keys {keys}): it would not open /var"),
    )
}

/// /var epoch guard of Rollback and StageUpdate.
#[derive(Debug, PartialEq)]
pub enum EpochGuard {
    /// The target's epoch has a key slot, enroll will add a newer one, or /var is not LUKS2.
    Pass,
    /// Not checked: /var is LUKS2 but `var-epochs` is absent or empty. The caller logs a WARN and returns the text.
    Unchecked(String),
    /// The target would not open /var: refuse before any action.
    Refuse(String),
}

impl Policy {
    /// Will the release whose UKI is `uki` open /var (`header_guard` over this boot's header report)? Blocking.
    pub fn header_check(&self, what: &str, uki: &Path) -> HeaderGuard {
        use std::io::Read;
        let report = self.header_report.as_ref().and_then(|p| std::fs::File::open(p).ok()).and_then(|f| {
            let mut b = String::new();
            f.take(256 * 1024).read_to_string(&mut b).ok().map(|_| b)
        });
        header_guard(what, self.var_luks2, report.as_deref(), &self.boot_id, || {
            std::fs::read(uki).map_err(|e| e.to_string()).and_then(|d| crate::rollback::uki_pcrsig(&d))
        })
    }

    /// Anti-rollback floor: max(/var/lib/foilbird/min_version, image floor).
    /// Read on every use: the raise unit changes it while the agent runs.
    pub fn floor(&self) -> String {
        let f = self
            .foilbird_state
            .as_ref()
            .and_then(|d| std::fs::read_to_string(d.join("min_version")).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| valid_version(s))
            .unwrap_or_default();
        let img = if self.min_version.is_empty() { "0".to_string() } else { self.min_version.clone() };
        if vercmp(&f, &img) == Ordering::Greater { f } else { img }
    }

    /// Commit marker of a release (`/var/lib/foilbird/committed/<v>`, written after bless): mtime.
    pub fn committed_at(&self, version: &str) -> Option<i64> {
        let m = std::fs::metadata(self.foilbird_state.as_ref()?.join("committed").join(version)).ok()?;
        m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() as i64)
    }

    /// Epochs with a live key slot (`var-epochs`, one line "4 5").
    pub fn enrolled(&self) -> Vec<u32> {
        self.var_epochs().unwrap_or_default()
    }

    /// `var-epochs` as written by the image units; None = no such file.
    pub fn var_epochs(&self) -> Option<Vec<u32>> {
        self.foilbird_state
            .as_ref()
            .and_then(|d| std::fs::read_to_string(d.join("var-epochs")).ok())
            .map(|s| s.split_whitespace().filter_map(|x| x.parse().ok()).collect())
    }

    /// Will `what` (a release) open /var? Its epoch must have a slot in
    /// `var-epochs`. `allow_newer` (StageUpdate): an epoch newer than the booted
    /// one passes, the enroll unit adds its slot; an older one cannot be
    /// re-enrolled (the unit refuses it). `epoch` is read only when the check
    /// applies (it reads the UKI); its signature is not checked here: the guard
    /// can only refuse, and the firmware rejects a forged UKI.
    pub fn epoch_guard(&self, what: &str, allow_newer: bool, epoch: impl FnOnce() -> Result<Option<u32>, String>) -> EpochGuard {
        let list = self.var_epochs().filter(|l| !l.is_empty());
        let Some(list) = list else {
            return if self.var_luks2 {
                EpochGuard::Unchecked(format!(
                    "epoch of {what} not checked: /var is LUKS2 but var-epochs is absent or empty (encrypted before var-epoch)"
                ))
            } else {
                EpochGuard::Pass
            };
        };
        let slots = list.iter().map(u32::to_string).collect::<Vec<_>>().join(" ");
        let e = match epoch() {
            Ok(Some(e)) => e,
            Ok(None) => return EpochGuard::Refuse(format!("EPOCH_NOT_ENROLLED: {what} has no FOILBIRD_PCR_EPOCH in its UKI .osrel; /var key slots: epochs {slots}")),
            Err(x) => return EpochGuard::Refuse(format!("EPOCH_NOT_ENROLLED: epoch of {what} unknown ({x}); /var key slots: epochs {slots}")),
        };
        if list.contains(&e) || (allow_newer && self.booted_epoch.is_some_and(|b| e > b)) {
            return EpochGuard::Pass;
        }
        EpochGuard::Refuse(format!(
            "EPOCH_NOT_ENROLLED: {what} has epoch {e}, /var has key slots only for epochs {slots}; it would not open /var"
        ))
    }
}

// ------------------------------------------------------------- stager

#[derive(Default)]
pub struct UpdateState {
    pub stage: Option<StageStatus>,
    pub seq: u64,
    pub enroll: Option<KeyOperation>,
    pub raise: Option<KeyOperation>,
}

impl UpdateState {
    pub fn busy(&self) -> bool {
        self.stage.as_ref().is_some_and(|s| {
            matches!(
                StagePhase::try_from(s.phase),
                Ok(StagePhase::Downloading | StagePhase::Verifying | StagePhase::Enrolling | StagePhase::Installing)
            )
        })
    }
    /// Phase of the current stage (IDLE without one).
    pub fn phase(&self) -> StagePhase {
        self.stage.as_ref().and_then(|s| StagePhase::try_from(s.phase).ok()).unwrap_or(StagePhase::Idle)
    }
    pub fn staged_version(&self) -> Option<String> {
        self.stage
            .as_ref()
            .filter(|s| s.phase == StagePhase::Staged as i32)
            .and_then(|s| s.target.as_ref().map(|v| v.image_version.clone()))
    }
}

/// Reboot during a stage (F-010). While it downloads or verifies nothing outside staging has been written: Reboot
/// without expect_staged is allowed and ends the download (the next agent start removes the leftover). With
/// expect_staged it is refused (nothing is staged yet). While enrolling or installing an image unit writes /var key
/// slots or the slot: refused, which lasts at most the unit's limit (TimeoutStartSec: foil-var-epoch@ 5 min, foil-install@ 45 min).
pub fn reboot_allowed(phase: StagePhase, expect_staged: bool) -> bool {
    match phase {
        StagePhase::Downloading | StagePhase::Verifying => !expect_staged,
        StagePhase::Enrolling | StagePhase::Installing => false,
        _ => true,
    }
}

/// NodeConfig.update_channel in effect: None = use the image channel;
/// Some(Err) = configured but unusable (StageUpdate refuses, no fallback to
/// the image channel: the controller asked for another server).
pub type ChannelOverride = std::sync::Mutex<Option<Result<Arc<dyn Channel>, String>>>;

pub struct Stager {
    /// Channel built into the image (default).
    pub channel: Option<Arc<dyn Channel>>,
    pub channel_override: ChannelOverride,
    pub platform: Arc<dyn Platform>,
    pub policy: Policy,
    pub staging_root: PathBuf,
    pub state: Arc<Mutex<UpdateState>>,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn key_op(version: &str, phase: KeyOpPhase, detail: &str) -> KeyOperation {
    KeyOperation { version: Some(Version { image_version: version.into() }), phase: phase as i32, detail: detail.into(), at_unix: now_unix() }
}

/// RaiseMinVersion refusals (FAILED_PRECONDITION, nothing started).
#[derive(Debug, PartialEq)]
pub enum RaiseRefusal {
    NotBooted(String),
    NotCommitted(String),
    Busy(String),
}

/// PostSecureBootUpdate: refusals before the unit (nothing started) and the unit's answer.
#[derive(Debug, PartialEq)]
pub enum PostRefusal {
    /// INVALID_ARGUMENT: the request's shape (sha256, variable, reason).
    Invalid(String),
    /// FAILED_PRECONDITION: booted, committed, busy, or the unit refused (its literal first).
    Precondition(String),
    /// INTERNAL: the unit failed (an error, not a refusal of its checks).
    Failed(String),
}

/// The variable of a post: the op of the image unit, or None for UNSPECIFIED / unknown.
pub fn post_op(variable: i32) -> Option<&'static str> {
    match crate::pb::SecureBootVariable::try_from(variable) {
        Ok(crate::pb::SecureBootVariable::Dbx) => Some("dbx"),
        Ok(crate::pb::SecureBootVariable::Db) => Some("db"),
        _ => None,
    }
}

/// The request's shape, before anything else: 64 lowercase hex digits; a reason of at most 256 bytes without control
/// characters (it goes to the audit log only).
pub fn post_args(variable: i32, sha: &str, reason: &str) -> Result<&'static str, String> {
    let op = post_op(variable).ok_or_else(|| "variable: DB or DBX".to_string())?;
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("payload_sha256: 64 lowercase hex digits".into());
    }
    if reason.len() > 256 || reason.chars().any(char::is_control) {
        return Err("reason: at most 256 bytes, no control characters".into());
    }
    Ok(op)
}

/// The answer of the image unit to a post or a gate: done = ok; a refusal of its checks = Precondition with its literal;
/// noop (/var not TPM-bound) = Precondition too; anything else = Failed.
pub fn post_outcome(o: &KeyOutcome) -> Result<(), PostRefusal> {
    match o.phase {
        KeyOpPhase::Done => Ok(()),
        KeyOpPhase::Skipped => Err(PostRefusal::Precondition(format!("noop: {}", o.detail))),
        _ => match o.detail.strip_prefix("refused: ") {
            Some(lit) => Err(PostRefusal::Precondition(lit.to_string())),
            None => Err(PostRefusal::Failed(o.detail.clone())),
        },
    }
}

/// Synchronous refusals (the RPC fails, the status records why).
pub enum Refusal {
    Busy,
    Invalid(String),
    Policy(StageError, String),
}

fn status(op: &str, target: &str, phase: StagePhase, error: StageError, detail: impl Into<String>) -> StageStatus {
    StageStatus {
        operation_id: op.into(),
        target: Some(Version { image_version: target.into() }),
        phase: phase as i32,
        error: error as i32,
        detail: detail.into(),
    }
}

fn audit(op: &str, target: &str, result: &str, detail: &str) {
    tracing::warn!(target: "audit", op, version = target, result, detail, "stage-update");
}

impl Stager {
    /// Agent start only: remove `<v>.partial` of a stage the agent did not finish (a reboot or restart during the
    /// download, F-010). While the agent runs a stage owns its directory, so nothing is removed then. The directory
    /// `current` points at is kept (a staged release whose version itself ends in ".partial").
    pub fn remove_unfinished(&self) {
        let keep = std::fs::read_link(self.staging_root.join("current")).ok();
        let Ok(rd) = std::fs::read_dir(&self.staging_root) else { return };
        for e in rd.flatten() {
            let (p, name) = (e.path(), PathBuf::from(e.file_name()));
            if name.extension().is_some_and(|x| x == "partial") && keep.as_ref() != Some(&name) && p.is_dir() {
                let r = std::fs::remove_dir_all(&p);
                tracing::info!(dir = ?p.display().to_string(), ok = r.is_ok(), "staging: removed an unfinished download");
            }
        }
    }

    /// Apply NodeConfig.update_channel (None = back to the image channel).
    pub fn set_override(&self, u: Option<&UpdateChannel>) {
        let v = u.map(|u| channel_from_config(u).inspect_err(|e| tracing::error!("update_channel: {e}")));
        let loc = u.map(override_url).unwrap_or_else(|| "image".into());
        tracing::warn!(target: "audit", channel = ?loc, ok = v.as_ref().is_none_or(|r| r.is_ok()), "release channel");
        *self.channel_override.lock().unwrap() = v;
    }

    /// Channel for the next operation, and what to report about it.
    pub fn current_channel(&self) -> (Option<Arc<dyn Channel>>, ChannelInfo) {
        let info = |o: ChannelOrigin, c: Option<&Arc<dyn Channel>>, e: &str| ChannelInfo {
            origin: o as i32,
            location: c.map(|c| c.location()).unwrap_or_default(),
            error: e.into(),
        };
        match &*self.channel_override.lock().unwrap() {
            Some(Ok(c)) => (Some(c.clone()), info(ChannelOrigin::Config, Some(c), "")),
            Some(Err(e)) => (None, info(ChannelOrigin::Config, None, e)),
            None => match &self.channel {
                Some(c) => (Some(c.clone()), info(ChannelOrigin::Image, Some(c), "")),
                None => (None, info(ChannelOrigin::None, None, "")),
            },
        }
    }

    /// Validate the request and start the operation in the background.
    pub async fn start(self: &Arc<Self>, target: &str) -> Result<String, Refusal> {
        if !valid_version(target) {
            return Err(Refusal::Invalid("version: [A-Za-z0-9._~+-]{1,64}".into()));
        }
        let mut st = self.state.lock().await;
        if st.busy() {
            return Err(Refusal::Busy);
        }
        st.seq += 1;
        let op = format!("stage-{}-{}", st.seq, std::process::id());
        // A refusal is audited and returned; it does not replace the status
        // of the current (possibly staged) operation.
        let refuse = |_st: &mut UpdateState, e: StageError, d: String| {
            audit(&op, target, e.as_str_name(), &d);
            Err(Refusal::Policy(e, d))
        };
        if target == self.policy.booted {
            return Err(Refusal::Invalid(format!("{target} is the booted version")));
        }
        let floor = self.policy.floor();
        if vercmp(target, &floor) == Ordering::Less {
            let d = format!("{target} is below the minimum version {floor}");
            return refuse(&mut st, StageError::BelowMinVersion, d);
        }
        // systemd-boot picks the newest entry, so an older release
        // staged as A/B would not boot (the newer booted one wins, reported as
        // rollback NotSelected) and the reboot is wasted. Back is Rollback only;
        // a downgrade through the channel is v1. Checked after the floor: below
        // the floor Rollback is no answer either.
        if vercmp(target, &self.policy.booted) == Ordering::Less {
            let d = format!("{target} is older than the booted {}; StageUpdate only moves forward, use Rollback", self.policy.booted);
            return refuse(&mut st, StageError::OlderThanBooted, d);
        }
        if st.staged_version().is_some() || !self.platform.boot_confirmed().await {
            return refuse(&mut st, StageError::NotCommitted, "previous update not committed".into());
        }
        let (ch, info) = self.current_channel();
        let Some(ch) = ch else {
            let d = if info.error.is_empty() { "no release channel configured in the image".into() } else { format!("update_channel: {}", info.error) };
            return refuse(&mut st, StageError::Download, d);
        };
        st.stage = Some(status(&op, target, StagePhase::Downloading, StageError::None, ""));
        drop(st);
        tracing::info!(op, channel = %info.location, "stage-update channel");
        let me = Arc::clone(self);
        let (op2, t2) = (op.clone(), target.to_string());
        tokio::spawn(async move { me.run(ch.as_ref(), &op2, &t2).await });
        Ok(op)
    }

    async fn set(&self, op: &str, target: &str, phase: StagePhase, err: StageError, detail: &str) {
        self.state.lock().await.stage = Some(status(op, target, phase, err, detail));
    }

    async fn run(&self, ch: &dyn Channel, op: &str, target: &str) {
        let dir = self.staging_root.join(format!("{target}.partial"));
        let res = self.stage(ch, op, target, &dir).await;
        match res {
            Ok(warn) => {
                audit(op, target, "STAGED", &warn);
                self.set(op, target, StagePhase::Staged, StageError::None, &warn).await;
            }
            Err((e, d)) => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                audit(op, target, e.as_str_name(), &d);
                self.set(op, target, StagePhase::Failed, e, &d).await;
            }
        }
    }

    /// One file within the stage's download deadline (F-010): past it, or below the minimum rate after the retries,
    /// STAGE_ERROR_DEADLINE.
    async fn fetch(&self, ch: &dyn Channel, name: &str, dest: &Path, limit: u64, deadline: tokio::time::Instant) -> Result<(), (StageError, String)> {
        match tokio::time::timeout_at(deadline, ch.fetch(name, dest, limit)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) if e.contains(BELOW_MIN_RATE) => Err((StageError::Deadline, e)),
            Ok(Err(e)) => Err((StageError::Download, e)),
            Err(_) => Err((StageError::Deadline, format!("{name}: download deadline {} s exceeded", self.policy.download_deadline.as_secs()))),
        }
    }

    async fn stage(&self, ch: &dyn Channel, op: &str, target: &str, dir: &Path) -> Result<String, (StageError, String)> {
        let dl = |e: String| (StageError::Download, e);
        let deadline = tokio::time::Instant::now() + self.policy.download_deadline;
        let _ = tokio::fs::remove_dir_all(dir).await;
        tokio::fs::create_dir_all(dir).await.map_err(|e| dl(e.to_string()))?;

        // 1. signed manifest
        self.fetch(ch, MANIFEST, &dir.join(MANIFEST), MAX_MANIFEST, deadline).await?;
        self.fetch(ch, MANIFEST_SIG, &dir.join(MANIFEST_SIG), 64 * 1024, deadline).await?;
        self.set(op, target, StagePhase::Verifying, StageError::None, "manifest").await;
        let manifest = tokio::fs::read(dir.join(MANIFEST)).await.map_err(|e| dl(e.to_string()))?;
        let sig = tokio::fs::read(dir.join(MANIFEST_SIG)).await.map_err(|e| dl(e.to_string()))?;
        verify_signature(&self.policy.keyring, &manifest, &sig).map_err(|e| (StageError::BadSignature, e))?;
        let text = String::from_utf8(manifest).map_err(|_| (StageError::BadSignature, "manifest not UTF-8".into()))?;
        let entries = parse_manifest(&text).map_err(|e| (StageError::Incomplete, e))?;
        let files = select(&entries, &self.policy.image_id, target).map_err(|e| (e, format!("release {target}")))?;

        // 2. every file, hash checked while it is still in staging
        self.set(op, target, StagePhase::Downloading, StageError::None, "files").await;
        for f in &files {
            let p = dir.join(&f.name);
            self.fetch(ch, &f.name, &p, self.policy.max_file, deadline).await?;
            let got = sha256_file(&p).await.map_err(|e| dl(e.to_string()))?;
            if got != f.sha256 {
                return Err((StageError::HashMismatch, format!("{}: sha256 {got}, manifest {}", f.name, f.sha256)));
            }
        }

        // 3. the target must open /var: a token of ours on the LUKS2 header (the image's report of this boot) of a key
        // that signs the release for every boot phase; before anything is changed. Nothing is enrolled: only a
        // transition release (prev) of a new epoch passes, signed by the previous epoch's key too; it enrolls its own early
        let uki = dir.join(format!("{}_{target}.efi", self.policy.image_id));
        let policy = self.policy.clone();
        let what = format!("release {target}");
        let g = tokio::task::spawn_blocking(move || policy.header_check(&what, &uki))
        .await
        .map_err(|e| (StageError::Install, e.to_string()))?;
        let warn = String::new();
        match g {
            HeaderGuard::Pass(d) if !d.is_empty() => tracing::info!(op, version = target, detail = %d, "var header guard"),
            HeaderGuard::Pass(_) => {}
            HeaderGuard::Refuse(e, d) => return Err((e, d)),
        }

        // 4. only now the inactive slot is touched
        let ready = self.staging_root.join(target);
        let _ = tokio::fs::remove_dir_all(&ready).await;
        tokio::fs::rename(dir, &ready).await.map_err(|e| (StageError::Install, e.to_string()))?;
        // `current` points the image's staged sysupdate component at it
        let cur = self.staging_root.join("current");
        let _ = tokio::fs::remove_file(&cur).await;
        tokio::fs::symlink(target, &cur).await.map_err(|e| (StageError::Install, e.to_string()))?;
        // 5. install (no /var key slot is enrolled here: step 3)
        self.set(op, target, StagePhase::Installing, StageError::None, "").await;
        self.platform.install(&ready, target).await.map_err(|e| (StageError::Install, e))?;
        Ok(warn)
    }
}

impl Stager {
    /// RaiseMinVersion: only facts of the node are checked (booted = expected,
    /// commit marker, no update in progress); soak and SECURITY are the
    /// controller's policy. The image's raise unit wipes older epochs and
    /// writes the floor; the agent never writes it. Idempotent: the unit
    /// answers noop when there is nothing to do.
    pub async fn raise(&self, expect_booted: &str) -> Result<KeyOperation, RaiseRefusal> {
        let booted = self.policy.booted.clone();
        if expect_booted != booted {
            return Err(RaiseRefusal::NotBooted(format!("booted version is {booted}, expected {expect_booted}")));
        }
        if self.policy.committed_at(&booted).is_none() {
            return Err(RaiseRefusal::NotCommitted(format!("release {booted} is not committed (no commit marker)")));
        }
        {
            let mut st = self.state.lock().await;
            if st.busy() {
                return Err(RaiseRefusal::Busy("an update is being staged".into()));
            }
            if st.raise.as_ref().is_some_and(|r| r.phase == KeyOpPhase::Running as i32) {
                return Err(RaiseRefusal::Busy("a raise is running".into()));
            }
            st.raise = Some(key_op(&booted, KeyOpPhase::Running, ""));
        }
        let before = self.policy.floor();
        let o = self.platform.var_epoch("raise", &booted).await;
        let after = self.policy.floor();
        tracing::warn!(target: "audit", version = ?booted, phase = o.phase.as_str_name(), floor_before = ?before, floor_after = ?after, detail = ?o.detail, "var-epoch raise");
        let r = key_op(&booted, o.phase, &o.detail);
        self.state.lock().await.raise = Some(r.clone());
        Ok(r)
    }

    /// PostSecureBootUpdate: the request's shape, then only facts of the node (booted = expected, commit marker, no
    /// update or raise in progress); the image unit foil-var-epoch@<dbx|db>-<sha256> does every check of the update
    /// and writes the intent. The agent writes nothing and never touches efivarfs.
    pub async fn post_secure_boot(&self, expect_booted: &str, variable: i32, sha: &str, reason: &str) -> Result<KeyOperation, PostRefusal> {
        let op = post_args(variable, sha, reason).map_err(PostRefusal::Invalid)?;
        let booted = self.policy.booted.clone();
        if expect_booted != booted {
            return Err(PostRefusal::Precondition(format!("booted version is {booted}, expected {expect_booted}")));
        }
        if self.policy.committed_at(&booted).is_none() {
            return Err(PostRefusal::Precondition(format!("release {booted} is not committed (no commit marker)")));
        }
        {
            let st = self.state.lock().await;
            if st.busy() {
                return Err(PostRefusal::Precondition("an update is being staged".into()));
            }
            if st.raise.as_ref().is_some_and(|r| r.phase == KeyOpPhase::Running as i32) {
                return Err(PostRefusal::Precondition("a raise is running".into()));
            }
        }
        let o = self.platform.var_epoch(op, sha).await;
        tracing::warn!(target: "audit", variable = op, payload_sha256 = sha, reason = ?reason, phase = o.phase.as_str_name(), detail = ?o.detail, "var-epoch post");
        post_outcome(&o)?;
        Ok(key_op(&booted, o.phase, &o.detail))
    }

    /// Before StageUpdate: the image unit foil-var-epoch@dbxgate-booted refuses while a dbx update is open (a release
    /// staged and booted then would run it against another A/B slot pair). Read-only; the journal is read only by the
    /// image.
    pub async fn dbx_gate(&self) -> Result<(), PostRefusal> {
        let o = self.platform.var_epoch("dbxgate", "booted").await;
        post_outcome(&o).inspect_err(|_| tracing::warn!(target: "audit", detail = ?o.detail, "stage-update refused: dbx gate"))
    }
}

pub async fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = tokio::fs::File::open(p).await?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// an error with a source, as the client nests them (hyper_util -> hyper -> io -> rustls)
    #[derive(Debug)]
    struct Wrap(&'static str, Box<dyn std::error::Error + Send + Sync + 'static>);
    impl std::fmt::Display for Wrap {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Wrap {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&*self.1)
        }
    }

    /// A name that does not resolve (.invalid never does): the connector's "dns error" is retried (availability, not
    /// trust), the stage then fails after the retries with the kind named.
    #[tokio::test]
    async fn unresolvable_name_is_retried() {
        let ch = HttpChannel::new("http://foil-test.invalid/foilbird/", None).unwrap();
        let dest = std::env::temp_dir().join(format!("foil-dns-{}", std::process::id()));
        let e = ch.fetch("SHA256SUMS", &dest, 1 << 20).await.unwrap_err();
        assert!(e.contains("[transport: dns]") && e.contains("(after 3 retries)"), "{e}");
    }

    /// request_failure: every kind of error -> Retry or Fatal (strict, fail-closed)
    #[test]
    fn request_failure_table() {
        use rustls::{AlertDescription as A, CertificateError as C, PeerIncompatible as P};
        use std::io::{Error as Io, ErrorKind as K};
        let tls = |e: rustls::Error| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(Wrap("client error (Connect)", Box::new(Io::new(K::InvalidData, e))))
        };
        let io = |k: K| -> Box<dyn std::error::Error + Send + Sync> { Box::new(Wrap("client error (Connect)", Box::new(Io::new(k, "x")))) };
        let cases: Vec<(&str, Box<dyn std::error::Error + Send + Sync>, bool)> = vec![
            // TLS said it: Fatal
            ("unknown CA", tls(rustls::Error::InvalidCertificate(C::UnknownIssuer)), false),
            ("expired", tls(rustls::Error::InvalidCertificate(C::Expired)), false),
            ("wrong name", tls(rustls::Error::InvalidCertificate(C::NotValidForName)), false),
            ("revoked", tls(rustls::Error::InvalidCertificate(C::Revoked)), false),
            ("certificate refused by the verifier (pin)", tls(rustls::Error::InvalidCertificate(C::ApplicationVerificationFailure)), false),
            ("alert from the server", tls(rustls::Error::AlertReceived(A::HandshakeFailure)), false),
            ("no common cipher", tls(rustls::Error::PeerIncompatible(P::NoCipherSuitesInCommon)), false),
            ("no common version", tls(rustls::Error::PeerIncompatible(P::ServerDoesNotSupportTls12Or13)), false),
            ("protocol error", tls(rustls::Error::DecryptError), false),
            // the transport: Retry
            ("refused", io(K::ConnectionRefused), true),
            ("reset", io(K::ConnectionReset), true),
            ("aborted", io(K::ConnectionAborted), true),
            ("EOF before the handshake completed", io(K::UnexpectedEof), true),
            ("connect or handshake timeout", io(K::TimedOut), true),
            // TLS and a reset in one chain: what TLS said wins
            ("reset wrapping a TLS error", Box::new(Wrap("x", Box::new(Io::new(K::ConnectionReset, rustls::Error::InvalidCertificate(C::UnknownIssuer))))), false),
            // anything else: Fatal
            ("name resolution, temporary (the connector's \"dns error\")", Box::new(Wrap("client error (Connect)", Box::new(Wrap("dns error", Box::new(Io::other("Temporary failure in name resolution")))))), true),
            ("name resolution, no such name", Box::new(Wrap("client error (Connect)", Box::new(Wrap("dns error", Box::new(Io::other("Name or service not known")))))), true),
            ("permission denied", io(K::PermissionDenied), false),
            ("other io", io(K::Other), false),
            ("unknown error type", Box::new(Wrap("something new", Box::new(std::fmt::Error))), false),
        ];
        for (what, e, retry) in &cases {
            let got = matches!(request_failure(e.as_ref()), Fail::Retry(_));
            assert_eq!(got, *retry, "{what}: retry={got}, want {retry}");
        }
    }

    #[test]
    fn version_order() {
        use Ordering::*;
        for (a, b, o) in [
            ("2", "10", Less),
            ("1.10", "1.9", Greater),
            ("2026.11.15.1", "2026.11.15", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1.0", "1.0", Equal),
            ("01", "1", Equal),
            ("1a", "1", Greater),
        ] {
            assert_eq!(vercmp(a, b), o, "{a} vs {b}");
        }
    }

    #[test]
    fn manifest_and_selection() {
        let h = "a".repeat(64);
        let m = format!(
            "{h}  foilbird_2.efi\n{h}  foilbird_2.usr-x86-64.1234.raw.zst\n{h}  foilbird_2.usr-x86-64-verity.5678.raw.zst\n\
             {h}  foilbird_2.usr-x86-64-verity-sig.9abc.raw.zst\n{h}  foilbird_3.efi\n{h}  foilbird_20.efi\n"
        );
        let e = parse_manifest(&m).unwrap();
        assert_eq!(select(&e, "foilbird", "2").unwrap().len(), 4);
        assert_eq!(select(&e, "foilbird", "3").unwrap_err(), StageError::Incomplete);
        assert_eq!(select(&e, "foilbird", "4").unwrap_err(), StageError::NotInChannel);
        assert_eq!(versions(&e, "foilbird"), vec!["2", "3", "20"]);
        assert!(parse_manifest(&format!("{h}  ../etc/passwd\n")).is_err());
        assert!(parse_manifest("zz  a\n").is_err());
    }

    #[test]
    fn key_outcomes() {
        use KeyOpPhase::*;
        assert_eq!(key_outcome("done", Some("result=ok\ndetail=epoch 2 of release 2 enrolled\n")).phase, Done);
        assert_eq!(key_outcome("done", Some("result=noop\ndetail=already has a key slot\n")).phase, Skipped);
        let o = key_outcome("failed", Some("result=refused\ndetail=release 1 is not committed\n"));
        assert_eq!((o.phase, o.detail.as_str()), (Failed, "refused: release 1 is not committed"));
        assert_eq!(key_outcome("failed", None), KeyOutcome { phase: Failed, detail: "job failed".into() });
        assert_eq!(key_outcome("done", Some("result=error\ndetail=x\n")).phase, Failed);
        assert_eq!(key_outcome("done", None).phase, Done);
        assert!(!key_outcome("failed", Some("result=error\ndetail=a\u{1b}[31mb\n")).detail.contains('\u{1b}'));
    }

    #[test]
    fn floor_from_file_and_image() {
        let d = std::env::temp_dir().join(format!("foil-floor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("committed")).unwrap();
        let mut p = Policy { image_id: "x".into(), booted: "2".into(), min_version: "1".into(), foilbird_state: Some(d.clone()), keyring: Arc::new(vec![]), max_file: 1, download_deadline: DOWNLOAD_DEADLINE, booted_epoch: Some(5), var_luks2: false, header_report: None, boot_id: String::new() };
        assert_eq!(p.floor(), "1");
        std::fs::write(d.join("min_version"), "2\n").unwrap();
        assert_eq!(p.floor(), "2");
        p.min_version = "3".into();
        assert_eq!(p.floor(), "3", "image floor wins when higher");
        std::fs::write(d.join("min_version"), "../9\n").unwrap();
        assert_eq!(p.floor(), "3", "garbage in the file is ignored");
        assert!(p.committed_at("2").is_none());
        std::fs::write(d.join("committed/2"), "").unwrap();
        assert!(p.committed_at("2").is_some());
        std::fs::write(d.join("var-epochs"), "4 5\n").unwrap();
        assert_eq!(p.enrolled(), vec![4, 5]);
        p.foilbird_state = None;
        assert_eq!(p.floor(), "3");
        let _ = std::fs::remove_dir_all(d);
    }

    /// PCR keys of foil-var-bind-esystest.c (KEY_S6: a real UKI's key, systemd's pkfp 8465c283... from its .pcrsig).
    const SPKI_A: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvbCBYw6xmuE6T5BZxL2W2LInYoZkRImug279aElE+e9VhOkOv82Oi+Pn16l6h5CnUi47DvgY+hFB932e5DsyuAHRwfT+QGFc4HsuWEsfK6Bkeic1gPuLHRichoJft/CvbDQ9uL28Fe9rI/WOgjgyRrCypR31T0+1NvgQ82PwuihOFH8egVNO1IJ6ymMzJk1Iy9ovz7nY5VU6wwAMRCr1d6t/K1FUUIBmcGG0FiIWG2luGUdxrg75alun22ELHVgXtfa5E2wB/yzJwNDPWa7XDB5+IfKwNcx5DPbtNZLR5BRnU5Ofzyy6Nb5Kd4VRvF4lWDrpidTXPlc78oEoHP3s4wIDAQAB";
    const SPKI_B: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsUVLfJWuoWMeQcsrPDFoouSs89ngTdj0zTlUXen+0lKTmVIYgvELc82hlEFZbYOYAn8EX+Cz7zrQbs309NhXteyLW/P5BQyTk/Po5zQYXSvlsb0b2nRECHT6vi7E0BNF+CagGD5VZAWVm3p8cvqO3r0ePJsCh+BGxW2CPYL0pXb2TnYKYd4nzlQKt/AYlVjvDbhxkYP6SvBHsWOhAiZ174f+EIiZOqZFZ9THw+iI7UTJ1lLiPJph34PjzYg2DvucrUdqQ+hKBv2xs3KYbfi4Le2vvAqsmB9E0ekmwNcVzZ0yr48Ts1V0iyr3wSOITtZIOAMKE5W+Ls+k0pCXMcu+EwIDAQAB";
    const SPKI_EC: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";
    const FP_A: &str = "8465c283955d691a26254bbad95578fb7dded53045872496429f826940f4617f";
    const FP_B: &str = "7872579870bc22132dea9dc310bad8b28e8d6307f7e6899daf11664dc99bee29";

    #[test]
    fn pkfp_of_a_key() {
        assert_eq!(spki_pkfp(&b64(SPKI_A).unwrap()).unwrap(), FP_A, "systemd's pkfp of the s6 key");
        assert_eq!(spki_pkfp(&b64(SPKI_B).unwrap()).unwrap(), FP_B);
        assert_eq!(spki_pkfp(&b64(SPKI_EC).unwrap()).unwrap(), "6bcda99d58e5962b91d70f9c5d248e078f77df6a8b3d8c84f81f393911215828", "EC: the point");
        let a = b64(SPKI_A).unwrap();
        assert!(spki_pkfp(&a[..a.len() - 1]).is_err(), "cut");
        assert!(spki_pkfp(&[a.clone(), vec![0]].concat()).is_err(), "bytes after");
        assert!(b64("QUJD=").is_none() && b64("QU=D").is_none() && b64("Q!==").is_none() && b64("").is_none());
        assert_eq!(b64("QUJD").unwrap(), b"ABC");
        assert_eq!(b64("QUI=").unwrap(), b"AB");
        assert_eq!(b64("QQ==").unwrap(), b"A");
    }

    /// The header report of this boot: our tokens; or the class why it is not used.
    #[test]
    fn header_report_parsing() {
        let rep = |keys: &str| format!("schema=1\nop=sync-booted\ntime_unix=1\nboot_id=b1\nunknown_tpm2_slots=\nour_token_keys={keys}\n");
        let class = |r: Result<Vec<(u32, String)>, String>| r.unwrap_err().split(':').next().unwrap().to_string();
        assert_eq!(header_tokens(Some(&*rep(&format!("0:{SPKI_A},3:{SPKI_B}"))), "b1\n").unwrap(), vec![(0, FP_A.to_string()), (3, FP_B.to_string())]);
        assert_eq!(header_tokens(Some(&*rep("")), "b1").unwrap(), vec![], "no token of ours");
        assert_eq!(class(header_tokens(None, "b1")), "missing");
        assert_eq!(class(header_tokens(Some(&*rep("")), "b2")), "other-boot");
        assert_eq!(class(header_tokens(Some(&*rep("")), "")), "other-boot", "this boot unknown");
        for bad in [
            rep(&format!("3:{SPKI_B},0:{SPKI_A}")),
            rep(&format!("0:{SPKI_A},0:{SPKI_A}")),
            rep(&format!("0:{SPKI_A},x:{SPKI_B}")),
            rep(&format!("0:{SPKI_A},1{SPKI_B}")),
            rep("0:QUJD"),
            rep("0:not*base64"),
            rep("").replace("schema=1", "schema=2"),
            rep("").replace("our_token_keys=\n", ""),
            format!("{}our_token_keys=\n", rep("")),
            format!("{}garbage\n", rep("")),
        ] {
            assert_eq!(class(header_tokens(Some(bad.as_str()), "b1")), "bad", "{bad}");
        }
    }

    /// StageUpdate against the header: the keys of our tokens and the release's PCR 11 signatures (sha256 bank).
    #[test]
    fn header_guard_cases() {
        use HeaderGuard::*;
        let rep = |keys: &str| format!("schema=1\nboot_id=b1\nour_token_keys={keys}\n");
        let sig = |bank: &str, pcrs: &str, fp: &str, pol: &str| format!("{{\"{bank}\":[{{\"pcrs\":{pcrs},\"pkfp\":\"{fp}\",\"pol\":\"{pol}\",\"sig\":\"AA==\"}}]}}");
        // the transitional release: both keys sign both early phases (p1, p2)
        let both = format!(
            "{{\"sha256\":[{}]}}",
            [(FP_A, "p1"), (FP_A, "p2"), (FP_B, "p1"), (FP_B, "p2")]
                .iter()
                .map(|(f, p)| format!("{{\"pcrs\":[11],\"pkfp\":\"{f}\",\"pol\":\"{p}\",\"sig\":\"AA==\"}}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let g = |report: Option<&str>, pcrsig: &str| header_guard("release 5", true, report, "b1", || Ok(pcrsig.to_string()));
        let refused = |x: HeaderGuard, want: StageError, pre: &str| matches!(x, Refuse(e, ref d) if e == want && d.starts_with(pre));
        // node of epoch E (key A): the transitional release passes; a release of epoch E+1 only (key B) is refused
        assert!(matches!(g(Some(&*rep(&format!("0:{SPKI_A}"))), &both), Pass(ref d) if d.contains("token 0")));
        let only_b = both.replace(FP_A, &"f".repeat(64));
        assert!(refused(g(Some(&*rep(&format!("0:{SPKI_A}"))), &only_b), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"), "epoch skipped");
        // after a raise the report no longer lists the old epoch's token: a release of the old epoch only is refused
        let old_only = sig("sha256", "[11]", FP_A, "p1");
        assert!(matches!(g(Some(&*rep(&format!("0:{SPKI_A}"))), &old_only), Pass(_)), "before the raise");
        assert!(refused(g(Some(&*rep(&format!("1:{SPKI_B}"))), &old_only), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"), "after the raise");
        // our key only in the sha1 bank, or not for PCR 11 alone -> refused
        assert!(refused(g(Some(&*rep(&format!("0:{SPKI_A}"))), &sig("sha1", "[11]", FP_A, "p1")), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"));
        assert!(refused(g(Some(&*rep(&format!("0:{SPKI_A}"))), &sig("sha256", "[7,11]", FP_A, "p1")), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"));
        // our key signs only a part of the release's phases -> refused
        let part = format!("{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{FP_A}\",\"pol\":\"p1\",\"sig\":\"AA==\"}},{{\"pcrs\":[11],\"pkfp\":\"{FP_B}\",\"pol\":\"p2\",\"sig\":\"AA==\"}}]}}");
        assert!(refused(g(Some(&*rep(&format!("0:{SPKI_A}"))), &part), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"));
        // no token of ours (a token of our key with another policy is not in the report: foil-var-epoch) -> refused
        assert!(refused(g(Some(&*rep("")), &both), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"));
        // the report: missing, another boot, bad -> its own class
        assert!(refused(g(None, &both), StageError::HeaderReport, "HEADER_REPORT: missing"));
        assert!(refused(header_guard("release 5", true, Some(&*rep("")), "b2", || Ok(both.clone())), StageError::HeaderReport, "HEADER_REPORT: other-boot"));
        assert!(refused(g(Some(&*rep("0:QUJD")), &both), StageError::HeaderReport, "HEADER_REPORT: bad"));
        // the UKI: no .pcrsig, not JSON
        assert!(refused(header_guard("release 5", true, Some(&*rep(&format!("0:{SPKI_A}"))), "b1", || Err("no .pcrsig section".into())), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"));
        assert!(refused(g(Some(&*rep(&format!("0:{SPKI_A}"))), "{"), StageError::EpochNotEnrolled, "EPOCH_NOT_ENROLLED"));
        // /var not LUKS2: nothing to check, the UKI is not read
        assert_eq!(header_guard("release 5", false, None, "b1", || panic!("read")), Pass(String::new()));
    }

    /// `.pcrsig` parsing: a real one, the transitional release; broken, cut and doubled input is refused.
    #[test]
    fn pcrsig_parsing() {
        fn set(v: &[&str]) -> std::collections::BTreeSet<String> {
            v.iter().map(|s| s.to_string()).collect()
        }
        // the .pcrsig of a real UKI (key A, four boot phases)
        let s6 = include_str!("../tests/fixtures/s6_control.pcrsig");
        assert_eq!(hex::encode(Sha256::digest(s6.as_bytes())), "dcde0c8b3cc392244d35d75bd0c791af9e1f7585c82e22c8cee5cc2a1cb76d20");
        let k = pcrsig_keys(s6).unwrap();
        assert_eq!(k.len(), 1);
        assert_eq!(
            k[FP_A],
            set(&[
                "1ea08f0c40154b8169a8e7c07ff049f3f1390d6d0cd8385bcd704f3f2fd3488e",
                "5d552c219fa77cb13c1a381035737c412f69f73812f367c6d32c62b414c508e2",
                "6d24b51de022247647a0f7dab773bf736eaca12bdc13e1ecbee18ed5b6c908f5",
                "ef7d2f5d10daa8aed4e1c20161aaf1877269cb78b53851ce0ce2994abe4f9e7b",
            ])
        );
        assert_eq!(pcrsig_keys(&format!("{s6}\0\0")).unwrap(), k, "the section padded with NUL");
        // the transitional release: two keys
        let e = |f: &str, p: &str| format!("{{\"pcrs\":[11],\"pkfp\":\"{f}\",\"pol\":\"{p}\",\"sig\":\"AA==\"}}");
        let t = format!("{{\"sha256\":[{},{},{},{}]}}", e(FP_A, "p1"), e(FP_B, "p1"), e(FP_A, "p2"), e(FP_B, "p2"));
        let k = pcrsig_keys(&t).unwrap();
        assert_eq!((k.len(), &k[FP_A], &k[FP_B]), (2, &set(&["p1", "p2"]), &set(&["p1", "p2"])));
        // whitespace, unknown fields and banks, upper case
        let ws = format!(
            " {{ \"sha1\" : [ ] ,\n\t\"sha256\" : [ {{ \"sig\" : \"AA==\" , \"pcrs\" : [ 11 ] ,\r\n \"pkfp\" : \"{}\" , \"pol\" : \"Ab\" , \"x\" : {{ \"y\" : [ 1 , true , null , -2.5e3 ] }} }} ] , \"v\" : 2 }} \n",
            FP_A.to_uppercase()
        );
        assert_eq!(pcrsig_keys(&ws).unwrap()[FP_A], set(&["ab"]));
        // escapes in strings
        let esc = format!(r#"{{"sha256":[{{"pcrs":[11],"pkfp":"\u0038{}","pol":"p\u0031","note":"a\"b\\c\/d\ud83d\ude00"}}]}}"#, &FP_A[1..]);
        assert_eq!(pcrsig_keys(&esc).unwrap()[FP_A], set(&["p1"]));
        // not PCR 11 alone, or not the sha256 bank: no key
        assert!(pcrsig_keys(&format!("{{\"sha256\":[{}]}}", e(FP_A, "p1").replace("[11]", "[7,11]"))).unwrap().is_empty());
        assert!(pcrsig_keys(&format!("{{\"sha1\":[{}]}}", e(FP_A, "p1"))).unwrap().is_empty());
        // size: checked before parsing
        let head = "{\"sha256\":[]}";
        let pad = |n: usize| format!("{head}{}", " ".repeat(n - head.len()));
        assert!(pcrsig_keys(&pad(PCRSIG_MAX)).is_ok());
        assert!(pcrsig_keys(&pad(PCRSIG_MAX + 1)).is_err());
        // deep nesting in an unknown field: no stack overflow (bounded by the size)
        let _ = pcrsig_keys(&format!("{{\"x\":{}{},\"sha256\":[]}}", "[".repeat(30000), "]".repeat(30000)));
        let one = e(FP_A, "p1");
        let doc = |s: &str| format!("{{\"sha256\":[{s}]}}");
        for bad in [
            String::new(),
            "{".into(),
            "[]".into(),
            "null".into(),
            "{\"sha256\":null}".into(),
            "{\"sha256\":{}}".into(),
            "{\"sha256\":[1]}".into(),
            s6[..s6.len() / 2].to_string(),
            s6[..s6.len() - 1].to_string(),
            format!("{s6}x"),
            format!("{s6}}}"),
            format!("\u{feff}{s6}"),
            // a field given twice
            format!("{{\"sha256\":[],\"sha256\":[{one}]}}"),
            doc(&one.replace("\"pol\"", &format!("\"pkfp\":\"{FP_B}\",\"pol\""))),
            doc(&one.replace("\"pol\"", "\"pcrs\":[11],\"pol\"")),
            // a field missing or of another type
            doc(&one.replace("\"pcrs\":[11],", "")),
            doc(&one.replace(&format!("\"pkfp\":\"{FP_A}\","), "")),
            doc(&one.replace("\"pol\":\"p1\",", "")),
            doc(&one.replace("[11]", "\"11\"")),
            doc(&one.replace("[11]", "[\"11\"]")),
            doc(&one.replace("[11]", "[11.0]")),
            doc(&one.replace("[11]", "[-11]")),
            doc(&one.replace("[11]", "[4294967307]")),
            doc(&one.replace(&format!("\"{FP_A}\""), "1")),
            doc(&one.replace("\"p1\"", "null")),
            // not JSON
            doc(&one.replace("[11]", "[11,]")),
            format!("{{\"sha256\":[{one}],}}"),
            doc(&one.replace("\"p1\"", "'p1'")),
            doc(&one.replace("\"p1\"", "\"p\\x31\"")),
            doc(&one.replace("\"p1\"", "\"\\ud800\"")),
            doc(&one.replace("\"p1\"", "\"p\u{1}\"")),
            doc(&one.replace("\"p1\"", "\"p1")),
            format!("{{\"sha256\":[{one}]/* x */}}"),
            doc(&one.replace("[11]", "[NaN]")),
        ] {
            assert!(pcrsig_keys(&bad).is_err(), "{bad}");
        }
        // refused input -> the release is not staged
        let dup = format!("{{\"sha256\":[],\"sha256\":[{one}]}}");
        let rep = format!("schema=1\nboot_id=b1\nour_token_keys=0:{SPKI_A}\n");
        assert!(matches!(header_guard("release 5", true, Some(&rep), "b1", || Ok(dup)), HeaderGuard::Refuse(StageError::EpochNotEnrolled, _)));
    }

    #[test]
    fn epoch_guard_cases() {
        use EpochGuard::*;
        let d = std::env::temp_dir().join(format!("foil-epguard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut p = Policy { image_id: "x".into(), booted: "3".into(), min_version: "1".into(), foilbird_state: Some(d.clone()), keyring: Arc::new(vec![]), max_file: 1, download_deadline: DOWNLOAD_DEADLINE, booted_epoch: Some(2), var_luks2: true, header_report: None, boot_id: String::new() };
        let refused = |g: EpochGuard| matches!(g, Refuse(ref t) if t.starts_with("EPOCH_NOT_ENROLLED"));
        // T20b run 1 after raise: only epoch 2 left, release 1 is epoch 1
        std::fs::write(d.join("var-epochs"), "2\n").unwrap();
        assert!(refused(p.epoch_guard("release 1", false, || Ok(Some(1)))), "rollback to a wiped epoch");
        assert!(refused(p.epoch_guard("release 1", true, || Ok(Some(1)))), "stage of a wiped (older) epoch");
        assert_eq!(p.epoch_guard("release 4", true, || Ok(Some(3))), Pass, "stage: newer epoch, enroll adds it");
        assert!(refused(p.epoch_guard("release 4", false, || Ok(Some(3)))), "rollback cannot enroll");
        assert_eq!(p.epoch_guard("release 2", false, || Ok(Some(2))), Pass, "same epoch");
        assert!(refused(p.epoch_guard("release 1", false, || Ok(None))), "no epoch in .osrel");
        assert!(refused(p.epoch_guard("release 1", false, || Err("not a PE image".into()))));
        // before raise both epochs are live
        std::fs::write(d.join("var-epochs"), "1 2\n").unwrap();
        assert_eq!(p.epoch_guard("release 1", false, || Ok(Some(1))), Pass);
        // no list: LUKS2 -> unchecked with a warning; not LUKS2 -> pass, UKI not read
        for content in [None, Some("\n")] {
            let _ = std::fs::remove_file(d.join("var-epochs"));
            if let Some(c) = content {
                std::fs::write(d.join("var-epochs"), c).unwrap();
            }
            p.var_luks2 = true;
            assert!(matches!(p.epoch_guard("release 1", false, || panic!("read")), Unchecked(ref t) if t.contains("LUKS2")));
            p.var_luks2 = false;
            assert_eq!(p.epoch_guard("release 1", false, || panic!("read")), Pass);
        }
        let _ = std::fs::remove_dir_all(d);
    }

    /// F-010: the rate floor and Reboot during a stage
    #[test]
    fn rate_floor_and_reboot_during_a_stage() {
        use std::time::Duration;
        assert!(rate_ok(MIN_RATE * 120, RATE_WINDOW, MIN_RATE));
        assert!(!rate_ok(MIN_RATE * 120 - 1, RATE_WINDOW, MIN_RATE));
        assert!(!rate_ok(4, Duration::from_secs(120), MIN_RATE), "1 byte per 29 s");
        assert!(rate_ok(0, Duration::ZERO, MIN_RATE));
        use StagePhase::*;
        for (phase, plain, expect_staged) in [
            (Unspecified, true, true),
            (Idle, true, true),
            (Downloading, true, false),
            (Verifying, true, false),
            (Enrolling, false, false),
            (Installing, false, false),
            (Staged, true, true),
            (Failed, true, true),
        ] {
            assert_eq!(reboot_allowed(phase, false), plain, "{phase:?} without expect_staged");
            assert_eq!(reboot_allowed(phase, true), expect_staged, "{phase:?} with expect_staged");
        }
    }

    #[test]
    fn escape() {
        assert_eq!(systemd_escape("2026.11.15.1"), "2026.11.15.1");
        assert_eq!(systemd_escape("1.0~rc1+b2"), "1.0\\x7erc1\\x2bb2");
    }

    #[test]
    fn version_syntax() {
        assert!(valid_version("2026.11.15.1"));
        assert!(!valid_version("../1"));
        assert!(!valid_version(""));
        assert!(!valid_version("1 2"));
    }
}
