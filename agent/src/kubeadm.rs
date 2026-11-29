// SPDX-License-Identifier: Apache-2.0
//! The control plane's `k8s.init` (F-012): an allowlist, not a pass-through. The text is read in a strict YAML subset
//! into a tree, every path of the tree must be in [`FIELDS`] with a value of the type and rule named there, and what
//! kubeadm gets is not the text but a canonical copy rendered from the tree: one JSON object per document (JSON is YAML
//! for sigs.k8s.io/yaml), documents separated by `---`. The type of every scalar comes from the table, never from the
//! YAML (no yes/no booleans, octal numbers or "110" against 110): a scalar that is not of its type is refused. So what
//! the agent checked and what kubeadm reads are the same document. Errors name the path and the rule, never a value.

use crate::config::{go_duration_secs, parse_cidr, valid_dns_name, valid_hostname, valid_label_key, valid_label_name, valid_server, valid_token, AUDIT_POLICY};
use std::net::IpAddr;

/// Documents of an init configuration: (kind, apiVersion, required).
pub const KINDS: &[(&str, &str, bool)] = &[
    ("InitConfiguration", "kubeadm.k8s.io/v1beta4", true),
    ("ClusterConfiguration", "kubeadm.k8s.io/v1beta4", true),
    ("KubeletConfiguration", "kubelet.config.k8s.io/v1beta1", true),
    ("KubeProxyConfiguration", "kubeproxy.config.k8s.io/v1alpha1", false),
];

/// Type and rule of a scalar. Everything but `Bool` and `Int` is rendered as a JSON string.
#[derive(Clone, Copy, Debug)]
pub enum Ty {
    /// plain `true` or `false`
    Bool,
    /// plain decimal integer in the range (no sign, no leading zero)
    Int(i64, i64),
    /// exactly this value
    Lit(&'static str),
    /// one of these values
    Enum(&'static [&'static str]),
    /// Go duration in whole seconds (`2h`, `90m`, `1m30s`)
    Duration,
    /// bootstrap token `[a-z0-9]{6}.[a-z0-9]{16}`
    Token,
    /// DNS-1123 label (node and cluster names)
    Label,
    /// DNS name
    Dns,
    /// IPv4 or IPv6 address
    Ip,
    /// DNS name or IP address (certificate SANs)
    DnsOrIp,
    /// `host` or `host:port`
    HostPort,
    /// one CIDR or two separated by a comma (dual stack)
    Cidrs,
    /// `v1.<minor>.<patch>`
    Version,
    /// Kubernetes label key / label value (taints)
    LabelKey,
    LabelValue,
    /// resource quantity: digits with an optional suffix m, k, M, G, T, Ki, Mi, Gi, Ti
    Quantity,
    /// quantity or a percentage (eviction thresholds)
    QuantityOrPercent,
    /// free text of at most 128 bytes, [A-Za-z0-9 ._-]
    Text,
    /// value of an allowed extraArgs entry (checked by name below), [A-Za-z0-9._/-], at most 256 bytes
    ArgValue,
    /// host path of an allowed kube-apiserver volume: the audit policy (file or its directory) or under /var/log/kubernetes
    AuditMount,
}

const AUDIT_ARGS: &[&str] =
    &["audit-policy-file", "audit-log-path", "audit-log-maxsize", "audit-log-maxbackup", "audit-log-maxage", "audit-log-compress"];
const AUDIT_DIR: &str = "/usr/lib/foilbird/kubernetes";
const AUDIT_LOG_DIR: &str = "/var/log/kubernetes";
const CRI_SOCKET: &str = "unix:///run/containerd/containerd.sock";

/// The allowlist: path (documents by kind, `/` between keys, `[]` for the entries of a list) -> type and rule of the
/// scalar there. A path that is a prefix of an entry is a mapping (or, with `[]`, a list of mappings); a path ending in
/// `[]` is a list of scalars. Anything else is refused. A new entry needs a review (profiles/k8s-worker/README.md).
pub const FIELDS: &[(&str, Ty)] = &[
    // InitConfiguration
    ("InitConfiguration/bootstrapTokens[]/token", Ty::Token),
    ("InitConfiguration/bootstrapTokens[]/ttl", Ty::Duration),
    ("InitConfiguration/bootstrapTokens[]/usages[]", Ty::Enum(&["signing", "authentication"])),
    ("InitConfiguration/bootstrapTokens[]/groups[]", Ty::Enum(&["system:bootstrappers:kubeadm:default-node-token"])),
    ("InitConfiguration/bootstrapTokens[]/description", Ty::Text),
    ("InitConfiguration/nodeRegistration/name", Ty::Label),
    ("InitConfiguration/nodeRegistration/criSocket", Ty::Lit(CRI_SOCKET)),
    ("InitConfiguration/nodeRegistration/taints[]/key", Ty::LabelKey),
    ("InitConfiguration/nodeRegistration/taints[]/value", Ty::LabelValue),
    ("InitConfiguration/nodeRegistration/taints[]/effect", Ty::Enum(&["NoSchedule", "PreferNoSchedule", "NoExecute"])),
    ("InitConfiguration/nodeRegistration/kubeletExtraArgs[]/name", Ty::Enum(&["node-ip"])),
    ("InitConfiguration/nodeRegistration/kubeletExtraArgs[]/value", Ty::Ip),
    ("InitConfiguration/nodeRegistration/imagePullPolicy", Ty::Enum(&["Always", "IfNotPresent", "Never"])),
    ("InitConfiguration/localAPIEndpoint/advertiseAddress", Ty::Ip),
    ("InitConfiguration/localAPIEndpoint/bindPort", Ty::Int(1, 65535)),
    ("InitConfiguration/timeouts/controlPlaneComponentHealthCheck", Ty::Duration),
    ("InitConfiguration/timeouts/kubeletHealthCheck", Ty::Duration),
    ("InitConfiguration/timeouts/kubernetesAPICall", Ty::Duration),
    ("InitConfiguration/timeouts/etcdAPICall", Ty::Duration),
    ("InitConfiguration/timeouts/tlsBootstrap", Ty::Duration),
    ("InitConfiguration/timeouts/discovery", Ty::Duration),
    // ClusterConfiguration
    ("ClusterConfiguration/clusterName", Ty::Label),
    ("ClusterConfiguration/kubernetesVersion", Ty::Version),
    ("ClusterConfiguration/controlPlaneEndpoint", Ty::HostPort),
    ("ClusterConfiguration/imageRepository", Ty::Lit("registry.k8s.io")),
    ("ClusterConfiguration/encryptionAlgorithm", Ty::Enum(&["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384"])),
    ("ClusterConfiguration/certificateValidityPeriod", Ty::Duration),
    ("ClusterConfiguration/caCertificateValidityPeriod", Ty::Duration),
    ("ClusterConfiguration/networking/podSubnet", Ty::Cidrs),
    ("ClusterConfiguration/networking/serviceSubnet", Ty::Cidrs),
    ("ClusterConfiguration/networking/dnsDomain", Ty::Dns),
    ("ClusterConfiguration/apiServer/certSANs[]", Ty::DnsOrIp),
    ("ClusterConfiguration/apiServer/extraArgs[]/name", Ty::Enum(AUDIT_ARGS)),
    ("ClusterConfiguration/apiServer/extraArgs[]/value", Ty::ArgValue),
    ("ClusterConfiguration/apiServer/extraVolumes[]/name", Ty::Label),
    ("ClusterConfiguration/apiServer/extraVolumes[]/hostPath", Ty::AuditMount),
    ("ClusterConfiguration/apiServer/extraVolumes[]/mountPath", Ty::AuditMount),
    ("ClusterConfiguration/apiServer/extraVolumes[]/readOnly", Ty::Bool),
    ("ClusterConfiguration/apiServer/extraVolumes[]/pathType", Ty::Enum(&["File", "Directory", "DirectoryOrCreate"])),
    ("ClusterConfiguration/etcd/local/serverCertSANs[]", Ty::DnsOrIp),
    ("ClusterConfiguration/etcd/local/peerCertSANs[]", Ty::DnsOrIp),
    ("ClusterConfiguration/dns/disabled", Ty::Bool),
    ("ClusterConfiguration/proxy/disabled", Ty::Bool),
    // KubeletConfiguration
    ("KubeletConfiguration/shutdownGracePeriod", Ty::Duration),
    ("KubeletConfiguration/shutdownGracePeriodCriticalPods", Ty::Duration),
    ("KubeletConfiguration/maxPods", Ty::Int(1, 1000)),
    ("KubeletConfiguration/systemReserved/cpu", Ty::Quantity),
    ("KubeletConfiguration/systemReserved/memory", Ty::Quantity),
    ("KubeletConfiguration/systemReserved/ephemeral-storage", Ty::Quantity),
    ("KubeletConfiguration/systemReserved/pid", Ty::Quantity),
    ("KubeletConfiguration/kubeReserved/cpu", Ty::Quantity),
    ("KubeletConfiguration/kubeReserved/memory", Ty::Quantity),
    ("KubeletConfiguration/kubeReserved/ephemeral-storage", Ty::Quantity),
    ("KubeletConfiguration/kubeReserved/pid", Ty::Quantity),
    ("KubeletConfiguration/evictionHard/memory.available", Ty::QuantityOrPercent),
    ("KubeletConfiguration/evictionHard/nodefs.available", Ty::QuantityOrPercent),
    ("KubeletConfiguration/evictionHard/nodefs.inodesFree", Ty::QuantityOrPercent),
    ("KubeletConfiguration/evictionHard/imagefs.available", Ty::QuantityOrPercent),
    ("KubeletConfiguration/evictionHard/imagefs.inodesFree", Ty::QuantityOrPercent),
    ("KubeletConfiguration/evictionHard/pid.available", Ty::QuantityOrPercent),
    ("KubeletConfiguration/clusterDNS[]", Ty::Ip),
    ("KubeletConfiguration/clusterDomain", Ty::Dns),
    ("KubeletConfiguration/serverTLSBootstrap", Ty::Bool),
    // KubeProxyConfiguration
    ("KubeProxyConfiguration/mode", Ty::Enum(&["iptables", "nftables", "ipvs"])),
    ("KubeProxyConfiguration/clusterCIDR", Ty::Cidrs),
];

const MAX_ERRORS: usize = 20;
const SEE: &str = "k8s.init allowlist, profiles/k8s-worker/README.md \"Control plane init configuration\"";

// ------------------------------------------------------------- the YAML subset

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Map(Vec<(String, Node)>),
    Seq(Vec<Node>),
    Scalar { text: String, quoted: bool },
    Null,
}

#[derive(Clone)]
struct Line {
    no: usize,
    indent: usize,
    text: String,
}

/// Content of a line without its comment: `#` at the start or after a blank, outside quotes.
fn strip_comment(l: &str) -> String {
    let (mut q, mut prev_blank, mut esc) = (None, true, false);
    for (i, c) in l.char_indices() {
        match q {
            Some('"') if esc => esc = false,
            Some('"') if c == '\\' => esc = true,
            Some(x) if c == x => q = None,
            Some(_) => {}
            None if c == '#' && prev_blank => return l[..i].trim_end().to_string(),
            None if c == '"' || c == '\'' => q = Some(c),
            None => {}
        }
        prev_blank = c == ' ';
    }
    l.trim_end().to_string()
}

fn is_dash(t: &str) -> bool {
    t == "-" || t.starts_with("- ")
}

fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 64 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)) && !k.starts_with(['-', '.'])
}

/// `key: rest` -> (key, rest); a ':' followed by a blank or the end of the line.
fn split_key(t: &str) -> Option<(&str, &str)> {
    let i = t.match_indices(':').map(|(i, _)| i).find(|&i| t[i + 1..].is_empty() || t[i + 1..].starts_with(' '))?;
    Some((&t[..i], t[i + 1..].trim_start()))
}

struct P {
    l: Vec<Line>,
    i: usize,
}

type R<T> = Result<T, String>;

impl P {
    fn err(&self, what: &str) -> String {
        let no = self.l.get(self.i).or(self.l.last()).map(|l| l.no).unwrap_or(0);
        format!("line {no}: {what}")
    }

    fn block(&mut self, ind: usize) -> R<Node> {
        if is_dash(&self.l[self.i].text) { self.seq(ind) } else { self.map(ind) }
    }

    fn seq(&mut self, ind: usize) -> R<Node> {
        let mut items = Vec::new();
        while self.i < self.l.len() && self.l[self.i].indent == ind && is_dash(&self.l[self.i].text) {
            let t = self.l[self.i].text.clone();
            let rest = t[1..].trim_start();
            if rest.is_empty() {
                return Err(self.err("an empty list entry (\"-\" alone) is not in the accepted YAML subset"));
            }
            if split_key(rest).is_some() && !rest.starts_with(['{', '[', '"', '\'']) {
                // "- key: value": a mapping whose keys are at the column of "key"
                let col = ind + (t.len() - rest.len());
                self.l[self.i].indent = col;
                self.l[self.i].text = rest.to_string();
                items.push(self.map(col)?);
            } else {
                items.push(self.inline(rest)?);
                self.i += 1;
                self.no_deeper(ind)?;
            }
        }
        Ok(Node::Seq(items))
    }

    fn map(&mut self, ind: usize) -> R<Node> {
        let mut entries: Vec<(String, Node)> = Vec::new();
        while self.i < self.l.len() && self.l[self.i].indent == ind && !is_dash(&self.l[self.i].text) {
            let t = self.l[self.i].text.clone();
            let Some((k, rest)) = split_key(&t) else {
                return Err(self.err("expected \"key: value\""));
            };
            if k == "<<" || k.starts_with(['?', '&', '*', '!']) {
                return Err(self.err("merge keys, complex keys, anchors, aliases and tags are not in the accepted YAML subset"));
            }
            if !valid_key(k) {
                return Err(self.err("a key must be plain [A-Za-z0-9._/-] (no quotes)"));
            }
            if entries.iter().any(|(e, _)| e == k) {
                return Err(self.err("duplicate key"));
            }
            self.i += 1;
            let v = if !rest.is_empty() {
                let v = self.inline(rest)?;
                self.no_deeper(ind)?;
                v
            } else if self.i < self.l.len() && self.l[self.i].indent > ind {
                let d = self.l[self.i].indent;
                self.block(d)?
            } else if self.i < self.l.len() && self.l[self.i].indent == ind && is_dash(&self.l[self.i].text) {
                self.seq(ind)?
            } else {
                Node::Null
            };
            entries.push((k.to_string(), v));
        }
        Ok(Node::Map(entries))
    }

    fn no_deeper(&self, ind: usize) -> R<()> {
        if self.i < self.l.len() && self.l[self.i].indent > ind {
            return Err(self.err("unexpected indentation (multi-line values are not in the accepted YAML subset)"));
        }
        Ok(())
    }

    /// A value on the line of its key or dash: a scalar, or a one-line flow mapping or list of scalars.
    fn inline(&self, s: &str) -> R<Node> {
        let e = |w: &str| self.err(w);
        if let Some(inner) = s.strip_prefix('{') {
            let inner = inner.strip_suffix('}').ok_or_else(|| e("a flow mapping must close on its line"))?;
            let mut m: Vec<(String, Node)> = Vec::new();
            for part in split_flow(inner).map_err(|w| e(&w))? {
                let (k, v) = split_key(&part).ok_or_else(|| e("expected \"key: value\" in a flow mapping"))?;
                if !valid_key(k) {
                    return Err(e("a key must be plain [A-Za-z0-9._/-] (no quotes)"));
                }
                if m.iter().any(|(x, _)| x == k) {
                    return Err(e("duplicate key"));
                }
                m.push((k.to_string(), scalar(v, true).map_err(|w| e(&w))?));
            }
            return Ok(Node::Map(m));
        }
        if let Some(inner) = s.strip_prefix('[') {
            let inner = inner.strip_suffix(']').ok_or_else(|| e("a flow list must close on its line"))?;
            let items = split_flow(inner).map_err(|w| e(&w))?;
            return items.iter().map(|x| scalar(x, true).map_err(|w| e(&w))).collect::<R<Vec<_>>>().map(Node::Seq);
        }
        scalar(s, false).map_err(|w| e(&w))
    }
}

/// Entries of a flow collection, split at commas outside quotes; nested collections are refused.
fn split_flow(s: &str) -> R<Vec<String>> {
    let (mut out, mut cur, mut q, mut esc) = (Vec::new(), String::new(), None, false);
    for c in s.chars() {
        match q {
            Some('"') if esc => esc = false,
            Some('"') if c == '\\' => esc = true,
            Some(x) if c == x => q = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => q = Some(c),
            None if "{}[]".contains(c) => return Err("nested flow collections are not in the accepted YAML subset".into()),
            None if c == ',' => {
                out.push(std::mem::take(&mut cur).trim().to_string());
                continue;
            }
            None => {}
        }
        cur.push(c);
    }
    let last = cur.trim().to_string();
    if !last.is_empty() || !out.is_empty() {
        out.push(last);
    }
    if out.iter().any(|x| x.is_empty()) {
        return Err("an empty entry in a flow collection".into());
    }
    Ok(out)
}

/// A scalar: plain, '…' ('' for a quote) or "…" (only \" and \\ escaped).
fn scalar(s: &str, flow: bool) -> R<Node> {
    const NO: &str = "anchors, aliases, tags, block scalars and directives are not in the accepted YAML subset";
    if let Some(r) = s.strip_prefix('"') {
        let (mut out, mut it) = (String::new(), r.chars());
        loop {
            match it.next() {
                None => return Err("an unterminated double-quoted scalar".into()),
                Some('"') => break,
                Some('\\') => match it.next() {
                    Some(c @ ('"' | '\\')) => out.push(c),
                    _ => return Err("a double-quoted scalar may only escape \\\" and \\\\".into()),
                },
                Some(c) => out.push(c),
            }
        }
        if !it.as_str().is_empty() {
            return Err("text after a quoted scalar".into());
        }
        return Ok(Node::Scalar { text: out, quoted: true });
    }
    if let Some(r) = s.strip_prefix('\'') {
        let (mut out, mut it) = (String::new(), r.chars().peekable());
        loop {
            match it.next() {
                None => return Err("an unterminated single-quoted scalar".into()),
                Some('\'') if it.peek() == Some(&'\'') => {
                    it.next();
                    out.push('\'');
                }
                Some('\'') => break,
                Some(c) => out.push(c),
            }
        }
        if it.next().is_some() {
            return Err("text after a quoted scalar".into());
        }
        return Ok(Node::Scalar { text: out, quoted: true });
    }
    if s.starts_with(['&', '*', '!', '|', '>', '%', '@', '`', '?']) {
        return Err(NO.into());
    }
    if s.starts_with("- ") || s == "-" || s.contains(": ") || s.ends_with(':') || (flow && s.contains(['{', '}', '[', ']'])) {
        return Err("a plain scalar must not look like a key or a list entry; quote it".into());
    }
    Ok(Node::Scalar { text: s.to_string(), quoted: false })
}

/// The documents of a text in the subset; a document of only comments is skipped.
pub fn parse(text: &str) -> R<Vec<Node>> {
    let mut docs: Vec<Vec<Line>> = vec![Vec::new()];
    for (n, raw) in text.lines().enumerate() {
        let no = n + 1;
        if !raw.is_ascii() || raw.bytes().any(|b| b < b' ' && b != b'\t') || raw.contains('\x7f') {
            return Err(format!("line {no}: only printable ASCII is in the accepted YAML subset"));
        }
        if raw.contains('\t') {
            return Err(format!("line {no}: tabs are not in the accepted YAML subset"));
        }
        if raw.trim_end() == "---" {
            docs.push(Vec::new());
            continue;
        }
        if raw.starts_with("---") || raw.starts_with("...") || raw.starts_with('%') {
            return Err(format!("line {no}: document markers other than a bare \"---\" and directives are not in the accepted YAML subset"));
        }
        let t = strip_comment(raw);
        if t.trim().is_empty() {
            continue;
        }
        let indent = t.len() - t.trim_start().len();
        docs.last_mut().unwrap().push(Line { no, indent, text: t.trim_start().to_string() });
    }
    let mut out = Vec::new();
    for l in docs.into_iter().filter(|d| !d.is_empty()) {
        if l[0].indent != 0 {
            return Err(format!("line {}: a document starts at column 0", l[0].no));
        }
        let mut p = P { l, i: 0 };
        let n = p.block(0)?;
        if p.i < p.l.len() {
            return Err(p.err("unexpected line (indentation)"));
        }
        out.push(n);
    }
    Ok(out)
}

// ------------------------------------------------------------- allowlist and canonical rendering

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn quantity(s: &str) -> bool {
    let d = s.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let suf = &s[d.len()..];
    !d.is_empty() && d.len() <= 12 && d.bytes().all(|b| b.is_ascii_digit()) && ["", "m", "k", "M", "G", "T", "Ki", "Mi", "Gi", "Ti"].iter().any(|x| *x == suf)
}

fn cidrs(s: &str) -> bool {
    let v: Vec<&str> = s.split(',').collect();
    v.len() <= 2 && v.iter().all(|c| parse_cidr(c).is_some())
}

/// The scalar as JSON, or the rule it breaks (never the value).
fn convert(ty: Ty, text: &str, quoted: bool) -> Result<String, String> {
    let s = |ok: bool, rule: &str| if ok { Ok(json_str(text)) } else { Err(rule.to_string()) };
    match ty {
        Ty::Bool => match (quoted, text) {
            (false, "true" | "false") => Ok(text.to_string()),
            _ => Err("expected true or false (unquoted)".into()),
        },
        Ty::Int(lo, hi) => {
            let ok = !quoted && !text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
            match text.parse::<i64>() {
                Ok(n) if ok && (lo..=hi).contains(&n) => Ok(n.to_string()),
                _ => Err(format!("expected an unquoted decimal integer {lo}..{hi}")),
            }
        }
        Ty::Lit(v) => s(text == v, &format!("only {v}")),
        Ty::Enum(vs) => s(vs.iter().any(|v| *v == text), &format!("one of {}", vs.join(", "))),
        Ty::Duration => s(go_duration_secs(text).is_some() && !text.contains(['"', '\'']), "a duration in whole seconds, e.g. 2h, 90m, 1m30s"),
        Ty::Token => s(valid_token(text), "a bootstrap token [a-z0-9]{6}.[a-z0-9]{16}"),
        Ty::Label => s(valid_hostname(text), "a DNS-1123 label"),
        Ty::Dns => s(valid_dns_name(text), "a DNS name"),
        Ty::Ip => s(text.parse::<IpAddr>().is_ok(), "an IP address"),
        Ty::DnsOrIp => s(text.parse::<IpAddr>().is_ok() || valid_dns_name(text), "a DNS name or an IP address"),
        Ty::HostPort => s(valid_server(text), "host or host:port"),
        Ty::Cidrs => s(cidrs(text), "a CIDR, or two separated by a comma"),
        Ty::Version => {
            let ok = text.strip_prefix("v1.").and_then(|r| r.split_once('.')).is_some_and(|(m, p)| {
                [m, p].iter().all(|x| !x.is_empty() && x.len() <= 4 && x.bytes().all(|b| b.is_ascii_digit()))
            });
            s(ok, "v1.<minor>.<patch>")
        }
        Ty::LabelKey => s(valid_label_key(text), "a label key"),
        Ty::LabelValue => s(valid_label_name(text, true), "a label value"),
        Ty::Quantity => s(quantity(text), "a quantity: digits with an optional suffix m, k, M, G, T, Ki, Mi, Gi, Ti"),
        Ty::QuantityOrPercent => {
            let pct = text.strip_suffix('%').is_some_and(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok_and(|n| n <= 100));
            s(pct || quantity(text), "a quantity or a percentage")
        }
        Ty::Text => s(text.len() <= 128 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b)), "at most 128 of [A-Za-z0-9 ._-]"),
        Ty::ArgValue => s(!text.is_empty() && text.len() <= 256 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)), "[A-Za-z0-9._/-], at most 256"),
        Ty::AuditMount => {
            let clean = !text.contains("..") && !text.contains("//") && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b));
            let ok = clean
                && (text == AUDIT_POLICY || text == AUDIT_DIR || text == AUDIT_LOG_DIR || (text.starts_with(&format!("{AUDIT_LOG_DIR}/")) && !text.ends_with('/')));
            s(ok, &format!("only {AUDIT_POLICY}, {AUDIT_DIR} or a path under {AUDIT_LOG_DIR}"))
        }
    }
}

/// Rule of the value of an allowed kube-apiserver flag, by its name.
fn arg_rule(name: &str, value: &str) -> Result<(), &'static str> {
    let digits = |v: &str| !v.is_empty() && v.len() <= 6 && v.bytes().all(|b| b.is_ascii_digit());
    let ok = match name {
        "audit-policy-file" => value == AUDIT_POLICY,
        "audit-log-path" => value.starts_with(&format!("{AUDIT_LOG_DIR}/")) && !value.ends_with('/') && !value.contains(".."),
        "audit-log-maxsize" | "audit-log-maxbackup" | "audit-log-maxage" => digits(value),
        "audit-log-compress" => value == "true" || value == "false",
        _ => true,
    };
    ok.then_some(()).ok_or(match name {
        "audit-policy-file" => "must be the image's policy",
        "audit-log-path" => "must be a file under /var/log/kubernetes/",
        "audit-log-compress" => "true or false",
        _ => "a whole number",
    })
}

fn ty(path: &str) -> Option<Ty> {
    FIELDS.iter().find(|(p, _)| *p == path).map(|(_, t)| *t)
}

fn is_prefix(path: &str) -> bool {
    FIELDS.iter().any(|(p, _)| p.len() > path.len() && p.starts_with(path) && p.as_bytes()[path.len()] == b'/')
}

/// A path for a message: keys joined by ".", list positions; a key that looks like a bootstrap token is not shown.
fn shown(key: &str) -> String {
    if key.len() == 23 && valid_token(key) { "<redacted>".into() } else { key.to_string() }
}

struct W {
    errs: Vec<String>,
}

impl W {
    fn refuse(&mut self, at: &str, what: &str) {
        self.errs.push(format!("{at}: {what}"));
    }

    fn scalar(&mut self, t: Ty, n: &Node, at: &str) -> String {
        match n {
            Node::Scalar { text, quoted } => convert(t, text, *quoted).unwrap_or_else(|rule| {
                self.refuse(at, &rule);
                "null".into()
            }),
            Node::Null => {
                self.refuse(at, "a value is required");
                "null".into()
            }
            _ => {
                self.refuse(at, "expected a single value");
                "null".into()
            }
        }
    }

    /// The JSON of a mapping at `path` (table form) / `at` (shown form).
    fn map(&mut self, n: &Node, path: &str, at: &str) -> String {
        let Node::Map(entries) = n else {
            self.refuse(at, "expected a mapping");
            return "null".into();
        };
        let mut out = Vec::new();
        for (k, v) in entries {
            let (p, a) = (format!("{path}/{k}"), format!("{at}.{}", shown(k)));
            let json = if let Some(t) = ty(&p) {
                self.scalar(t, v, &a)
            } else if let Some(t) = ty(&format!("{p}[]")) {
                match v {
                    Node::Seq(items) => {
                        let j: Vec<String> = items.iter().enumerate().map(|(i, x)| self.scalar(t, x, &format!("{a}[{i}]"))).collect();
                        format!("[{}]", j.join(","))
                    }
                    _ => {
                        self.refuse(&a, "expected a list");
                        "null".into()
                    }
                }
            } else if is_prefix(&p) {
                self.map(v, &p, &a)
            } else if is_prefix(&format!("{p}[]")) {
                match v {
                    Node::Seq(items) => {
                        let lp = format!("{p}[]");
                        let j: Vec<String> = items
                            .iter()
                            .enumerate()
                            .map(|(i, x)| {
                                let ai = format!("{a}[{i}]");
                                self.entry_rules(&lp, x, &ai);
                                self.map(x, &lp, &ai)
                            })
                            .collect();
                        format!("[{}]", j.join(","))
                    }
                    _ => {
                        self.refuse(&a, "expected a list");
                        "null".into()
                    }
                }
            } else {
                self.refuse(&a, &format!("not allowed ({SEE})"));
                continue;
            };
            out.push(format!("{}:{json}", json_str(k)));
        }
        format!("{{{}}}", out.join(","))
    }

    /// Rules across the keys of one list entry.
    fn entry_rules(&mut self, path: &str, n: &Node, at: &str) {
        let Node::Map(e) = n else { return };
        let get = |k: &str| e.iter().find(|(x, _)| x == k).and_then(|(_, v)| if let Node::Scalar { text, .. } = v { Some(text.as_str()) } else { None });
        if path.ends_with("/extraArgs[]") || path.ends_with("/kubeletExtraArgs[]") {
            match (get("name"), get("value")) {
                (Some(name), Some(value)) => {
                    if let Err(r) = arg_rule(name, value) {
                        self.refuse(&format!("{at} {name}"), r);
                    }
                }
                _ => self.refuse(at, "an extra argument needs name and value"),
            }
        }
        if path.ends_with("/extraVolumes[]") && get("hostPath") != get("mountPath") {
            self.refuse(at, "hostPath and mountPath must be the same");
        }
    }
}

/// The canonical init configuration kubeadm gets, or every rule the text breaks (at most 20, then a count).
pub fn canonical(init: &str) -> Result<String, Vec<String>> {
    let docs = parse(init).map_err(|e| vec![format!("{e} ({SEE})")])?;
    let mut w = W { errs: Vec::new() };
    let mut seen: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for (i, d) in docs.iter().enumerate() {
        let at0 = format!("document {}", i + 1);
        let Node::Map(entries) = d else {
            w.refuse(&at0, "expected a mapping");
            continue;
        };
        let get = |k: &str| entries.iter().find(|(x, _)| x == k).map(|(_, v)| v);
        let kind = match get("kind") {
            Some(Node::Scalar { text, .. }) => KINDS.iter().find(|(k, _, _)| *k == text.as_str()),
            _ => None,
        };
        let Some(&(kind, api, _)) = kind else {
            w.refuse(&at0, &format!("kind must be one of {}", KINDS.iter().map(|k| k.0).collect::<Vec<_>>().join(", ")));
            continue;
        };
        if !matches!(get("apiVersion"), Some(Node::Scalar { text, .. }) if text == api) {
            w.refuse(kind, &format!("apiVersion must be {api}"));
        }
        if seen.contains(&kind) {
            w.refuse(kind, "given more than once");
        }
        seen.push(kind);
        let rest = Node::Map(entries.iter().filter(|(k, _)| k != "kind" && k != "apiVersion").cloned().collect());
        let body = w.map(&rest, kind, kind);
        let body = body.strip_prefix('{').unwrap_or(&body).to_string();
        let sep = if body == "}" { "" } else { "," };
        out.push(format!("{{\"apiVersion\":{},\"kind\":{}{sep}{body}", json_str(api), json_str(kind)));
    }
    for (k, _, req) in KINDS {
        if *req && !seen.contains(k) {
            w.refuse(k, "document required");
        }
    }
    if w.errs.is_empty() {
        return Ok(out.join("\n---\n") + "\n");
    }
    let n = w.errs.len();
    if n > MAX_ERRORS {
        w.errs.truncate(MAX_ERRORS);
        w.errs.push(format!("... and {} more", n - MAX_ERRORS));
    }
    Err(w.errs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOK: &str = "abcdef.0123456789abcdef";

    fn doc(init: &str, cluster: &str, kubelet: &str) -> String {
        format!(
            "apiVersion: kubeadm.k8s.io/v1beta4\nkind: InitConfiguration\nbootstrapTokens:\n- token: \"{TOK}\"\n  ttl: 2h\n{init}---\n\
             apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n\
             \x20 - {{name: audit-policy-file, value: /usr/lib/foilbird/kubernetes/audit-policy.yaml}}\n\
             \x20 - {{name: audit-log-path, value: /var/log/kubernetes/audit/audit.log}}\n  extraVolumes:\n\
             \x20 - {{name: audit-policy, hostPath: /usr/lib/foilbird/kubernetes/audit-policy.yaml, mountPath: /usr/lib/foilbird/kubernetes/audit-policy.yaml, readOnly: true, pathType: File}}\n\
             \x20 - {{name: audit-log, hostPath: /var/log/kubernetes/audit, mountPath: /var/log/kubernetes/audit, pathType: DirectoryOrCreate}}\n{cluster}---\n\
             apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nshutdownGracePeriod: 60s\nshutdownGracePeriodCriticalPods: 20s\n{kubelet}"
        )
    }

    fn errs(t: &str) -> Vec<String> {
        let e = canonical(t).err().unwrap_or_default();
        assert!(e.iter().all(|m| !m.contains(TOK)), "a token in an error: {e:?}");
        e
    }

    /// The init configuration of the docs, with everything the table allows, is accepted; the copy kubeadm gets has
    /// the types of the table.
    #[test]
    fn init_allowlist_accepts_the_documented_config() {
        let t = doc(
            "  usages: [signing, authentication]\n  groups: [system:bootstrappers:kubeadm:default-node-token]\n  description: first join\n\
             localAPIEndpoint:\n  advertiseAddress: 198.51.100.10\n  bindPort: 6443\nnodeRegistration:\n  name: cp-1\n\
             \x20 criSocket: unix:///run/containerd/containerd.sock\n  taints: []\n  kubeletExtraArgs:\n  - name: node-ip\n    value: \"198.51.100.10\"\n\
             timeouts:\n  controlPlaneComponentHealthCheck: 4m\n",
            "clusterName: lab   # comment\nkubernetesVersion: v1.33.2\ncontrolPlaneEndpoint: 198.51.100.10:6443\nimageRepository: registry.k8s.io\n\
             networking:\n  podSubnet: 203.0.113.0/24,198.51.100.128/25\n  serviceSubnet: 198.51.100.0/25\n  dnsDomain: cluster.example.org\n\
             etcd:\n  local:\n    serverCertSANs: [cp-1.example.org, 198.51.100.10]\ndns:\n  disabled: false\nencryptionAlgorithm: ECDSA-P256\n",
            "maxPods: 110\nsystemReserved:\n  cpu: 500m\n  memory: 1Gi\nevictionHard:\n  memory.available: 200Mi\n  nodefs.available: 10%\n\
             clusterDNS:\n- 198.51.100.53\nserverTLSBootstrap: true\n---\napiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nmode: nftables\n",
        );
        let out = canonical(&t).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(out.matches("\n---\n").count(), 3, "{out}");
        assert!(out.starts_with("{\"apiVersion\":\"kubeadm.k8s.io/v1beta4\",\"kind\":\"InitConfiguration\",\"bootstrapTokens\":[{\"token\":"), "{out}");
        for want in ["\"bindPort\":6443", "\"maxPods\":110", "\"readOnly\":true", "\"disabled\":false", "\"taints\":[]", "\"ttl\":\"2h\"", "\"clusterName\":\"lab\""] {
            assert!(out.contains(want), "{want} in {out}");
        }
        // the README's audit block with rotation, block entries and a directory mount
        let rot = doc(
            "",
            "",
            "",
        )
        .replace(
            "  - {name: audit-log-path, value: /var/log/kubernetes/audit/audit.log}\n",
            "  - name: audit-log-path\n    value: /var/log/kubernetes/audit/audit.log\n  - {name: audit-log-maxsize, value: \"100\"}   # rotation\n  - {name: audit-log-compress, value: \"true\"}\n",
        );
        let out = canonical(&rot).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(out.contains("{\"name\":\"audit-log-maxsize\",\"value\":\"100\"}"), "an argument value stays a string: {out}");
    }

    /// Each key outside the table is refused, by its path; values are never shown.
    #[test]
    fn init_allowlist_refuses_each_dangerous_key() {
        let has = |t: &str, what: &str| {
            let e = errs(t);
            assert!(e.iter().any(|m| m.contains(what)), "expected {what:?}: {e:?}");
        };
        has(&doc("", "controllerManager:\n  extraArgs:\n  - {name: bind-address, value: 0.0.0.0}\n", ""), "ClusterConfiguration.controllerManager: not allowed");
        has(&doc("", "scheduler:\n  extraArgs: []\n", ""), "ClusterConfiguration.scheduler: not allowed");
        has(&doc("", "etcd:\n  local:\n    extraArgs: []\n", ""), "ClusterConfiguration.etcd.local.extraArgs: not allowed");
        has(&doc("", "etcd:\n  local:\n    dataDir: /srv/etcd\n", ""), "ClusterConfiguration.etcd.local.dataDir: not allowed");
        has(&doc("", "etcd:\n  external:\n    endpoints: [https://192.0.2.1:2379]\n", ""), "ClusterConfiguration.etcd.external: not allowed");
        has(&doc("", "imageRepository: registry.example.org/k8s\n", ""), "ClusterConfiguration.imageRepository: only registry.k8s.io");
        has(&doc("", "certificatesDir: /tmp/pki\n", ""), "ClusterConfiguration.certificatesDir: not allowed");
        has(&doc("", "featureGates:\n  X: true\n", ""), "ClusterConfiguration.featureGates: not allowed");
        has(&doc("patches:\n  directory: /tmp/p\n", "", ""), "InitConfiguration.patches: not allowed");
        has(&doc("skipPhases: [upload-config/kubelet]\n", "", ""), "InitConfiguration.skipPhases: not allowed");
        has(&doc("nodeRegistration:\n  ignorePreflightErrors: [all]\n", "", ""), "InitConfiguration.nodeRegistration.ignorePreflightErrors: not allowed");
        has(&doc("nodeRegistration:\n  criSocket: unix:///tmp/evil.sock\n", "", ""), "criSocket: only unix:///run/containerd/containerd.sock");
        has(&doc("nodeRegistration:\n  kubeletExtraArgs:\n  - {name: root-dir, value: /tmp}\n", "", ""), "kubeletExtraArgs[0].name: one of node-ip");
        has(&doc("certificateKey: x\n", "", ""), "InitConfiguration.certificateKey: not allowed");
        has(&doc("dryRun: true\n", "", ""), "InitConfiguration.dryRun: not allowed");
        has(&doc("  groups: [system:masters]\n", "", ""), "bootstrapTokens[0].groups[0]: one of system:bootstrappers:kubeadm:default-node-token");
        // apiServer: a third flag, another host path, environment
        let t = doc("", "", "").replace("  extraVolumes:\n", "  - {name: authorization-mode, value: AlwaysAllow}\n  extraVolumes:\n");
        has(&t, "extraArgs[2].name: one of audit-policy-file");
        let t = doc("", "", "").replace("  extraVolumes:\n", "  extraVolumes:\n  - {name: root, hostPath: /, mountPath: /}\n");
        has(&t, "extraVolumes[0].hostPath: only");
        let t = doc("", "", "").replace("  extraVolumes:\n", "  extraVolumes:\n  - {name: log, hostPath: /var/log/kubernetes/a, mountPath: /etc/kubernetes}\n");
        has(&t, "hostPath and mountPath must be the same");
        has(&doc("", "apiServer:\n  extraEnvs: []\n", ""), "duplicate key");
        let t = doc("", "", "").replace("  extraVolumes:\n", "  extraEnvs:\n  - {name: X, value: y}\n  extraVolumes:\n");
        has(&t, "ClusterConfiguration.apiServer.extraEnvs: not allowed");
        let t = doc("", "", "").replace("/var/log/kubernetes/audit/audit.log", "/var/lib/foilbird/audit.log");
        has(&t, "audit-log-path: must be a file under /var/log/kubernetes/");
        // the kubelet: auth, static pods, the runtime socket
        has(&doc("", "", "authorization:\n  mode: AlwaysAllow\n"), "KubeletConfiguration.authorization: not allowed");
        has(&doc("", "", "authentication:\n  anonymous:\n    enabled: true\n"), "KubeletConfiguration.authentication: not allowed");
        has(&doc("", "", "staticPodPath: /tmp/pods\n"), "KubeletConfiguration.staticPodPath: not allowed");
        has(&doc("", "", "containerRuntimeEndpoint: unix:///tmp/x.sock\n"), "KubeletConfiguration.containerRuntimeEndpoint: not allowed");
        has(&doc("", "", "readOnlyPort: 10255\n"), "KubeletConfiguration.readOnlyPort: not allowed");
        // other documents
        has(&format!("{}---\napiVersion: kubeadm.k8s.io/v1beta4\nkind: JoinConfiguration\n", doc("", "", "")), "document 4: kind must be one of");
        has(&format!("{}---\napiVersion: kubeadm.k8s.io/v1beta4\nkind: InitConfiguration\n", doc("", "", "")), "InitConfiguration: given more than once");
        has(&doc("", "", "").replace("kubelet.config.k8s.io/v1beta1", "kubelet.config.k8s.io/v1"), "KubeletConfiguration: apiVersion must be");
        assert!(errs(&doc("", "", "")).is_empty());
        // a token-shaped key is not shown
        has(&doc(&format!("{TOK}: x\n"), "", ""), "InitConfiguration.<redacted>: not allowed");
    }

    /// Types come from the table, not from YAML.
    #[test]
    fn init_scalars_have_the_tables_type() {
        let has = |t: &str, what: &str| {
            let e = errs(t);
            assert!(e.iter().any(|m| m.contains(what)), "expected {what:?}: {e:?}");
        };
        for bad in ["\"110\"", "0110", "1e3", "-1", "1001", "0x10", "110.0"] {
            has(&doc("", "", &format!("maxPods: {bad}\n")), "maxPods: expected an unquoted decimal integer 1..1000");
        }
        for bad in ["yes", "on", "\"true\"", "True", "1"] {
            has(&doc("", "", &format!("serverTLSBootstrap: {bad}\n")), "serverTLSBootstrap: expected true or false");
        }
        has(&doc("localAPIEndpoint:\n  bindPort: 06443\n", "", ""), "bindPort: expected an unquoted decimal integer");
        has(&doc("", "kubernetesVersion: latest\n", ""), "kubernetesVersion: v1.<minor>.<patch>");
        has(&doc("", "", "maxPods:\n"), "maxPods: a value is required");
        has(&doc("", "", "maxPods: [1]\n"), "maxPods: expected a single value");
        has(&doc("", "dns: true\n", ""), "ClusterConfiguration.dns: expected a mapping");
    }

    /// Only the YAML subset is read: what a line reader and kubeadm could read differently is refused.
    #[test]
    fn init_yaml_subset() {
        let has = |t: &str, what: &str| {
            let e = errs(t);
            assert!(e.iter().any(|m| m.contains(what)), "expected {what:?}: {e:?}");
        };
        let sub = "not in the accepted YAML subset";
        has(&doc("", "clusterName: &n lab\n", ""), sub);
        has(&doc("", "clusterName: *n\n", ""), sub);
        has(&doc("", "clusterName: !!str lab\n", ""), sub);
        has(&doc("", "clusterName: |\n  lab\n", ""), sub);
        has(&doc("", "clusterName: >\n  lab\n", ""), sub);
        has(&doc("", "<<: {clusterName: lab}\n", ""), sub);
        has(&doc("", "? clusterName\n", ""), "expected \"key: value\"");
        has(&doc("", "clusterName: lab\nclusterName: lab2\n", ""), "duplicate key");
        has(&doc("", "\tclusterName: lab\n", ""), "tabs");
        has(&doc("", "clusterName: l\u{e4}b\n", ""), "printable ASCII");
        has(&format!("%YAML 1.2\n{}", doc("", "", "")), sub);
        has(&format!("{}...\n", doc("", "", "")), sub);
        has(&doc("", "apiServer2:\n  certSANs: [a,\n    b]\n", ""), "a flow list must close on its line");
        has(&doc("", "networking: {podSubnet: [192.0.2.0/24]}\n", ""), "nested flow");
        has(&doc("", "clusterName: lab\n  more: x\n", ""), "unexpected indentation");
        has(&doc("", "clusterName: \"a\\nb\"\n", ""), "may only escape");
        has(&doc("", "\"clusterName\": lab\n", ""), "a key must be plain");
        // comments, quotes and flow scalars are fine
        assert!(errs(&doc("", "# a comment\nclusterName: 'lab'   # trailing\n", "")).is_empty());
        let sans = doc("", "", "").replace("  extraVolumes:\n", "  certSANs: [\"cp.example.org\", '198.51.100.10']\n  extraVolumes:\n");
        assert!(errs(&sans).is_empty(), "{:?}", errs(&sans));
    }
}
