// SPDX-License-Identifier: Apache-2.0
//! foilctl's command line, read in one place before any file is read or a connection is made: the flags each command
//! takes, their values, and what one flag needs of another. Anything else is a usage error: foilctl prints it with
//! [`USAGE`] and exits with status 2, without a connection. `--help` (`-h`) prints [`USAGE`] and exits 0. Status 1 stays
//! for what happens after the command line: TLS material, the connection, a refusal of the agent.
//!
//! A flag may come before or after the command; a flag the command does not take is refused wherever it stands. A flag
//! with a value takes the next argument, whatever it is (`--reason -x`); a flag is given at most once (lists are comma
//! separated).

/// What `foilctl --help` prints; the text of a usage error ends with it.
pub const USAGE: &str = "\
usage: foilctl --addr https://HOST:7443 --tls-dir DIR [--server-name NAME] [--on-behalf-of WHO] [-o FORMAT] COMMAND [FLAGS]

  info | health | config | update-status
  apply      --hostname H --mac M (--address CIDR --gateway IP --dns IP | --dhcp) [--mac2 M --address2 CIDR]
             [--role worker --k8s-endpoint HOST:PORT --k8s-token T --k8s-ca-hash sha256:H [--k8s-node-ip IP]
              [--k8s-labels K=V,..] [--k8s-taints K=V:Effect,..]]
             [--role control-plane --k8s-init FILE --k8s-ca-crt FILE --k8s-ca-key FILE]   (--role is required with any --k8s-*)
             [--channel HOST[:PORT][/prefix/] --channel-ca FILE]
             [--mirror REGISTRY=HOST[:PORT][/prefix][,..] [--mirror-ca FILE] [--registry-ca FILE]]
             [--host IP=NAME[,NAME]] [--ntp SERVER[,SERVER]] --expected-generation N
  reboot     [--reason TEXT] [--expect-staged V]
  rollback   --expect-booted V [--reason TEXT]   (DESTRUCTIVE: back to the previous release, reboots)
  raise      --expect-booted V                   (DESTRUCTIVE: wipes the /var key slots of older epochs, raises the floor)
  secureboot-post --variable dbx|db --sha256 H --expect-booted V [--reason TEXT]
             (EMERGENCY: posts a dbx update the booted image carries, by the sha256 of its payload; the next boot
             applies it; db is refused by the image)
  stage      --target V
  units      [--failed] [--profile]
  services   [--failed]   (= units --profile: the units of the node's profile, with the status of their health check and
             their last state change)
  journal    [--unit NAME.TYPE] [--priority 0-7] [--boot 0|-1|..] [--since UNIX] [--until UNIX] [--limit N]
             [-f [--interval S]]   (--unit: the full unit name, e.g. foil-agent.service; the agent's audit lines are
             priority 4)
  dmesg      [--boot 0|-1|..] [--priority 0-7] [--limit N] [-f [--interval S]]
  events     [-f [--interval S] [--timeout S] [--backoff-max S]]   (the node's changes: stage phase, reboot, rollback,
             boot confirmation, health, min-version; -f goes on over a reboot, at most --timeout (300) without an answer)
  collect    --out FILE [--boot 0|-1|..] [--limit N]   (EMERGENCY: the unredacted journal, only to FILE, mode 0600)

  -o table|debug|json|yaml (--output): table, the default; debug = Rust Debug of the reply (what the test harness
     reads); json = proto3 JSON; yaml = the same as block YAML. collect takes no json|yaml.
  --on-behalf-of WHO: recorded in the node's audit log, never grants anything. -f = --follow.
  DIR holds client.crt, client.key and ca.crt (PEM).

exit status: 0 done; 1 TLS material, connection or the agent's refusal (an RPC error prints as
`Error: Status { code: .., message: \"..\" ..`; another API version: \"API version mismatch: ...\"); 2 usage
";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Bool,
    Text,
    /// an integer in min..=max
    Int(i64, i64),
    OneOf(&'static [&'static str]),
}
use Kind::*;

const OUT: &[&str] = &["table", "debug", "json", "yaml"];
const ROLES: &[&str] = &["worker", "control-plane"];
const I32: (i64, i64) = (i32::MIN as i64, i32::MAX as i64);
const U32: i64 = u32::MAX as i64;

const GLOBAL: &[(&str, Kind)] = &[("--addr", Text), ("--tls-dir", Text), ("--server-name", Text), ("--on-behalf-of", Text), ("-o", OneOf(OUT))];

/// Another name of a flag: given as the first, recorded as the second (given twice if both appear).
const ALIASES: &[(&str, &str)] = &[("--output", "-o"), ("--follow", "-f")];

const APPLY: &[(&str, Kind)] = &[
    ("--hostname", Text),
    ("--mac", Text),
    ("--dhcp", Bool),
    ("--address", Text),
    ("--gateway", Text),
    ("--dns", Text),
    ("--mac2", Text),
    ("--address2", Text),
    ("--role", OneOf(ROLES)),
    ("--k8s-endpoint", Text),
    ("--k8s-token", Text),
    ("--k8s-ca-hash", Text),
    ("--k8s-node-ip", Text),
    ("--k8s-labels", Text),
    ("--k8s-taints", Text),
    ("--k8s-init", Text),
    ("--k8s-ca-crt", Text),
    ("--k8s-ca-key", Text),
    ("--channel", Text),
    ("--channel-ca", Text),
    ("--mirror", Text),
    ("--mirror-ca", Text),
    ("--registry-ca", Text),
    ("--host", Text),
    ("--ntp", Text),
    ("--expected-generation", Int(0, i64::MAX)),
];
const BOOT: (&str, Kind) = ("--boot", Int(I32.0, I32.1));
const LIMIT: (&str, Kind) = ("--limit", Int(0, U32));
const PRIORITY: (&str, Kind) = ("--priority", Int(0, 7));
const FOLLOW: (&str, Kind) = ("-f", Bool);
const INTERVAL: (&str, Kind) = ("--interval", Int(1, U32));

/// Every command and the flags it takes (besides [`GLOBAL`]).
const COMMANDS: &[(&str, &[(&str, Kind)])] = &[
    ("info", &[]),
    ("health", &[]),
    ("config", &[]),
    ("update-status", &[]),
    ("apply", APPLY),
    ("reboot", &[("--expect-staged", Text), ("--reason", Text)]),
    ("rollback", &[("--expect-booted", Text), ("--reason", Text)]),
    ("raise", &[("--expect-booted", Text)]),
    ("secureboot-post", &[("--variable", OneOf(&["dbx", "db"])), ("--sha256", Text), ("--expect-booted", Text), ("--reason", Text)]),
    ("stage", &[("--target", Text)]),
    ("units", &[("--failed", Bool), ("--profile", Bool)]),
    ("services", &[("--failed", Bool)]),
    ("journal", &[("--unit", Text), PRIORITY, BOOT, ("--since", Int(0, i64::MAX)), ("--until", Int(0, i64::MAX)), LIMIT, FOLLOW, INTERVAL]),
    ("dmesg", &[BOOT, PRIORITY, LIMIT, FOLLOW, INTERVAL]),
    ("events", &[FOLLOW, INTERVAL, ("--timeout", Text), ("--backoff-max", Text)]),
    ("collect", &[("--out", Text), BOOT, LIMIT]),
];

/// The command line after [`parse`]: the command and each given flag with its value (empty for a flag without one).
#[derive(Clone, Debug, PartialEq)]
pub struct Cli {
    pub cmd: String,
    flags: Vec<(&'static str, String)>,
}

impl Cli {
    /// The value of a flag (by its name in [`USAGE`]; `-o` and `-f` for their long forms too).
    pub fn get(&self, name: &str) -> Option<String> {
        self.flags.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone())
    }
    pub fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(n, _)| *n == name)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Parsed {
    Help,
    Run(Cli),
}

fn kind_of(name: &str) -> Option<(&'static str, Kind)> {
    GLOBAL.iter().chain(COMMANDS.iter().flat_map(|(_, f)| f.iter())).find(|(n, _)| *n == name).copied()
}

/// The command line of foilctl (without the program name). `Err` is the usage error, without [`USAGE`].
pub fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut flags: Vec<(&'static str, String)> = Vec::new();
    let mut pos: Vec<&String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--help" || a == "-h" {
            return Ok(Parsed::Help);
        }
        if !a.starts_with('-') || a == "-" {
            pos.push(a);
            continue;
        }
        let name = ALIASES.iter().find(|(l, _)| *l == a.as_str()).map_or(a.as_str(), |(_, s)| *s);
        let (name, kind) = kind_of(name).ok_or_else(|| format!("unknown flag {a}"))?;
        if flags.iter().any(|(n, _)| *n == name) {
            return Err(format!("{a} given twice"));
        }
        let v = match kind {
            Bool => String::new(),
            _ => it.next().ok_or_else(|| format!("{a} needs a value"))?.clone(),
        };
        check_value(a, kind, &v)?;
        flags.push((name, v));
    }
    let cmd = match pos.as_slice() {
        [] => return Err("no command".into()),
        [c] => c.to_string(),
        [_, more @ ..] => return Err(format!("one command, got also {}", more.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "))),
    };
    let (_, takes) = COMMANDS.iter().find(|(c, _)| *c == cmd).ok_or_else(|| format!("unknown command {cmd}"))?;
    for (n, _) in &flags {
        if !GLOBAL.iter().any(|(g, _)| g == n) && !takes.iter().any(|(t, _)| t == n) {
            return Err(format!("{n} is not a flag of {cmd}"));
        }
    }
    let cli = Cli { cmd, flags };
    needs(&cli)?;
    Ok(Parsed::Run(cli))
}

fn check_value(flag: &str, kind: Kind, v: &str) -> Result<(), String> {
    match kind {
        Bool | Text => Ok(()),
        Int(min, max) => match v.parse::<i64>() {
            Ok(n) if (min..=max).contains(&n) => Ok(()),
            _ => Err(format!("{flag} {v}: an integer in {min}..{max} expected")),
        },
        OneOf(set) if set.contains(&v) => Ok(()),
        // the texts of the refusals foilctl gave before this table (agent/tests/foilctl.rs)
        OneOf(_) if flag == "-o" || flag == "--output" => Err(format!("-o {v}: expected table, debug, json or yaml")),
        OneOf(_) if flag == "--role" => Err(format!("--role {v}: expected worker or control-plane")),
        OneOf(set) => Err(format!("{flag} {v}: expected one of {}", set.join(", "))),
    }
}

/// What one flag needs of another, and the values only a command can judge.
fn needs(c: &Cli) -> Result<(), String> {
    for g in ["--addr", "--tls-dir"] {
        if !c.has(g) {
            return Err(format!("{g} required"));
        }
    }
    if let Some(v) = c.get("--on-behalf-of") {
        if v.is_empty() || v.len() > 128 || !v.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return Err("--on-behalf-of: printable ASCII, 1..128 characters".into());
        }
    }
    let need = |f: &str, why: &str| if c.has(f) { Ok(()) } else { Err(format!("{f} {why}")) };
    match c.cmd.as_str() {
        "apply" => {
            if !c.has("--role") && c.flags.iter().any(|(n, _)| n.starts_with("--k8s-")) {
                return Err("--role worker|control-plane is required with --k8s-* flags".into());
            }
            if c.has("--channel") {
                need("--channel-ca", "required with --channel")?;
            }
            need("--expected-generation", "required")?;
        }
        "rollback" | "raise" => need("--expect-booted", "VERSION required")?,
        // the operator's confirmation of the node: nothing is sent without it
        "secureboot-post" => {
            need("--expect-booted", "VERSION required")?;
            need("--variable", "dbx|db required")?;
            need("--sha256", "required (the payload's name)")?;
        }
        "stage" => need("--target", "required")?,
        "collect" => {
            if matches!(c.get("-o").as_deref(), Some("json" | "yaml")) {
                return Err("collect: no -o json|yaml (the dump goes only to --out; stdout gets its metadata)".into());
            }
            need("--out", "FILE required (the dump is not printed)")?;
        }
        "events" => {
            crate::events::opts(c.get("--timeout").as_deref(), c.get("--backoff-max").as_deref())?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Parsed, String> {
        let base = ["--addr", "https://127.0.0.1:1", "--tls-dir", "/d"];
        parse(&base.iter().chain(a).map(|s| s.to_string()).collect::<Vec<_>>())
    }

    /// Flags a command needs in any case (so that one flag can be tried alone).
    fn required(cmd: &str) -> &'static [&'static str] {
        match cmd {
            "apply" => &["--expected-generation", "1"],
            "rollback" | "raise" => &["--expect-booted", "1"],
            "secureboot-post" => &["--expect-booted", "1", "--variable", "dbx", "--sha256", "x"],
            "stage" => &["--target", "1"],
            "collect" => &["--out", "/f"],
            _ => &[],
        }
    }

    fn value(k: Kind) -> Option<String> {
        match k {
            Bool => None,
            Text => Some("x".into()),
            Int(min, _) => Some(min.to_string()),
            OneOf(s) => Some(s[0].into()),
        }
    }

    /// Every flag of every command is taken by it, before and after the command; with any other command that does not
    /// list it, it is refused.
    #[test]
    fn every_flag_of_the_table() {
        for (cmd, takes) in COMMANDS {
            for (flag, kind) in takes.iter() {
                if required(cmd).contains(flag) {
                    continue;
                }
                let mut one: Vec<String> = vec![flag.to_string()];
                // --timeout and --backoff-max are seconds (events::opts)
                one.extend(if matches!(*flag, "--timeout" | "--backoff-max") { Some("5".into()) } else { value(*kind) });
                match *flag {
                    "--channel" => one.extend(["--channel-ca".into(), "/ca".into()]),
                    f if f.starts_with("--k8s-") => one.extend(["--role".into(), "worker".into()]),
                    _ => {}
                }
                let req: Vec<String> = required(cmd).iter().map(|s| s.to_string()).collect();
                let before: Vec<&str> = one.iter().chain(&req).map(String::as_str).chain([*cmd]).collect();
                assert!(matches!(p(&before), Ok(Parsed::Run(ref c)) if c.cmd == *cmd && c.has(flag)), "{cmd} {before:?}: {:?}", p(&before));
                let after: Vec<&str> = [*cmd].into_iter().chain(one.iter().chain(&req).map(String::as_str)).collect();
                assert!(matches!(p(&after), Ok(Parsed::Run(_))), "{cmd} {after:?}: {:?}", p(&after));
                for (other, o_takes) in COMMANDS {
                    if o_takes.iter().any(|(f, _)| f == flag) {
                        continue;
                    }
                    let req: Vec<&str> = required(other).to_vec();
                    let mut a: Vec<&str> = one.iter().map(String::as_str).collect();
                    a.extend(req);
                    a.push(*other);
                    let e = p(&a).unwrap_err();
                    assert!(e.contains("is not a flag of") || e.contains("required with --k8s"), "{other} {a:?}: {e}");
                }
            }
        }
    }

    #[test]
    fn usage_errors() {
        let e = |a: &[&str]| p(a).unwrap_err();
        assert_eq!(e(&["--adress", "x", "info"]), "unknown flag --adress");
        assert_eq!(e(&["info", "--failed"]), "--failed is not a flag of info");
        assert_eq!(e(&["--target", "1", "info"]), "--target is not a flag of info");
        assert_eq!(e(&["infoo"]), "unknown command infoo");
        assert_eq!(e(&[]), "no command");
        assert_eq!(e(&["info", "health"]), "one command, got also health");
        assert_eq!(e(&["-o", "xml", "info"]), "-o xml: expected table, debug, json or yaml");
        assert_eq!(e(&["--limit", "-1", "journal"]), "--limit -1: an integer in 0..4294967295 expected");
        assert_eq!(e(&["--boot", "x", "dmesg"]), "--boot x: an integer in -2147483648..2147483647 expected");
        assert_eq!(e(&["--priority", "8", "journal"]), "--priority 8: an integer in 0..7 expected");
        assert_eq!(e(&["--interval", "0", "-f", "journal"]), "--interval 0: an integer in 1..4294967295 expected");
        assert_eq!(e(&["--timeout", "0", "events"]), "--timeout 0: more than 0 seconds");
        assert_eq!(e(&["reboot", "--reason"]), "--reason needs a value");
        assert_eq!(e(&["--failed", "--failed", "units"]), "--failed given twice");
        assert_eq!(e(&["-f", "--follow", "journal"]), "--follow given twice");
        assert_eq!(e(&["rollback"]), "--expect-booted VERSION required");
        assert_eq!(e(&["--variable", "dbx", "--sha256", "x", "secureboot-post"]), "--expect-booted VERSION required");
        assert_eq!(e(&["--expect-booted", "1", "--sha256", "x", "secureboot-post"]), "--variable dbx|db required");
        assert_eq!(e(&["--expect-booted", "1", "--variable", "dbx", "secureboot-post"]), "--sha256 required (the payload's name)");
        assert_eq!(e(&["--variable", "kek", "secureboot-post"]), "--variable kek: expected one of dbx, db");
        assert_eq!(e(&["stage"]), "--target required");
        assert_eq!(e(&["--channel", "h/", "--expected-generation", "1", "apply"]), "--channel-ca required with --channel");
        assert_eq!(e(&["--hostname", "n", "apply"]), "--expected-generation required");
        assert_eq!(e(&["--k8s-endpoint", "h:1", "--expected-generation", "1", "apply"]), "--role worker|control-plane is required with --k8s-* flags");
        assert_eq!(e(&["--role", "master", "apply"]), "--role master: expected worker or control-plane");
        assert_eq!(e(&["-o", "json", "--out", "f", "collect"]), "collect: no -o json|yaml (the dump goes only to --out; stdout gets its metadata)");
        assert_eq!(e(&["--on-behalf-of", "a\u{1}", "info"]), "--on-behalf-of: printable ASCII, 1..128 characters");
        assert_eq!(parse(&["info".to_string()]).unwrap_err(), "--addr required");
    }

    #[test]
    fn values_and_help() {
        let Ok(Parsed::Run(c)) = p(&["--follow", "--interval", "3", "journal", "--output", "json"]) else { panic!() };
        assert!(c.has("-f") && c.get("--interval").as_deref() == Some("3") && c.get("-o").as_deref() == Some("json"), "{c:?}");
        let Ok(Parsed::Run(r)) = p(&["--reason", "-x", "reboot"]) else { panic!() };
        assert_eq!(r.get("--reason").as_deref(), Some("-x"), "a value is the next argument, whatever it is");
        assert_eq!(parse(&["--help".to_string()]), Ok(Parsed::Help));
        assert_eq!(parse(&["-h".to_string(), "--bogus".to_string()]), Ok(Parsed::Help));
    }
}
