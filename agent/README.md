# foil-agent

Node agent (Rust): the typed gRPC API of `../api/proto` over mutual TLS. No
command execution, no shell; diagnostics only through the API.

| Command | Unit | Purpose |
|---|---|---|
| `foil-agent apply-boot` | `foil-config.service` (before networkd) | render configuration: the one applied through the API (persisted in `/var/lib/foil-agent`) or, if none, the first-boot bridge kept on `/var` (`/var/lib/foilbird/bridge`) |
| `foil-agent serve` | `foil-agent.service` | API on `:7443`, TLS material (`agent.tls-cert`, `agent.tls-key`, `agent.tls-ca`) from `--tls-dir`, else from `/var/lib/foilbird/tls` (kept there by the boot that created `/var`, valid only with the marker `bridge-consumed`); a lab build (`esp-bridge-tls`) falls back to the ESP bridge directory. No systemd credentials |
| `foil-agent serve --no-var` | `foil-agent-novar.service` | only when `/var` is not mounted **and** TLS material exists without it: never in a product build (its TLS lives on `/var`, so the unit does not start and the console says `no diagnostics API`); in a lab build only while the bridge files are on the ESP. Then: GetInfo, GetHealth, ReadJournal, ReadKernelLog and Reboot (through PID1, not logind); every other RPC `FAILED_PRECONDITION`; state under `/run` ([disk-encryption.md](../docs/disk-encryption.md#when-no-token-opens-var-open-question)) |
| `foil-agent boot-check` | `foil-boot-check.service` | health gate before `boot-complete.target` (decision 0003); failure → reboot, except `var-mounted` on a committed entry when `/var` was not opened (exit status 3, no reboot) |
| `foil-agent var-report` | `foil-var-report.service` (image) | only when `/var` is not mounted: why, into `/run/foilbird/var-unlock` (root only, GetHealth); the console gets `/var not opened, code N: state=… reason=…` and whether the diagnostics API comes up (no API when PCR 12 is not known to be empty: `security: …`), no detail |
| `foil-agent wait-time-sync` | `ExecStartPre=` of `foil-kubeadm-join.service` | first join only: wait (120 s) for a synchronized clock, else fail with the reason in `GetHealth` |
| `foilctl … info\|health\|config\|update-status\|apply\|reboot\|collect` | — | client for diagnostics and lab tests; `collect --out FILE` writes the `EMERGENCY` dump to a 0600 file only. `foilctl --help`: every command and flag (`src/cli.rs`). The command line is checked before any file is read or a connection is made: an unknown flag or command, a flag the command does not take, a missing flag it needs or a flag value the table checks is exit status 2 with the usage; a value read from a file or rejected by the node is status 1, as is a TLS, connection or RPC error |

## Authorization
Client certificates must chain to the CA in `agent.tls-ca`. The role is the
Subject OU: `controller` may call `READ`, `OPERATE`, `DESTRUCTIVE`; `operator`
may call everything, including `EMERGENCY`; `reader` only `READ`. Any other certificate is denied.
`EMERGENCY` is `CollectDiagnostics` (the unredacted journal of one boot, at most 20000 entries
and 3 MiB, truncation reported); every call is logged on the node with the caller's CN and the
size returned (`audit`), a denied call only as `denied`, before anything is read.
`PostSecureBootUpdate` is `EMERGENCY` too (EMERGENCY includes DESTRUCTIVE confirmation: it may change state; never via MCP): the agent
checks the request's shape (sha256 = 64 lowercase hex, DB or DBX, `reason` at most 256 bytes without control characters:
else `INVALID_ARGUMENT`), the booted version, the commit marker and that no stage or raise runs, then starts the image
unit `foil-var-epoch@<dbx|db>-<sha256>` and maps its answer: done → OK, a refusal → `FAILED_PRECONDITION` with its
literal, an error → `INTERNAL`. The agent writes nothing and has no path to efivarfs. `StageUpdate` first starts
`foil-var-epoch@dbxgate-booted`: an open dbx update refuses it (`FAILED_PRECONDITION`, `dbx-pending`). The health check
`var-key-slots` shows T' of an open dbx update (`dbx_update_token` of the slots report) as one line, not as an alert.
From foilctl (operator certificate): `foilctl secureboot-post --variable dbx|db --sha256 <sha256> --expect-booted
<version> [--reason <text>]`; `--expect-booted` is required, `--variable` other than dbx or db is a usage error, both
before any call.
The RPC → level table is generated at build time from the `.proto` options.

## Boot confirmation
`foil-boot-check` waits (default 300 s) until every required check passes and exits 0, letting
`boot-complete.target` and `systemd-bless-boot` commit the entry. Required are only checks a broken
image fails: `/usr` on dm-verity, `/var` mounted (unlocked), `foil-config` active, `foil-agent` active and listening on its API (`127.0.0.1:7443`), the
interfaces of `NodeConfig` applied by networkd without an error and their static addresses on the host
(`network-config`; networkd's AdministrativeState over D-Bus `org.freedesktop.network1`, carrier and a DHCP address
only `WARN`, as Talos: an unplugged cable or a DHCP outage does not roll back; static interfaces are rendered with
`ConfigureWithoutCarrier=yes`/`IgnoreCarrierLoss=yes`, so their addresses and routes stay without a carrier), and on `k8s-worker` `containerd` and
`foil-nvidia-cdi` where the image has it (systemd's `LoadState` over D-Bus: `not-found` = not applicable, `SKIPPED` at
once; skipped by its condition without a GPU; a GPU driven by the `nvidia` module in an image without the unit, or
with it masked, is `FAIL`; its state not readable over D-Bus 120 s after boot is `FAIL`) plus, once the node has joined, kubelet healthy (local
`127.0.0.1:10248/healthz`) and not crash-looping; every NVIDIA GPU on PCI must be driven by the loaded
`nvidia` module (no NVIDIA on PCI: skipped). No required check talks to the API server. Reported only
(`WARN` in `GetHealth`, never a rollback): default route (`network-online`), failed units
(`no-failed-units`) and the clock (below). Unknown or foreign key material on the LUKS2 `/var` (`var-key-slots`, from
the image's report `/run/foilbird/var-epoch/slots`: TPM2 slots of an unknown epoch, slots without or with a foreign
token, broken or duplicate TPM2 tokens, epoch key files that do not fit) is `FAIL` with `CRITICAL:` in `GetHealth` and in the audit log, but is
never gated either: it is an incident on the node, not a broken release. The same holds for the ESP (`esp-writable`): the check opens `/boot/loader` (which mounts the idle automount) and reads `/proc/self/mountinfo`; a read-only ESP (super block options, e.g. FAT remounted `ro` after errors; per-mount flags are `ro` anyway in the agent's `ProtectSystem=strict` namespace) or one the automount fails to mount is `FAIL` with `CRITICAL:`, as the node can then neither bless a boot nor stage an update or roll back; not mounted at rest is normal. An ESP at rest is probed at most every 10 minutes (Linux marks a mounted read-write FAT dirty, so probing on every `GetHealth` would keep it mounted); in between, the last result is reported, and a mounted ESP is read from `mountinfo` without an access. The boot counter in `BootState.tries_left` (report only: no decision uses it) is read from the ESP at most every 10 minutes per mount of the ESP: a listing of a mounted ESP is an access too and restarts its idle timeout, so a controller polling `GetHealth` would keep the FAT mounted for good. A new mount (bless, sysupdate or `foil-rollback@` mounting the idle ESP) is read again; in between the last value is reported, so it can lag a rename by up to 10 minutes; the agent's own StageUpdate and Rollback drop it at once. Hard failures end the wait at once: verity, `/var`, a
crash-looping kubelet of a joined node, an NVIDIA GPU without its driver once `foil-nvidia-cdi`
has finished (at once where the image has no such unit). Clock synchronization is reported by `GetHealth` (`time-synced`) and never gates the boot: it
depends on the environment (NTP reachability), not on the image, and must not roll back nodes while
an NTP server is down. Owner policy: the first Kubernetes join needs a synchronized clock —
`foil-kubeadm-join.service` runs `foil-agent wait-time-sync` first, `time-synced` is `PENDING` while it
waits and `FAIL` after its 120 s (the join retries every 30 s); while the first join is blocked this
way the gate does not wait for kubelet either (rebooting does not fix NTP). Once joined, an
unsynchronized clock is `WARN` only. Failures of `/usr`
verity or `/var` fail the gate at once; other checks are retried until the
timeout. A committed entry stays `<v>.efi` without a counter (no re-arm, decision
0003 amendment): the counter only lives between an A/B switch and the commit. The ESP is
written by the image's units, not by the agent; the agent only reads it.

## Time
`NodeConfig.time.servers` (up to 8 IPv4/IPv6 addresses or lower-case DNS names, no port) is
rendered to `/run/systemd/timesyncd.conf.d/50-foil.conf` (`NTP=`), and the agent restarts
`systemd-timesyncd` when it changes (at boot `foil-config` runs before timesyncd). No servers →
no drop-in: the image default has none (`10-foil.conf` empties `NTP=` and `FallbackNTP=`).
NTP servers announced by DHCP are used too: timesyncd tries the `NTP=` servers first and
falls back to the DHCP ones (seen in tests: about 52 s after a dead configured server,
including timesyncd's pause after exhausting its servers); with a working configured server
DHCP servers are not queried.

Before the node's clock is synchronized (a fresh node before `ApplyConfig` sets its NTP servers, or a node whose
servers do not answer), mTLS judges certificate validity by that clock. A client certificate issued moments ago can be
refused with the TLS alert `CertificateExpired` instead of the error of its real cause (seen: a certificate of a foreign
CA with a fresh `notBefore` on a node whose clock was slightly behind; the same certificate with a `notBefore` in the past
gave `UnknownCA`): rustls checks the validity period before the chain. Either way the call is refused; read an
"expired" right after issuing as "the node's clock", check `health` (`time-synced`) before anything else.

## Diagnostics with foilctl
- `journal --unit` takes the full unit name, `NAME.TYPE` (`foil-agent.service`, `foil-kubeadm-init.service`,
  `kubelet.service`); a short name (`foil-agent`) is refused with InvalidArgument "unit: name.type, e.g. kubelet.service".
- `journal` and `dmesg` are `DIAG` (roles diag, controller, operator, `api/README.md`); `reader` gets PermissionDenied.
- The agent's lines carry the syslog priority of their level when its output is the journal (`<N>` prefix,
  sd-daemon(3); `agent/src/logfmt.rs`): ERROR 3, WARN 4, INFO 6. The audit lines (`WARN … denied`,
  `WARN call … DESTRUCTIVE`, rollback, reboot, raise) are priority 4: `journal --unit foil-agent.service --priority 4`
  shows them. (Before v1-alpha3 every line of the agent was priority 6 and `--priority 4` hid them.) Every text field of
  an audit line is `key="value"`, the value escaped as a Rust Debug string (`\"`, `\\`, `\n`, `\r`, `\t`, other control
  characters as `\u{…}`), so a value from a client stays in its field and its line; numbers and booleans are bare.
  `expect_booted` is shown cut to 64 bytes (it is compared whole).

## foilctl output (`-o table|debug|json|yaml`)
- `table` (the default, `agent/src/table.rs`): columns aligned with spaces, upper-case headers (several words joined by
  `-`), the first column `NODE` = the host of `--addr`, an empty value `-`, enums without their prefix (`PASS`,
  `LUKS2_TPM2`). `health`: one row per check (`NODE NAME STATUS DETAIL`), then the row `overall` with the boot in its
  detail; `update-status`: `NODE BOOTED STAGED PHASE CONFIRMATION MIN-VERSION`; `units`: `NODE UNIT LOAD ACTIVE SUB
  DESCRIPTION`; `services` (= `units --profile`): `NODE SERVICE STATE HEALTH LAST-CHANGE`, the units of the node's
  profile from the agent's one list (`profile_units` in `src/system.rs`: 10 units, 18 on k8s-worker), HEALTH the status of
  the GetHealth check that answers for the unit, STATE `skipped` for a unit systemd skipped by a Condition
  (`conditionSkipped`, e.g. kubeadm-init on a worker), LAST-CHANGE how long ago its state changed (`4m24s ago`,
  relative to the client's clock; the absolute time is `stateChangeUnix` of `-o json`; unknown: `-`); `apply`, `reboot`, `rollback`, `raise`, `stage`: one row. `info` and `config` are a card of `KEY value`
  lines, `NODE` first; `info` adds the client beside the agent (`AGENT`, `AGENT-SHA256` = `GetInfo.agent_sha256`, the
  sha256 of the agent's binary read once at start, empty if unreadable; `CLIENT` = foilctl's version and lab features,
  `CLIENT-SHA256`) and, when the agent's version is not foilctl's, one `WARNING: <node>: agent version … is not the
  client version …` line on stderr in every `-o` (exit status unchanged; no other command prints it). `journal` and
  `dmesg` print their lines as in `debug`; with `-f` they follow (`--interval S`, default 2 s, at least 1): foilctl polls
  the agent (the journal from the second of the last printed entry, the kernel log's last entries) and prints each new
  entry once, in order (`src/follow.rs`; no new RPC, access DIAG as without `-f`); `-o json` prints one object per entry
  and line, `-o yaml` one document per entry. It ends on an RPC error (status 1), Ctrl-C or a closed stdout.
  `events` (`src/events.rs`; no new RPC, access READ): foilctl polls GetInfo, GetUpdateStatus and GetHealth and prints
  what changed, `TIME NODE EVENT DETAIL` (TIME the client's clock, UTC): `state` (the first poll, everything below in
  one row; without `-f` the only row), `stage` (phase and target), `reboot` (another boot_id), `rollback` (RollbackInfo
  of the new boot, or an older booted version after a reboot), `confirmation` (always after a reboot: the new boot's),
  `health` (overall), `min-version`, `unreachable` (the agent stopped answering). With `-f` (`--interval S` as for
  `journal`) it goes on over a reboot: while the agent does not answer (Unavailable, a deadline, a failed connection)
  foilctl connects again after 1, 2, 4… s, at most `--backoff-max` (15 s), for at most `--timeout` (300 s) in a row, then
  status 1 with the timeout on stderr; another error (a role, another API) ends at once. Polls are seconds apart, so
  a short phase may not show. `-o json`: one object per event and line (`time`, `node`, `event`, `detail`), `-o yaml`
  a document each. The layout is for people; a script reads `-o json`.
- `debug`: the Rust Debug of the reply (`{:#?}`), as before `-o` existed; `units`, `journal` and `dmesg` keep their
  one-line-per-item text. The test harness reads this form (it passes `-o debug`, `tests/lib/vm.sh`).
- `json`: the reply as proto3 JSON (`agent/src/protojson.rs`): field names are the `json_name` of the .proto
  (`bootId`, `configGeneration`), enums by name (`VAR_PROTECTION_LUKS2_TPM2`), 64-bit integers as strings, every field
  written (an unset message or optional scalar is `null`, an empty list `[]`, an empty map `{}`), map keys sorted.
  **Shapes:** one reply is one JSON object; a list (`units`, `journal`/`dmesg` without follow) is that same one object
  with the list inside it (`{"units":[…]}`), never a bare array; a follow mode (a stream) prints JSON Lines, one object
  per line.
- `yaml`: the same tree as block YAML, one document per reply (a stream: documents separated by `---`); every string
  double-quoted with the JSON escapes, keys bare.
- Errors stay on stderr in every format, the same line whatever `-o` (`Error: Status { code: …, message: "…" }`);
  `collect` takes no `-o json|yaml` (its dump goes only to `--out`).

## Updates (decision 0002)
`StageUpdate(version)` downloads the whole release from the channel fixed in
the image into `/var/lib/foil-agent/staging/`. The channel file
`/usr/lib/foil-agent/channel` holds one line: an absolute directory path, an
`https://` URL (CA in `/usr/lib/foil-agent/channel-ca.pem`, else the system
bundle) or an `http://` URL — **lab builds only**. Downloads: no exec, connect
timeout 10 s, 30 s without data aborts an attempt, up to 3 retries (resumed
with `Range` when the server supports it), size limit per file; 404 is final.
The whole download of a stage (manifest, signature, release files) ends after 4 h, and an attempt that receives less
than 64 KiB/s over 2 min is retried like a stalled one; either ends the stage `FAILED` with `STAGE_ERROR_DEADLINE`,
staging cleaned, nothing enrolled or installed. Both are constants of the agent (`agent/src/update.rs`), not
configuration: a channel slower than that (a 1 GiB release in 4 h is about 73 KiB/s on average) cannot be used for
now; a configurable limit is planned. A directory channel is bounded by the deadline too, but its copy runs in a
blocking thread the deadline does not stop: it may still write into the abandoned `<v>.partial` (and, if the same
version is staged again before the agent restarts, into the new one). That cannot pass as a release: every file is
hashed against the signed `SHA256SUMS` after its copy, and `foil-install@` copies the release out of the agent's reach
and checks the copy again (signature, every hash) before anything is written.
Retried are only an interrupted transport (refused, reset or aborted connection, end of stream before the handshake or
the response, a connect or handshake timeout); whatever the TLS layer reports (certificate, alert, protocol) and any
unknown error is final at once. An attacker who resets connections gains only the delay up to the retry limit: a
denial of service, never a way around the certificate check.
Trust comes only from the signature; the URL and its scheme decide nothing.
The release
and verifies it there: detached OpenPGP signature of `SHA256SUMS` against
`/usr/lib/systemd/import-pubring.gpg` (or `.pgp`; T10), every file hash, completeness
(UKI, `/usr`, verity, verity signature), version policy (`FOILBIRD_MIN_VERSION` in
os-release or `/var/lib/foil-agent/min-version`, T3; the TPM NV counter in the
product), and that the current boot is confirmed and nothing else is staged.
On a LUKS2 `/var` the staged UKI must also open it: one of the node's own `systemd-tpm2` tokens (the image's report of
the header of this boot, `/run/foilbird/var-epoch/slots`, `our_token_keys=`) must be of a key that signs, in the sha256
bank for PCR 11, every policy the UKI's `.pcrsig` signs at all (each of its boot phases); none -> `FAILED` with
`STAGE_ERROR_EPOCH_NOT_ENROLLED`; the report missing, of another boot or not understood -> `STAGE_ERROR_HEADER_REPORT`.
Nothing is enrolled: a transition release of a new PCR epoch (`prev`, `docs/disk-encryption.md`) is signed by the
previous epoch's key too and adds its own token in its first boot's early phase; any other release of a new epoch is
refused here.
Only then `staging/current` is pointed at the release and the platform
installer writes the inactive slot (the image's `staged` sysupdate component
reads from there). Refusals are
audited and returned as `FAILED_PRECONDITION`; they do not replace the status
of a staged release. `Reboot(expect_staged)` refuses if another version is
staged. The slot is written by the image's installer unit
`foil-install@<version>.service` (oneshot, `systemd-sysupdate
--component=staged update %i`), which the agent starts through systemd over
D-Bus and waits for; the agent's own sandbox gets no disk or ESP access. An
image without that unit reports `STAGE_ERROR_INSTALL`.

`agent/out/` is empty in git, so image builds without the agent still work.

## Operator operations and dropped calls

`Rollback` and `RaiseMinVersion` run in a task of their own once their checks passed: a caller whose connection drops
(client timeout, reset) only stops waiting, the operation goes on to its end (the image unit, the rollback record, the
reboot; the raise's result). One such operation runs at a time: the same call (same operation and `expect_booted`)
meanwhile waits for it and gets the same answer; during a Rollback or RaiseMinVersion the other mutations (another
operation, `StageUpdate`, `Reboot`) are refused, which never lasts longer than the operation's unit may run
(`TimeoutStartSec`: `foil-rollback@` 2 min, `foil-var-epoch@` 5 min). An operation that may run longer must keep
`Reboot` available. A stage keeps `Reboot` without `expect_staged` while it downloads or verifies (nothing outside
staging is written yet; the reboot ends the download and the next agent start removes the unfinished `<v>.partial`);
`Reboot` with `expect_staged`, `Rollback`, `RaiseMinVersion` and another `StageUpdate` are refused then, at most until
the download deadline. While its unit installs, `Reboot` is refused as well, at most for its limit
(`foil-install@` 45 min). In the release build (`panic = "abort"`) a panic aborts the agent; systemd restarts it (`foil-agent.service`:
`Restart=always`, `RestartSec=2`, `RestartSteps=5`, `RestartMaxDelaySec=60`, `StartLimitIntervalSec=0`: it never
gives up, the delay between restarts grows from 2 s to 60 s) and the operation state is recovered from the ESP (below). In an unwinding build (the
tests) a panic in the operation's task ends it as `FAILED` ("operation task panicked") and frees the slot.
`GetUpdateStatus.operation` shows the running or last one (`RUNNING`, `DONE`, `FAILED`, `REBOOT_PENDING`). A rollback whose
unit finished without a record (an agent restart in the middle): the booted entry is `<id>_<N>+0.efi` and
`<id>_<N>.efi` is gone; `GetUpdateStatus.operation` reports `REBOOT_PENDING`, and `Rollback` with the same
`expect_booted` (every check passes again) records it and reboots without running the unit; a counted name
(`+0-k`, the boot counter's own rollback) is never taken for it. `ApplyConfig` has no point where a dropped call stops
it halfway (render, persist and activation run without waiting); after a dropped call `GetConfig.generation` says whether
it was applied. `StageUpdate` always runs in its own task (`operation_id`, `GetUpdateStatus.stage`).

## Build
Only on a build host: `./build-release.sh` — static musl binaries,
`--locked`, `SOURCE_DATE_EPOCH`, path prefixes remapped, crate list embedded
with `cargo-auditable`, CycloneDX SBOM in `dist/`. Two builds from different
directories produce identical binaries. The compiler is pinned in
`rust-toolchain.toml` (rustup installs it on first use), `cargo-auditable` and
`cargo-cyclonedx` by version in `build-release.sh`: `./build-release.sh
--install-tools` installs them into `/opt/foilbird-build-tools/<set>`, one absolute
path on every build machine (docs/reproducible-build.md, "Build tools of the
agent"); a build with other versions or another path refuses to start. Tests: `cargo test --release --locked`
(includes an mTLS end-to-end test against a throw-away CA).

Without network (a build host with no access to crates.io or static.rust-lang.org):
`tools/offline-inputs.sh fetch <dir>` where there is network downloads the toolchain of `rust-toolchain.toml`
(checked against the Rust release key, pinned by fingerprint, and the published sha256), the two build tools
(checked against the crates.io index) and `cargo vendor` of `Cargo.lock` and the tools' lock files, with a
`MANIFEST.sha256` of every file. After the transfer, `tools/offline-inputs.sh install <dir> <prefix>` verifies all of
it again, installs the two tools by `./build-release.sh --install-tools` from the vendored crates, and prints the
environment for `./build-release.sh` (no rustup; `CARGO_HOME` with the vendored source, offline).
The vendored crates are installed where an online build extracts crates.io crates (`$CARGO_HOME/registry/src/...`), so
both builds run with the same compiler flags and the binaries do not depend on where the inputs were unpacked.

The first-boot bridge is a set of files in `/boot/loader/foilbird` on the ESP:
the TLS material (`agent.tls-cert`, `agent.tls-key`, `agent.tls-ca`) and,
optionally, the bridge configuration (`node.hostname`, `node.network`,
`k8s.join`, `k8s.node-labels`, `k8s.node-taints`; `../api/registration.md`).
The product agent reads it in one boot only, the one whose early phase created
and opened `/var`: it keeps the files in `/var/lib/foilbird` (`tls/`,
`bridge/`), writes the marker `bridge-consumed` and then removes them from the
ESP. Every other boot leaves bridge files unread and logs them by class
(whoever writes the unauthenticated ESP would otherwise choose the node's
identity, network and k8s join). No systemd credentials: the units import
none, and the image's kernel command line turns their import off.
`FEATURES=esp-bridge-tls ./build-release.sh` builds the **lab** agent: it
also takes its TLS material and the bridge configuration from the ESP in every
boot. `foil-agent version` and `dist/FEATURES` show which one a binary is.

Units in `systemd/`; the image installs them to `/usr/lib/systemd/system`,
`foil-agent.tmpfiles` to `/usr/lib/tmpfiles.d/foil-agent.conf`, the preset to
`/usr/lib/systemd/system-preset/`.
