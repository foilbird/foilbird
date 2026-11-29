# v1-alpha4 release notes

v1-alpha4 is the fourth public state of the project: **source code and build recipes only**, like the alphas before
it. The release is a source tag and nothing else: no binary, no built image, none with NVIDIA components, no published
signing key. You build images yourself, with your own keys ([install](../install.md)).

## What changed since v1-alpha3

v1-alpha4 is about **closing the security limits** that v1-alpha3 announced for this release, and about `foilctl`.

**Security limits of v1-alpha3**
- **`k8s.init` within an allowlist.** A control plane's `k8s.init` is no longer passed to `kubeadm init` as given. It is
  read in a strict YAML subset; every field must be in an allowlist with a value of the type named there; unknown kinds
  and duplicate documents are refused. `kubeadm` gets a canonical copy rendered from the checked text. Errors name the
  path and the rule, never a value. The allowlist is in
  [profiles/k8s-worker/README.md](../../profiles/k8s-worker/README.md).
- **The first control plane needs the operator.** The first `CONTROL_PLANE` configuration of a node without a role
  needs the operator role (`PERMISSION_DENIED` otherwise, nothing written). Workers, and changes to a node that already
  is a control plane, do not. A control plane whose `k8s.init` was accepted before the allowlist keeps working: the
  init in force (the same SHA-256) is taken unchanged ([api/README.md](../../api/README.md#rules), "Rules").
- **Product images refuse a plain `/var`.** A product image accepts only the TPM-bound LUKS2 `/var`; a var partition
  that holds plain ext4 is not mounted, and the node then reboots repeatedly. Nodes installed with a plain `/var` must
  be reinstalled with LUKS2 `/var`; a lab build that needs a plain `/var` adds the extra tree
  `tests/overlays/lab-plain-var` ([disk-encryption.md](../disk-encryption.md#disks-set-up-before-var-encryption)).
  What this does not close is in "Known limitations" below.
- **Long non-ASCII reasons.** `Reboot` and `Rollback` with a long non-ASCII `reason` no longer stop the agent. The same
  holds for long health details and the reasons rebuilt at agent start.

**Agent hardening**
- **Audit log.** Text supplied by a client is recorded quoted and escaped; one call gives one audit line
  ([agent/README.md](../../agent/README.md)).
- **Update downloads have a deadline.** A stage whose download stalls or is too slow ends `FAILED` with the new
  `STAGE_ERROR_DEADLINE` (14) instead of holding the node in `DOWNLOADING`; while a stage downloads or verifies,
  `Reboot` without `expect_staged` is allowed. The limits are constants, not configuration.
- **Boot confirmation.** A broken TLS identity (certificate or key) stops the agent before the boot of a pending update
  is confirmed, so such a boot rolls back.

**foilctl**
- **The command line is checked first.** Unknown or misplaced flags, duplicates and bad values are refused, status 2
  (was 1), with the usage, before any file is read or a connection is made; `--help` (`-h`) prints the usage, status 0.
  A flag that `foilctl` does not have (for example `--dry-run`) is now an error instead of being ignored. Status 1 stays
  for TLS, connection and RPC errors and for values read from files or rejected by the node
  ([agent/README.md](../../agent/README.md)).
- **Output.** A table with the node first is the default (`-o table`); `-o debug|json|yaml` print the API messages.
  `info` shows the agent's SHA-256 and the client's version beside the agent's, with a warning when they differ.
- **New commands.** `services` (the units of the node's profile, their health and last change), `journal -f` and
  `dmesg -f` (follow by polling), `events` (the node's changes, `-f` across a reboot).

**Documentation.** The allowlist of `k8s.init`, the operator boundary for the first control plane, what a product image
refuses on `/var`, and each remaining limitation stated in one place.

## Where it was verified

| What | Where | Result |
|---|---|---|
| Agent: build and `cargo test` in three configurations (product, ESP bridge TLS, lab crash points); static checks (OSS, secrets, shell syntax) | a hosted GitHub Actions runner | passed on the gated revision, 2026-11-29: 182 passed / 0 failed in each |
| Images: built by the test harness from the gated revision | the hosted GitHub runner | built on the gated revision, 2026-11-29 |
| Images: the offline stage of the control-plane and GPU images, two builds | GitHub-hosted runners (Azure and AWS), image ubuntu-24.04 20261122.23.1 | passed on the gated revision, 2026-11-29 |
| Agent binaries of every run on the gated revision | the same runner | equal to the reference: `foil-agent` `1b9d0b126dbb53423cbe33c3a402b95a0708e75aaa83a77a1fa7c23bfb87f6e1`, `foilctl` `42a958b0c8d0908687552bb049ff8e50b2561429a32f25a3e810cee8c9086457` |
| Test harness (`tests/`): install, configuration, image policy, A/B update, rollback, boot-check rollback, anti-rollback epoch, `foilctl` default output and events over an A/B reboot — 35 checks in QEMU | the hosted GitHub runner, on the gated revision | 35 of 35 passed, 2026-11-29; the images ran the reference agent |
| Each security change of this release | the same kind of runner | checked the same way before it was merged |
| Refusal of a plain `/var` | checked on a booted node (QEMU, product image built from the gated revision with the parameters of the harness release build, test keys) | a plain `/var` is not mounted; the node reboots repeatedly (known limitation), 2026-11-29 |
| Independent comparison with a second builder (the self-hosted GitLab runner) | — | **not done for v1-alpha4**, moved to v1-alpha5 or later; both builds of the gate ran on GitHub-hosted runners |

These checks ran on the gated revision. The release adds one documentation-only commit after it: these release notes
and the corrected description of a node without `/var` (disk encryption, boot assessment, decision 0010).

GPU support remains experimental and was not run on a GPU; the last run on GPU hardware was an earlier pre-release
with another driver (see the [release notes](v1-alpha.md)).

## Known limitations

The full list is in the [v1-alpha release notes](v1-alpha.md). New or changed in v1-alpha4:
- **`/var` on a stolen node.** With physical access to the node itself (disk and TPM together), refusing a plain `/var`
  does not yet protect it; closing this needs TPM policy changes, planned
  ([disk-encryption.md](../disk-encryption.md#disks-set-up-before-var-encryption)).
- **A node without `/var` reboots repeatedly.** When `/var` is not opened or is refused (for example a plain `/var` on
  a product image), `var.mount` does not start, the boot check fails `var-mounted` and the node reboots repeatedly,
  also on a committed entry. The agent does not start, the reason is shown on the console only. A fix is planned
  ([disk-encryption.md](../disk-encryption.md#when-no-token-opens-var-open-question)).
- **Registries of a configured control plane.** The allowlist and the operator boundary close `k8s.init` as a way to
  root on the node; they do not make a control plane configuration safe as a whole. A controller (or configurer) can
  change the registry mirrors (`NodeConfig.registries`) of a configured control plane; later image pulls of its
  components come from that mirror ([api/README.md](../../api/README.md#rules)).
- **Upgrading from v1-alpha3.** Nodes with a plain `/var` must be reinstalled (above). `foilctl` scripts that relied on
  status 1 for a wrong command line get status 2.
- `foilctl` checks the form of `--host`, `--mirror` and `--k8s-taints` values only later: a bad form there is status 1,
  not 2.
- `ApplyConfig` still has no dry run.

**Installation.** The first boot must create `/var` within 5 minutes ([install](../install.md)); on a slow shared
disk, install nodes one at a time.
