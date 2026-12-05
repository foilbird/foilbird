# v1-alpha5 release notes

v1-alpha5 is the fifth public state of the project: **source code and build recipes only**, like the alphas before
it. The release is a source tag and nothing else: no binary, no built image, none with NVIDIA components, no published
signing key. You build images yourself, with your own keys ([install](../install.md)).

## What changed since v1-alpha4

v1-alpha5 is about **Secure Boot dbx updates that keep `/var`**, **PCR key epochs** and **a node without `/var`**.

**dbx updates**
- An operator posts a dbx update that the booted image carries (`PostSecureBootUpdate`, `foilctl secureboot-post
  --variable dbx --sha256 <sha256> --expect-booted <version>`); the image checks it and the next boot applies it.
  The image carries the deployment's dbx history; `/var` keeps opening after a dbx update of that history.
- The build checks the dbx history and the boot images of the release against it in every build.

**PCR key epochs**
- v1-alpha5 starts PCR key epoch 2. A release is signed for the early boot phases only and enrolls its key in the
  early phase of its first boot; every release of an epoch ≥ 2 raises the floor itself after its commit.
- The build takes the public PCR keys of the earlier epochs (`build-image.sh --epoch-keys`) and refuses a release
  signed with the key of another epoch.
- `StageUpdate` and `Rollback` check the release against the `/var` header first; `Rollback` works on a committed
  release only.

**A node without `/var`**
- A node whose `/var` is not opened no longer reboots in a loop on a committed entry: it stays up, the console shows
  the class and a code.

**Installation**
- The agent's TLS material goes onto the ESP before the first boot (the first-boot bridge, [install](../install.md)
  section 4); under Secure Boot the image imports no systemd credentials (SMBIOS type 11 strings,
  `systemd.set_credential=`, credential files on the ESP).

**Build**
- Signed PEs carry the build's `SOURCE_DATE_EPOCH` as their signing time, not the time of the run: with the same keys
  and `SOURCE_DATE_EPOCH` two builds give byte-equal signed PEs (checked on one build host and one CI runner type, not
  claimed across hosts).
- The `k8s-worker` profile starts no getty and has no console login.

## Where it was verified

| What | Where | Result |
|---|---|---|
| Agent: build and `cargo test` in three configurations (product, ESP bridge TLS, lab crash points); static checks (OSS, secrets, shell syntax) | a hosted GitHub Actions runner | passed on the gated revision, 2026-12-05: 217 passed / 0 failed in each |
| Build gates of the dbx history and of the early self-enrollment: their self-tests | the same runner | passed on the gated revision, 2026-12-05 |
| Images: the control-plane and GPU images of release 5 (PCR key epoch 2), each built online and then offline from a bundle, in two runs | GitHub-hosted runners, image ubuntu-24.04 20261129.29.1 | passed on the gated revision, 2026-12-05: online and offline builds equal (no unexplained difference, no network packet during the offline build); the two runs differ only in the expected key-dependent lines (each run generates its own test keys) |
| Agent binaries of every run on the gated revision | the same runners | the same in every run on the gated revision: `foil-agent` `d598b2ce2bbe4837f06210a42f562b936bb6be0b426038499d105487a6b85f0f`, `foilctl` `610102fbaebfaa4de12c1102d81fb45e2314138848f9b5b3c3b574ec50612daa` |
| Test harness (`tests/`): install, configuration, image policy, A/B update, rollback, boot-check rollback, anti-rollback epoch, a node without `/var`, a dbx update on a fresh node — 60 checks, the nodes in QEMU | the hosted GitHub runner, on the gated revision | 60 of 60 passed, 2026-12-05 |
| Independent comparison with a second builder (the self-hosted GitLab runner) | — | **not done for v1-alpha5**, moved to after v1-alpha5; all builds of the gate ran on GitHub-hosted runners |

These checks ran on the gated revision. The release adds two commits after it: these release notes and one statement on
PCR key epochs, corrected the same way in the docs, the agent README and a code comment; then corrections, in the docs
and four READMEs, of statements that no longer held for v1-alpha5 (agent binaries unchanged by both, checked).

GPU support remains experimental: the GPU image was built and checked as above, not run on a GPU; the last run on GPU
hardware was an earlier pre-release with another driver (see the [release notes](v1-alpha.md)).

## Known limitations

The full list is in the [v1-alpha release notes](v1-alpha.md). New or changed in v1-alpha5:
- **dbx update and earlier installs.** dbx update is supported on nodes installed with alpha5; nodes built from alpha4
  or earlier sources must be reinstalled before a dbx update. Boot images of installs built before the `boot-images`
  list are not covered ([disk-encryption.md](../disk-encryption.md)).
- **db is not updated** in this release line: a db post is refused (`db-not-in-alpha5`)
  ([disk-encryption.md](../disk-encryption.md)).
- **dbx rollback.** The unlock check does not detect a rollback of dbx to the state at install time or to an earlier
  state of its history; closing this is planned ([disk-encryption.md](../disk-encryption.md)).
- **A stolen node (disk and TPM together).** Changed in v1-alpha5: the node opens only the `/var` it created and bound
  to its TPM at its first boot, and after the early boot phase the TPM no longer unseals `/var`
  ([disk-encryption.md](../disk-encryption.md)). Verified in virtual machines only. Not covered: an older signed release
  booted from the ESP still accepts a plain `/var` (it gets none of the node's data); a rollback of dbx is not detected;
  root on the running node can still read the key of the open `/var` from memory; attacks on the TPM bus or on memory.
- **Secure Boot off.** With Secure Boot off (including setup mode, before the keys are enrolled) the boot path is not
  authenticated and the image's guarantees are not given; such a boot does not create or open `/var`
  ([image policy](../image-policy.md), [install](../install.md)).
- **The ESP is not authenticated.** Whoever writes it before the first boot chooses the identity the node starts with;
  until the node is in service the installation is a trusted environment, with the operator's duties listed in
  [install](../install.md), section 4.
- **PCR key epochs.** Release v1-alphaK is version K: v1-alpha1 … v1-alpha4 are 1 … 4, epoch 1; v1-alpha5 is 5 and
  starts epoch 2 ([disk-encryption.md](../disk-encryption.md)). When a reinstall is needed is listed in
  [install](../install.md), "When a reinstall is needed": among others, a committed release that does not open `/var`
  when the earlier Secure Boot state cannot be restored (this release line has no recovery key), and a product node
  without `/var`, which serves no API and is reached through its console only.
- **Upgrading from v1-alpha4.** Not supported: do not stage v1-alpha5 on a node installed from v1-alpha4 or earlier
  sources; install v1-alpha5 fresh ([install](../install.md), "When a reinstall is needed").

**Installation.** The first boot must create `/var` within 5 minutes ([install](../install.md)); on a slow shared
disk, install nodes one at a time.
