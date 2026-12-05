# /var encryption and anti-rollback (Debian image)

Status: proof of concept, `images/debian/mkosi`. Covers the TPM-bound `/var` and anti-rollback.

## /var

| Piece | What |
|---|---|
| Partition | `/usr/lib/foilbird/repart.d/30-var.conf`: `Type=var`, `Encrypt=tpm2`, ext4, rest of the disk, created on first boot |
| Who creates it | `foil-repart.service` on the host, with an explicit policy: `--tpm2-pcrs=7 --tpm2-public-key=/usr/lib/foilbird/pcr-key.pem --tpm2-public-key-pcrs=11 --seed=random` |
| Key slots | one TPM2 slot; no passphrase, no recovery key |
| Policy | PCR 7 (Secure Boot state, literal) **and** PCR 11 (UKI contents and boot phase) through a policy **signed** by the PCR key. Any UKI whose `.pcrsig` is signed by that key unlocks `/var`; a different signer does not |
| PCR key | separate from the Secure Boot db key; the build passes it (`--sign-expected-pcr-key=`, `--sign-expected-pcr-certificate=`) and puts its public half at `/usr/lib/foilbird/pcr-key.pem`. Without these options mkosi signs PCR 11 with the Secure Boot key |
| Unlock | `foil-var-unlock.service` (only if the var partition holds LUKS2): `cryptsetup open --token-only --token-id N` for N = 0…7, then `test -b /dev/mapper/var`. No prompt, no fallback |
| Mount | `var.mount` from `/dev/disk/foilbird/var-fs` (udev, `61-foil-var.rules`): the opened dm-crypt device, or (lab builds only, "Disks set up before /var encryption") a plain ext4 var partition; a product image refuses a plain one (`foil-var-plain-refused.service`). If an encrypted `/var` does not open, `var-fs` never appears and `var.mount` fails, the boot check fails `var-mounted` and the node stays up without `/var` for diagnostics ("When no token opens /var"): no temporary or plain `/var` |
| State | `foilbird-var:luks-tpm2` or `foilbird-var:plain` is measured into PCR 15 (`systemd-pcrextend`); the agent reports `var_protection` |

### Pitfalls (keep these)
1. **The initrd also runs systemd-repart** (it reads `/usr/lib/repart.d` through `/sysusr`) and enrolls with its own
   defaults: no PCR 7, PCR 11 bound to the UKI's `.pcrpkey`. Seen on Ubuntu 26.04; the host-side unlock then failed with
   `TPM_RC_POLICY_FAIL`. Therefore the definitions live in `/usr/lib/foilbird/repart.d`, which the initrd does not read.
2. **systemd-gpt-auto-generator claims `/var`** when its partition UUID is derived from the machine-id (repart's default
   seed) and the machine-id is stable: it adds `systemd-cryptsetup@var.service`, which races with our unlock and fails,
   and `dev-mapper-var.device` then fails with it. `--seed=random` avoids it.
3. Without the device-mapper udev rules (`dmsetup` package) libcryptsetup waits forever for udev while repart formats
   the volume.
4. **systemd-cryptsetup 257 tries only the first TPM2 token**: if it has no signature for its key (`Couldn't find signature
   for this PCR bank, PCR index and public key`, ENXIO) the next token is never asked. With one token per epoch only the
   first epoch would unlock. `foil-var-unlock` therefore tries the tokens one by one with `cryptsetup open --token-id`.
   Ids 0…7 rather than one per live epoch: a power loss inside `systemd-cryptenroll --wipe-slot` (between the keyslot and
   the token update, ~3 ms in QEMU) leaves a `systemd-tpm2` token with no keyslot, which cryptenroll never removes, and the
   next enrolled token gets the next free id. `foil-var-epoch@sync-booted` removes such tokens at every boot; the wider
   range covers the time until it does.
5. `systemd-repart` is a separate package in Debian 13 (and Ubuntu 26.04); mkosi puts it only into the initrd.

## Anti-rollback: minimum version as "PCR key epochs that still have a key slot"

systemd 257 cannot compare a TPM NV counter in the `/var` policy (no PolicyNV in `systemd-cryptenroll`); pcrlock uses an
NV index for a different purpose (predicted PCR values). The PoC therefore expresses `min_version` through the PCR key:

- every release carries its epoch and floor in os-release: `FOILBIRD_PCR_EPOCH`, `FOILBIRD_MIN_VERSION` (the build passes
  `FOILBIRD_PCR_EPOCH`, `FOILBIRD_MIN_VERSION`; `mkosi.finalize` refuses an image without them). They are also in the UKI
  `.osrel`, next to the epoch's public key in `.pcrpkey`;
- a security release that raises the minimum starts a new epoch (new PCR key);
- `images/debian/mkosi/release-epochs` lists every epoch with its first release (`<epoch> <first release>`, append-only).
  `mkosi.finalize` refuses a release whose version is outside its epoch's range, or whose `FOILBIRD_MIN_VERSION` is below the
  first release of its epoch: a node raised to such a floor has wiped the older epochs' slots, yet would still accept
  (Rollback, StageUpdate) a release of an older epoch that cannot open `/var`. Lab builds may pass the table
  as `FOILBIRD_RELEASE_EPOCHS=<epoch>:<first>[:prev],...` (commas: mkosi splits environment values at spaces) instead.
  The table is read by the build only (`mkosi.finalize`, `tools/uki-epoch-gate.py`), never on a node: a node takes the
  epoch of a release from its UKI. An optional third column `prev` marks the first release of that epoch as a
  transition release (only on a row whose epoch follows the row before by one; anything else in the column fails the
  build): its PCR 11 policy of the early phases is signed by the key of this epoch and by the key of the epoch before
  (`build-image.sh --pcr-prev-key/--pcr-prev-cert`, the key of epoch N-1 in `--epoch-keys`), `.pcrpkey` is this epoch's
  key. A node bound to the older key opens `/var` with it in the first boot of that release and enrolls the new key
  there. The PCR epoch gate refuses a previous key on any other release and a transition row built without one, and
  reports `.pcrsig keys: <n>` for every build. The previous key's private part is handed to ukify through a directory
  of mkosi's binary search path made for the build and removed after it; mkosi binds that directory into every build
  sandbox (the build, finalize and postinst scripts see it and do not read it) and copies nothing of it into the image.
  The table is append-only: `tests/ci/release-epochs-append-only.py` compares it with the rows of the last release tag
  (kept in the script, the published tree has no history) and, on a clone with history and tags, every version of it.
- a release is built with its PCR 11 policy signed for the early boot phases only (`build-image.sh --pcr-phases early`,
  the default): after the sysinit phase the TPM no longer unseals `/var`, so the new epoch's key is enrolled in the early
  phase by `foil-var-selfenroll.service`. `images/debian/tools/selfenroll-gate.py --out-dir <build output>` refuses a
  build that is not such a release: the manifest says `pcr_phases=early` and the PCR epoch gate read only the early phases
  off the UKI; the unit is a regular file, enabled by the link `sysinit.target.wants/foil-var-selfenroll.service ->
  ../foil-var-selfenroll.service`, with no other file naming it (a mask, a drop-in) and its program
  `/usr/libexec/foil-var-epoch` in place; `tools/cred-gate.py` (`selfenroll-off`, on every build) refuses what the
  manifest cannot show: a tmpfiles.d line, a factory file or a preset naming the unit, a drop-in directory of it in the
  initrd, and a UKI command line with `systemd.mask=`/`rd.systemd.mask=` naming it, `systemd.unit=`/`rd.systemd.unit=` or a
  rescue word. A mask as a file in `/etc` cannot ship (root is tmpfs, `/etc` comes from `usr/share/factory`, which gets no
  `etc/systemd/`). CI runs it on every build (the release build, the harness releases, the
  offline build); a release is published only after it passed on that release's build output. `--pcr-phases all` (every
  phase signed) remains for lab builds until the runtime enrollment is removed.
  Release numbers before v1: release v1-alphaK is version K (v1-alpha1 … v1-alpha4 are 1 … 4, epoch 1; v1-alpha5 is 5 and
  starts epoch 2);
- the build takes the public PCR keys of the deployment's earlier epochs (`build-image.sh --epoch-keys`, one line
  `<epoch> <base64 DER SubjectPublicKeyInfo>` per epoch, append-only, kept by the deployment next to its keys, never in the
  image) and refuses a release signed with the key of another epoch or a list without every epoch below the release's;
  after mkosi it checks the UKI (`images/debian/tools/uki-epoch-gate.py`: `.pcrpkey` and every `.pcrsig` signature are
  the release's key, `.osrel` epoch and flag below). This protects an honest builder from a mistake, not from a malicious
  one; the protection against an older release is the raise on the node. A release of a new epoch is built with a new
  PCR key;
- **before** installing it, the agent checks the release against the LUKS2 header (no TPM, nothing enrolled): one of
  the node's own tokens must be of a key that signs every boot phase of the release (`/run/foilbird/var-epoch/slots`
  below); a transition release of a new epoch (`prev` above) is signed by the previous epoch's key as well, so the
  node's token passes it; a release of a new epoch without it, and a release that skips an epoch, are refused. Its own
  key's token is added in its first boot's early phase
  (`/run/foilbird/var-epoch/early` below). Both epochs unlock `/var` then, so a failed update rolls back without losing
  `/var`;
  `Rollback` checks the previous release on the ESP the same way (after a raise a release of a wiped epoch is refused).
  The check is made when the release is staged: a raise later in the same boot that wipes the token it relied on is not
  seen by it; that release then fails to open `/var` in its counted first boot, and the boot counter rolls back;
- **after** the new release is committed, `foil-var-epoch@raise-<version>.service` wipes the slots of the older epochs
  and writes the floor. Every release of an epoch ≥ 2 does this itself on its first committed boot
  (`FOILBIRD_RAISE_ON_COMMIT=1` in os-release, written by `mkosi.finalize` from the epoch;
  `foil-var-raise-on-commit.service`); for epoch 1 the controller decides when (soak, security) and the agent starts it
  (`RaiseMinVersion`). After the raise a Rollback or StageUpdate to a release of an older epoch is refused. From then
  on an older release, even correctly signed for Secure Boot, cannot open `/var`. Slots of newer epochs (enrolled for a
  staged release) stay, so a raise between enroll and install does not lock the staged release out.

After a fallback (a release of a new epoch used up its tries and the previous release boots again) the new epoch's slot
stays: the wanted set keeps the slots of epochs not below the booted one, and raise keeps the key of the staged release,
which is still the abandoned one. As between enroll and commit, a release of either epoch opens `/var`; a later release
of the new epoch uses the slot, and so does a transition release of the epoch after it (`prev`), signed by the new
epoch's key as well: the check that refuses a release skipping an epoch (above) is made against the tokens on the
header, not the booted epoch. A
raise on the older release wipes it only when no verified release of a newer epoch is staged (the staged release
replaced by one of the older epoch, not verifying, or none). A compromised epoch is withdrawn only by a release of the
next epoch; rolling back to the older one does not remove its key.

The slots are reconciled, not only changed on request: the wanted set is {TPM2 slots of epochs ≥ the booted one} ∪
{every slot that is not a TPM2 slot, such as a recovery key}. Every operation first removes what is outside it and safe to
remove (tokens without a key slot, the tokenless keyslot of an interrupted enroll); only raise wipes slots that once worked. The slot `/var` was opened with is never wiped: only the
booted key can open it, the booted UKI carries PCR 11 signatures of its own key only.

### Units (image) and files

| | |
|---|---|
| `foil-var-epoch@enroll-<v>` | staged release `<v>` in `/var/lib/foil-agent/staging/current`. Nothing the agent wrote is trusted: `SHA256SUMS`, `SHA256SUMS.gpg` and the UKI are copied into a private directory in `/run`, the signature is checked with the release key from `/usr` (`import-pubring.gpg`, verity), the copy of the UKI against `SHA256SUMS`; key (`.pcrpkey`), version and epoch (`.osrel`) come from that copy. An epoch older than the booted one, or the booted epoch with another key, is refused. Idempotent (a slot for that key already there → ok) |
| `foil-var-epoch@raise-<v>` | `<v>` must be the booted release and committed, the booted key must have a working slot. Wipes the numeric key slots of every `systemd-tpm2` token whose key is neither the booted one nor that of the **verified staged release**, then writes the floor. The staged release (`/var/lib/foil-agent/staging/current`) is verified as enroll verifies it (`SHA256SUMS` signed by the release key in `/usr`, the UKI copy hashed, `.pcrpkey` and `FOILBIRD_PCR_EPOCH` from the copy's sections) and its key is kept only with an epoch above the booted one; nothing staged → every other key is wiped (enroll makes the slot again on the next Stage). A release newer than the booted one already installed on the ESP (`/boot/EFI/Linux/foilbird-deb_<v>[+t[-d]].efi`, not `+0`) that is not the verified staged release (verified with an epoch not below the booted one is enough: a release of the booted epoch boots with the booted key, which raise never wipes; a verified one with a lower epoch — a release pipeline error, enroll refuses it — is refused too: it would boot with an older key that raise wipes) → `refused`, nothing wiped: its key slot would go and it could not open `/var` (staging replaced or cleared after install); boot it, stage it again or roll it back first. An unreadable ESP → `refused`. `epoch-keys/` is written under `/var` and decides nothing (root could rename `0.pem` to `99.pem`): it is a cache for `var-epochs` and the report. Then the booted epoch is brought to exactly one `systemd-tpm2` token with exactly one key slot: token JSON can be edited by root, so the TPM decides (`cryptsetup open --test-passphrase --token-only --token-id N [--key-slot S]`). The first token of the booted key that opens `/var` **and whose JSON policy is our enroll's** (`tpm2-pcrs=[7]`, `tpm2_pubkey_pcrs=[11]`, no PIN or pcrlock; the bank is not compared, systemd picks it per TPM; the same constants as the enroll command; the TPM test proves the blob matches its JSON, the comparison proves the JSON is ours) is kept; an opening token with another policy (root: `systemd-cryptenroll --tpm2-public-key=<ours> --tpm2-pcrs=`, Secure Boot state unbound) is wiped like a fake one, and none with our policy → error, nothing wiped. Its key slots it does not open are unassigned and wiped; the other tokens claiming the booted key lose their slots (shared slots are unassigned first). Every wipe of raise (older epochs and the reconciliation) is prepared so that `systemd-cryptenroll --wipe-slot`, which drops every token naming a wiped slot together with that token's other slots, removes exactly the tokens meant: a removed token keeps only slots being wiped, every other token (any type) is unassigned from them, and a slot that a kept `systemd-tpm2` token of the booted key names too is not wiped with an old or fake token (root adding our slot to an old epoch's token would otherwise make raise wipe our slot and token). A token of another type does not keep such a slot: root could name an old epoch's slot in a token of type `x`, raise would only unassign it from the old token, and the old, vulnerable release would still unseal it; the slot is unassigned from that token and wiped, the token stays (reported). Nor does a token of the staged release's key (its pubkey is public, root can write a token with it naming an old slot, and the TPM cannot test it before that release boots): only a token of the booted key keeps a slot of a removed token. A slot that root put under both an old token and the staged release's token is wiped; the staged release loses only that slot, and enroll makes it again. v1: `crypt_keyslot_destroy()` of libcryptsetup (the `LUKS2_keyslot_wipe` of `luksKillSlot`, no passphrase) wipes a slot and drops it from every token in one header write; the journal and the unassign step would go. The slots to wipe are journaled in `/var/lib/foilbird/wiping` (`slot=<n> salt=<hex>`) before the first unassign: a cut between unassign and wipe (in either stage: older epochs or the reconciliation) can leave one tokenless, and the next run wipes the listed slots that are still tokenless with the same salt; a listed slot still under a token is left to the next raise. The order cannot be wipe-then-unassign: libcryptsetup refuses a header whose token names a missing slot, and `cryptsetup luksKillSlot` (both in one header write) wants another slot's passphrase without a tty. Slots the kept token opens are never wiped. Slots named only by tokens of another type are only reported. Keys of unknown epoch are wiped as well: enroll records every key before its slot, so such a slot was not enrolled by the image (root on the node). A raise cut before its end is repeated by the node only for a release with `FOILBIRD_RAISE_ON_COMMIT=1` (at its next boot, `foil-var-raise-on-commit.service`); otherwise the operator repeats `RaiseMinVersion`. Until then the floor is not raised and the older release still opens `/var`. Repeated → ok, nothing to wipe. Security flag and soak are the controller's decision, not checked here |
| `foil-var-epoch@sync-booted` | every boot, enabled in `multi-user.target`: removes tokens without a key slot, finishes an interrupted enroll (below), writes `var-epochs`; wipes no other slot. TPM2 slots of unknown keys and key slots without a token (password, recovery) are reported in `/run/foilbird/var-epoch/slots`, not wiped. Then a read-only test that the TPM no longer opens `/var` after the sysinit phase (one token of the booted key, `cryptsetup open --test-passphrase --token-only`): `/run/foilbird/var-epoch/runtime` says `verdict=refused` with `reason=pcrsig-nomatch` when no `.pcrsig` entry matches the token's key and this PCR 11 value (the expected result with `--pcr-phases=early`), `tpm-refused` for another unseal error, `opens` when the TPM opens `/var`, `error` otherwise (`timeout`, `no-token`, `other`); the record also says whether the token tested has our policy (`token_ours`) and opened `/var` this boot; the boot does not fail for it |
| all | first remove `systemd-tpm2` tokens without a key slot (left by a power loss inside a wipe); a token whose key cannot be read stops a raise (it could be the own one). `/var` not LUKS2 → `noop`, exit 0. Result for the agent: unit result and `/run/foilbird/var-epoch/<op>-<v>.result` (`result=ok|noop|refused|error`, `detail=`). Program `/usr/libexec/foil-var-epoch` (C, no shell; runs `cryptsetup`, `systemd-cryptenroll`, `gpg`, `sha256sum`) |
| `foil-var-raise-on-commit.service` | releases with `FOILBIRD_RAISE_ON_COMMIT=1` (every release of an epoch ≥ 2), enabled in `multi-user.target`, after `foil-boot-committed.service`: runs only when `/var/lib/foilbird/committed/<IMAGE_VERSION>` exists and `/var/lib/foilbird/raised/<IMAGE_VERSION>` does not; `systemctl start foil-var-epoch@raise-<v>` (waits; fails unless `ok` or `noop`), then writes and syncs `raised/<v>`. Refused, failed or cut → retried at the next boot of that release; a repeated raise wipes nothing. Nothing runs before the commit |
| `foil-var-epoch@dbx-<sha256>` | `PostSecureBootUpdate` (operator only, `EMERGENCY`): posts a dbx update the booted image carries, on the running system. Only checks, then the journal `/var/lib/foilbird/dbx-intent` at step `intent` (`posted_on=` the booted release); no efivarfs, no enroll, no TPM. It runs before the recovery of orphan tokens and of a cut enroll or wipe (a cut one refuses it, the next boot recovers it). It does not touch key material, tokens or LUKS key slots. It writes the journal `/var/lib/foilbird/dbx-intent`, the record of a closed journal it replaces (`/run/foilbird/var-epoch/dbx`) and its result, and drops a stale `/var/lib/foilbird/dbx-stray` whose key slot is gone. Before it the common start only creates `/var/lib/foilbird` and `/var/lib/foilbird/epoch-keys`, writes the public `epoch-keys/<epoch>.pem` if absent and removes `/run/foilbird/var-epoch/slots`. Each check is a refusal literal, nothing written: `not-committed`; `epoch-transition-pending` (an enroll or raise under way, a token of another key, a release with `FOILBIRD_RAISE_ON_COMMIT=1` not raised yet); `dbx-pending` (a journal at an open step or one that does not parse; a closed one, `failed` or `done`, is replaced, its step, reason and payload recorded first in `/run/foilbird/var-epoch/dbx` as `replaced=`); `stray-keyslot <id>`; `payload-not-in-image` (`/usr/share/foilbird/secureboot/dbx/<sha256>.auth` absent or not its sha256); the image's history `/usr/share/foilbird/secureboot/history` (`dbx <sha256> since=<version>` per line, strict): `not-in-previous-history` (absent, not listed, bad: `history-bad`; `since` not before the booted release or after the other slot's), the other A/B slot (the one UKI on the ESP besides the booted release's with tries left): `other-slot-unknown` (none, two, no `.pcrsig`, `pkfp` that does not parse), `other-slot-newer`, `rollback-slot-other-epoch` (its `.pcrsig` signed by another PCR key than the booted UKI's); the boot chain: `replay-mismatch` (the event log does not replay to PCR 4 or PCR 7), `revokes-boot-chain` (an `EFI_CERT_SHA256` entry equal to the Authenticode digest of an image loaded in this boot, PCR 4, or an `EFI_CERT_X509` entry equal to the certificate that verified one, PCR 7 authority event; the boot chain is signed directly by the db certificate), `revokes-boot-chain-unchecked` (any other entry type: refused). Only this boot's images are seen. The early phase of the next boot applies an intent only on the release it was posted on (else `failed reason=release-changed`) |
| `foil-var-epoch@db-<sha256>` | refused `db-not-in-alpha5`: db is not updated in this release line; nothing read, nothing written |
| `foil-var-epoch@dbxgate-booted` | started by the agent before every `StageUpdate`: refused `dbx-pending` while a dbx update is open (a release staged and booted then would run it against another A/B slot pair). Read-only |
| `foil-var-epoch@dbxcommit-<v>` / `foil-var-dbx-commit.service` | every release, enabled in `multi-user.target`, after `foil-var-raise-on-commit.service`; runs when `committed/<IMAGE_VERSION>` and `dbx-intent` exist (on a release not raised yet its raise closes the journal first). For a dbx update written in another boot, with PCR 7 equal to the predicted value and T' (`tprime_token`) the token that opened `/var` in this boot's early phase: the booted epoch is reconciled as raise does (T wiped, T' kept) and the journal closed. No floor write, no wipe of other epochs. Written in this boot, no journal or not `written` → `noop`; otherwise refused, nothing wiped |
| `foil-boot-committed.service` | after `systemd-bless-boot` (only reached through `boot-complete.target`): `/var/lib/foilbird/committed/<IMAGE_VERSION>`, written once, mtime = commit time. The UKI name alone cannot tell on a node updated from an image with re-arm (a re-armed release is `+3` and boots as `+2-1` … like a new one); without re-arm (decision 0003) a committed release is `<v>.efi` |
| `/var/lib/foilbird/min_version` | the floor, one number, written only by raise (temp + fsync + rename, never lowered). The agent's floor = max(this, `FOILBIRD_MIN_VERSION`) |
| `/var/lib/foilbird/enrolling` | intent journal of enroll: `epoch=<E>`, `slots=<key slots before>`, written durably before `systemd-cryptenroll`, removed after it. cryptenroll adds the keyslot before its token; a run that finds the journal wipes every key slot without a token that is not listed (the keyslot of the cut enroll), then removes the journal |
| `/run/foilbird/var-epoch/slots` | removed when a run starts and written at its end from the header as it is then (the error and refusal paths included; a header unreadable then leaves none), read by the agent: StageUpdate by `boot_id=` (this boot only) and `our_token_keys=` (`<token>:<base64 DER SPKI>` of each `systemd-tpm2` token with one live key slot and our policy, ascending; a missing, stale or malformed report refuses the stage), and GetHealth (CRITICAL + audit for a non-empty `unknown_tpm2_slots`, `tokenless_slots`, `foreign_tokens`, `foreign_token_slots`, `tpm2_bad_tokens`, `duplicate_epoch_tokens` or `epoch_keys_suspect`, not in the boot gate). `schema=1`, then `op=`, `time_unix=`, `unknown_tpm2_slots=`, `wiped_unknown_slots=`, `tokenless_slots=`, `interrupted_enroll_removed=`, `orphan_tokens_removed=`, then `foreign_tokens=`, `foreign_token_slots=`, `tpm2_bad_tokens=` (also a policy other than our enroll's), `duplicate_epoch_tokens=` (T' of an open dbx update, from `enrolled` to its commit, is not counted there: it is `dbx_update_token=` with `dbx_update_step=`, a line of the health detail, no alert), `wiped_extra_slots=`, `removed_tokens=`, then `epoch_keys_suspect=` (epochs in `epoch-keys/` whose key body is also filed under another epoch, or above both the booted epoch and the staged release's: verified when raise or enroll ran, else read from the staged UKI unchecked; CRITICAL, as the cache decides nothing but a mismatch is root at work); lists ascending, comma-separated, empty = none; unknown keys are ignored by readers. Slots without a token are only reported until ADR 0010 marks the recovery slot |
| `/run/foilbird/var-epoch/early` | written once per boot by `foil-var-epoch early` (`foil-var-selfenroll.service`, before the sysinit phase): `schema=1`, `boot_id=`, `epoch=`, `verdict=ok\|refused`, `reason=`, `selfenroll=present\|added\|none`, `added_token=` and the token lists. Read by raise of the same boot and by the agent's gating check `var-selfenroll`: PASS only for this boot's record with `verdict=ok` and `selfenroll` `present` or `added`; else FAIL with the class first (`refused:<reason>`, `no-record`, `other-boot`, `record-inconsistent`). What `/var` must be comes from the image: a product image (no `/usr/lib/foilbird/lab-plain-var`) declares an encrypted `/var` (`repart.d/30-var.conf` `Encrypt=tpm2`), so there `/var` not mounted fails `no-var` (with `var-mounted`; [decision 0010](decisions/0010-root-on-the-node-and-var-recovery.md): without `/var` the boot check fails) and a `/var` with no sign of LUKS2 (no `var-luks` link, `/var` neither from `/dev/mapper/var` nor from a LUKS2 dm device; the agent units see no `/dev/disk`, `PrivateDevices=yes`) fails `not-luks`. Not applicable (PASS `n/a`) only in a lab build with `lab-plain-var`: `/var` not mounted (`var-mounted` answers) or a plain `/var`. A failure on a counted entry rolls back; on a committed one, exit status 3, no reboot (`docs/boot-assessment.md`) |
| `/var/lib/foilbird/var-epochs` | epochs that have a working key slot, ascending, one line (`1 2`); empty = no TPM `/var` |
| `/var/lib/foilbird/epoch-keys/<E>.pem` | the verified key of each epoch seen (the booted one and every enrolled one), to name the slots; enroll writes it before the slot, so no slot has a key of unknown epoch |

## Disks set up before /var encryption

`systemd-repart` never re-encrypts an existing partition (`Encrypt=` applies to partitions it creates).

**A product image refuses a plain `/var`.** A var partition that holds ext4 gets `disk/foilbird/var-plain-refused`
instead of `var-fs` (`61-foil-var.rules`); `foil-var-plain-refused.service` fails with a line in the
journal, `var.mount` fails at once (it requires that unit), and the node behaves as when no token opens `/var`
(below).

Only a lab build accepts a plain `/var`: built with the extra tree `tests/overlays/lab-plain-var`
(`/usr/lib/foilbird/lab-plain-var`; `tools/lab-gate` reports it as lab-only, so it needs `build-image.sh --lab`). Then
udev links the plain partition as `var-fs`, the unlock unit is skipped, PCR 15 gets `foilbird-var:plain`, the agent
reports `NONE`. A plain `/var` stays plain for good; encryption comes only with a reinstall (no in-place migration).
A lab build that needs a plain `/var` adds `--extra-tree tests/overlays/lab-plain-var` (`tools/build-all.sh`).

The agent reports the state in `GetInfo.var_protection` (`LUKS2_TPM2` | `NONE` | `OTHER` | `UNSPECIFIED`, from the dm
UUID of the `/var` block device).

`GetHealth.var_protection` gives the records of this boot as written: `runtime` (`/run/foilbird/var-epoch/runtime`,
above) and `bind` (`boot_id`, `opened_token`, `opened_key` of `/run/foilbird/var-bind`), each with a state: `ABSENT`
(not written yet: wait for it), `OTHER_BOOT` (a record of an earlier boot, no fields), `PRESENT` (the fields; a
`verdict=error` record is present), `INVALID` (the record cannot be read, has no `boot_id` or another schema, a
key the agent reads is on two lines or not UTF-8 (other lines, such as the free-text `detail=`, are not read), or the
boot id of the node is unreadable; `runtime_error` / `bind_error` say which, empty in any other state).
foil-var-bind writes every value of its record as one line of printable ASCII: control bytes, bytes >= 0x80 (a
partition name, header fields) and the backslash become `\xHH`, so a value from the disk cannot add a line of its own
and the escaped form reads back to exactly one value. Readers (the agent, foil-var-epoch) take a key read on two lines
as no answer.

The NV index is never rewritten, so after a planned dbx update (an authenticated APPEND, which the firmware measures into
PCR 7 at the next boot) its policy still holds the PCR 7 from before. Unlock therefore compares the index policy with the
current PCR 7 first, then with the PCR 7 values of the image's dbx history: this boot's event log with the dbx data cut
back by signature lists from its end, where every list cut off is, entry by entry, a subset of one list of a payload in
`/usr/share/foilbird/secureboot/dbx/<sha256>.auth` (verity `/usr`; sha256 of the file equal to its name). Only the dbx
event is replaced; db, SecureBoot, PK and KEK never are. At most min(L, H) + 1 values (L dbx lists now, H history lists).
The record gets `matched=current` or `matched=history:<lists cut>`; the verdict line gives the candidate count, the bound
and the number of history lists. No history directory is no history. Anything that narrows the comparison to the current
PCR 7 is named in the verdict, in this order: `history-unreadable`, `history-nomem` (memory ran out), `history-truncated <n>` (more than 64 files, or a
file over 1 MiB), `history-skipped <name>`, `dbx-events <n>` (not exactly one dbx event in PCR 7), `dbx-event-digest`
(the digest of the dbx event is not SHA-256 of its data: the log is not authenticated), `dbx-data-bad` (the dbx data are
not signature lists), `log-replay` (the log read again does not replay to the PCR 7 of the same PCR read); at most 200
bytes, the rest as `...+<n>`. Nothing in the history widens what opens: a history that cannot be read leaves the current
PCR 7 only. This check does not detect a rollback of dbx to the state at install time or to an earlier state of its history; closing this is planned.

The history directory is a build input, not part of the tree: its payloads are signed with the deployment's KEK, so
`build-image.sh --secureboot-history <dir> --secureboot-history-prev <dir>|none` takes it like the epoch keys (`none`,
with `--first-history`, only for the first release of a deployment that carries a history). The directory holds
`history` (`dbx <sha256> since=<version>`, one row per payload), `boot-images` (`<authenticode sha256> <role>
since=<version>`, role `systemd-boot`, `fallback` or `recovery`) and `dbx/<sha256>.auth`; nothing else, and a `db` row
is refused. `images/debian/tools/sb-history-gate.py input`
checks it before mkosi and copies it to `/usr/share/foilbird/secureboot`: each payload named by its sha256, the history parses
as foil-var-epoch parses it, the previous release's rows are the first rows of this one and its payloads are kept, every new row
has `since=` this build's version. The previous directory is not in the tree: `build-params.txt` records its
files by sha256 (`secureboot_history_prev_sha256=`, `boot_images_prev_sha256=`, `-` without a history), and the
optional `--secureboot-history-prev-manifest <previous build-manifest.txt>` makes the build compare them with what the
previous release's manifest recorded (every history, boot-images and payload line, no more, no fewer).

Every build, with a history or without, runs `sb-history-gate.py image` on the finished `/usr` and the ESP: the history
is in `/usr/share/foilbird/secureboot` only and equals the input (none without `--secureboot-history`), no `.auth` file
elsewhere in `/usr`; every file of the whole ESP is read by content, and an authenticated variable is allowed there only
as `loader/keys/auto/PK.auth`, `KEK.auth` and `db.auth` (Secure Boot auto-enrollment), each holding exactly the
build's db certificate and all three present: any other one, `loader/keys/auto/dbx.auth` or anything under another
`loader/keys/` directory included, a dbx payload under any name, or two names that are one name on FAT fail the build;
no EFI_CERT_SHA256 entry of a payload equals the Authenticode SHA-256 of a PE the
build ships or of a `boot-images` row, and a control payload made from the slot UKI's hash must be found; no
EFI_CERT_X509 entry of a payload is the build's db certificate and no list is of a type the node's check does not compare
(a lab build reports them), and a control payload with that certificate must be found. With a history,
the rows of this build's systemd-boot (`EFI/systemd/systemd-bootx64.efi` on the ESP), fallback (`EFI/BOOT/BOOTX64.EFI`)
and recovery UKI must be in `boot-images`: a product build fails on a missing row; `build-params.txt` says
`boot_images_missing=0`, or `-` without a history.

At runtime a payload is checked only against the images measured into PCR 4 in this boot; PCR 4 does not see the other
A/B slot's UKI, the recovery UKI or the fallback loader. The build check above covers them: a post is accepted only for a
payload whose history row is earlier than the booted release and not later than the release on the other slot
(`not-in-previous-history`), and only when the other slot is signed by the same PCR key (`rollback-slot-other-epoch`);
so that release's build ran the same check, as long as both releases are one append-only history chain. Boot images of installs
built before the `boot-images` list are not covered: such a node is reinstalled before a dbx update.

Risk: with offline access to the disk, an attacker can reformat an encrypted var partition as ext4 with their own
content. A product image refuses it (above). A controller should still admit `NONE` only for an explicit allow list of
lab nodes: a node that reported `LUKS2_TPM2` before and `NONE` now is an incident, not a migration. PCR 15 makes the
state visible to remote attestation.

> **Changed in v1-alpha5:** the node opens only the `/var` it created and bound to its TPM at its first boot, and after
> the early boot phase the TPM no longer unseals `/var`. Verified in virtual machines only. Not covered: an older signed
> release booted from the ESP still accepts a plain `/var` (it gets none of the node's data); a rollback of dbx is not
> detected; root on the running node can still read the key of the open `/var` from memory; attacks on the TPM bus or on
> memory.

## When no token opens /var (open question)

There is no recovery key, and `foil-repart` does not recreate the partition (it exists). When `/var` is not opened or
is refused, `var.mount` does not start and the boot check fails `var-mounted`. The node then does not reboot in a loop:

- The console shows the class and a code only, `foilbird: /var not opened, code N` (`foil-var-report.service`):
  1 a plain var partition refused by a product image, 2 no TPM2 token opened `/var`, 3 no TPM device, 0 other. The
  detail is in `/run/foilbird/var-unlock` (root only) and, in a lab build, in GetHealth (`var-mounted`, over mTLS).
- The agent's TLS material lives on `/var` (kept there by the first boot, "Put the first-boot bridge on the ESP" in
  `install.md`), so without `/var` a product node has none and serves no API: the console line ends with
  `; no diagnostics API (no TLS material without /var)` when nothing else denies the API.
- On a committed entry (no boot counter) the boot check does not reboot (exit status 3, `boot-check.result` FAIL); the
  node is reached through its console only. On an entry being assessed (with a counter) it reboots as before, so a new
  release that cannot open `/var` falls back to the previous one, whatever the reason. A node with a persistent
  node-class reason cannot take updates (each assessed boot rolls back); fix the node via the console first.
- A lab build (agent feature `esp-bridge-tls`) also takes TLS material from the bridge files on the ESP, so it has TLS
  without `/var` only while they are there: before the boot that created `/var` consumed them (that boot removes them
  from the ESP, in a lab build too), or after they were put back on the ESP. After a completed first boot a lab node
  without `/var` has no API either. With the files present the agent runs as
  `foil-agent-novar.service` (`foil-agent serve --no-var`): GetInfo, GetHealth, ReadJournal,
  ReadKernelLog and Reboot; every other RPC is refused (`FAILED_PRECONDITION`). Its state is under `/run`; nothing is
  read from or written to `/var`, so no configuration is applied. Reboot goes to PID1 (`reboot.target`, the orderly
  shutdown), not to logind, and GetHealth reads the clock state without timesyncd: both units have a `StateDirectory=`
  under `/var` and cannot start without it.
- `foil-var-unlock.service` runs once per boot (`StartLimitBurst=1`): a later start of a unit that needs `/var` fails at
  once instead of trying the TPM again.
- logind is masked for this boot only (`foil-novar-mask.service`, a runtime mask in `/run`): its D-Bus activation would
  otherwise wait the bus timeout (25 s) for a job that fails on `/var`, and root's `systemctl reboot` asks logind
  before it falls back to PID1. Masked, the activation fails at once.
- Nothing is repaired automatically; the operator reboots or reinstalls the node ([install.md](install.md),
  "Reinstalling").

Seen on an earlier build after a TPM reset (QEMU, swtpm state removed): no release opened `/var`.

Proposed policy for nodes whose `/var` is disposable (k8s-worker): when every token fails on every release,
recreate `/var` (data lost, the node re-registers), visible through `var_protection` and an agent event. Not decided,
not implemented.

## Results

Verified in QEMU with a lab agent (not part of the image).

## Unseal retries and timeouts

Any PCR extend between the start of the TPM policy session and the unseal fails it with `TPM_RC_PCR_CHANGED` (the TPM's
update counter covers all PCRs, not only 7 and 11). systemd 257 restarts the policy session up to 30 more times without
a pause (`RETRY_UNSEAL_MAX`, `src/shared/tpm2-util.c`). Extends that happen while `/var` is unlocked: kernel IMA (PCR 10,
every loaded module under the Secure Boot policy), in the lab one retry per boot.

| Limit | Value | When it bites |
|---|---|---|
| unseal tries | 31 | extends faster than one policy session; then `foil-var-unlock` fails, the boot check fails, one boot try is spent |
| `/dev/disk/by-partlabel/var` device wait | 360 s (`JobRunningTimeoutSec=`, drop-in) | first boot only: the partition appears when `foil-repart` (at most 300 s) has formatted `/var` and written the table; without it the default 30 s from boot start fails `/var` on a slow disk, the boot check reboots and the boot is spent |
| `/dev/disk/foilbird/var-fs` device wait | 480 s (`JobRunningTimeoutSec=`, drop-in) | the first boot's repart plus the unlock; without it the default 30 s from boot start: an unlock that succeeds late still leaves the node without `/var`. A failed unlock does not wait for it: `var.mount` has `Requires=foil-var-unlock.service` |
| `foil-boot-check` | `After=foil-repart.service` | first boot only: the boot check and its reboot wait for the repartitioning; a reboot in the middle lost it (the table is written last) and the next boot started over |
| `foil-var-unlock` | `TimeoutStartSec=90` | a hung TPM |

Measured on QEMU/swtpm (PCR 13 extended in parallel loops during the unlock, ~7 extends/s): 1 loop — unlock 2.6–3.5 s,
1–2 retries; 4 loops — 11.5–19.6 s, 9–17 retries; 16 loops — 29 retries, unlocked after 47 s, which the 30 s device
wait had already given up on.
