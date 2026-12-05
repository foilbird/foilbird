# Installing a node (v1-alpha)

v1-alpha publishes no images: you build one with your own keys, then install it. The only install path verified in
v1-alpha is a **virtual machine** with OVMF Secure Boot and a TPM 2.0: plain QEMU/KVM or Proxmox VE (section 5). On a
physical machine the agent's TLS material goes onto the ESP the same way (section 4); that path has not been verified on
bare metal ([release notes](release-notes/v1-alpha.md), "Known limitations").

The commands below follow what the test harness does (`tests/lib/keys.sh`, `tests/lib/vm.sh`); read those scripts for
the exact options. Every key you create here belongs to your deployment. Never commit one.

## 1. Build host

Debian 13 with mkosi, OpenSSL and GnuPG, plus Rust (`rustup`; `agent/rust-toolchain.toml` pins the compiler) and
`musl-tools` for the agent. The build scripts name what else they need when it is missing; a list of verified tool
versions is not part of v1-alpha. An agent built with the host's own gcc and binutils works, but its bytes differ from a
CI build and the build manifest records it as `agent-toolchain` `unrecorded`; for the same bytes as CI, build the agent
with the C toolchain of `agent/c-toolchain.pins` (`docs/reproducible-build.md`, "C toolchain of the agent"). The
image build fetches packages from Debian, the Kubernetes repository and NVIDIA's repository, checking each against a
pinned key (`images/debian/README.md`, `profiles/k8s-worker/README.md`).

## 2. Keys

| Key | Create | Used by |
|---|---|---|
| Secure Boot db key and certificate | `openssl req -x509 …` (`images/debian/README.md`, "Building") | `build-image.sh --sb-key/--sb-cert`: signs the UKI, the `/usr` verity signature and the NVIDIA kernel modules |
| PCR 11 policy key | the same, a second key; a new one for each PCR epoch | `--pcr-key/--pcr-cert`: unlocks `/var` |
| PCR epoch key list | `printf '1 %s\n' "$(openssl x509 -in pcr.crt -noout -pubkey \| openssl pkey -pubin -outform DER \| base64 -w0)" > epoch-keys`; append a line per new epoch, never change one | `--epoch-keys`: the build refuses a release signed with the key of another epoch (`docs/disk-encryption.md`) |
| release key (OpenPGP, exactly one) | `gpg --quick-gen-key …`, export the public key | `--release-keyring`; signs `SHA256SUMS` of your update channel |
| agent CA | an X.509 CA | issues the node's server certificate and the client certificates |
| node server certificate | from the agent CA, `extendedKeyUsage=serverAuth`, a DNS SAN that `foilctl --server-name` will use | the agent |
| client certificates | from the agent CA, `extendedKeyUsage=clientAuth`, **the role in the Subject OU**: `reader`, `controller` or `operator` | `foilctl --tls-dir` (a directory with `ca.crt`, `client.crt`, `client.key`) |

`tests/lib/keys.sh gen <dir>` creates a complete set of ephemeral keys marked `TEST` (seven days). Use it to try the
steps; do not use those keys for anything else (decision 0012).

## 3. Build

```sh
# agent: static musl binaries, reproducible (agent/README.md, "Build")
cd agent && ./build-release.sh --install-tools && ./build-release.sh && ./stage-image-tree.sh dist && cd ..

# image: initrd and recovery entry, then the base image with the Kubernetes profile
(cd images/debian && foilbird-initrd/build.sh && recovery/build.sh)
cd profiles/k8s-worker      # pinned inputs first: README.md of this directory, "Build"
../../images/debian/build-image.sh --profile . --version 1 --output-dir out/1 \
  --release-keyring release.gpg --sb-key db.key --sb-cert db.crt --pcr-key pcr.key --pcr-cert pcr.crt \
  --epoch-keys epoch-keys --epoch 1 --min-version 1 --include ../../images/debian/mkosi/pinned.conf
```

`images/debian/tools/build-all.sh` runs the whole sequence offline from a filled cache; `--variant cp` builds an image
without NVIDIA packages, `--variant gpu` one with the NVIDIA driver and user space.

`profiles/k8s-worker/README.md` ("Build") and `images/debian/README.md` ("Building", "Third-party apt inputs") hold the
full sequence; follow them where they differ from this summary.

The output directory holds the disk image `foilbird-deb_1.raw`, the update files, `build-params.txt` (channel, key
fingerprints, epoch) and `lab-gate.txt`: a product build fails if it carries lab-only code. `--channel <url>` sets a
default update channel; without it the node takes the channel from its configuration (`docs/updates.md`).

## 4. Put the first-boot bridge on the ESP

The agent's TLS material goes onto the ESP of the disk, before the first boot, as plain PEM files in
`\loader\foilbird\`: `agent.tls-cert` (the server certificate), `agent.tls-key` (its key), `agent.tls-ca` (the CA of
the clients). With mtools, on a copy of the image (the ESP is the partition of type ESP, `sfdisk -J`):

```sh
cp --sparse=always out/1/foilbird-deb_1.raw disk.raw
off=$(sfdisk -J disk.raw | python3 -c 'import json,sys; t=json.load(sys.stdin)["partitiontable"]
print([p["start"] for p in t["partitions"] if p["type"].upper()=="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"][0] * t.get("sectorsize", 512))')
export MTOOLS_SKIP_CHECK=1
mmd -i disk.raw@@$off ::/loader/foilbird
mcopy -i disk.raw@@$off agent.crt ::/loader/foilbird/agent.tls-cert
mcopy -i disk.raw@@$off agent.key ::/loader/foilbird/agent.tls-key
mcopy -i disk.raw@@$off ca.crt ::/loader/foilbird/agent.tls-ca
truncate -s 16G disk.raw
```

Only the boot that creates `/var` reads the bridge: it keeps the files on `/var` and unlinks them from the ESP (without
overwriting them). Every later boot leaves bridge files on the ESP unread. Under Secure Boot the image imports no
systemd credentials (its signed kernel command line turns the import off), so SMBIOS type 11 strings,
`systemd.set_credential=` and credential files on the ESP are ignored. With Secure Boot off (including setup mode,
before the keys are enrolled) this is not guaranteed; such a boot does not create or open `/var` (item 2 below).

The ESP is not authenticated: whoever writes it before the first boot chooses the identity the node starts with. Until
the node is in service, the installation is a trusted environment, and the operator:

1. writes the image and the bridge from a trusted machine over a trusted channel, and gives nobody else access to the
   node's disk, firmware or management controller until the first boot is done and checked;
2. has Secure Boot on with the deployment's keys before the boot that creates `/var` (setup mode with automatic
   enrollment does this: the first boot enrolls the keys and reboots under Secure Boot);
3. on a reinstall, removes the previous installation's TPM state (the binding of the old `/var`, or a TPM clear);
4. passes no credentials to the node through the firmware or the hypervisor (SMBIOS OEM strings, fw_cfg);
5. after the first boot, checks that the node is the one the bridge was made for (machine-id, the fingerprint of the
   agent's TLS certificate); if not, reinstalls;
6. after an installation that did not finish, removes the bridge from the ESP and reinstalls: a first boot cut before
   the bridge is kept on `/var` leaves a node without TLS material, and no later boot reads the bridge again.

The bridge is readable by whoever can read the disk or the image it was written into (root on the hypervisor and its
storage included). The first boot keeps it on `/var` and unlinks it from the ESP without overwriting it, so treat the
TLS key as known to whoever could read the disk at any time; delete the copies of the image the bridge was written into
(`disk.raw`) once the node is installed. After the first boot the node uses the copy on `/var`, readable by root on the
node (decision 0010).

## 5. First boot

```sh
cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd          # empty variables: firmware in setup mode
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=swtpm.sock --daemon
qemu-system-x86_64 -machine q35,smm=on -accel kvm -cpu host -m 3G -smp 2 \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,unit=1,file=vars.fd \
  -chardev socket,id=chrtpm,path=swtpm.sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
  -drive if=virtio,format=raw,file=disk.raw \
  -netdev user,id=n1,hostfwd=tcp:127.0.0.1:7443-:7443 -device virtio-net-pci,netdev=n1 -serial stdio -display none
```

On the first boot the image enrolls its Secure Boot keys (setup mode: **trust on first use**, decision 0012), reboots
under Secure Boot, creates slot B, the reserved `state` partition and `/var` (LUKS2, bound to the TPM) with
`systemd-repart`, keeps the bridge on `/var` and removes it from the ESP, and starts the agent on port 7443. With virtual firmware that already holds your PK, KEK and db,
setup mode is not needed (`tests/lib/vm.sh`, `--enroll vars`).
Known limitation: the first boot needs `/var` created within 5 minutes (`foil-repart.service`, `TimeoutStartSec=300`);
a slower disk fails the installation.

Check it:

```sh
foilctl --addr https://127.0.0.1:7443 --server-name <SAN> --tls-dir pki/reader health
foilctl --addr https://127.0.0.1:7443 --server-name <SAN> --tls-dir pki/reader info   # SECURE-BOOT, TPM, VAR
```

`health` prints one row per check and the row `overall` last (`-o json` for a script, `agent/README.md`,
"foilctl output"):

```text
NODE        NAME          STATUS   DETAIL
127.0.0.1   usr-verity    PASS     /dev/mapper/usr dm-verity
127.0.0.1   time-synced   PASS     clock synchronized; ntp system=[192.0.2.123] link=[] current=192.0.2.123
…
127.0.0.1   overall       PASS     boot CONFIRMED, entry foilbird_<V>.efi
```

`info` (and `config`) is a card of `KEY value` lines, `NODE` first. `AGENT-SHA256` is the sha256 of the agent's binary
as the agent read it at start: compare it with `sha256sum /usr/bin/foil-agent` of the image you built. When the agent's
version is not foilctl's, `info` prints one `WARNING: …` line on stderr (in every `-o`; the exit status stays 0):

```text
NODE                127.0.0.1
HOSTNAME            w1
VERSION             <V>
OS                  foilbird
KERNEL              <uname -r>
AGENT               <agent version>
AGENT-SHA256        <sha256 of /usr/bin/foil-agent on the node>
CLIENT              <foilctl version>
CLIENT-SHA256       <sha256 of this foilctl>
API                 foilbird.agent.v1alpha1
PROFILE             K8S
MODE                OPERATIONAL
SECURE-BOOT         true
TPM                 true
VAR                 LUKS2_TPM2
CONFIG-GENERATION   1
UPTIME              4m24s
MACHINE-ID          <machine id>
BOOT-ID             <boot id>
```

### Proxmox VE

Verified on Proxmox VE 9.3 (2026-11-26) with a v1-alpha2 image (TEST keys, TLS material then as SMBIOS strings); not
re-run on v1-alpha3 or with the bridge on the ESP. A control plane and a worker: first boot as above, configuration, Kubernetes init and join, reboot through
the agent. As root on the Proxmox host,
with the disk image from section 4 (the bridge already on its ESP) in `$F`:

```sh
V=9101; S=<storage>; F=/root/foil
qm create $V --name cp1 --machine q35 --bios ovmf --cpu host --cores 2 --memory 3072 --balloon 0 \
  --net0 virtio,bridge=vmbr0 --ostype l26 --scsihw virtio-scsi-single \
  --efidisk0 $S:1,efitype=4m,pre-enrolled-keys=0 --tpmstate0 $S:1,version=v2.0 \
  --virtio0 $S:0,import-from=$F/disk.raw --boot order=virtio0
qm resize $V virtio0 16G
qm set $V --args "-chardev file,id=ser,path=$F/cp1-serial.log -serial chardev:ser"
qm start $V
```

- `efitype=4m,pre-enrolled-keys=0` gives the Secure Boot OVMF (`OVMF_CODE_4M.secboot.fd`) with empty variables:
  setup mode, as above (`qm showcmd $V` shows it).
- The bridge is on the disk image, one per node: write it for each node before `import-from`. The bridge is readable by
  whoever can read the disk or the image it was written into (root on the hypervisor and its storage included). The
  first boot keeps it on `/var` and unlinks it from the ESP without overwriting it, so treat the TLS key as known to
  whoever could read the disk at any time; delete the copies of the image the bridge was written into (`disk.raw`) once
  the node is installed. After the first boot the node uses the copy on `/var`, readable by root on the node (decision
  0010). The duties of section 4 apply to the host and its storage.
- The serial console of the image (ttyS0) is written to a file through `args`; the first boot is logged there.
- The first boot formats `/var`; on a slow disk (an HDD with discard) it took about 3.5 minutes until the agent
  listened.
- Give each node a fixed address (a DHCP reservation by MAC or a static address in its configuration): the Kubernetes
  endpoint and the API server certificate name the address of the first configuration.

## 6. Configure

The configuration is applied through the API in one call, `ApplyConfig`, with the generation the node reports
(`foilctl … config`). The role is explicit and fixed for the installation (`profiles/k8s-worker/README.md`, "Node role").

The first control plane configuration of a node needs an `operator` certificate (`api/README.md`, "Rules"); a worker
and later changes need only `controller`.

```sh
G="--addr https://127.0.0.1:7443 --server-name <SAN> --tls-dir pki/operator"

# control plane: kubeadm init with your InitConfiguration (join tokens with ttl, graceful shutdown and kube-apiserver
# audit are required, every key must be in the allowlist: profiles/k8s-worker/README.md, "Control plane init
# configuration") and the cluster CA
foilctl $G --hostname cp1 --mac <MAC> --dhcp --ntp <NTP server> --role control-plane \
  --k8s-init init.yaml --k8s-ca-crt ca.crt --k8s-ca-key ca.key --expected-generation <N> apply

# worker: kubeadm join
foilctl $G --hostname w1 --mac <MAC> --dhcp --ntp <NTP server> --role worker \
  --k8s-endpoint <API server>:6443 --k8s-token <token> --k8s-ca-hash sha256:<hash> --expected-generation <N> apply
```

If the reply says `REBOOT-REQUIRED` `true`, reboot through the agent (`foilctl … reboot`). The first Kubernetes join waits for a
synchronized clock (`agent/README.md`, "Boot confirmation"). `ApplyConfig` has no dry run and no automatic revert: a
configuration that cuts the node off its network means a reinstall. `foilctl --help` lists every command and option (`agent/src/cli.rs`).

## 7. Updates

Publish each release (`SHA256SUMS`, its signature by your release key, the update files) on your channel; stage and
reboot node by node (`foilctl … --target <V> stage`, then `foilctl … --expect-staged <V> reboot`). A release that fails
its boot checks three times rolls back by itself. Details: `docs/updates.md`, decisions 0002 and 0003.

## Reinstalling

Losing `/var`, clearing the TPM, changing the node's role or removing its Kubernetes settings all mean a reinstall:
a new disk image, new UEFI variables, a cleared TPM, new TLS material.

### When a reinstall is needed

- A committed release does not open `/var` and the earlier Secure Boot state cannot be restored (firmware setup on the
  console; restoring it opens `/var` again): this release line has no recovery key, so the data on `/var` is lost.
- PCR 7 is the Secure Boot state (the SecureBoot, PK, KEK, db and dbx variables and the db entries that verified the
  code loaded in this boot, on hardware also option ROMs and firmware drivers), not the firmware code itself. A firmware
  update or a hardware change keeps `/var` only if all of these stay as they were; the node cannot check this
  beforehand. Any change of SecureBoot, PK, KEK or db (firmware, vendor tool, key reset) and a dbx that is not in the
  image's dbx history ([disk-encryption.md](disk-encryption.md)) change PCR 7 so that `/var` does not open; a dbx update
  of that history keeps `/var`, whoever wrote it.
- A product node without `/var` serves no API (a lab build differs, [disk-encryption.md](disk-encryption.md), "When no
  token opens /var") and is reached through its console only (BMC, KVM or serial); without out-of-band console access a
  reinstall means a visit to the node.
- A node installed from v1-alpha4 or earlier sources, to run v1-alpha5: updating it in place is not supported (v1-alpha5
  starts PCR key epoch 2 and is not a transition release, [disk-encryption.md](disk-encryption.md)); do not stage
  v1-alpha5 on it.
