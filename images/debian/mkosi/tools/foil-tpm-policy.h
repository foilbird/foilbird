/* SPDX-License-Identifier: Apache-2.0
 * The TPM2 policy of /var in one place (docs/disk-encryption.md): the LUKS2 token (foil-var-bind create at first boot,
 * foil-var-epoch enroll and raise) and the NV binding of the volume (foil-var-bind). A build gate (cred-gate.py) requires
 * these strings in both programs and no --tpm2-pcrs in any unit file, so the token and the binding cannot drift apart.
 *
 * Token: PCR 7 (Secure Boot state, the value at enroll time) + PCR 12 literal "nothing measured" + the PCR 11 policy
 * signed by the release's PCR key. PCR 12 holds what the stub and the boot loader measure from outside the UKI (cmdline
 * extra, addons, credentials, loader entry options); the product puts nothing there, so any of them keeps /var closed.
 * Bank sha256 only: a TPM without an active sha256 bank does not get /var.
 *
 * NV binding: an NV index at a fixed handle in the range no company has registered (TCG "Registry of Reserved TPM 2.0
 * Handles and Localities" 2.2.2; systemd 257 src/shared/tpm2-util.h). Written once, when /var is created in the same
 * boot, then write-locked. It holds the SHA-256 of the volume's LUKS2 UUID and first key digest. A fixed handle: when
 * it is taken at first boot the installation refuses; it never picks another one. */
#ifndef FOIL_TPM_POLICY_H
#define FOIL_TPM_POLICY_H

#define FOIL_PCR_BANK "sha256"
/* PCR 12 of a boot where nothing was measured into it: 32 zero bytes */
#define FOIL_PCR12_EMPTY "0000000000000000000000000000000000000000000000000000000000000000"
/* systemd-repart / systemd-cryptenroll --tpm2-pcrs= */
#define FOIL_TPM2_PCRS_ARG "7:" FOIL_PCR_BANK "+12:" FOIL_PCR_BANK "=" FOIL_PCR12_EMPTY
/* --tpm2-public-key-pcrs= */
#define FOIL_TPM2_PUBKEY_PCRS_ARG "11"
/* what systemd writes into the token JSON for the two arguments above */
#define FOIL_TOKEN_PCRS_JSON "[7,12]"
#define FOIL_TOKEN_PUBKEY_PCRS_JSON "[11]"
#define FOIL_TOKEN_BANK_JSON "\"" FOIL_PCR_BANK "\""

/* NV binding of /var */
#define FOIL_VAR_NV_INDEX 0x01B0F01Bu
#define FOIL_VAR_NV_INDEX_STR "0x01B0F01B"
#define FOIL_VAR_NV_SIZE 32
/* TPMA_NV: POLICYWRITE (bit 3) | WRITEDEFINE (13) | OWNERREAD (17) | AUTHREAD (18) | NO_DA (25); type ordinary */
#define FOIL_VAR_NV_ATTRS_DEFINE 0x02062008u
/* after the first boot: + WRITELOCKED (11) + WRITTEN (29) */
#define FOIL_VAR_NV_ATTRS_BOUND (FOIL_VAR_NV_ATTRS_DEFINE | 0x00000800u | 0x20000000u)
/* public PCR keys of every epoch of the deployment, <epoch>.pem (build-image.sh, from --epoch-keys) */
#ifndef FOIL_PCR_KEYS_DIR   /* only foil-var-bind-esystest.c sets another one */
#define FOIL_PCR_KEYS_DIR "/usr/lib/foilbird/pcr-keys"
#endif

#endif
