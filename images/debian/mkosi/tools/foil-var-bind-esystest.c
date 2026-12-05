/* SPDX-License-Identifier: Apache-2.0
 * Unit test of the TPM2 part of foil-var-bind (build only: mkosi.build compiles and runs it right after foil-var-bind and
 * fails the build on FAIL; the test binary never goes into the image). Links the real libtss2-mu and libtss2-rc; every
 * Esys_* and Tss2_Tcti_Device_Init is a fake below: a small TPM (PCRs, one NV index, sessions with policy digests, loaded
 * keys) written from TPM 2.0 Part 3 separately from foil-var-bind's own policy code.
 *
 *   vectors   the policy formula and the key name against s6 part A run pa2b (a real TPM, VM b1): index authPolicy
 *             8F7F4AAD... with PCR 7 ce19f5cb... and the PCR key of that UKI (systemd's pkfp 8465c283... from its .pcrsig);
 *             a mismatch is FAIL
 *   pem       the PCR key parser refuses: cut key, EC key (other OID), key longer than the buffer, bytes after the block,
 *             bytes after the DER, bad base64, short modulus
 *   positive  state (absent) -> bind -> check = bound, with two PCR keys in the keys dir; 0 open ESYS_TR after each
 *   refusals  each reason of its own (content, auth-policy, not-locked, no-index, no-sha256-bank, pcr12, no-tpm,
 *             handle-in-use, pcr-sig, pcr-key name)
 *   unlock    the unlock checks PCR 12 and the signature of this phase's PCR 11 policy as create does: PCR 12 not
 *             empty -> pcr12; no .pcrsig JSON, a signature by another key, PCR 11 of another phase, a corrupted signature ->
 *             pcr-sig; VerifySignature answering TPM_RC_SIGNATURE with a parameter number (0x2DB) -> pcr-sig for check and
 *             for bind, another format-one rc (0x2C4, RC_VALUE) and an ESYS-layer rc with the same low bits
 *             (TSS2_ESAPI_RC_LAYER | 0x2DB) -> tpm-nv; after each refusal the restored state checks bound
 *   epoch     the index written in epoch 1 (its policy names key 1, the release's key was 1) checks bound on a release of
 *             epoch 2 whose .pcrsig is signed by key 2 only (pcr-key = 2, both keys in the dir); the same release with a
 *             .pcrsig by key 1 only -> pcr-sig (the signature must be by the booted release's key)
 *   undo      a failure after NV_DefineSpace of this run (NV_Write) removes that index again (NV_UndefineSpace, owner
 *             auth); a failed removal keeps the first failure as the reason's detail plus "left defined" and the hint; an
 *             index found in place (handle-in-use) is never removed
 *   pcr12     the PCR 12 value each step read goes to the report (hex): empty PCR 12 on a pass, the measured value on a
 *             pcr12 refusal of state, bind and check; nothing when no TPM was reached; the report file and line carry it
 *   inject    for k = 1..N, N = the number of TSS2 calls of the positive run of state, bind and check: call k fails. The
 *             step must fail with reason tpm-nv naming that call, 0 open ESYS_TR, context and TCTI finalized. The number
 *             of injected runs must equal N of each step. bind: after the run no index is left half-made (gone, or
 *             written+locked with the value when only the close failed).
 *   sb        Secure Boot from the PCR 7 event log (sb_state, r9): synthetic logs written here (each SecureBoot kind ->
 *             ok / sb-off / sb-unknown / sb-log, the three sb-off texts, replay != PCR 7, a replaced value with the right
 *             replay); state, bind and check refuse sb-off before anything of the index (no GetCapability, NV_DefineSpace,
 *             NV_ReadPublic, NV_Read) and before PCR 12. Only with -DFOIL_ET_FIXTURES=<dir> (a copy
 *             outside this tree, the stand's gate; never mkosi.build): four real firmware logs, pinned by SHA-256, two
 *             Secure Boot on -> ok, two off -> sb-off, each with PCR 7 one bit off -> sb-log; without it one line
 *             "skip real logs" and no case; r10: each real log also through unlock with no index (off: sb-off, the handle
 *             not looked up; on: no-index, the control)
 *   order     (r10) unlock judges the SHA-256 bank, Secure Boot and PCR 12 before the index exists or not, as state does:
 *             no index + SB off -> sb-off (the handle not looked up: no GetCapability), + no SecureBoot event ->
 *             sb-unknown, + replaced SecureBoot value -> sb-log, + SB on and PCR 12 not empty -> pcr12, + no SHA-256 bank
 *             -> no-sha256-bank; positive control: no index + SB on + PCR 12 empty -> no-index (GetCapability called),
 *             and SB off with the index present -> sb-off as well; no TPM device -> no-tpm (NOTPM: vm.sh always starts swtpm)
 *   history   the dbx history in the key loop of unlock (foil-dbxhist.h): a log with a dbx event, history files in
 *             FOIL_SB_DIR/dbx. Index made before a dbx APPEND, checked after it with the appended list in the history ->
 *             bound, matched=history:1; index made after -> matched=current; no history -> auth-policy, why gives the
 *             candidate count; a forged log (the dbx data of the APPEND under the digest of other data) -> only the
 *             current PCR 7 -> auth-policy, why names dbx-event-digest; a dbx list held only by two history lists
 *             together is not cut (one history list must hold it), control: one list holding it -> cut
 *   root      (r10) create_reason=: written by a refused create, carried by unlock of the same boot (report file and
 *             unlock's line " create_reason=<r>", its own reason= kept), dropped for a file of another boot; create's
 *             own line unchanged (no create_reason=); a create that passes writes none
 * Last line "ESYSTEST PASS <passed>/<cases>" or "ESYSTEST FAIL ..."; exit 0 only on PASS. Runs in an empty working
 * directory (writes ./et/: the stand-in TPM device file, the PCR keys and the .pcrsig JSON). */
#define FOIL_VAR_BIND_TEST
#define REPORT_DIR "./et"
#define FOIL_TPM_DEVICE "./et/tpmrm0"
#define FOIL_PCR_SIG_JSON "./et/tpm2-pcr-signature.json"
#define FOIL_PCR_KEY_FILE "./et/pcr-key.pem"
#define FOIL_PCR_KEYS_DIR "./et/pcr-keys"
#define FOIL_EVENTLOG "./et/eventlog"
#define FOIL_EFIVARS_DIR "./et/efivars"
#define FOIL_SB_DIR "./et/sb"
#include "foil-var-bind.c"

/* ---- independent SHA-256 helpers of the fake (the sha256() of foil-var-bind is FIPS 180-4 and checked by the vectors) */
static void H(const void *a, size_t n, unsigned char o[32]) { sha256(a, n, o); }

/* ---- the fake TPM */
enum { O_FREE, O_SESSION, O_KEY, O_NV };
struct fobj { int kind; ESYS_TR h; unsigned char dig[32]; uint32_t cc; TPM2B_NAME name; };
static struct {
  int calls, fail_at; char failed_name[64]; char log[128][40];
  unsigned char pcr[24][32]; int bank;
  int defined; uint32_t attrs; unsigned char pol[32]; unsigned char data[32];
  struct fobj o[32]; ESYS_TR next;
  int ctx_open, tcti_open, corrupt_name, other_handle, fail_undefine, undefines;
  TSS2_RC sig_rc;                    /* != 0: VerifySignature answers this (after counting the call) */
} F;
static int corrupt_sig;              /* write_sig: flip one byte of our signature */
static char fake_ctx_mem[64];
static int hit(const char *name) {
  F.calls++; if (F.calls <= 128) snprintf(F.log[F.calls - 1], sizeof F.log[0], "%s", name);
  if (F.calls == F.fail_at) { snprintf(F.failed_name, sizeof F.failed_name, "%s", name); return 1; }
  return 0;
}
static struct fobj *fget(ESYS_TR h, int kind) { for (int i = 0; i < 32; i++) if (F.o[i].kind == kind && F.o[i].h == h) return &F.o[i]; return NULL; }
static struct fobj *fnew(int kind) {
  for (int i = 0; i < 32; i++) if (F.o[i].kind == O_FREE) { memset(&F.o[i], 0, sizeof F.o[i]); F.o[i].kind = kind; F.o[i].h = F.next++; return &F.o[i]; }
  return NULL;
}
static int fopen_count(void) { int n = 0; for (int i = 0; i < 32; i++) if (F.o[i].kind != O_FREE) n++; return n; }
static void f_ext(unsigned char d[32], uint32_t cc, const void *a, size_t n) {
  unsigned char b[700]; memcpy(b, d, 32); b[32] = cc >> 24; b[33] = cc >> 16; b[34] = cc >> 8; b[35] = cc; memcpy(b + 36, a, n); H(b, 36 + n, d);
}
static int f_selmask(const TPML_PCR_SELECTION *s, uint32_t *mask) {
  if (s->count != 1 || s->pcrSelections[0].hash != TPM2_ALG_SHA256 || s->pcrSelections[0].sizeofSelect != 3) return -1;
  *mask = 0; for (int i = 0; i < 24; i++) if (s->pcrSelections[0].pcrSelect[i / 8] & (1u << (i % 8))) *mask |= 1u << i;
  return 0;
}
static void f_sig(const unsigned char dig[32], size_t n, unsigned char *out) {   /* "signature" of the fake key over dig */
  unsigned char b[40] = "fakesig"; memcpy(b + 8, dig, 32); unsigned char h[32]; H(b, 40, h);
  for (size_t i = 0; i < n; i++) out[i] = h[i % 32] ^ (unsigned char)i;
}
static void f_name(const TPMT_PUBLIC *p, TPM2B_NAME *n) {
  uint8_t b[sizeof(TPMT_PUBLIC)]; size_t off = 0; Tss2_MU_TPMT_PUBLIC_Marshal(p, b, sizeof b, &off);
  n->size = 34; n->name[0] = 0; n->name[1] = 0x0b; H(b, off, n->name + 2);
}
static void f_tcti_fin(TSS2_TCTI_CONTEXT *c) { (void)c; F.tcti_open = 0; }

TSS2_RC Tss2_Tcti_Device_Init(TSS2_TCTI_CONTEXT *c, size_t *size, const char *conf) {
  if (hit("Tss2_Tcti_Device_Init")) return TSS2_TCTI_RC_IO_ERROR;
  if (!c) { *size = sizeof(TSS2_TCTI_CONTEXT_COMMON_V2); return TSS2_RC_SUCCESS; }
  if (!conf || strcmp(conf, FOIL_TPM_DEVICE)) return TSS2_TCTI_RC_BAD_VALUE;
  TSS2_TCTI_CONTEXT_COMMON_V1 *v = (TSS2_TCTI_CONTEXT_COMMON_V1 *)c; v->version = 1; v->finalize = f_tcti_fin; F.tcti_open = 1;
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_Initialize(ESYS_CONTEXT **ctx, TSS2_TCTI_CONTEXT *tcti, TSS2_ABI_VERSION *abi) {
  (void)abi; if (hit("Esys_Initialize")) return TSS2_ESYS_RC_GENERAL_FAILURE;
  if (!tcti) return TSS2_ESYS_RC_BAD_REFERENCE;
  *ctx = (ESYS_CONTEXT *)fake_ctx_mem; F.ctx_open = 1; return TSS2_RC_SUCCESS;
}
void Esys_Finalize(ESYS_CONTEXT **ctx) {
  /* like the real one: drops what is left of this process's handles (counted as a leak by the test before) */
  *ctx = NULL; F.ctx_open = 0;
}
void Esys_Free(void *p) { free(p); }
TSS2_RC Esys_GetCapability(ESYS_CONTEXT *c, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, TPM2_CAP cap, UINT32 prop, UINT32 n, TPMI_YES_NO *more,
                           TPMS_CAPABILITY_DATA **cd) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_GetCapability")) return TPM2_RC_FAILURE;
  if (cap != TPM2_CAP_HANDLES || n < 1) return TPM2_RC_VALUE;
  *cd = calloc(1, sizeof **cd); (*cd)->capability = TPM2_CAP_HANDLES; *more = 0;
  if (F.defined && prop <= FOIL_VAR_NV_INDEX) { (*cd)->data.handles.count = 1; (*cd)->data.handles.handle[0] = FOIL_VAR_NV_INDEX; }
  else if (F.other_handle) { (*cd)->data.handles.count = 1; (*cd)->data.handles.handle[0] = FOIL_VAR_NV_INDEX + 1; }
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_PCR_Read(ESYS_CONTEXT *c, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPML_PCR_SELECTION *in, UINT32 *cnt,
                      TPML_PCR_SELECTION **out, TPML_DIGEST **vals) {
  (void)c; (void)s1; (void)s2; (void)s3; uint32_t m;
  if (hit("Esys_PCR_Read")) return TPM2_RC_FAILURE;
  if (f_selmask(in, &m)) return TPM2_RC_VALUE;
  *cnt = 1; *out = calloc(1, sizeof **out); *vals = calloc(1, sizeof **vals);
  (*out)->count = 1; (*out)->pcrSelections[0].hash = TPM2_ALG_SHA256; (*out)->pcrSelections[0].sizeofSelect = 3;
  if (!F.bank) return TSS2_RC_SUCCESS;   /* an inactive bank: empty selection, no values */
  memcpy((*out)->pcrSelections[0].pcrSelect, in->pcrSelections[0].pcrSelect, 3);
  for (int i = 0; i < 24; i++) if (m & (1u << i)) { TPM2B_DIGEST *d = &(*vals)->digests[(*vals)->count++]; d->size = 32; memcpy(d->buffer, F.pcr[i], 32); }
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_LoadExternal(ESYS_CONTEXT *c, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_SENSITIVE *priv, const TPM2B_PUBLIC *pub,
                          ESYS_TR hier, ESYS_TR *h) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_LoadExternal")) return TPM2_RC_FAILURE;
  if (priv || hier != ESYS_TR_RH_OWNER || pub->publicArea.type != TPM2_ALG_RSA) return TPM2_RC_VALUE;
  struct fobj *o = fnew(O_KEY); if (!o) return TPM2_RC_OBJECT_MEMORY;
  f_name(&pub->publicArea, &o->name); if (F.corrupt_name) o->name.name[5] ^= 1;
  *h = o->h; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_TR_GetName(ESYS_CONTEXT *c, ESYS_TR h, TPM2B_NAME **n) {
  (void)c; if (hit("Esys_TR_GetName")) return TSS2_ESYS_RC_GENERAL_FAILURE;
  struct fobj *o = fget(h, O_KEY); if (!o) return TSS2_ESYS_RC_BAD_TR;
  *n = malloc(sizeof **n); **n = o->name; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_VerifySignature(ESYS_CONTEXT *c, ESYS_TR key, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_DIGEST *dig,
                             const TPMT_SIGNATURE *sig, TPMT_TK_VERIFIED **tk) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_VerifySignature")) return TPM2_RC_FAILURE;
  if (F.sig_rc) return F.sig_rc;
  struct fobj *o = fget(key, O_KEY); if (!o) return TSS2_ESYS_RC_BAD_TR;
  if (sig->sigAlg != TPM2_ALG_RSASSA || sig->signature.rsassa.hash != TPM2_ALG_SHA256 || dig->size != 32) return TPM2_RC_SCHEME;
  unsigned char want[512]; size_t n = sig->signature.rsassa.sig.size; if (n > sizeof want) return TPM2_RC_SIZE;
  f_sig(dig->buffer, n, want); if (memcmp(want, sig->signature.rsassa.sig.buffer, n)) return TPM2_RC_SIGNATURE;
  *tk = calloc(1, sizeof **tk); (*tk)->tag = TPM2_ST_VERIFIED; (*tk)->hierarchy = TPM2_RH_OWNER; (*tk)->digest.size = 32;
  unsigned char b[32 + 34]; memcpy(b, dig->buffer, 32); memcpy(b + 32, o->name.name, 34); H(b, sizeof b, (*tk)->digest.buffer);
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_StartAuthSession(ESYS_CONTEXT *c, ESYS_TR key, ESYS_TR bind, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_NONCE *nc,
                              TPM2_SE type, const TPMT_SYM_DEF *sym, TPMI_ALG_HASH hash, ESYS_TR *h) {
  (void)c; (void)key; (void)bind; (void)s1; (void)s2; (void)s3; (void)nc; (void)sym;
  if (hit("Esys_StartAuthSession")) return TPM2_RC_FAILURE;
  if (type != TPM2_SE_POLICY || hash != TPM2_ALG_SHA256) return TPM2_RC_VALUE;
  struct fobj *o = fnew(O_SESSION); if (!o) return TPM2_RC_SESSION_MEMORY;
  *h = o->h; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_PolicyPCR(ESYS_CONTEXT *c, ESYS_TR s, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_DIGEST *pd, const TPML_PCR_SELECTION *sel) {
  (void)c; (void)s1; (void)s2; (void)s3; uint32_t m;
  if (hit("Esys_PolicyPCR")) return TPM2_RC_FAILURE;
  struct fobj *o = fget(s, O_SESSION); if (!o) return TSS2_ESYS_RC_BAD_TR;
  if (f_selmask(sel, &m)) return TPM2_RC_VALUE;
  unsigned char v[24 * 32]; size_t n = 0; for (int i = 0; i < 24; i++) if (m & (1u << i)) { memcpy(v + n, F.pcr[i], 32); n += 32; }
  unsigned char cur[32]; H(v, n, cur);
  if (pd->size && (pd->size != 32 || memcmp(pd->buffer, cur, 32))) return TPM2_RC_VALUE;   /* the PCRs are not what the caller demands */
  unsigned char a[10 + 32]; a[0] = a[1] = a[2] = 0; a[3] = 1; a[4] = 0; a[5] = 0x0b; a[6] = 3;
  memcpy(a + 7, sel->pcrSelections[0].pcrSelect, 3); memcpy(a + 10, cur, 32);
  f_ext(o->dig, TPM2_CC_PolicyPCR, a, sizeof a); return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_PolicyAuthorize(ESYS_CONTEXT *c, ESYS_TR s, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_DIGEST *ap, const TPM2B_NONCE *ref,
                             const TPM2B_NAME *ks, const TPMT_TK_VERIFIED *tk) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_PolicyAuthorize")) return TPM2_RC_FAILURE;
  struct fobj *o = fget(s, O_SESSION); if (!o) return TSS2_ESYS_RC_BAD_TR;
  if (ap->size != 32 || memcmp(ap->buffer, o->dig, 32) || ref->size) return TPM2_RC_POLICY_FAIL;
  unsigned char ah[32], b[66], t[32]; H(ap->buffer, 32, ah); memcpy(b, ah, 32); memcpy(b + 32, ks->name, 34); H(b, sizeof b, t);
  if (!tk || tk->tag != TPM2_ST_VERIFIED || tk->digest.size != 32 || memcmp(tk->digest.buffer, t, 32)) return TPM2_RC_TICKET;
  memset(o->dig, 0, 32); f_ext(o->dig, TPM2_CC_PolicyAuthorize, ks->name, ks->size); H(o->dig, 32, o->dig);
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_PolicyCommandCode(ESYS_CONTEXT *c, ESYS_TR s, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, TPM2_CC cc) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_PolicyCommandCode")) return TPM2_RC_FAILURE;
  struct fobj *o = fget(s, O_SESSION); if (!o) return TSS2_ESYS_RC_BAD_TR;
  unsigned char a[4] = {cc >> 24, cc >> 16, cc >> 8, cc}; f_ext(o->dig, TPM2_CC_PolicyCommandCode, a, 4); o->cc = cc;
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_PolicyOR(ESYS_CONTEXT *c, ESYS_TR s, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPML_DIGEST *l) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_PolicyOR")) return TPM2_RC_FAILURE;
  struct fobj *o = fget(s, O_SESSION); if (!o) return TSS2_ESYS_RC_BAD_TR;
  int in = 0; unsigned char a[8 * 32]; if (l->count < 2 || l->count > 8) return TPM2_RC_VALUE;
  for (UINT32 i = 0; i < l->count; i++) { if (l->digests[i].size != 32) return TPM2_RC_SIZE; memcpy(a + 32 * i, l->digests[i].buffer, 32); if (!memcmp(o->dig, a + 32 * i, 32)) in = 1; }
  if (!in) return TPM2_RC_VALUE;
  memset(o->dig, 0, 32); f_ext(o->dig, TPM2_CC_PolicyOR, a, 32 * l->count); return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_NV_DefineSpace(ESYS_CONTEXT *c, ESYS_TR auth, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_AUTH *a, const TPM2B_NV_PUBLIC *p, ESYS_TR *h) {
  (void)c; (void)s2; (void)s3;
  if (hit("Esys_NV_DefineSpace")) return TPM2_RC_FAILURE;
  if (auth != ESYS_TR_RH_OWNER || s1 != ESYS_TR_PASSWORD || a->size) return TPM2_RC_AUTH_FAIL;
  if (F.defined) return TPM2_RC_NV_DEFINED;
  if (p->nvPublic.nvIndex != FOIL_VAR_NV_INDEX || p->nvPublic.dataSize != 32 || p->nvPublic.authPolicy.size != 32) return TPM2_RC_VALUE;
  struct fobj *o = fnew(O_NV); if (!o) return TPM2_RC_OBJECT_MEMORY;
  F.defined = 1; F.attrs = p->nvPublic.attributes; memcpy(F.pol, p->nvPublic.authPolicy.buffer, 32); *h = o->h;
  return TSS2_RC_SUCCESS;
}
static TSS2_RC f_nvauth(ESYS_TR auth, ESYS_TR nv, ESYS_TR s, uint32_t cc) {
  if (!fget(nv, O_NV) || auth != nv) return TSS2_ESYS_RC_BAD_TR;
  struct fobj *o = fget(s, O_SESSION); if (!o) return TPM2_RC_AUTH_MISSING;
  if (o->cc != cc || memcmp(o->dig, F.pol, 32)) return TPM2_RC_POLICY_FAIL;
  return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_NV_Write(ESYS_CONTEXT *c, ESYS_TR auth, ESYS_TR nv, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, const TPM2B_MAX_NV_BUFFER *d, UINT16 off) {
  (void)c; (void)s2; (void)s3;
  if (hit("Esys_NV_Write")) return TPM2_RC_FAILURE;
  TSS2_RC r = f_nvauth(auth, nv, s1, TPM2_CC_NV_Write); if (r) return r;
  if (F.attrs & TPMA_NV_WRITELOCKED) return TPM2_RC_NV_LOCKED;
  if (off || d->size != 32) return TPM2_RC_NV_RANGE;
  memcpy(F.data, d->buffer, 32); F.attrs |= TPMA_NV_WRITTEN; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_NV_WriteLock(ESYS_CONTEXT *c, ESYS_TR auth, ESYS_TR nv, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3) {
  (void)c; (void)s2; (void)s3;
  if (hit("Esys_NV_WriteLock")) return TPM2_RC_FAILURE;
  TSS2_RC r = f_nvauth(auth, nv, s1, TPM2_CC_NV_WriteLock); if (r) return r;
  F.attrs |= TPMA_NV_WRITELOCKED; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_NV_ReadPublic(ESYS_CONTEXT *c, ESYS_TR nv, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, TPM2B_NV_PUBLIC **p, TPM2B_NAME **n) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_NV_ReadPublic")) return TPM2_RC_FAILURE;
  if (!fget(nv, O_NV) || !F.defined) return TPM2_RC_HANDLE;
  *p = calloc(1, sizeof **p); *n = calloc(1, sizeof **n);
  (*p)->nvPublic.nvIndex = FOIL_VAR_NV_INDEX; (*p)->nvPublic.nameAlg = TPM2_ALG_SHA256; (*p)->nvPublic.attributes = F.attrs;
  (*p)->nvPublic.authPolicy.size = 32; memcpy((*p)->nvPublic.authPolicy.buffer, F.pol, 32); (*p)->nvPublic.dataSize = 32;
  (*n)->size = 34; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_NV_Read(ESYS_CONTEXT *c, ESYS_TR auth, ESYS_TR nv, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, UINT16 size, UINT16 off, TPM2B_MAX_NV_BUFFER **d) {
  (void)c; (void)s2; (void)s3;
  if (hit("Esys_NV_Read")) return TPM2_RC_FAILURE;
  if (!fget(nv, O_NV) || auth != nv || s1 != ESYS_TR_PASSWORD) return TPM2_RC_AUTH_FAIL;
  if (!(F.attrs & TPMA_NV_WRITTEN)) return TPM2_RC_NV_UNINITIALIZED;
  if (off || size != 32) return TPM2_RC_NV_RANGE;
  *d = calloc(1, sizeof **d); (*d)->size = 32; memcpy((*d)->buffer, F.data, 32); return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_NV_UndefineSpace(ESYS_CONTEXT *c, ESYS_TR auth, ESYS_TR nv, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3) {
  /* owner auth (empty password); on success the index and its ESYS_TR are gone, as in esys (resource object deleted) */
  (void)c; (void)s2; (void)s3;
  if (hit("Esys_NV_UndefineSpace") || F.fail_undefine) return TPM2_RC_FAILURE;
  if (auth != ESYS_TR_RH_OWNER || s1 != ESYS_TR_PASSWORD) return TPM2_RC_AUTH_FAIL;
  struct fobj *o = fget(nv, O_NV); if (!o || !F.defined) return TPM2_RC_HANDLE;
  if (F.attrs & 0x400u) return TPM2_RC_ATTRIBUTES;   /* TPMA_NV_POLICY_DELETE needs NV_UndefineSpaceSpecial */
  o->kind = O_FREE; F.defined = 0; F.attrs = 0; F.undefines++; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_TR_FromTPMPublic(ESYS_CONTEXT *c, TPM2_HANDLE th, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, ESYS_TR *h) {
  (void)c; (void)s1; (void)s2; (void)s3;
  if (hit("Esys_TR_FromTPMPublic")) return TPM2_RC_FAILURE;
  if (th != FOIL_VAR_NV_INDEX || !F.defined) return TPM2_RC_HANDLE;
  struct fobj *o = fnew(O_NV); if (!o) return TPM2_RC_OBJECT_MEMORY;
  *h = o->h; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_FlushContext(ESYS_CONTEXT *c, ESYS_TR h) {
  (void)c; if (hit("Esys_FlushContext")) return TPM2_RC_FAILURE;
  struct fobj *o = fget(h, O_SESSION); if (!o) o = fget(h, O_KEY); if (!o) return TSS2_ESYS_RC_BAD_TR;
  o->kind = O_FREE; return TSS2_RC_SUCCESS;
}
TSS2_RC Esys_TR_Close(ESYS_CONTEXT *c, ESYS_TR *h) {
  /* drops the handle from the process even when it reports an error (as esys does with an unknown handle: nothing left) */
  (void)c; int f = hit("Esys_TR_Close");
  for (int i = 0; i < 32; i++) if (F.o[i].kind != O_FREE && F.o[i].h == *h) F.o[i].kind = O_FREE;
  *h = ESYS_TR_NONE; return f ? TSS2_ESYS_RC_GENERAL_FAILURE : TSS2_RC_SUCCESS;
}

/* ---- fixtures */
static const char KEY_S6[] = "-----BEGIN PUBLIC KEY-----\n"
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvbCBYw6xmuE6T5BZxL2W\n2LInYoZkRImug279aElE+e9VhOkOv82Oi+Pn16l6h5CnUi47DvgY+hFB932e5Dsy\n"
  "uAHRwfT+QGFc4HsuWEsfK6Bkeic1gPuLHRichoJft/CvbDQ9uL28Fe9rI/WOgjgy\nRrCypR31T0+1NvgQ82PwuihOFH8egVNO1IJ6ymMzJk1Iy9ovz7nY5VU6wwAMRCr1\n"
  "d6t/K1FUUIBmcGG0FiIWG2luGUdxrg75alun22ELHVgXtfa5E2wB/yzJwNDPWa7X\nDB5+IfKwNcx5DPbtNZLR5BRnU5Ofzyy6Nb5Kd4VRvF4lWDrpidTXPlc78oEoHP3s\n"
  "4wIDAQAB\n-----END PUBLIC KEY-----\n";
static const char KEY_B[] = "-----BEGIN PUBLIC KEY-----\n"
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsUVLfJWuoWMeQcsrPDFo\nouSs89ngTdj0zTlUXen+0lKTmVIYgvELc82hlEFZbYOYAn8EX+Cz7zrQbs309NhX\n"
  "teyLW/P5BQyTk/Po5zQYXSvlsb0b2nRECHT6vi7E0BNF+CagGD5VZAWVm3p8cvqO\n3r0ePJsCh+BGxW2CPYL0pXb2TnYKYd4nzlQKt/AYlVjvDbhxkYP6SvBHsWOhAiZ1\n"
  "74f+EIiZOqZFZ9THw+iI7UTJ1lLiPJph34PjzYg2DvucrUdqQ+hKBv2xs3KYbfi4\nLe2vvAqsmB9E0ekmwNcVzZ0yr48Ts1V0iyr3wSOITtZIOAMKE5W+Ls+k0pCXMcu+\n"
  "EwIDAQAB\n-----END PUBLIC KEY-----\n";
static const char KEY_EC[] = "-----BEGIN PUBLIC KEY-----\n"
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAECAwQFBgcICQoLDA0ODxAREhMU\nFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==\n"
  "-----END PUBLIC KEY-----\n";

static int passed, cases;
static void check(int ok, const char *what) { cases++; if (ok) passed++; printf("%s %s\n", ok ? "ok  " : "FAIL", what); }
static void unhex(const char *h, unsigned char *o, size_t n) { for (size_t i = 0; i < n; i++) sscanf(h + 2 * i, "%2hhx", &o[i]); }
static void put(const char *path, const char *s) { FILE *f = fopen(path, "w"); if (f) { fputs(s, f); fclose(f); } }

/* the .pcrsig JSON for the fake key: entries for PCR 11 = <p11> (pol computed by the fake's own f_ext) plus a decoy */
static void write_sig(const char *pem, const unsigned char p11[32], int with_ours) {
  struct rsakey k; char w[160]; pem_rsa(pem, &k, w, sizeof w);
  unsigned char a[42], pol[32] = {0}, ah[32]; a[0] = a[1] = a[2] = 0; a[3] = 1; a[4] = 0; a[5] = 0x0b; a[6] = 3; a[7] = 0; a[8] = 0x08; a[9] = 0;
  H(p11, 32, a + 10); f_ext(pol, TPM2_CC_PolicyPCR, a, sizeof a); H(pol, 32, ah);
  unsigned char sig[512]; f_sig(ah, k.nlen, sig);
  if (corrupt_sig) sig[17] ^= 0x40;
  static const char *B = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  char b64[1024]; size_t o = 0;
  for (size_t i = 0; i < k.nlen; i += 3) {
    uint32_t v = (uint32_t)sig[i] << 16 | (i + 1 < k.nlen ? (uint32_t)sig[i + 1] << 8 : 0) | (i + 2 < k.nlen ? sig[i + 2] : 0);
    b64[o++] = B[v >> 18 & 63]; b64[o++] = B[v >> 12 & 63]; b64[o++] = i + 1 < k.nlen ? B[v >> 6 & 63] : '='; b64[o++] = i + 2 < k.nlen ? B[v & 63] : '=';
  }
  b64[o] = 0;
  char ph[65], fp[65]; hex(pol, 32, ph); hex(k.fp, 32, fp);
  /* a sha1 entry with our pol and a sha256 decoy with another pol come first: only the sha256 entry with our pol counts */
  char j[4096], ours[1600] = "";
  if (with_ours) snprintf(ours, sizeof ours, ", {\"pcrs\": [11], \"pkfp\": \"%s\", \"pol\": \"%s\", \"sig\": \"%s\"}", fp, ph, b64);
  snprintf(j, sizeof j, "{\"sha1\": [{\"pcrs\": [11], \"pkfp\": \"%s\", \"pol\": \"%s\", \"sig\": \"%s\"}], \"sha256\": ["
           "{\"pcrs\": [11], \"pkfp\": \"%s\", \"pol\": \"%064d\", \"sig\": \"%s\"}%s]}", fp, ph, b64, fp, 0, b64, ours);
  put(FOIL_PCR_SIG_JSON, j);
}
/* ---- PCR 7 event logs written by the test (TCG crypto-agile: Spec ID Event03, then TCG_PCR_EVENT2). F.pcr[7] becomes
   their SHA-256 replay, computed here with the fake's H, separately from foil-var-bind's sb_state */
static unsigned char LG[8192]; static size_t lgn; static unsigned char lg7[32];
static void lg_put(const void *p, size_t n) { memcpy(LG + lgn, p, n); lgn += n; }
static void lg_u32(uint32_t v) { unsigned char b[4] = {v, v >> 8, v >> 16, v >> 24}; lg_put(b, 4); }
static void lg_u16(uint16_t v) { unsigned char b[2] = {v, v >> 8}; lg_put(b, 2); }
static int lg256;   /* the log carries SHA-256 (else SHA-1 only) */
static void lg_start(int sha256) {
  lgn = 0; memset(lg7, 0, 32); lg256 = sha256;
  unsigned char z[20] = {0}, ver[4] = {0, 2, 0, 2}, vendor = 0; uint32_t na = sha256 ? 2 : 1;
  lg_u32(0); lg_u32(3); lg_put(z, 20); lg_u32(16 + 4 + 4 + 4 + 4 * na + 1);
  lg_put("Spec ID Event03", 16); lg_u32(0); lg_put(ver, 4); lg_u32(na);
  lg_u16(4); lg_u16(20); if (sha256) { lg_u16(0x0b); lg_u16(32); }
  lg_put(&vendor, 1);
}
/* one event; its digest is H(data) unless dig is given (SHA-1 field: the first 20 bytes); PCR 7 extends lg7 unless EV_NO_ACTION */
static void lg_event(uint32_t pcr, uint32_t type, const void *data, uint32_t n, const unsigned char *dig) {
  unsigned char d[32]; if (dig) memcpy(d, dig, 32); else H(data, n, d);
  lg_u32(pcr); lg_u32(type); lg_u32(lg256 ? 2 : 1); lg_u16(4); lg_put(d, 20);
  if (lg256) { lg_u16(0x0b); lg_put(d, 32); }
  lg_u32(n); lg_put(data, n);
  if (pcr == 7 && type != 3) { unsigned char b[64]; memcpy(b, lg7, 32); memcpy(b + 32, d, 32); H(b, 64, lg7); }
}
static const unsigned char G_GLOBAL[16] = {0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c};
/* EFI_IMAGE_SECURITY_DATABASE_GUID d719b2cb-3d3a-4596-a3bc-dad00e67656f (db, dbx) */
static const unsigned char G_IMAGE_DB[16] = {0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f};
/* EV_EFI_VARIABLE_DRIVER_CONFIG in PCR 7: UEFI_VARIABLE_DATA; digest H(whole event) (TCG PFP), or H(value only) when bad */
static void lg_var(const unsigned char guid[16], const char *name, const unsigned char *val, uint32_t vn, int bad) {
  unsigned char e[256]; size_t nl = strlen(name), o = 32;
  memcpy(e, guid, 16); for (int i = 0; i < 8; i++) { e[16 + i] = (unsigned char)((uint64_t)nl >> (8 * i)); e[24 + i] = (unsigned char)((uint64_t)vn >> (8 * i)); }
  for (size_t i = 0; i < nl; i++) { e[o++] = (unsigned char)name[i]; e[o++] = 0; }
  if (vn) { memcpy(e + o, val, vn); o += vn; }
  unsigned char d[32]; if (bad) H(val, vn, d); else H(e, o, d);   /* bad: the value only, as a forged log would */
  lg_event(7, 0x80000001u, e, (uint32_t)o, d);
}
static void lg_end(size_t cut) {
  mkdir("./et", 0700); FILE *f = fopen(FOIL_EVENTLOG, "w"); if (f) { fwrite(LG, 1, lgn - cut, f); fclose(f); }
  memcpy(F.pcr[7], lg7, 32);
}
enum { L_ON, L_OFF, L_NONE, L_ON_ON, L_ON_OFF, L_SETUPMODE, L_DB_OFF, L_DB_ONLY, L_LEN2, L_LEN0, L_VAL2, L_BADDIG, L_EXTRA, L_NOSHA256, L_CUT };
/* SecureBoot events by kind; the rest of PCR 7 as firmware has it (PK, separator) and events of other PCRs and EV_NO_ACTION */
static void lg_sb(int kind) {
  static const unsigned char one = 1, zero = 0, two[2] = {1, 1}, val2 = 2, pk[8] = "PK-cert", sep[4] = {0};
  lg_start(kind != L_NOSHA256);
  lg_event(0, 0x8, "CRTM 1.0", 8, NULL);
  lg_event(7, 3, "StartupLocality", 16, NULL);   /* EV_NO_ACTION: not extended */
  switch (kind) {
    case L_ON: case L_EXTRA: case L_NOSHA256: case L_CUT: lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); break;
    case L_OFF: lg_var(G_GLOBAL, "SecureBoot", &zero, 1, 0); break;
    case L_NONE: break;
    case L_ON_ON: lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); break;
    case L_ON_OFF: lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); lg_var(G_GLOBAL, "SecureBoot", &zero, 1, 0); break;
    case L_SETUPMODE: lg_var(G_GLOBAL, "SetupMode", &zero, 1, 0); lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); break;
    case L_DB_OFF: lg_var(G_IMAGE_DB, "SecureBoot", &zero, 1, 0); lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); break;
    case L_DB_ONLY: lg_var(G_IMAGE_DB, "SecureBoot", &zero, 1, 0); break;
    case L_LEN2: lg_var(G_GLOBAL, "SecureBoot", two, 2, 0); break;
    case L_LEN0: lg_var(G_GLOBAL, "SecureBoot", NULL, 0, 0); break;
    case L_VAL2: lg_var(G_GLOBAL, "SecureBoot", &val2, 1, 0); break;
    case L_BADDIG: lg_var(G_GLOBAL, "SecureBoot", &one, 1, 1); break;
  }
  lg_var(G_GLOBAL, "PK", pk, 8, 0);
  if (kind == L_EXTRA) lg_event(7, 0x800000e0u, "authority", 9, NULL);   /* another PCR 7 event: another PCR 7, same SecureBoot */
  lg_event(7, 4, sep, 4, NULL); lg_event(4, 4, sep, 4, NULL);
  lg_end(kind == L_CUT ? 7 : 0);
}
/* UEFI_VARIABLE_DATA of db/dbx (EFI_IMAGE_SECURITY_DATABASE_GUID) into e: its length */
static size_t uvd_db(unsigned char *e, const char *name, const unsigned char *val, size_t vn) {
  size_t nl = strlen(name), o = 32;
  memcpy(e, G_IMAGE_DB, 16); for (int i = 0; i < 8; i++) { e[16 + i] = (unsigned char)((uint64_t)nl >> (8 * i)); e[24 + i] = (unsigned char)((uint64_t)vn >> (8 * i)); }
  for (size_t i = 0; i < nl; i++) { e[o++] = (unsigned char)name[i]; e[o++] = 0; }
  if (vn) { memcpy(e + o, val, vn); o += vn; }
  return o;
}
/* Secure Boot on, PK, a dbx event with data d; its digest that of the data `as` when given (a forged log), else its own */
static void lg_dbx(const unsigned char *d, size_t n, const unsigned char *as, size_t an) {
  static const unsigned char one = 1, pk[8] = "PK-cert", sep[4] = {0};
  unsigned char e[512], u[512], dg[32]; size_t o = uvd_db(e, "dbx", d, n);
  if (as) H(u, uvd_db(u, "dbx", as, an), dg); else H(e, o, dg);
  lg_start(1); lg_event(0, 0x8, "CRTM 1.0", 8, NULL);
  lg_var(G_GLOBAL, "SecureBoot", &one, 1, 0); lg_var(G_GLOBAL, "PK", pk, 8, 0);
  lg_event(7, 0x80000001u, e, (uint32_t)o, dg);
  lg_event(7, 4, sep, 4, NULL); lg_end(0);
}
/* one signature list of nent SHA-256 entries (owner + 32 bytes, tag-derived) into o: its length */
static size_t esl_one(unsigned char *o, unsigned char tag, int nent) {
  static const unsigned char sha256_type[16] = {0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28};
  uint32_t lsz = 28 + 48u * (uint32_t)nent; memset(o, 0, lsz); memcpy(o, sha256_type, 16);
  for (int i = 0; i < 4; i++) { o[16 + i] = (unsigned char)(lsz >> (8 * i)); o[24 + i] = (unsigned char)(48u >> (8 * i)); }
  for (int k = 0; k < nent; k++) { memset(o + 28 + 48 * k, 0x5a, 16); memset(o + 28 + 48 * k + 16, tag + k, 32); }
  return lsz;
}
/* FOIL_SB_DIR/dbx/<sha256>.auth holding the lists l[0..n) (shape of EFI_VARIABLE_AUTHENTICATION_2, no signature data);
   its path into path */
static void hist_put(const unsigned char *l, size_t n, char *path, size_t psz) {
  unsigned char a[512] = {0}; size_t o = 16; unsigned char h[32]; char hx[65];
  a[o] = 24; a[o + 4] = 0x00; a[o + 5] = 0x02; a[o + 6] = 0xf1; a[o + 7] = 0x0e; memcpy(a + o + 8, EFI_CERT_TYPE_PKCS7_GUID, 16); o += 24;
  memcpy(a + o, l, n); o += n; H(a, o, h); for (int i = 0; i < 32; i++) snprintf(hx + 2 * i, 3, "%02x", h[i]);
  mkdir(FOIL_SB_DIR, 0700); mkdir(FOIL_SB_DIR "/dbx", 0700);
  snprintf(path, psz, FOIL_SB_DIR "/dbx/%s.auth", hx);
  FILE *f = fopen(path, "wb"); if (f) { fwrite(a, 1, o, f); fclose(f); }
}
static int called(const char *name) { for (int i = 0; i < F.calls && i < 128; i++) if (!strcmp(F.log[i], name)) return 1; return 0; }

static const unsigned char VAL[32] = "binding of the test volume 1234";
static void fake_reset(void) {
  memset(&F, 0, sizeof F); F.next = 0x4000; F.bank = 1;
  for (int i = 0; i < 24; i++) memset(F.pcr[i], 0x11 * (i + 1), 32);
  memset(F.pcr[12], 0, 32);
  lg_sb(L_ON);   /* Secure Boot on; PCR 7 = the replay of that log */
}
static void setup_files(void) {
  mkdir("./et", 0700); mkdir(FOIL_PCR_KEYS_DIR, 0700);
  put(FOIL_TPM_DEVICE, ""); put(FOIL_PCR_KEY_FILE, KEY_S6);
  put(FOIL_PCR_KEYS_DIR "/1.pem", KEY_B); put(FOIL_PCR_KEYS_DIR "/2.pem", KEY_S6);
  write_sig(KEY_S6, F.pcr[11], 1);
}
static int clean(void) { return fopen_count() == 0 && !F.ctx_open && !F.tcti_open; }

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  int (*steps_of_main[])(void) = {do_create, do_unlock}; (void)steps_of_main;   /* compiled in, not run (sysfs, cryptsetup) */
  char why[512]; const char *rs;

  /* vectors: s6 part A pa2b, real TPM */
  { struct rsakey k; TPM2B_PUBLIC p; TPM2B_NAME n; unsigned char p7[32], w[32], l[32], pol[32], want[32], fp[32];
    int r = pem_rsa(KEY_S6, &k, why, sizeof why); check(r == 0 && k.nlen == 256 && k.e == 65537, "vector: s6 PCR key parses (RSA 2048, e 65537)");
    unhex("8465c283955d691a26254bbad95578fb7dded53045872496429f826940f4617f", fp, 32);
    check(!memcmp(k.fp, fp, 32), "vector: pkfp = systemd's .pcrsig pkfp 8465c283...");
    key_public(&k, &p); key_name(&p, &n);
    unhex("ce19f5cbef63c37afb24f7339123355fe31c4ff4ff2020bba56d5e88ef40db28", p7, 32);
    pol_branch(w, &n, 1u << 7, p7, 32, TPM2_CC_NV_Write); pol_branch(l, &n, 1u << 7, p7, 32, TPM2_CC_NV_WriteLock); pol_or(pol, w, l);
    unhex("8f7f4aad8538de948b4d10fd917414f05296ec7f1bb038de59f7ddbfd7347c2f", want, 32);
    check(!memcmp(pol, want, 32), "vector: authPolicy of the s6 index (PCR 7 only) = 8f7f4aad... of the real TPM");
    check(FOIL_VAR_NV_ATTRS_DEFINE == 0x2062008u, "vector: define attributes = s6 index 0x2062008");
    unsigned char q[64]; memcpy(q, p7, 32); memset(q + 32, 0, 32); unsigned char w2[32], l2[32], pol2[32];
    var_policy(&n, p7, w2, l2, pol2); unsigned char w3[32]; pol_branch(w3, &n, VAR_PCRS, q, 64, TPM2_CC_NV_Write);
    check(memcmp(pol2, pol, 32) && !memcmp(w2, w3, 32), "product policy: PCR {7,12} with 12 empty, differs from the s6 form"); }

  /* pem refusals */
  { struct rsakey k; char cut[sizeof KEY_S6]; snprintf(cut, sizeof cut, "%s", KEY_S6); memmove(cut + 100, cut + 140, strlen(cut + 140) + 1);
    check(pem_rsa(cut, &k, why, sizeof why) != 0, "pem: cut key refused");
    check(pem_rsa(KEY_EC, &k, why, sizeof why) != 0 && strstr(why, "OID"), "pem: EC key refused (OID)");
    static char big[4096]; size_t o = snprintf(big, sizeof big, "-----BEGIN PUBLIC KEY-----\n");
    for (int i = 0; i < 1500; i++) { big[o++] = 'A'; }
    snprintf(big + o, sizeof big - o, "\n-----END PUBLIC KEY-----\n");
    check(pem_rsa(big, &k, why, sizeof why) != 0, "pem: key longer than the buffer refused");
    char tr[sizeof KEY_S6 + 8]; snprintf(tr, sizeof tr, "%sx\n", KEY_S6);
    check(pem_rsa(tr, &k, why, sizeof why) != 0, "pem: bytes after the PEM block refused");
    char bad[sizeof KEY_S6]; snprintf(bad, sizeof bad, "%s", KEY_S6); bad[40] = '*';
    check(pem_rsa(bad, &k, why, sizeof why) != 0, "pem: bad base64 refused");
    /* trailing DER byte: SEQUENCE length kept, one more base64 quantum -> "not one DER SEQUENCE" */
    char td[sizeof KEY_S6 + 8]; snprintf(td, sizeof td, "%s", KEY_S6); char *e = strstr(td, "4wIDAQAB"); memmove(e + 12, e + 8, strlen(e + 8) + 1); memcpy(e + 8, "AAAA", 4);
    check(pem_rsa(td, &k, why, sizeof why) != 0, "pem: bytes after the DER refused");
    check(pem_rsa("-----BEGIN PUBLIC KEY-----\nMDwwDQYJKoZIhvcNAQEBBQADKwAwKAIhAMEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgMBAAE=\n-----END PUBLIC KEY-----\n",
                  &k, why, sizeof why) != 0 && strstr(why, "modulus"), "pem: 256-bit modulus refused"); }

  /* positive */
  fake_reset(); setup_files();
  int st = tpm_nv_state(&rs, why, sizeof why); int n_state = F.calls;
  check(st == NV_ABSENT && clean(), "positive: state absent, nothing left open");
  F.calls = 0; int r = tpm_nv_bind(VAL, &rs, why, sizeof why); int n_bind = F.calls;
  check(r == 0 && clean() && (F.attrs & (TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED)) == (TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED), "positive: bind written+locked");
  if (r) printf("     bind: %s: %s\n", rs, why);
  int k_write = 0; for (int i = 0; i < n_bind && i < 128; i++) if (!strcmp(F.log[i], "Esys_NV_Write")) { k_write = i + 1; break; }
  check(k_write > 0 && F.undefines == 0, "positive: bind wrote through NV_Write, nothing removed");
  F.calls = 0; r = tpm_nv_check(VAL, &rs, why, sizeof why); int n_check = F.calls;
  check(r == 0 && clean(), "positive: check bound (two PCR keys in the dir)");
  if (r) printf("     check: %s: %s\n", rs, why);
  printf("     calls: state %d, bind %d, check %d\n", n_state, n_bind, n_check);
  unsigned char saved_pol[32]; memcpy(saved_pol, F.pol, 32); unsigned char saved_data[32]; memcpy(saved_data, F.data, 32);
#define BOUND_STATE() do { fake_reset(); F.defined = 1; F.attrs = FOIL_VAR_NV_ATTRS_BOUND; memcpy(F.pol, saved_pol, 32); memcpy(F.data, saved_data, 32); } while (0)

  /* refusals */
  { unsigned char other[32]; memset(other, 7, 32);
    BOUND_STATE(); r = tpm_nv_check(other, &rs, why, sizeof why); check(r && !strcmp(rs, "content") && clean(), "refuse: other volume -> content");
    BOUND_STATE(); lg_sb(L_EXTRA); r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "auth-policy") && clean(), "refuse: PCR 7 changed (Secure Boot on, the log replays to it) -> auth-policy");
    BOUND_STATE(); F.attrs &= ~TPMA_NV_WRITELOCKED; r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "not-locked") && clean(), "refuse: not locked");
    BOUND_STATE(); F.attrs &= ~(TPMA_NV_WRITELOCKED | TPMA_NV_WRITTEN); r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "not-written") && clean(), "refuse: never written");
    BOUND_STATE(); F.attrs |= 0x4; r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "attributes") && clean(), "refuse: other attributes");
    fake_reset(); F.other_handle = 1; r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "no-index") && clean(), "refuse: no index (a higher handle exists)");
    BOUND_STATE(); F.bank = 0; r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "no-sha256-bank") && clean(), "refuse: no SHA-256 bank (check)");
    fake_reset(); F.bank = 0; st = tpm_nv_state(&rs, why, sizeof why); check(st == NV_ERROR && !strcmp(rs, "no-sha256-bank") && clean(), "refuse: no SHA-256 bank (state)");
    fake_reset(); F.pcr[12][3] = 1; st = tpm_nv_state(&rs, why, sizeof why); check(st == NV_ERROR && !strcmp(rs, "pcr12") && clean(), "refuse: PCR 12 not empty (state)");
    fake_reset(); F.pcr[12][3] = 1; r = tpm_nv_bind(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "pcr12") && !F.defined && clean(), "refuse: PCR 12 not empty (bind, nothing defined)");
    fake_reset(); unlink(FOIL_TPM_DEVICE); st = tpm_nv_state(&rs, why, sizeof why); check(st == NV_ERROR && !strcmp(rs, "no-tpm") && F.calls == 0, "refuse: no TPM device");
    put(FOIL_TPM_DEVICE, "");
    BOUND_STATE(); st = tpm_nv_state(&rs, why, sizeof why); check(st == NV_PRESENT && clean(), "state: our index present");
    BOUND_STATE(); r = tpm_nv_bind(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "handle-in-use") && F.defined && !F.undefines && clean(), "refuse: bind with the handle taken (that index kept)");
    fake_reset(); write_sig(KEY_S6, F.pcr[11], 0); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr-sig") && !F.defined && clean(), "refuse: no signature for this phase (nothing defined)");
    write_sig(KEY_S6, F.pcr[11], 1);
    fake_reset(); F.corrupt_name = 1; r = tpm_nv_bind(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "pcr-key") && !F.defined && clean(), "refuse: TPM's key name differs (bind)");
    BOUND_STATE(); F.corrupt_name = 1; r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r && !strcmp(rs, "pcr-key") && clean(), "refuse: TPM's key name differs (check)"); }

  /* unlock pcr: PCR 12 and the PCR 11 signature checked as in create; each refusal, then the restored state is bound again */
  { const char *what[] = {"PCR 12 not empty -> pcr12", "no .pcrsig JSON -> pcr-sig", "signature by another key -> pcr-sig",
                          "PCR 11 of another phase -> pcr-sig", "corrupted signature -> pcr-sig (TPM_RC_SIGNATURE)",
                          "VerifySignature 0x2DB -> pcr-sig"};
    const char *want[] = {"pcr12", "pcr-sig", "pcr-sig", "pcr-sig", "pcr-sig", "pcr-sig"};
    for (int c = 0; c < 6; c++) {
      BOUND_STATE();
      switch (c) {
        case 0: F.pcr[12][3] = 1; break;
        case 1: unlink(FOIL_PCR_SIG_JSON); break;
        case 2: write_sig(KEY_B, F.pcr[11], 1); break;
        case 3: F.pcr[11][0] ^= 1; break;
        case 4: corrupt_sig = 1; write_sig(KEY_S6, F.pcr[11], 1); corrupt_sig = 0; break;
        case 5: F.sig_rc = 0x2DB; break;
      }
      r = tpm_nv_check(VAL, &rs, why, sizeof why);
      char t[160]; snprintf(t, sizeof t, "unlock pcr: %s", what[c]);
      check(r && !strcmp(rs, want[c]) && clean(), t);
      if (!(r && !strcmp(rs, want[c]))) printf("     %s: r=%d %s: %s\n", t, r, rs ? rs : "-", why);
      BOUND_STATE(); write_sig(KEY_S6, F.pcr[11], 1); r = tpm_nv_check(VAL, &rs, why, sizeof why);   /* reset first: case 3 changed PCR 11 */
      snprintf(t, sizeof t, "unlock pcr: restored after case %d -> bound", c); check(r == 0 && clean(), t);
    }
    BOUND_STATE(); F.sig_rc = 0x2C4; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "tpm-nv") && strstr(why, "Esys_VerifySignature") && clean(), "unlock pcr: VerifySignature 0x2C4 (RC_VALUE) -> tpm-nv, call named");
    BOUND_STATE(); F.sig_rc = TSS2_ESAPI_RC_LAYER | 0x2DB; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "tpm-nv") && strstr(why, "Esys_VerifySignature") && clean(), "unlock pcr: VerifySignature ESYS layer | 0x2DB -> tpm-nv, call named");
    fake_reset(); F.sig_rc = TSS2_ESAPI_RC_LAYER | 0x2DB; r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "tpm-nv") && strstr(why, "Esys_VerifySignature") && !F.defined && clean(), "create sig: VerifySignature ESYS layer | 0x2DB -> tpm-nv, nothing defined");
    fake_reset(); F.sig_rc = 0x2DB; r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr-sig") && !F.defined && clean(), "create sig: VerifySignature 0x2DB -> pcr-sig, nothing defined");
    fake_reset(); F.sig_rc = 0x2C4; r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "tpm-nv") && strstr(why, "Esys_VerifySignature") && !F.defined && clean(), "create sig: VerifySignature 0x2C4 -> tpm-nv, nothing defined");
    fake_reset(); r = tpm_nv_bind(VAL, &rs, why, sizeof why); check(r == 0 && clean(), "create sig: restored -> bind written+locked"); }

  /* epoch: an index written under the key of epoch 1 (KEY_B = 1.pem) checks on a release of epoch 2 (KEY_S6 = 2.pem) */
  { fake_reset(); put(FOIL_PCR_KEY_FILE, KEY_B); write_sig(KEY_B, F.pcr[11], 1);
    int rb = tpm_nv_bind(VAL, &rs, why, sizeof why);
    put(FOIL_PCR_KEY_FILE, KEY_S6); write_sig(KEY_S6, F.pcr[11], 1);
    r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(rb == 0 && r == 0 && strstr(why, "1.pem") && clean(), "epoch: index of key 1, .pcrsig by key 2 only, pcr-key 2 -> bound");
    if (!(rb == 0 && r == 0)) printf("     epoch: bind %d, check %d %s: %s\n", rb, r, rs ? rs : "-", why);
    write_sig(KEY_B, F.pcr[11], 1); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr-sig") && clean(), "epoch: same index, .pcrsig by key 1 only, pcr-key 2 -> pcr-sig");
    if (!(r && !strcmp(rs, "pcr-sig"))) printf("     epoch: r=%d %s: %s\n", r, rs ? rs : "-", why);
    write_sig(KEY_S6, F.pcr[11], 1); }

  /* undo: a failure after the define removes the index of this run; a failed removal is named with the hint */
  fake_reset(); F.fail_at = k_write; r = tpm_nv_bind(VAL, &rs, why, sizeof why);
  check(r && !strcmp(rs, "tpm-nv") && strstr(why, "Esys_NV_Write") && strstr(why, "removed again") && !F.defined && F.undefines == 1 && clean(),
        "undo: NV_Write fails -> index of this run removed");
  if (!(r && strstr(why, "removed again"))) printf("     undo: %s: %s\n", rs ? rs : "-", why);
  fake_reset(); F.fail_at = k_write; F.fail_undefine = 1; r = tpm_nv_bind(VAL, &rs, why, sizeof why);
  check(r && !strcmp(rs, "tpm-nv") && strstr(why, "Esys_NV_Write") && strstr(why, "left defined") && F.defined && clean(),
        "undo: NV_Write and the removal fail -> tpm-nv, first failure named, index left with the hint, 0 open ESYS_TR");
  if (!(r && strstr(why, "left defined"))) printf("     undo: %s: %s\n", rs ? rs : "-", why);

  /* inject: every call of each positive run fails once */
  struct { const char *step; int n; } steps[3] = {{"state", n_state}, {"bind", n_bind}, {"check", n_check}};
  for (int s = 0; s < 3; s++) {
    int runs = 0, good = 0;
    for (int k = 1; k <= steps[s].n; k++) {
      if (s == 2) BOUND_STATE(); else fake_reset();
      F.fail_at = k; runs++;
      if (s == 0) r = tpm_nv_state(&rs, why, sizeof why) == NV_ERROR ? -1 : 0;
      else if (s == 1) r = tpm_nv_bind(VAL, &rs, why, sizeof why);
      else r = tpm_nv_check(VAL, &rs, why, sizeof why);
      int ok = r != 0 && F.failed_name[0] && !strcmp(rs, "tpm-nv") && strstr(why, F.failed_name) && clean();
      /* bind: no index left half-made (undo): removed, never defined, or written+locked with the value (only the close failed) */
      if (s == 1 && F.defined && !((F.attrs & (TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED)) == (TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED) && !memcmp(F.data, VAL, 32))) ok = 0;
      if (ok) good++; else printf("FAIL inject %s call %d (%s): r=%d reason=%s why=%s open=%d ctx=%d tcti=%d\n", steps[s].step, k,
                                    F.failed_name, r, rs ? rs : "-", why, fopen_count(), F.ctx_open, F.tcti_open);
    }
    char t[96]; snprintf(t, sizeof t, "inject %s: %d/%d calls fail closed (runs == calls %d)", steps[s].step, good, runs, steps[s].n);
    check(good == runs && runs == steps[s].n && runs > 0, t);
  }
  /* pcr12: the value read by each step, for the report */
  { char z[65]; memset(z, '0', 64); z[64] = 0; unsigned char m[32]; char mh[65];
    fake_reset(); setup_files(); st = tpm_nv_state(&rs, why, sizeof why);
    check(st == NV_ABSENT && !strcmp(g_pcr12, z), "pcr12: state on a pass reports the empty PCR 12");
    BOUND_STATE(); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r == 0 && !strcmp(g_pcr12, z) && strstr(why, "policy of PCR key ") && strstr(why, ".pem"), "pcr12: check on a pass reports the empty PCR 12 and the matched key");
    fake_reset(); F.pcr[12][3] = 1; F.pcr[12][31] = 0xab; memcpy(m, F.pcr[12], 32); hex(m, 32, mh);
    st = tpm_nv_state(&rs, why, sizeof why);
    check(st == NV_ERROR && !strcmp(rs, "pcr12") && !strcmp(g_pcr12, mh), "pcr12: state refusal reports the measured value");
    fake_reset(); memcpy(F.pcr[12], m, 32); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr12") && !strcmp(g_pcr12, mh), "pcr12: bind refusal reports the measured value");
    BOUND_STATE(); memcpy(F.pcr[12], m, 32); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr12") && !strcmp(g_pcr12, mh), "pcr12: check refusal reports the measured value");
    fake_reset(); unlink(FOIL_TPM_DEVICE); st = tpm_nv_state(&rs, why, sizeof why);
    check(st == NV_ERROR && !strcmp(rs, "no-tpm") && !g_pcr12[0], "pcr12: no TPM reached, no value");
    /* the report file and line */
    fake_reset(); setup_files(); memcpy(F.pcr[12], m, 32); snprintf(g_op, sizeof g_op, "create"); tpm_nv_state(&rs, why, sizeof why);
    unlink(REPORT); report("unbound", rs, NULL, "test"); char *rf = read_file(REPORT, NULL); char want[80]; snprintf(want, sizeof want, "\npcr12=%s\n", mh);
    check(rf && strstr(rf, want) && strstr(rf, "\nreason=pcr12\n"), "pcr12: the report file carries pcr12=<hex>");
    free(rf); unlink(REPORT); }
  /* sb: Secure Boot from the PCR 7 event log (sb_state), synthetic logs; each kind -> the verdict of sb_state */
  { static const struct { int kind; const char *want; const char *what; } S[] = {
      {L_ON, NULL, "SecureBoot=1, replay = PCR 7 -> ok"},
      {L_OFF, "sb-off", "SecureBoot=0 -> sb-off"},
      {L_NONE, "sb-unknown", "no SecureBoot event -> sb-unknown"},
      {L_ON_ON, NULL, "two events 01/01 -> ok"},
      {L_ON_OFF, "sb-off", "two events 01/00 -> sb-off"},
      {L_SETUPMODE, NULL, "EFI_GLOBAL_VARIABLE SetupMode=0 next to SecureBoot=1 -> ignored, ok"},
      {L_DB_OFF, NULL, "SecureBoot=0 under another GUID next to ours =1 -> ignored, ok"},
      {L_DB_ONLY, "sb-unknown", "only SecureBoot under another GUID -> sb-unknown"},
      {L_LEN2, "sb-log", "SecureBoot data of 2 bytes -> sb-log"},
      {L_LEN0, "sb-off", "SecureBoot data of 0 bytes (variable absent) -> sb-off"},
      {L_VAL2, "sb-off", "SecureBoot value 0x02 -> sb-off"},
      {L_BADDIG, "sb-log", "digest of the SecureBoot event = H(value), not H(event), right replay -> sb-log"},
      {L_NOSHA256, "sb-log", "log without SHA-256 -> sb-log"},
      {L_CUT, "sb-log", "log cut in the last event -> sb-log"},
    };
    for (size_t i = 0; i < sizeof S / sizeof S[0]; i++) {
      fake_reset(); lg_sb(S[i].kind);
      rs = NULL; why[0] = 0; r = sb_state(F.pcr[7], &rs, why, sizeof why);
      int ok = S[i].want ? (r && rs && !strcmp(rs, S[i].want)) : r == 0;
      char t[160]; snprintf(t, sizeof t, "sb: %s", S[i].what); check(ok, t);
      if (!ok) printf("     sb: r=%d %s: %s\n", r, rs ? rs : "-", why);
    }
    fake_reset(); unsigned char p7[32]; memcpy(p7, F.pcr[7], 32); p7[0] ^= 1; r = sb_state(p7, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-log") && strstr(why, "replays to"), "sb: SecureBoot=1, replay != PCR 7 -> sb-log");
    fake_reset(); lg_sb(L_LEN0); r = sb_state(F.pcr[7], &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && strstr(why, "SecureBoot variable absent"), "sb: length 0 says \"SecureBoot variable absent\"");
    fake_reset(); lg_sb(L_OFF); r = sb_state(F.pcr[7], &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && strstr(why, "SecureBoot=0"), "sb: value 0 says \"SecureBoot=0\"");
    fake_reset(); lg_sb(L_VAL2); r = sb_state(F.pcr[7], &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && strstr(why, "SecureBoot unexpected value 0x02"), "sb: value 2 says \"SecureBoot unexpected value 0x02\"");
    fake_reset(); unlink(FOIL_EVENTLOG); r = sb_state(F.pcr[7], &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-log"), "sb: no log file -> sb-log");

    /* the TPM steps: Secure Boot off refuses before anything of the index and before PCR 12 */
    fake_reset(); lg_sb(L_OFF); st = tpm_nv_state(&rs, why, sizeof why);
    check(st == NV_ERROR && !strcmp(rs, "sb-off") && !called("Esys_GetCapability") && clean(), "sb: state SB=0 -> sb-off, the handle not even looked up");
    fake_reset(); lg_sb(L_OFF); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && !called("Esys_NV_DefineSpace") && !F.defined && clean(), "sb: bind SB=0 -> sb-off, NV_DefineSpace not called");
    BOUND_STATE(); lg_sb(L_OFF); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && !called("Esys_TR_FromTPMPublic") && !called("Esys_NV_ReadPublic") && !called("Esys_NV_Read") && clean(),
          "sb: check SB=0 -> sb-off, the index not read (NV_ReadPublic, NV_Read not called)");
    fake_reset(); lg_sb(L_OFF); F.pcr[12][3] = 1; st = tpm_nv_state(&rs, why, sizeof why);
    check(st == NV_ERROR && !strcmp(rs, "sb-off"), "sb first: state SB=0 and PCR 12 not empty -> sb-off, not pcr12");
    fake_reset(); lg_sb(L_OFF); F.pcr[12][3] = 1; r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && !F.defined, "sb first: bind SB=0 and PCR 12 not empty -> sb-off, not pcr12");
    BOUND_STATE(); lg_sb(L_OFF); F.pcr[12][3] = 1; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off"), "sb first: check SB=0 and PCR 12 not empty -> sb-off, not pcr12");
    BOUND_STATE(); F.pcr[12][3] = 1; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr12"), "sb: SB=1 and PCR 12 not empty -> pcr12 as before");
    fake_reset(); lg_sb(L_NONE); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-unknown") && !F.defined, "sb: bind without a SecureBoot event -> sb-unknown, nothing defined");
    BOUND_STATE(); lg_sb(L_BADDIG); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-log"), "sb: check with a replaced SecureBoot value -> sb-log");
    /* restored: on again, bound */
    BOUND_STATE(); r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r == 0 && clean(), "sb: after the refusals, SB=1 -> bound");
    /* the line of a refusal */
    fake_reset(); lg_sb(L_OFF); snprintf(g_op, sizeof g_op, "create"); tpm_nv_state(&rs, why, sizeof why);
    unlink(REPORT); report("unbound", rs, NULL, "/var not created: %s", why); char *rf = read_file(REPORT, NULL);
    check(rf && strstr(rf, "\nreason=sb-off\n") && strstr(rf, "Secure Boot is off"), "sb: the report carries reason=sb-off and the detail");
    free(rf); unlink(REPORT); }

  /* order (r10): Secure Boot and PCR 12 before the index, also before whether it exists */
  { fake_reset(); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "no-index") && called("Esys_GetCapability") && clean(), "order: control: no index, SB on, PCR 12 empty -> no-index (handle looked up)");
    fake_reset(); lg_sb(L_OFF); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && !called("Esys_GetCapability") && clean(), "order: no index, SB off -> sb-off, not no-index (handle not looked up)");
    fake_reset(); lg_sb(L_NONE); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-unknown") && !called("Esys_GetCapability"), "order: no index, no SecureBoot event -> sb-unknown");
    fake_reset(); lg_sb(L_BADDIG); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-log") && !called("Esys_GetCapability"), "order: no index, replaced SecureBoot value -> sb-log");
    fake_reset(); F.pcr[12][3] = 1; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "pcr12") && !called("Esys_GetCapability") && clean(), "order: no index, SB on, PCR 12 not empty -> pcr12");
    fake_reset(); lg_sb(L_OFF); F.pcr[12][3] = 1; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off"), "order: no index, SB off and PCR 12 not empty -> sb-off");
    fake_reset(); F.bank = 0; r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "no-sha256-bank") && !called("Esys_GetCapability") && clean(), "order: no index, no SHA-256 bank -> no-sha256-bank");
    BOUND_STATE(); lg_sb(L_OFF); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "sb-off") && !called("Esys_GetCapability"), "order: index present, SB off -> sb-off (the same reason with or without the index)");
    fake_reset(); unlink(FOIL_TPM_DEVICE); r = tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "no-tpm") && F.calls == 0, "order: NOTPM: no TPM device -> no-tpm at unlock (the agent denies the API: tpm-unknown-bind)");
    put(FOIL_TPM_DEVICE, "");
    BOUND_STATE(); r = tpm_nv_check(VAL, &rs, why, sizeof why); check(r == 0 && clean(), "order: restored -> bound"); }

  /* root (r10): create_reason= across create -> unlock of one boot */
  { char *rf; char ln[2048];
    /* the line say() prints, captured: stdout to a file for one report() */
    #define CAPTURE(call) do { fflush(stdout); int sv = dup(1); FILE *cf = fopen("./et/say.txt", "w+"); dup2(fileno(cf), 1); call; fflush(stdout); \
      dup2(sv, 1); close(sv); rewind(cf); ln[0] = 0; if (!fgets(ln, sizeof ln, cf)) ln[0] = 0; fclose(cf); unlink("./et/say.txt"); } while (0)
    unlink(REPORT); g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = g_pcr12[0] = 0;
    snprintf(g_op, sizeof g_op, "create"); snprintf(g_var, sizeof g_var, "present");
    CAPTURE(report("unbound", "pcr-sig", NULL, "/var created, binding not written: x"));
    rf = read_file(REPORT, NULL);
    check(rf && strstr(rf, "\ncreate_reason=pcr-sig\n") && strstr(rf, "\nreason=pcr-sig\n"), "root: a refused create writes create_reason=");
    check(strstr(ln, "create: binding=unbound reason=pcr-sig var=present: ") && !strstr(ln, "create_reason"), "root: create's own line unchanged (no create_reason=)");
    free(rf);
    g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = g_pcr12[0] = 0;   /* a new process: unlock */
    snprintf(g_op, sizeof g_op, "unlock"); load_create_lines();
    check(!strcmp(g_create_reason, "pcr-sig") && !strcmp(g_var, "present"), "root: unlock loads create_reason= of this boot");
    CAPTURE(report("unbound", "no-index", NULL, "cryptsetup open not run: no NV index"));
    rf = read_file(REPORT, NULL);
    check(rf && strstr(rf, "\ncreate_reason=pcr-sig\n") && strstr(rf, "\nreason=no-index\n"), "root: unlock keeps create_reason=, its own reason= next to it");
    check(strstr(ln, "unlock: binding=unbound reason=no-index var=present create_reason=pcr-sig: cryptsetup open not run") != NULL, "root: unlock's line carries create_reason=");
    free(rf);
    /* a file of another boot: dropped */
    put(REPORT, "boot_id=another-boot\nvar=present\ncreate_reason=sb-off\nbinding=unbound\nreason=sb-off\n");
    g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = g_pcr12[0] = 0; load_create_lines();
    check(!g_create_reason[0] && !g_var[0], "root: create_reason= of another boot dropped");
    CAPTURE(report("bound", NULL, "opened", "/var opened"));
    rf = read_file(REPORT, NULL);
    check(rf && !strstr(rf, "create_reason=") && !strstr(ln, "create_reason="), "root: no create_reason= after a file of another boot");
    free(rf);
    /* a create that passes writes none */
    unlink(REPORT); g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = g_pcr12[0] = 0; snprintf(g_op, sizeof g_op, "create");
    CAPTURE(report("written,locked", NULL, NULL, "/var created"));
    rf = read_file(REPORT, NULL);
    check(rf && !strstr(rf, "create_reason="), "root: a passing create writes no create_reason=");
    free(rf); unlink(REPORT);
    #undef CAPTURE
  }

  /* p7-1: the opened token's key and slots (token_key), from token JSON as cryptsetup token export writes it.
     Expected SHA-256 of the DER SubjectPublicKeyInfo computed apart from this code (python hashlib, 02.12) */
  { static const char S6_B64[] =
    "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUF2"
    "YkNCWXc2eG11RTZUNUJaeEwyVwoyTEluWW9aa1JJbXVnMjc5YUVsRStlOVZoT2tPdjgyT2krUG4xNmw2aDVDblVpNDdEdmdZ"
    "K2hGQjkzMmU1RHN5CnVBSFJ3ZlQrUUdGYzRIc3VXRXNmSzZCa2VpYzFnUHVMSFJpY2hvSmZ0L0N2YkRROXVMMjhGZTlySS9X"
    "T2dqZ3kKUnJDeXBSMzFUMCsxTnZnUTgyUHd1aWhPRkg4ZWdWTk8xSUo2eW1NekprMUl5OW92ejduWTVWVTZ3d0FNUkNyMQpk"
    "NnQvSzFGVVVJQm1jR0cwRmlJV0cybHVHVWR4cmc3NWFsdW4yMkVMSFZnWHRmYTVFMndCL3l6SndORFBXYTdYCkRCNStJZkt3"
    "TmN4NURQYnROWkxSNUJSblU1T2Z6eXk2TmI1S2Q0VlJ2RjRsV0RycGlkVFhQbGM3OG9Fb0hQM3MKNHdJREFRQUIKLS0tLS1F"
    "TkQgUFVCTElDIEtFWS0tLS0tCg==";
    static const char B_B64_ESC[] =   /* "???" + KEY_B: base64 "Pz8/" first, its '/' written "\\/" as json-c does */
    "Pz8\\/LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0"
    "FRRUFzVVZMZkpXdW9XTWVRY3NyUERGbwpvdVNzODluZ1RkajB6VGxVWGVuKzBsS1RtVklZZ3ZFTGM4MmhsRUZaYllPWUFuOE"
    "VYK0N6N3pyUWJzMzA5TmhYCnRleUxXL1A1QlF5VGsvUG81elFZWFN2bHNiMGIyblJFQ0hUNnZpN0UwQk5GK0NhZ0dENVZaQV"
    "dWbTNwOGN2cU8KM3IwZVBKc0NoK0JHeFcyQ1BZTDBwWGIyVG5ZS1lkNG56bFFLdC9BWWxWanZEYmh4a1lQNlN2QkhzV09oQW"
    "laMQo3NGYrRUlpWk9xWkZaOVRIdytpSTdVVEoxbExpUEpwaDM0UGp6WWcyRHZ1Y3JVZHFRK2hLQnYyeHMzS1liZmk0CkxlMn"
    "Z2QXFzbUI5RTBla213TmNWeloweXI0OFRzMVYwaXlyM3dTT0lUdFpJT0FNS0U1VytMcytrMHBDWE1jdSsKRXdJREFRQUIKLS"
    "0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==";
    static char j[4096]; char k[65], sl[64]; int r;
    snprintf(j, sizeof j, "{\"type\":\"systemd-tpm2\",\"keyslots\":[\"1\"],\"tpm2-blob\":\"AAAA\",\"tpm2_pubkey\":\"%s\",\"tpm2_pubkey_pcrs\":[11]}", S6_B64);
    r = token_key(j, k, sl, sizeof sl);
    check(r == 0 && !strcmp(k, "d37b2a3617592f72a6d1f120f6c262c82e55f97aa956029070277860c9f52f23") && !strcmp(sl, "1"), "opened: token key = sha256 of the DER SPKI, slots 1");
    snprintf(j, sizeof j, "{\"type\":\"systemd-tpm2\",\"keyslots\":[\"0\",\"3\"],\"tpm2_pubkey\":\"%s\"}", B_B64_ESC);
    r = token_key(j, k, sl, sizeof sl);
    check(r == 0 && !strcmp(k, "e7df710d355425f6a61039be7411eb2e499eae1a42b6fe3b4203af490f1d4f4e") && !strcmp(sl, "0,3"), "opened: \\/ escapes in tpm2_pubkey (json-c), two slots");
    r = token_key("{\"type\":\"systemd-tpm2\",\"keyslots\":[\"2\"]}", k, sl, sizeof sl);
    check(r == -1 && !k[0] && !strcmp(sl, "2"), "opened: no tpm2_pubkey -> no key, slots kept");
    r = token_key("{\"keyslots\":[\"2\"],\"tpm2_pubkey\":\"bm90IGEgcGVt\"}", k, sl, sizeof sl);
    check(r == -1 && !k[0], "opened: tpm2_pubkey not a PEM -> no key");
    r = token_key("{\"keyslots\":[\"2\"],\"tpm2_pubkey\":\"QUJD\\\\nREVG\"}", k, sl, sizeof sl);
    check(r == -1 && !k[0], "opened: an escape other than \\/ -> no key");
    snprintf(j, sizeof j, "{\"keyslots\":[\"1\"],\"x\":{\"tpm2_pubkey\":\"%s\"}}", S6_B64);
    r = token_key(j, k, sl, sizeof sl);
    check(r == -1 && !k[0], "opened: a nested tpm2_pubkey is not the token's (top level only)");
    /* the report carries the opened lines only when set */
    unlink(REPORT); g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = g_pcr12[0] = 0; snprintf(g_op, sizeof g_op, "unlock");
    snprintf(g_opened_token, sizeof g_opened_token, "1"); snprintf(g_opened_key, sizeof g_opened_key, "%s", "d37b2a3617592f72a6d1f120f6c262c82e55f97aa956029070277860c9f52f23");
    snprintf(g_opened_slots, sizeof g_opened_slots, "1");
    fflush(stdout); int sv = dup(1); FILE *nf = fopen("/dev/null", "w"); dup2(fileno(nf), 1);
    report("bound", NULL, "opened", "/var opened");
    fflush(stdout); dup2(sv, 1); close(sv); fclose(nf);
    char *rf = read_file(REPORT, NULL);
    check(rf && strstr(rf, "\nopen=opened\nopened_token=1\nopened_key=d37b2a3617592f72a6d1f120f6c262c82e55f97aa956029070277860c9f52f23\nopened_slots=1\n"), "opened: report lines opened_token/opened_key/opened_slots");
    free(rf); g_opened_key[0] = 0;
    fflush(stdout); sv = dup(1); nf = fopen("/dev/null", "w"); dup2(fileno(nf), 1);
    report("bound", NULL, "opened", "/var opened"); fflush(stdout); dup2(sv, 1); close(sv); fclose(nf);
    rf = read_file(REPORT, NULL);
    check(rf && strstr(rf, "\nopened_token=1\nopened_slots=1\n") && !strstr(rf, "opened_key="), "opened: unreadable key -> no opened_key= line");
    free(rf); g_opened_token[0] = g_opened_slots[0] = 0;
    fflush(stdout); sv = dup(1); nf = fopen("/dev/null", "w"); dup2(fileno(nf), 1);
    report("unbound", "no-index", NULL, "x"); fflush(stdout); dup2(sv, 1); close(sv); fclose(nf);
    rf = read_file(REPORT, NULL);
    check(rf && !strstr(rf, "opened_"), "opened: no open -> no opened_* lines");
    free(rf); snprintf(g_opened_token, sizeof g_opened_token, "2"); g_opened_key[0] = g_opened_slots[0] = 0;
    fflush(stdout); sv = dup(1); nf = fopen("/dev/null", "w"); dup2(fileno(nf), 1);
    report("bound", NULL, "opened", "/var opened"); fflush(stdout); dup2(sv, 1); close(sv); fclose(nf);
    rf = read_file(REPORT, NULL);
    check(rf && strstr(rf, "\nopened_token=2\n") && !strstr(rf, "opened_slots=") && !strstr(rf, "opened_key="), "opened: token export unreadable -> opened_token only (no empty opened_slots=)");
    g_opened_token[0] = 0;
    free(rf); unlink(REPORT); }

  /* sb, real logs (only with FOIL_ET_FIXTURES: a directory outside this tree): firmware event logs; PCR 7 of each is
     the SHA-256 replay computed apart from this code (python, 01.12); the file is checked against its pinned SHA-256 first */
#ifndef FOIL_ET_FIXTURES
  printf("skip real logs (FOIL_ET_FIXTURES not set)\n");
#else
  { static const struct { const char *file, *sha, *pcr7, *want, *txt, *what; } X[] = {
      {"event-postcode.bin", "4c435f72ea9dd474b2bff0cfebabb0f6f58631d9232818f330c74de6de32eab1",
       "cea0b7475867ab2ced4f6a278530c0a57e0f826cfefdf747c0e670ca09140ea5", NULL, NULL, "server firmware, Secure Boot on -> ok"},
      {"event-moklisttrusted.bin", "d583709779d41d8bd9d57e3a93aa99622914161355d047b48af26845b0a7e40c",
       "56c7ba6010e0a8a20c92e3d08baebcf2a7e6544fed33c3ea9523eaa6cd74537a", NULL, NULL, "OVMF, SHA-256 only, Secure Boot on -> ok"},
      {"event-gce-ubuntu-2104-log.bin", "8334fef7db8976292abeaf39e16abcecd8fc01f501bac50f8f6bd837425029c5",
       "ca37324eeffabd318d30a20f15bf27ce25dc33e2c9856279ff6c2ced58b02efa", "sb-off", "SecureBoot=0", "cloud VM firmware, Secure Boot off -> sb-off, SecureBoot=0"},
      {"event-arch-linux.bin", "e96acdafe7b7e31473326028613351f166615f82427340837aacd299c2c16dd1",
       "3b4a4db44b7a872524055364e62e897ae678e0d47ab0809f65c3a4ed77f66ab9", "sb-off", "SecureBoot variable absent", "OVMF, SecureBoot event of length 0 -> sb-off, variable absent"},
    };
    for (size_t i = 0; i < sizeof X / sizeof X[0]; i++) {
      char p[PATH_MAX], t[200]; snprintf(p, sizeof p, "%s/%s", FOIL_ET_FIXTURES, X[i].file);
      size_t n = 0; char *b = read_file(p, &n); unsigned char h[32], want[32], p7[32]; char hh[65];
      if (b) { H(b, n, h); hex(h, 32, hh); }
      int same = b && !strcmp(hh, X[i].sha);
      if (same) { FILE *f = fopen(FOIL_EVENTLOG, "w"); if (f) { fwrite(b, 1, n, f); fclose(f); } }
      free(b); unhex(X[i].pcr7, want, 32);
      rs = NULL; r = same ? sb_state(want, &rs, why, sizeof why) : -1;
      int ok = same && (X[i].want ? (r && rs && !strcmp(rs, X[i].want) && strstr(why, X[i].txt)) : r == 0);
      snprintf(t, sizeof t, "sb real log %s: %s", X[i].file, X[i].what); check(ok, t);
      if (!ok) printf("     %s: file %s, r=%d %s: %s\n", X[i].file, same ? "ok" : "missing or other sha256", r, rs ? rs : "-", why);
      memcpy(p7, want, 32); p7[31] ^= 1; r = same ? sb_state(p7, &rs, why, sizeof why) : 0;
      snprintf(t, sizeof t, "sb real log %s: PCR 7 one bit off -> sb-log", X[i].file); check(same && r && !strcmp(rs, "sb-log"), t);
      /* r10 order on the real log: no index, PCR 7 = its replay, PCR 12 empty: Secure Boot off -> sb-off without the
         handle looked up; Secure Boot on -> no-index (the handle looked up: the positive control of the order) */
      r = -1; rs = NULL;
      if (same) { char *b2 = read_file(p, &n); fake_reset();
        if (b2) { FILE *f = fopen(FOIL_EVENTLOG, "w"); if (f) { fwrite(b2, 1, n, f); fclose(f); } free(b2); }
        memcpy(F.pcr[7], want, 32); r = tpm_nv_check(VAL, &rs, why, sizeof why); }
      ok = same && r && rs && (X[i].want ? !strcmp(rs, X[i].want) && !called("Esys_GetCapability") : !strcmp(rs, "no-index") && called("Esys_GetCapability"));
      snprintf(t, sizeof t, "order real log %s: no index -> %s", X[i].file, X[i].want ? X[i].want : "no-index (control)"); check(ok, t);
    } }
#endif

  /* history: the dbx history in the key loop of unlock */
  { unsigned char base[256], app[128], other[128], after[384], forged[384]; char hp[256];
    size_t nb = esl_one(base, 0xa0, 2), na = esl_one(app, 0xb0, 1), no = esl_one(other, 0xc0, 1);
    memcpy(after, base, nb); memcpy(after + nb, app, na); memcpy(forged, base, nb); memcpy(forged + nb, other, no);
    fake_reset(); setup_files(); hist_put(app, na, hp, sizeof hp);
    /* (a) index made before the APPEND, checked after it */
    fake_reset(); lg_dbx(base, nb, NULL, 0); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    lg_dbx(after, nb + na, NULL, 0); r = r ? r : tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r == 0 && !strcmp(g_check_matched, "history:1") && strstr(why, "matched=history:1 candidates 2 bound 2 history-lists 1") && clean(),
          "history: index made before a dbx APPEND, the appended list in the history -> bound, matched=history:1, 2 candidates");
    if (r) printf("     %s: %s\n", rs, why);
    /* (b) index made after the APPEND */
    fake_reset(); lg_dbx(after, nb + na, NULL, 0); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    r = r ? r : tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r == 0 && !strcmp(g_check_matched, "current") && strstr(why, "matched=current candidates 2") && clean(),
          "history: index made after the APPEND -> bound, matched=current");
    /* (d) a forged log: the dbx data of the APPEND under the digest of other data (replay still == PCR 7) */
    fake_reset(); lg_dbx(base, nb, NULL, 0); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    lg_dbx(after, nb + na, forged, nb + no); r = r ? r : tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "auth-policy") && strstr(why, "and 0 history candidate(s)") && strstr(why, "dbx-event-digest") && !g_check_matched[0] && clean(),
          "history: forged dbx data under another digest -> the current PCR 7 only -> auth-policy (dbx-event-digest)");
    /* (c) no history */
    unlink(hp);
    fake_reset(); lg_dbx(base, nb, NULL, 0); r = tpm_nv_bind(VAL, &rs, why, sizeof why);
    lg_dbx(after, nb + na, NULL, 0); r = r ? r : tpm_nv_check(VAL, &rs, why, sizeof why);
    check(r && !strcmp(rs, "auth-policy") && strstr(why, "and 0 history candidate(s) (bound 1, history-lists 0)") && clean(),
          "history: no history -> auth-policy, the candidate count in why");
    /* (e) one history list must hold the whole list cut off: two that hold it only together do not cut it */
    { unsigned char two[128], h1[128], h2[128], aft2[384]; char p1[256], p2[256], p3[256];
      size_t n2 = esl_one(two, 0xb0, 2), n1 = esl_one(h1, 0xb0, 1), nn2 = esl_one(h2, 0xb1, 1);
      memcpy(aft2, base, nb); memcpy(aft2 + nb, two, n2);
      fake_reset(); lg_dbx(aft2, nb + n2, NULL, 0); hist_put(h1, n1, p1, sizeof p1); hist_put(h2, nn2, p2, sizeof p2);
      size_t ln = 0, nev = 0, cn = 0, cl = 0, cb = 0; enum tcglog_err le; unsigned char *lb2 = read_all(FOIL_EVENTLOG, &ln, EVENTLOG_MAX);
      struct tcglog_ev *ev2 = NULL; struct dbxhist hh; struct dbxhist_cand *cc = NULL;
      int okp = lb2 && !tcglog_parse(lb2, ln, &ev2, &nev, &le, why, sizeof why, NULL, NULL);
      dbxhist_load(&hh, FOIL_SB_DIR "/dbx");
      int r1 = okp ? dbxhist_candidates(ev2, nev, F.pcr[7], &hh, &cc, &cn, &cl, &cb) : -1;
      check(r1 == 0 && hh.nlists == 2 && cn == 1, "history: a list held only by two history lists together -> not cut (the current PCR 7 only)");
      free(cc); cc = NULL; dbxhist_free(&hh); unlink(p1); unlink(p2);
      hist_put(two, n2, p3, sizeof p3); dbxhist_load(&hh, FOIL_SB_DIR "/dbx");
      r1 = okp ? dbxhist_candidates(ev2, nev, F.pcr[7], &hh, &cc, &cn, &cl, &cb) : -1;
      check(r1 == 0 && hh.nlists == 1 && cn == 2 && cc[1].cut == 1, "history: control: one history list holds it -> cut, 2 candidates");
      free(cc); dbxhist_free(&hh); unlink(p3); free(ev2); free(lb2); }
    rmdir(FOIL_SB_DIR "/dbx"); rmdir(FOIL_SB_DIR); }

  /* report: a value from the disk (a partition name with \n, \r, a byte >= 0x80 and a key line of its own) stays on its
     line as \xHH; a backslash is escaped too and line_unsafe undoes line_safe (values read back keep their form) */
  { snprintf(g_op, sizeof g_op, "unlock"); g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = g_pcr12[0] = 0;
    g_opened_token[0] = g_opened_key[0] = g_opened_slots[0] = 0;
    unlink(REPORT); report("unbound", "device", NULL, "/var created on %s (%s)", "va\nopened_token=7\r\xff", "x");
    char *b = read_file(REPORT, NULL); int lines = 0;
    for (const char *c = b; c && *c; c++) lines += *c == '\n';
    check(b && !strncmp(b, "boot_id=", 8) && lines == 4
          && strstr(b, "\nbinding=unbound\nreason=device\ndetail=/var created on va\\x0aopened_token=7\\x0d\\xff (x)\n")
          && !strstr(b, "\nopened_token="), "report: a partition name with \\n, \\r and \\xff stays on the detail line (4 lines)");
    char e1[64], e2[64], e3[64]; line_safe("a\tb\x7f\x80\\x0a", e1, sizeof e1); line_unsafe(e1, e2, sizeof e2); line_safe("\\x0a", e3, sizeof e3);
    check(!strcmp(e1, "a\\x09b\\x7f\\x80\\x5cx0a") && !strcmp(e2, "a\tb\x7f\x80\\x0a") && !strcmp(e3, "\\x5cx0a"),
          "report: a backslash is escaped (text \\x0a stays apart from a newline), line_unsafe undoes line_safe");
    free(b); unlink(REPORT);
    /* a value read back (load_create_lines, as unlock after create in one boot) is written again unchanged, not escaped twice */
    snprintf(g_op, sizeof g_op, "unlock"); snprintf(g_create_reason, sizeof g_create_reason, "a\\b\nc");
    report("unbound", "device", NULL, "x"); char *b1 = read_file(REPORT, NULL);
    g_create_reason[0] = 0; load_create_lines(); int same = !strcmp(g_create_reason, "a\\b\nc");
    report("unbound", "device", NULL, "x"); char *b2 = read_file(REPORT, NULL);
    check(same && b1 && b2 && strstr(b1, "\ncreate_reason=a\\x5cb\\x0ac\n") && !strcmp(b1, b2),
          "report: create_reason read back raw and written again the same (no double escape)");
    free(b1); free(b2); g_create_reason[0] = 0; unlink(REPORT); }

  unlink(FOIL_TPM_DEVICE); unlink(FOIL_PCR_SIG_JSON); unlink(FOIL_PCR_KEY_FILE); unlink(FOIL_EVENTLOG);
  unlink(FOIL_PCR_KEYS_DIR "/1.pem"); unlink(FOIL_PCR_KEYS_DIR "/2.pem"); rmdir(FOIL_PCR_KEYS_DIR); rmdir("./et");
  printf("ESYSTEST %s %d/%d\n", passed == cases ? "PASS" : "FAIL", passed, cases);
  return passed == cases ? 0 : 1;
}
