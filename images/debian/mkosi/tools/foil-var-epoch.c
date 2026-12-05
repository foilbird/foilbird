/* SPDX-License-Identifier: Apache-2.0
 * foil-var-epoch: key slots of the TPM-bound /var per PCR-signing epoch (docs/disk-encryption.md).
 * Run by foil-var-epoch@<op>-<version>.service, which the node agent starts over D-Bus; the agent passes only the
 * release version. Nothing it wrote is trusted: the staged release is copied into a private directory, its SHA256SUMS
 * is checked with the release key from /usr (verity) and the UKI against it; key and epoch come from that copy.
 *
 *   enroll-<v>  staged release <v> (/var/lib/foil-agent/staging/current): add a TPM2 slot for its PCR key, if its epoch
 *               is newer than the booted one. Idempotent.
 *   raise-<v>   booted release <v>, committed (/var/lib/foilbird/committed/<v>), with a record of this boot's early phase
 *               (verdict ok, a token of the booted key with our policy opened /var there; no TPM test after sysinit): wipe the TPM2 slots of the PCR keys of
 *               older epochs and of keys of unknown epoch (enroll records every key before its slot, so an unknown key
 *               was not enrolled by us), then write /var/lib/foilbird/min_version = FOILBIRD_MIN_VERSION of the booted
 *               release. Slots of newer epochs (enrolled for a staged release) stay. Idempotent.
 *   sync-booted at every boot after /var is open: remove orphaned tokens, finish an interrupted enroll, write
 *               var-epochs. Wipes no slot of a finished enroll; unknown TPM2 slots are reported, not wiped. Then tests
 *               that the TPM no longer opens /var after the sysinit phase (/run/foilbird/var-epoch/runtime, below).
 *   early       foil-var-selfenroll.service, every boot, after /var is open and before the sysinit boot phase is
 *               measured: the only phase whose PCR 11 the booted UKI signs (--pcr-phases=early), so the only one in
 *               which the TPM opens /var. Tests which tokens of the booted PCR key open /var; if none of our policy
 *               does, adds one for the booted key (self-enrollment: the first boot of a release of a new epoch, /var
 *               opened by the previous epoch's token) and tests it. Writes the verdicts to /run/foilbird/var-epoch/early
 *               for raise (which then does not ask the TPM after sysinit). Same intent journal as enroll. Then, with a
 *               token of ours open, the step of a dbx update posted in /var/lib/foilbird/dbx-intent (below, "dbx").
 * Every run rewrites /run/foilbird/var-epoch/slots (read by the agent): what is outside the wanted set and what this run
 * removed. Slots without a token (a password, a recovery key) are only reported, until ADR 0010 marks the recovery slot.
 * Intent journal: systemd-cryptenroll adds the keyslot first and the token second; enroll first writes
 * /var/lib/foilbird/enrolling (epoch, key slots before). A run that finds it wipes every tokenless slot not listed there
 * (the keyslot of the interrupted enroll), then removes the journal.
 *   dbx-<sha256> the running system, operator API (PostSecureBootUpdate): post a dbx update. Checks only, then the intent
 *               journal /var/lib/foilbird/dbx-intent at step intent; the early phase of the next boot does the update
 *               ("dbx" below). Every check is a refusal literal with nothing written.
 *   db-<sha256> refused: db-not-in-alpha5 (only dbx is updated in this release line), nothing written.
 *   dbxgate-booted  read-only, before StageUpdate: refused dbx-pending while a dbx update is open.
 *   dbxcommit-<v>   booted and committed release <v> (foil-var-dbx-commit.service): after the reboot onto a written dbx
 *               update, keep T' (it opened /var in this boot's early phase), wipe T, close the journal. Raise without its
 *               epoch parts: no floor write, no wipe of other epochs.
 *   stage-<v>   for foil-install@<v>: copy the staged release out of the agent's reach into
 *               /var/lib/foilbird/staged/<v>, check the copy (signature, every file listed with its hash, UKI version) and
 *               the floor (<v> >= max(/var/lib/foilbird/min_version, booted FOILBIRD_MIN_VERSION)); the installer installs the copy.
 * Declarative: the wanted set is {TPM2 slots of epochs >= the booted one} plus every slot that is not a TPM2 slot
 * (recovery). enroll, raise and sync first bring the header to it as far as it is safe: systemd-tpm2 tokens without a
 * live key slot (a power loss inside a wipe) are removed; the slot /var was opened with is never wiped (only the
 * booted key can open it: the booted UKI signs PCR 11 with its own key only). They finish by writing
 * /var/lib/foilbird/var-epochs (epochs with a working slot) and /run/foilbird/var-epoch/<op>-<v>.result.
 * A /var that is not LUKS2 is not an error: nothing to do, exit 0.
 * No shell: helpers (cryptsetup, systemd-cryptenroll, gpg, sha256sum) are run with fork/exec. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "foil-tpm-policy.h"
#include "foil-efivar.h"   /* dbx: the APPEND model, the PCR 7 prediction, the one write (with foil-tcglog.h, foil-sha256.h) */

#ifndef DEV
#define DEV "/dev/disk/by-partlabel/var"
#endif
#ifndef ST
#define ST "/var/lib/foilbird"
#endif
#define KEYS ST "/epoch-keys"
#define STAGING "/var/lib/foil-agent/staging/current"
#define STAGED ST "/staged"
#define KEYRING "/usr/lib/systemd/import-pubring.gpg"
#ifndef OWNKEY
#define OWNKEY "/usr/lib/foilbird/pcr-key.pem"
#endif
#ifndef OSREL
#define OSREL "/usr/lib/os-release"
#endif
#ifndef RUNDIR   /* foil-var-epoch-test.c points these at its own tree */
#define RUNDIR "/run/foilbird"
#endif
#define RESDIR RUNDIR "/var-epoch"
#define MAXTOK 32
#if defined(FOIL_VAR_EPOCH_TEST) && !defined(ESP_LINUX)
#error "a test build of foil-var-epoch.c must point ESP_LINUX at its own tree"
#endif
#ifndef ESP_LINUX
#define ESP_LINUX "/boot/EFI/Linux"   /* installed UKIs (automount) */
#endif
#define UKI_PREFIX "foilbird-deb_"      /* ImageId_ (mkosi.conf, 70-uki-name.conf) */
/* Policy of our TPM2 slots: what enroll passes to systemd-cryptenroll and what raise requires of the token it keeps.
   Defined once in foil-tpm-policy.h, which foil-var-bind (first boot) uses too: PCR 7 + PCR 12 "nothing measured" in the
   sha256 bank + the PCR 11 policy signed by the release's PCR key. */

static char op[16], ver[64], resfile[PATH_MAX], tmpdir[64];   /* tmpdir: only the mkdtemp template below (26 B) */
static char g_post_sha[65];   /* ops dbx / db: the payload's sha256 (ver is "booted" then) */
static char g_bv[64];         /* the booted IMAGE_VERSION, once read (the dbx journal's posted_on) */
static void write_report(void);
static int g_report;   /* tokens loaded: result() also writes RESDIR/slots */
static int g_probe;    /* a child checking the staged release for raise; result() only exits, non-zero */
static char g_own[2048]; static long g_booted;   /* the booted PCR key (body) and epoch, once read */
static char g_staged_key[2048], g_staged_ver[64]; static long g_staged_ep = -1;   /* the verified staged release */
static int g_staged_ok;   /* staging/current verified (any epoch); its key is kept only above the booted epoch */

static void say(const char *fmt, ...) {
  va_list a; va_start(a, fmt); fputs("foil-var-epoch: ", stdout); vprintf(fmt, a); putchar('\n'); va_end(a); fflush(stdout);
}
static void result(const char *res, const char *fmt, ...) { /* one line for the agent, then exit */
  char d[1024]; va_list a; va_start(a, fmt); vsnprintf(d, sizeof d, fmt, a); va_end(a);
  if (g_probe) { say("staged release check: %s: %s", res, d); _exit(strcmp(res, "ok") ? 1 : 0); }
  say("%s: %s", res, d);
  mkdir(RUNDIR, 0755); mkdir(RESDIR, 0755);
  FILE *f = fopen(resfile, "w");
  if (f) { fprintf(f, "result=%s\ndetail=%s\n", res, d); fclose(f); }
  if (g_report) write_report();
  if (tmpdir[0]) { char *argv[] = {"/usr/bin/rm", "-rf", "--", tmpdir, NULL}; pid_t p = fork();
    if (p == 0) { execv(argv[0], argv); _exit(127); } if (p > 0) waitpid(p, NULL, 0); }
  exit(strcmp(res, "error") && strcmp(res, "refused") ? 0 : 1);
}

/* run argv; stdout captured into *out (NUL-terminated, malloc'd) unless out is NULL; stderr goes to the journal */
static int run(char *const argv[], char **out) {
  int fd[2]; if (out && pipe(fd)) return -1;
  pid_t p = fork(); if (p < 0) return -1;
  if (p == 0) {
    if (out) { dup2(fd[1], 1); close(fd[0]); close(fd[1]); }
    execv(argv[0], argv); _exit(127);
  }
  if (out) {
    close(fd[1]); size_t n = 0, cap = 8192; char *b = malloc(cap); ssize_t r;
    while ((r = read(fd[0], b + n, cap - n - 1)) > 0) { n += r; if (cap - n < 4096) b = realloc(b, cap *= 2); }
    close(fd[0]); b[n] = 0; *out = b;
  }
  int st; if (waitpid(p, &st, 0) < 0) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
/* run argv with LC_ALL=C; its stderr captured into err (NUL-terminated, the first sz-1 bytes; the rest is read and dropped);
   stdout goes to the journal */
static int run_err(char *const argv[], char *err, size_t sz) {
  int fd[2]; err[0] = 0; if (pipe(fd)) return -1;
  pid_t p = fork(); if (p < 0) { close(fd[0]); close(fd[1]); return -1; }
  if (p == 0) { dup2(fd[1], 2); close(fd[0]); close(fd[1]); setenv("LC_ALL", "C", 1); execv(argv[0], argv); _exit(127); }
  close(fd[1]); size_t n = 0; ssize_t r; char b[512];
  while ((r = read(fd[0], b, sizeof b)) > 0) { size_t c = (size_t)r; if (c > sz - 1 - n) c = sz - 1 - n; memcpy(err + n, b, c); n += c; }
  close(fd[0]); err[n] = 0;
  int st; if (waitpid(p, &st, 0) < 0) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
#ifdef FOIL_VAR_EPOCH_TEST   /* the test answers cryptsetup and systemd-cryptenroll itself */
static int t_run(char *const argv[], char **out);
#define run(a, o) t_run(a, o)
static int t_run_err(char *const argv[], char *err, size_t sz);
#define run_err(a, e, s) t_run_err(a, e, s)
#endif

static char *read_file(const char *path, size_t *len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return NULL;
  struct stat s; if (fstat(fd, &s) || !S_ISREG(s.st_mode)) { close(fd); return NULL; }
  char *b = malloc(s.st_size + 1); size_t n = 0; ssize_t r;
  while (n < (size_t)s.st_size && (r = read(fd, b + n, s.st_size - n)) > 0) n += r;
  close(fd); if (n != (size_t)s.st_size) { free(b); return NULL; }
  b[n] = 0; if (len) *len = n; return b;
}
static int write_atomic(const char *path, const void *data, size_t len) { /* temp + fsync + rename + fsync dir */
  char t[PATH_MAX]; snprintf(t, sizeof t, "%s.tmp", path);
  int fd = open(t, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644); if (fd < 0) return -1;
  if (write(fd, data, len) != (ssize_t)len || fsync(fd)) { close(fd); unlink(t); return -1; }
  close(fd); if (rename(t, path)) { unlink(t); return -1; }
  char d[PATH_MAX]; snprintf(d, sizeof d, "%s", path); char *s = strrchr(d, '/'); if (s) *s = 0;
  int dfd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC); if (dfd >= 0) { fsync(dfd); close(dfd); }
  return 0;
}
static int copy_file(const char *from, const char *to) { size_t n; char *b = read_file(from, &n); if (!b) return -1;
  int r = write_atomic(to, b, n); free(b); return r; }

/* KEY=value from an os-release text (quotes stripped) */
static int osrel_get(const char *txt, const char *key, char *out, size_t sz) {
  size_t kl = strlen(key);
  for (const char *l = txt; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
    if (!strncmp(l, key, kl) && l[kl] == '=') {
      const char *v = l + kl + 1, *e = strchr(v, '\n'); size_t n = e ? (size_t)(e - v) : strlen(v);
      if (n && (*v == '"' || *v == '\'')) { v++; n -= (n >= 2 && (v[n - 2] == '"' || v[n - 2] == '\'')) ? 2 : 1; }
      if (n >= sz) return -1;
      memcpy(out, v, n); out[n] = 0; return 0;
    }
  }
  return -1;
}
static int is_number(const char *s) { if (!*s || strlen(s) > 9) return 0; for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0; return 1; }

/* PE/COFF section by name (UKI: .osrel, .pcrpkey) */
static char *pe_section(const unsigned char *b, size_t len, const char *name, size_t *out) {
  if (len < 0x40 || b[0] != 'M' || b[1] != 'Z') return NULL;
  uint32_t pe = b[0x3c] | b[0x3d] << 8 | b[0x3e] << 16 | (uint32_t)b[0x3f] << 24;
  if (pe > len - 24 || memcmp(b + pe, "PE\0\0", 4)) return NULL;
  unsigned ns = b[pe + 6] | b[pe + 7] << 8, opt = b[pe + 20] | b[pe + 21] << 8;
  size_t t = pe + 24 + opt;
  for (unsigned i = 0; i < ns; i++, t += 40) {
    if (t + 40 > len) return NULL;
    char n[9] = {0}; memcpy(n, b + t, 8);
    if (strcmp(n, name)) continue;
    uint32_t vs = *(uint32_t *)(b + t + 8), rs = *(uint32_t *)(b + t + 16), ro = *(uint32_t *)(b + t + 20);
    size_t s = vs && vs < rs ? vs : rs; if (ro > len || s > len - ro) return NULL;
    char *r = malloc(s + 1); memcpy(r, b + ro, s); r[s] = 0;
    while (s && r[s - 1] == 0) r[--s] = 0;
    *out = s; return r;
  }
  return NULL;
}

/* a PEM public key reduced to its base64 body (whitespace removed), for comparisons */
static void pem_body(const char *pem, char *out, size_t sz) {
  size_t n = 0; const char *p = strstr(pem, "-----BEGIN"); if (p) p = strchr(p, '\n'); if (!p) { *out = 0; return; }
  for (p++; *p && strncmp(p, "-----END", 8); p++) if (!isspace((unsigned char)*p) && n + 1 < sz) out[n++] = *p;
  out[n] = 0;
}
static int b64val(int c) { return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1; }
static size_t b64dec(const char *in, char *out, size_t sz) {
  size_t n = 0; unsigned acc = 0; int bits = 0;
  for (; *in && *in != '='; in++) { int v = b64val((unsigned char)*in); if (v < 0) continue;
    acc = acc << 6 | v; bits += 6; if (bits >= 8) { bits -= 8; if (n + 1 < sz) out[n++] = acc >> bits & 0xff; } }
  out[n] = 0; return n;
}

/* --- LUKS2 tokens */
struct tok { int id, nks, ks[8], ours; char key[2048]; };   /* ours: JSON policy = our enroll (tok_params_ours) */
static struct tok toks[MAXTOK]; static int ntok;
static int slots[64], nslots, refd[64], nrefd;   /* key slots; key slots named by any token (of any type) */
/* tokens of any other type: root can add one ("cryptsetup token import") to hide a slot from tokenless_slots */
static int ftok[MAXTOK], nftok, fref[64], nfref, fks[MAXTOK][8], nfks[MAXTOK];   /* fks: key slots per foreign token */
static char slot_salt[64][64];   /* first line of each key slot's Salt (luksDump), by slot number: identity for WIPING */

/* raw text of the value of a TOP-LEVEL "key" of a JSON object, spaces outside strings dropped; "" if absent. Top level only:
   root writes the token JSON and could put a nested {"tpm2-pcrs":[7]} before the real key; systemd reads the top level.
   cryptsetup re-serializes token JSON through json-c, so a key occurs once per object. */
static void json_raw(const char *j, const char *key, char *out, size_t sz) {
  out[0] = 0; int d = 0; size_t kl = strlen(key);
  for (const char *p = j; *p; p++) {
    if (*p == '"') {   /* a string: at depth 1 followed by ':' it is a top-level key */
      const char *st = ++p; while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
      if (!*p) return;
      const char *q = p + 1; while (isspace((unsigned char)*q)) q++;
      if (d == 1 && *q == ':' && (size_t)(p - st) == kl && !strncmp(st, key, kl)) {
        size_t o = 0; int dd = 0, in = 0;
        for (q++; *q && o + 1 < sz; q++) {
          if (in) { out[o++] = *q; if (*q == '\\' && q[1] && o + 1 < sz) out[o++] = *++q; else if (*q == '"') in = 0; continue; }
          if (*q == '"') in = 1;
          else if (*q == '[' || *q == '{') dd++;
          else if (*q == ']' || *q == '}') { if (!dd) break; dd--; }
          else if (*q == ',' && !dd) break;
          if (!isspace((unsigned char)*q)) out[o++] = *q;
        }
        out[o] = 0; return;
      }
      continue;
    }
    if (*p == '{' || *p == '[') d++;
    else if (*p == '}' || *p == ']') d--;
  }
}
/* The JSON policy is what our enroll writes. The TPM test (tok_opens) proves the blob matches its JSON (the plugin
   builds the policy session from the JSON); this proves the JSON is ours: PCR 7 and 12 bound in the sha256 bank, pubkey on PCR 11,
   no PIN/pcrlock (foil-tpm-policy.h). */
static int tok_params_ours(const char *j) {
  char v[64];
  json_raw(j, "tpm2-pcrs", v, sizeof v); if (strcmp(v, FOIL_TOKEN_PCRS_JSON)) return 0;
  json_raw(j, "tpm2-pcr-bank", v, sizeof v); if (strcmp(v, FOIL_TOKEN_BANK_JSON)) return 0;
  json_raw(j, "tpm2_pubkey_pcrs", v, sizeof v); if (strcmp(v, FOIL_TOKEN_PUBKEY_PCRS_JSON)) return 0;
  json_raw(j, "tpm2-pin", v, sizeof v); if (*v && strcmp(v, "false")) return 0;
  json_raw(j, "tpm2_pcrlock", v, sizeof v); if (*v && strcmp(v, "false")) return 0;
  return 1;
}

static int load_tokens(void) {
  char *d = NULL; char *a1[] = {"/usr/sbin/cryptsetup", "luksDump", DEV, NULL};
  if (run(a1, &d)) { free(d); return -1; }
  ntok = nslots = nrefd = nftok = nfref = 0; int sec = 0, cur_foreign = 0, cur_slot = -1;
  memset(slot_salt, 0, sizeof slot_salt);
  for (char *l = strtok(d, "\n"); l; l = strtok(NULL, "\n")) {
    if (!strncmp(l, "Keyslots:", 9)) { sec = 1; continue; }
    if (!strncmp(l, "Tokens:", 7)) { sec = 2; continue; }
    if (!isspace((unsigned char)*l)) { sec = 0; continue; }
    int id; char type[64];
    if (sec == 2 && sscanf(l, " Keyslot: %d", &id) == 1) {
      if (nrefd < 64) refd[nrefd++] = id;
      if (cur_foreign && nfref < 64) fref[nfref++] = id;
      if (cur_foreign && nftok && nfks[nftok - 1] < 8) fks[nftok - 1][nfks[nftok - 1]++] = id;
      continue; }
    if (sec == 1 && cur_slot >= 0 && cur_slot < 64 && !slot_salt[cur_slot][0] && !strncmp(l, "\tSalt:", 6)) {
      size_t o = 0; for (const char *q = l + 6; *q && o + 1 < sizeof slot_salt[0]; q++) if (isxdigit((unsigned char)*q)) slot_salt[cur_slot][o++] = *q;
      continue; }
    if (l[0] != ' ' || l[1] != ' ' || !isdigit((unsigned char)l[2]) || sscanf(l, " %d: %63s", &id, type) != 2) continue;
    if (sec == 1 && nslots < 64) { slots[nslots++] = id; cur_slot = id; }   /* "  <n>: luks2"; detail lines start with a tab */
    if (sec == 2) { cur_foreign = strcmp(type, "systemd-tpm2") != 0;
      if (!cur_foreign && ntok < MAXTOK) toks[ntok++].id = id;
      if (cur_foreign && nftok < MAXTOK) { nfks[nftok] = 0; ftok[nftok++] = id; } }
  }
  free(d);
  for (int i = 0; i < ntok; i++) {
    char ids[16], *j = NULL; snprintf(ids, sizeof ids, "%d", toks[i].id);
    char *a2[] = {"/usr/sbin/cryptsetup", "token", "export", "--token-id", ids, DEV, NULL};
    if (run(a2, &j)) { free(j); return -1; }
    toks[i].nks = 0; toks[i].key[0] = 0; toks[i].ours = tok_params_ours(j);
    char v[4096];   /* top-level keys only (json_raw): what systemd reads */
    json_raw(j, "keyslots", v, sizeof v);
    for (char *p = v; *p && toks[i].nks < 8; p++)
      if (isdigit((unsigned char)*p)) { toks[i].ks[toks[i].nks++] = (int)strtol(p, &p, 10); p--; }
    json_raw(j, "tpm2_pubkey", v, sizeof v);
    if (v[0] == '"') { char *e = strchr(v + 1, '"'); if (e) { *e = 0; char pem[4096]; b64dec(v + 1, pem, sizeof pem); pem_body(pem, toks[i].key, sizeof toks[i].key); } }
    free(j);
  }
  return 0;
}
static int in_list(const int *l, int n, int v) { for (int i = 0; i < n; i++) if (l[i] == v) return 1; return 0; }
static int slot_tokenless(int s) { return !in_list(refd, nrefd, s); }
static int rep_orph[MAXTOK], nrep_orph, rep_intr[64], nrep_intr, rep_wiped[64], nrep_wiped;   /* removed by this run */
static int rep_xwiped[64], nrep_xwiped, rep_rmtok[MAXTOK], nrep_rmtok;   /* raise: extra slots wiped, tokens removed */
static int slot_exists(int s) { for (int i = 0; i < nslots; i++) if (slots[i] == s) return 1; return 0; }
static int token_live(const struct tok *t) { for (int i = 0; i < t->nks; i++) if (slot_exists(t->ks[i])) return 1; return 0; }
static const struct tok *token_for_key(const char *body) {
  for (int i = 0; i < ntok; i++) if (*body && !strcmp(toks[i].key, body) && token_live(&toks[i])) return &toks[i];
  return NULL;
}

/* a token without a live key slot can never open /var; removing it changes no slot */
static int remove_orphans(void) {
  int n = 0;
  for (int i = 0; i < ntok; i++) if (!token_live(&toks[i])) {
    char ids[16]; snprintf(ids, sizeof ids, "%d", toks[i].id);
    char *a[] = {"/usr/sbin/cryptsetup", "token", "remove", "--token-id", ids, DEV, NULL};
    int rc = run(a, NULL);
    say("token %d is a systemd-tpm2 token without a key slot (left by an interrupted wipe): remove rc=%d", toks[i].id, rc);
    if (!rc && nrep_orph < MAXTOK) rep_orph[nrep_orph++] = toks[i].id;
    n++;
  }
  if (load_tokens()) result("error", "cannot read the LUKS2 header of " DEV);
  return n;
}

/* does the TPM open /var through token <id> (and, if slot >= 0, through that key slot)? Read-only test, no activation */
static int tok_opens(int id, int slot) {
  char ids[16], ks[16]; snprintf(ids, sizeof ids, "%d", id); snprintf(ks, sizeof ks, "%d", slot);
  char *a[] = {"/usr/sbin/cryptsetup", "open", "--test-passphrase", "--token-only", "--token-id", ids,
               slot >= 0 ? "--key-slot" : DEV, slot >= 0 ? ks : NULL, slot >= 0 ? DEV : NULL, NULL};
  return run(a, NULL) == 0;
}
static int token_unassign(int id, int slot) {
  char ids[16], ks[16]; snprintf(ids, sizeof ids, "%d", id); snprintf(ks, sizeof ks, "%d", slot);
  char *a[] = {"/usr/sbin/cryptsetup", "token", "unassign", "--token-id", ids, "--key-slot", ks, DEV, NULL};
  return run(a, NULL);
}
static int wipe_slots(const int *l, int n) {   /* systemd-cryptenroll --wipe-slot=a,b; then the header is re-read */
  if (!n) return 0;
  char w[300] = "--wipe-slot="; size_t o = strlen(w);
  for (int i = 0; i < n; i++) o += snprintf(w + o, sizeof w - o, "%s%d", i ? "," : "", l[i]);
  char *wa[] = {"/usr/bin/systemd-cryptenroll", w, DEV, NULL};
  int rc = run(wa, NULL); if (load_tokens()) result("error", "cannot read the LUKS2 header of " DEV);
  return rc;
}

/* --- intent journal of enroll: "epoch=<E>\nslots=<a,b,...>\n" */
#define ENROLLING ST "/enrolling"
static void fsync_dir(const char *d) { int fd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC); if (fd >= 0) { fsync(fd); close(fd); } }
static void journal_write(long epoch) {
  char b[512]; size_t o = snprintf(b, sizeof b, "epoch=%ld\nslots=", epoch);
  for (int i = 0; i < nslots; i++) o += snprintf(b + o, sizeof b - o, "%s%d", i ? "," : "", slots[i]);
  snprintf(b + o, sizeof b - o, "\n");
  if (write_atomic(ENROLLING, b, strlen(b))) result("error", "cannot write " ENROLLING ": %m");
}
static void journal_drop(void) { if (unlink(ENROLLING) == 0) fsync_dir(ST); }
/* an enroll cut between its keyslot and its token left a tokenless keyslot that was not there before: wipe it */
static void recover_enrolling(void) {
  char *j = read_file(ENROLLING, NULL); if (!j) return;
  int before[64], nb = 0; char *l = strstr(j, "slots=");
  if (!l) { free(j); say(ENROLLING " unreadable, dropped"); journal_drop(); return; }
  for (char *q = l + 6; *q && *q != '\n'; q++) if (isdigit((unsigned char)*q) && nb < 64) { before[nb++] = (int)strtol(q, &q, 10); q--; }
  free(j);
  int w[64], nw = 0;
  for (int k = 0; k < nslots; k++) if (slot_tokenless(slots[k]) && !in_list(before, nb, slots[k])) w[nw++] = slots[k];
  if (nw) {
    int rc = wipe_slots(w, nw);
    for (int k = 0; k < nw; k++) if (slot_exists(w[k])) result("error", "interrupted enroll: wipe of key slot %d failed rc=%d, " ENROLLING " kept", w[k], rc);
    for (int k = 0; k < nw && nrep_intr < 64; k++) rep_intr[nrep_intr++] = w[k];
    say("interrupted enroll: wiped tokenless key slot(s) it had added (%d), rc=%d", nw, rc);
  } else say("interrupted enroll: no tokenless key slot added by it");
  journal_drop();
}

/* intent journal of raise's wipes: "slot=<n> salt=<hex>" per key slot it is about to wipe, written before the first
   token unassign. systemd-cryptenroll --wipe-slot drops every token naming a wiped slot, and with it that token's other
   slots (cryptenroll-wipe.c find_slot_tokens: keep_slots is empty in a wipe-only run), so before the wipe every token is
   made to name either only slots being wiped or none of them (prepare_wipe). The order cannot be wipe-then-unassign:
   libcryptsetup does not write a header whose token names a missing key slot (LUKS2_token_validate ->
   validate_keyslots_array), and cryptsetup luksKillSlot, which unassigns and wipes in one header write, wants another
   slot's passphrase when stdin is not a tty (cryptsetup.c action_luksKillSlot). A cut after an unassign can leave a slot
   being wiped tokenless (reported, never wiped otherwise); the next run wipes the listed slots that still exist, are
   tokenless and have the same salt (a slot number freed by the wipe and reused before that run is not touched). Slots
   that a cut leaves under a token (a fake token keeps its others) are not covered: the next raise wipes them again. */
#define WIPING ST "/wiping"
static void wiping_write(const int *l, int n) {
  char b[64 * 90]; size_t o = 0;
  for (int i = 0; i < n && o < sizeof b; i++) o += snprintf(b + o, sizeof b - o, "slot=%d salt=%s\n", l[i], l[i] >= 0 && l[i] < 64 ? slot_salt[l[i]] : "");
  if (write_atomic(WIPING, b, strlen(b))) result("error", "cannot write " WIPING ": %m");
}
static void wiping_drop(void) { if (unlink(WIPING) == 0) fsync_dir(ST); }
static void recover_wiping(void) {
  char *j = read_file(WIPING, NULL); if (!j) return;
  int w[64], nw = 0, n; char salt[64];
  for (char *l = strtok(j, "\n"); l; l = strtok(NULL, "\n")) {
    salt[0] = 0;
    if (sscanf(l, "slot=%d salt=%63[0-9a-f]", &n, salt) < 1 || n < 0 || n >= 64) continue;
    if (!slot_exists(n)) continue;
    if (!slot_tokenless(n)) { say("interrupted raise: journaled key slot %d is still named by a token, kept (the next raise wipes it again)", n); continue; }
    if (!salt[0] || strcmp(salt, slot_salt[n])) { say("interrupted raise: key slot %d is tokenless but not the one journaled (salt differs): kept", n); continue; }
    if (nw < 64) w[nw++] = n; }
  free(j);
  if (nw) {
    int rc = wipe_slots(w, nw);
    for (int k = 0; k < nw; k++) { if (slot_exists(w[k])) result("error", "interrupted raise: wipe of key slot %d failed rc=%d, " WIPING " kept", w[k], rc);
      if (nrep_xwiped < 64) rep_xwiped[nrep_xwiped++] = w[k]; }
    say("interrupted raise: wiped %d journaled key slot(s) left tokenless", nw);
  }
  wiping_drop();
}
#ifdef FOILBIRD_VAR_EPOCH_LAB
/* Lab builds only: the host paths of the crash points. The unit test's lab build must point them into its own tree (a
   test binary never resets the build host, reads its /run or stats its /boot/loader and /) */
#if defined(FOIL_VAR_EPOCH_TEST) && (!defined(LAB_SYSRQ) || !defined(LAB_CRASH_RUN) || !defined(LAB_VAR_DIR) || !defined(LAB_ESP_CRASH) \
    || !defined(LAB_RUN_DIR) || !defined(LAB_ESP_DIR) || !defined(LAB_ROOT_DIR))
#error "the lab build of the unit test must define LAB_SYSRQ, LAB_CRASH_RUN, LAB_VAR_DIR, LAB_ESP_CRASH, LAB_RUN_DIR, LAB_ESP_DIR and LAB_ROOT_DIR inside its own tree"
#endif
#ifndef LAB_SYSRQ
#define LAB_SYSRQ "/proc/sysrq-trigger"
#endif
#ifndef LAB_CRASH_RUN
#define LAB_CRASH_RUN "/run/foilbird-lab/crash"
#endif
/* The tags of the VM cells come from the ESP, the one place a host writes into a powered-off VM's disk without its key:
   LAB_ESP_CRASH holds one tag; early reads it once per boot, erases it and arms LAB_RUN_DIR/tag-<tag>, which the crash
   point reads and removes (lab_esp_import below). The ESP is not authenticated: only a lab build reads it. */
#ifndef LAB_RUN_DIR
#define LAB_RUN_DIR "/run/foilbird-lab"
#endif
#ifndef LAB_ESP_DIR
#define LAB_ESP_DIR "/boot/loader"
#endif
#ifndef LAB_ESP_CRASH
#define LAB_ESP_CRASH "/boot/loader/foilbird-lab.crash"
#endif
#ifndef LAB_ROOT_DIR
#define LAB_ROOT_DIR "/"
#endif
#define LAB_ARMED(t) LAB_RUN_DIR "/tag-" t
/* the hard reset of every lab crash point: "b" to LAB_SYSRQ, then wait for it. In the unit test LAB_SYSRQ is a file of
   its tree and the process ends (exit 96, a code no other test exit uses) instead of waiting */
static void lab_hard_reset(void) {
  sync();
#ifdef FOIL_VAR_EPOCH_TEST
  int fd = open(LAB_SYSRQ, O_WRONLY | O_CREAT | O_TRUNC, 0644);
#else
  int fd = open(LAB_SYSRQ, O_WRONLY);
#endif
  if (fd >= 0) { if (write(fd, "b", 1) < 0) {} close(fd); }
#ifdef FOIL_VAR_EPOCH_TEST
  fflush(NULL); _exit(96);
#else
  pause();
#endif
}
/* Lab builds only: "raise-after-unassign" armed (LAB_ARMED, from the ESP in early) resets the machine right after
   prepare_wipe, between raise's unassigns and its wipe, in whichever stage wipes first (older epochs or the booted
   epoch's reconciliation): an unassigned slot can then be tokenless, and only the WIPING journal gets it wiped by the
   next run. One shot: the armed file goes before the reset. */
static void lab_crash_after_unassign(void) {
  char *c = read_file(LAB_ARMED("raise-after-unassign"), NULL);
  if (!c || strncmp(c, "raise-after-unassign", 20)) { free(c); return; }
  free(c); unlink(LAB_ARMED("raise-after-unassign")); fsync_dir(LAB_RUN_DIR);
  say("LAB: hard reset between unassign and wipe (journal " WIPING " stays)");
  lab_hard_reset();
}
#endif
/* is key slot sl named by a kept systemd-tpm2 token of the BOOTED key (outside t, the tokens being removed)? Such a slot is
   not wiped with t (root adding our slot to an old token). A token of another type proves nothing (root writes
   any JSON: "cryptsetup token import"), so it does not protect; prepare_wipe unassigns the slot from it, then it is wiped.
   Nor does a token of another kept key (the verified staged release's): its pubkey is public, root can write a token
   with it that names an old epoch's slot, and the TPM cannot test it before that release boots. A slot that root also put
   under an old token is then wiped with it; that only costs the staged release its slot (enroll makes it again). */
static int named_by_kept(int sl, const int *t, int nt) {
  for (int j = 0; j < ntok; j++)
    if (!in_list(t, nt, toks[j].id) && !strcmp(toks[j].key, g_own) && in_list(toks[j].ks, toks[j].nks, sl)) return 1;
  return 0;
}
/* before wipe_slots(w): a token in t (being removed) keeps only slots in w, every other token (any type) none of them, so
   that systemd-cryptenroll's token cascade removes exactly the tokens in t and wipes exactly w. Journal first. */
static void prepare_wipe(const int *w, int nw, const int *t, int nt) {
  for (int i = 0; i < ntok; i++) { int drop = in_list(t, nt, toks[i].id);
    for (int k = 0; k < toks[i].nks; k++) { int sl = toks[i].ks[k];
      if (!slot_exists(sl) || in_list(w, nw, sl) == drop) continue;
      say("token %d: unassign key slot %d (%s)", toks[i].id, sl, drop ? "not wiped: kept for the token that owns it" : "wiped: the token stays");
      if (token_unassign(toks[i].id, sl)) result("error", "cannot unassign key slot %d from token %d", sl, toks[i].id); } }
  for (int i = 0; i < nftok; i++) for (int k = 0; k < nfks[i]; k++) { int sl = fks[i][k];
    if (!slot_exists(sl) || !in_list(w, nw, sl)) continue;
    say("token %d (another type): unassign key slot %d (wiped: the token stays)", ftok[i], sl);
    if (token_unassign(ftok[i], sl)) result("error", "cannot unassign key slot %d from token %d", sl, ftok[i]); }
  if (load_tokens()) result("error", "cannot read the LUKS2 header of " DEV);
#ifdef FOILBIRD_VAR_EPOCH_LAB
  if (nw) lab_crash_after_unassign();
#endif
}

/* epoch of a key body: own key -> booted epoch, else /var/lib/foilbird/epoch-keys/<E>.pem; -1 unknown */
static long epoch_of(const char *body, const char *own, long booted) {
  if (!strcmp(body, own)) return booted;
  DIR *d = opendir(KEYS); if (!d) return -1; struct dirent *e; long r = -1;
  while ((e = readdir(d))) {
    char n[256], p[PATH_MAX]; snprintf(n, sizeof n, "%s", e->d_name); char *dot = strstr(n, ".pem");
    if (!dot || dot[4]) continue;
    *dot = 0;
    if (!is_number(n)) continue;
    snprintf(p, sizeof p, KEYS "/%s.pem", n); char *t = read_file(p, NULL); if (!t) continue;
    char b[2048]; pem_body(t, b, sizeof b); free(t); if (!strcmp(b, body)) { r = atol(n); break; }
  }
  closedir(d); return r;
}
static int cmpint(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static size_t emit(char *b, size_t o, size_t sz, const char *key, int *l, int n) {   /* key=a,b,c ascending */
  qsort(l, n, sizeof *l, cmpint); o += snprintf(b + o, sz - o, "%s=", key);
  for (int i = 0; i < n; i++) o += snprintf(b + o, sz - o, "%s%d", i ? "," : "", l[i]);
  return o + snprintf(b + o, sz - o, "\n");
}
/* epoch-keys/ is a cache under /var that root can edit; it decides nothing, but what does not fit is reported: a key
   body under two epochs, or an epoch above both the booted one and the staged release's (verified in this run by raise or
   enroll; otherwise read from the staged UKI without a signature check: the report only). */
static long staged_epoch_hint(void) {
  if (g_staged_ep >= 0) return g_staged_ep;
  char src[PATH_MAX], u[PATH_MAX + 320]; if (!realpath(STAGING, src)) return -1;
  const char *b = strrchr(src, '/'); int r = snprintf(u, sizeof u, "%s/" UKI_PREFIX "%s.efi", src, b ? b + 1 : src);
  if (r < 0 || (size_t)r >= sizeof u) return -1;
  size_t n, sl; unsigned char *img = (unsigned char *)read_file(u, &n); if (!img) return -1;
  char *o = pe_section(img, n, ".osrel", &sl), se[16]; free(img); long e = -1;
  if (o && !osrel_get(o, "FOILBIRD_PCR_EPOCH", se, sizeof se) && is_number(se)) e = atol(se);
  free(o); return e;
}
static int epoch_keys_suspect(int *out, int max) {
  long ep[64]; char body[64][2048]; int n = 0, no = 0;
  DIR *d = opendir(KEYS); if (!d) return 0; struct dirent *e;
  while ((e = readdir(d)) && n < 64) {
    char nm[256], p[PATH_MAX]; snprintf(nm, sizeof nm, "%s", e->d_name); char *dot = strstr(nm, ".pem");
    if (!dot || dot[4]) continue;
    *dot = 0; if (!is_number(nm)) continue;
    snprintf(p, sizeof p, KEYS "/%s.pem", nm); char *t = read_file(p, NULL); if (!t) continue;
    pem_body(t, body[n], sizeof body[n]); free(t); ep[n++] = atol(nm); }
  closedir(d);
  long hint = staged_epoch_hint(), top = hint > g_booted ? hint : g_booted;
  for (int i = 0; i < n; i++) {
    int bad = ep[i] > top;
    for (int j = 0; j < n && !bad; j++) bad = j != i && !strcmp(body[i], body[j]);
    if (bad && no < max) out[no++] = (int)ep[i]; }
  return no;
}
static void boot_id_now(char *out, size_t sz);
static int dbx_update_token(char *step, size_t sz);
/* from here on result() writes RESDIR/slots. This run may change the key slots: the report of before it must not
   survive a cut of it (the agent stages by the report), so it goes first; result() writes the new one from the header
   as it is then */
static void report_begin(void) {
  g_report = 1;
  if (unlink(RESDIR "/slots") && errno != ENOENT) result("error", "cannot remove " RESDIR "/slots: %m");
}
/* RESDIR/slots, rewritten by every run, read by the agent (the agent's report format): schema first, key=value lines,
   lists ascending, empty = none; the agent ignores unknown keys, so keys can be added without a new schema.
   The header is read again here, so the report shows it after every change of this run (on the error and refusal
   paths too: result() writes it). boot_id= and time_unix= tell the agent whose and how fresh it is; our_token_keys=
   lists, ascending by token, <token>:<base64 DER SPKI> of each systemd-tpm2 token with exactly one live key slot and
   our policy (the agent's StageUpdate check compares their key fingerprints with the signatures of a staged UKI).
   A header that cannot be read leaves no report (removed when the run started): the agent then refuses to stage */
static void write_report(void) {
  if (load_tokens()) { say("cannot read the LUKS2 header of " DEV " again: no " RESDIR "/slots"); return; }
  static char b[65536]; size_t o = 0; int u[64], nu = 0, t[64], nt = 0;
  for (int i = 0; i < ntok; i++) if (strcmp(toks[i].key, g_own) && epoch_of(toks[i].key, g_own, g_booted) < 0)
    for (int k = 0; k < toks[i].nks; k++) if (slot_exists(toks[i].ks[k]) && nu < 64) u[nu++] = toks[i].ks[k];
  for (int k = 0; k < nslots; k++) if (slot_tokenless(slots[k]) && nt < 64) t[nt++] = slots[k];
  char bid[64]; boot_id_now(bid, sizeof bid);
  o += snprintf(b + o, sizeof b - o, "schema=1\nop=%s-%s\ntime_unix=%lld\nboot_id=%s\n", op, ver, (long long)time(NULL), bid);
  o = emit(b, o, sizeof b, "unknown_tpm2_slots", u, nu);
  o = emit(b, o, sizeof b, "wiped_unknown_slots", rep_wiped, nrep_wiped);
  o = emit(b, o, sizeof b, "tokenless_slots", t, nt);
  o = emit(b, o, sizeof b, "interrupted_enroll_removed", rep_intr, nrep_intr);
  o = emit(b, o, sizeof b, "orphan_tokens_removed", rep_orph, nrep_orph);
  /* appended (schema 1: readers ignore unknown keys). Expected: per known epoch exactly one systemd-tpm2 token with
     exactly one key slot; everything else is reported */
  int ft[MAXTOK], nf = 0, fs[64], nfs = 0, bt[MAXTOK], nbt = 0, dt[MAXTOK], ndt = 0;
  /* T' of an open dbx update (enrolled .. tprime-wiping) is the token of the next PCR 7 until the commit: listed as
     dbx_update_token, not as a second token of the booted epoch. Any other second token of an epoch stays a duplicate */
  char ustep[24] = ""; int utok = dbx_update_token(ustep, sizeof ustep), ulive = 0;
  for (int i = 0; i < ntok; i++) ulive |= toks[i].id == utok && token_live(&toks[i]);
  if (!ulive) utok = -1;   /* the journal names no live token: nothing to report, nothing left out */
  for (int i = 0; i < nftok; i++) ft[nf++] = ftok[i];
  for (int i = 0; i < nfref; i++) if (slot_exists(fref[i]) && !in_list(fs, nfs, fref[i])) fs[nfs++] = fref[i];
  for (int i = 0; i < ntok; i++) {
    if (toks[i].nks != 1 || !toks[i].ours) bt[nbt++] = toks[i].id;   /* or a policy other than our enroll's */
    long e = strcmp(toks[i].key, g_own) ? epoch_of(toks[i].key, g_own, g_booted) : g_booted;
    if (e < 0 || toks[i].id == utok) continue;
    for (int j = 0; j < i; j++) { if (toks[j].id == utok) continue;
      long f = strcmp(toks[j].key, g_own) ? epoch_of(toks[j].key, g_own, g_booted) : g_booted;
      if (f == e) { dt[ndt++] = toks[i].id; break; } }
  }
  o = emit(b, o, sizeof b, "foreign_tokens", ft, nf);
  o = emit(b, o, sizeof b, "foreign_token_slots", fs, nfs);
  o = emit(b, o, sizeof b, "tpm2_bad_tokens", bt, nbt);
  o = emit(b, o, sizeof b, "duplicate_epoch_tokens", dt, ndt);
  o += snprintf(b + o, sizeof b - o, "dbx_update_token=");
  if (utok >= 0) o += snprintf(b + o, sizeof b - o, "%d", utok);
  o += snprintf(b + o, sizeof b - o, "\ndbx_update_step=%s\n", utok >= 0 ? ustep : "");
  o = emit(b, o, sizeof b, "wiped_extra_slots", rep_xwiped, nrep_xwiped);
  o = emit(b, o, sizeof b, "removed_tokens", rep_rmtok, nrep_rmtok);
  int sk[64], nsk = epoch_keys_suspect(sk, 64);
  o = emit(b, o, sizeof b, "epoch_keys_suspect", sk, nsk);
  o += snprintf(b + o, sizeof b - o, "our_token_keys=");
  for (int last = -1, n = 0;;) {   /* ascending by token id, whatever the order of luksDump */
    int k = -1;
    for (int i = 0; i < ntok; i++)
      if (toks[i].id > last && (k < 0 || toks[i].id < toks[k].id) && toks[i].nks == 1 && toks[i].ours && token_live(&toks[i]) && toks[i].key[0]) k = i;
    if (k < 0 || o >= sizeof b) break;
    last = toks[k].id;
    o += snprintf(b + o, sizeof b - o, "%s%d:%s", n++ ? "," : "", toks[k].id, toks[k].key);
  }
  if (o < sizeof b) o += snprintf(b + o, sizeof b - o, "\n");
  if (o >= sizeof b) { say("report longer than %zu bytes: no " RESDIR "/slots", sizeof b); return; }
  for (int k = 0; k < nf; k++) say("token %d (not systemd-tpm2): reported, kept", ft[k]);   /* not "token: <word>": the agent journal masks it */
  for (int k = 0; k < nfs; k++) say("key slot %d belongs to a token of another type: reported, kept", fs[k]);
  for (int k = 0; k < nbt; k++) say("token %d: systemd-tpm2 token without exactly one key slot or with another policy than ours: reported", bt[k]);
  for (int k = 0; k < ndt; k++) say("token %d: a second systemd-tpm2 token for the same epoch: reported", dt[k]);
  if (utok >= 0) say("token %d: the next PCR 7's token of the dbx update at step %s, until its commit: reported", utok, ustep);
  for (int k = 0; k < nsk; k++) say(KEYS "/%d.pem: same key as another epoch, or above the booted and staged epochs (unsigned cache): reported", sk[k]);
  mkdir(RUNDIR, 0755); mkdir(RESDIR, 0755);
  if (write_atomic(RESDIR "/slots", b, o)) say("cannot write " RESDIR "/slots: %m");
  for (int k = 0; k < nt; k++) say("key slot %d has no token (password or recovery, not ours): reported, kept", t[k]);
  for (int k = 0; k < nu; k++) say("key slot %d: TPM2 slot of a key of unknown epoch: reported%s", u[k], strcmp(op, "raise") ? ", kept (only raise wipes)" : "");
}

static void write_epochs(const char *own, long booted) {
  long ep[MAXTOK]; int n = 0;
  for (int i = 0; i < ntok; i++) {
    if (!token_live(&toks[i])) continue;
    long e = epoch_of(toks[i].key, own, booted);
    if (e < 0) { say("token %d: slot of an unknown PCR key (not listed in var-epochs)", toks[i].id); continue; }
    int dup = 0; for (int k = 0; k < n; k++) dup |= ep[k] == e; if (!dup) ep[n++] = e;
  }
  for (int a = 0; a < n; a++) for (int b = a + 1; b < n; b++) if (ep[b] < ep[a]) { long t = ep[a]; ep[a] = ep[b]; ep[b] = t; }
  char line[512] = ""; size_t l = 0;
  for (int k = 0; k < n; k++) l += snprintf(line + l, sizeof line - l, "%s%ld", k ? " " : "", ep[k]);
  snprintf(line + l, sizeof line - l, "\n");
  if (write_atomic(ST "/var-epochs", line, strlen(line))) say("cannot write " ST "/var-epochs: %m");
  else say("var-epochs: %.*s", (int)strlen(line) - 1, line);
}

/* --- signed release manifest. The agent leaves the channel's SHA256SUMS(.gpg) unchanged (signed, so it cannot be
   trimmed); the channel may hold several releases. Only the line of a given file name counts, exactly one of it. */
static void make_tmpdir(void) {
  if (tmpdir[0]) return;
  snprintf(tmpdir, sizeof tmpdir, "/run/foil-var-epoch.XXXXXX"); if (!mkdtemp(tmpdir)) result("error", "mkdtemp: %m");
}
static void sums_verify(const char *sums, const char *sig) { /* signature by the release key from /usr */
  make_tmpdir();
  /* a private copy of the keyring, as systemd-sysupdate does; no --import (it would start gpg-agent, not in the image) */
  char home[PATH_MAX + 16], ring[PATH_MAX + 32]; snprintf(home, sizeof home, "%s/gnupg", tmpdir); mkdir(home, 0700);
  snprintf(ring, sizeof ring, "%s/pubring.gpg", home);
  if (copy_file(KEYRING, ring)) result("error", "cannot read the release keyring " KEYRING);
  char kopt[PATH_MAX + 48]; snprintf(kopt, sizeof kopt, "--keyring=%s", ring);
  char *st = NULL; char *gv[] = {"/usr/bin/gpg", "--no-options", "--no-default-keyring", "--no-auto-key-locate",
    "--no-auto-check-trustdb", "--batch", "--trust-model=always", "--homedir", home, kopt, "--status-fd", "1",
    "--verify", (char *)sig, (char *)sums, NULL};
  int rc = run(gv, &st); int ok = rc == 0 && st && strstr(st, "[GNUPG:] VALIDSIG "); free(st);
  if (!ok) result("refused", "SHA256SUMS signature does not verify with the release key (gpg rc=%d)", rc);
}
static int sums_lookup(const char *sums_txt, const char *name, char hash[65]) { /* 1 found once, 0 absent, -1 twice */
  int n = 0; size_t nl = strlen(name);
  for (const char *l = sums_txt; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
    const char *sp = strchr(l, ' '); const char *e = strchr(l, '\n'); if (!e) e = l + strlen(l);
    if (!sp || sp - l != 64 || sp > e) continue;
    const char *f = sp; while (f < e && *f == ' ') f++; if (f < e && *f == '*') f++;
    if ((size_t)(e - f) == nl && !strncmp(f, name, nl)) { if (n++) return -1; memcpy(hash, l, 64); hash[64] = 0; }
  }
  return n;
}
static int file_sha256(const char *path, char out[65]) {
  char *h = NULL; char *sh[] = {"/usr/bin/sha256sum", (char *)path, NULL};
  int ok = run(sh, &h) == 0 && h && strlen(h) >= 64; if (ok) { memcpy(out, h, 64); out[64] = 0; } free(h); return ok ? 0 : -1;
}
static void check_listed(const char *sums_txt, const char *name, const char *path) {
  char want[65], got[65]; int r = sums_lookup(sums_txt, name, want);
  if (r == 0) result("refused", "%s is not listed in SHA256SUMS", name);
  if (r < 0) result("refused", "SHA256SUMS lists %s more than once", name);
  if (file_sha256(path, got) || strcmp(want, got)) result("refused", "%s does not match SHA256SUMS", name);
}

/* --- enroll: private copy of manifest + UKI of release <ver>, verified; key and .osrel from the copy */
static void verify_staged(const char *v, char *osrel_out, size_t osz, char *keyfile, size_t ksz) {
  char src[PATH_MAX]; if (!realpath(STAGING, src)) result("refused", "no staged release at " STAGING);
  make_tmpdir();
  char a[PATH_MAX + 320], b[PATH_MAX + 64], g[PATH_MAX + 64], u[PATH_MAX + 16], uki[300];   /* a: src + "/" + uki */
  snprintf(a, sizeof a, "%s/SHA256SUMS", src); snprintf(b, sizeof b, "%s/SHA256SUMS", tmpdir);
  if (copy_file(a, b)) result("refused", "staged release has no SHA256SUMS");
  snprintf(a, sizeof a, "%s/SHA256SUMS.gpg", src); snprintf(g, sizeof g, "%s/SHA256SUMS.gpg", tmpdir);
  if (copy_file(a, g)) result("refused", "staged release has no SHA256SUMS.gpg");
  sums_verify(b, g);
  snprintf(uki, sizeof uki, "foilbird-deb_%s.efi", v);
  snprintf(a, sizeof a, "%s/%s", src, uki); snprintf(u, sizeof u, "%s/uki.efi", tmpdir);
  if (copy_file(a, u)) result("refused", "staged release has no %s", uki);
  char *sums = read_file(b, NULL); check_listed(sums, uki, u); free(sums);   /* hash the copy, read only the copy */
  size_t n, sl; unsigned char *img = (unsigned char *)read_file(u, &n); if (!img) result("error", "cannot read the UKI copy");
  char *osrel = pe_section(img, n, ".osrel", &sl); char *pk = pe_section(img, n, ".pcrpkey", &sl); free(img);
  if (!osrel || !pk) result("refused", "%s has no .osrel or .pcrpkey section", uki);
  snprintf(osrel_out, osz, "%s", osrel); snprintf(keyfile, ksz, "%s/pcr-key.pem", tmpdir);
  if (write_atomic(keyfile, pk, strlen(pk))) result("error", "cannot write %s", keyfile);
  free(osrel); free(pk);
  say("staged %s verified: listed in SHA256SUMS signed by the release key", uki);
}

/* --- stage: copy (not move: the agent could keep a file open and write after the check), then check the copy */
static int copy_stream(const char *from, const char *to) {
  int in = open(from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW); if (in < 0) return -1;
  int out = open(to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644); if (out < 0) { close(in); return -1; }
  static char buf[1 << 20]; ssize_t r; int rc = 0;
  while ((r = read(in, buf, sizeof buf)) > 0) { char *p = buf; while (r > 0) { ssize_t w = write(out, p, r); if (w <= 0) { rc = -1; break; } p += w; r -= w; } if (rc) break; }
  if (r < 0 || fsync(out)) rc = -1;
  close(in); close(out); return rc;
}
static void rm_rf(const char *path) { char *a[] = {"/usr/bin/rm", "-rf", "--", (char *)path, NULL}; run(a, NULL); }
static void stage(const char *osr) {
  char src[PATH_MAX], dst[PATH_MAX + 64], cur[PATH_MAX + 64], f[PATH_MAX + 320], t[PATH_MAX + 384];   /* t: dst + "/" + uki[300] */
  if (!realpath(STAGING, src) || strncmp(src, "/var/lib/foil-agent/staging/", 27)) result("refused", "no staged release at " STAGING);
  mkdir(ST, 0755); mkdir(STAGED, 0755);
  snprintf(dst, sizeof dst, STAGED "/%s", ver); snprintf(cur, sizeof cur, STAGED "/current");
  unlink(cur); rm_rf(dst); if (mkdir(dst, 0755)) result("error", "mkdir %s: %m", dst);
  DIR *d = opendir(src); if (!d) result("refused", "cannot open %s", src);
  struct dirent *e; int nf = 0;
  while ((e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    struct stat st; snprintf(f, sizeof f, "%s/%s", src, e->d_name);
    if (lstat(f, &st) || !S_ISREG(st.st_mode)) { closedir(d); result("refused", "staged %s is not a regular file", e->d_name); }
    snprintf(t, sizeof t, "%s/%s", dst, e->d_name);
    if (copy_stream(f, t)) { closedir(d); result("error", "copy of %s: %m", e->d_name); }
    nf++;
  }
  closedir(d);
  snprintf(f, sizeof f, "%s/SHA256SUMS", dst); snprintf(t, sizeof t, "%s/SHA256SUMS.gpg", dst);
  if (access(f, F_OK) || access(t, F_OK)) result("refused", "staged release lacks SHA256SUMS or SHA256SUMS.gpg");
  sums_verify(f, t);
  char *sums = read_file(f, NULL);
  d = opendir(dst); int nc = 0;
  while ((e = readdir(d))) {   /* every file of the copy must be listed, with its hash; other lines are other releases */
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || !strcmp(e->d_name, "SHA256SUMS") || !strcmp(e->d_name, "SHA256SUMS.gpg")) continue;
    snprintf(t, sizeof t, "%s/%s", dst, e->d_name); check_listed(sums, e->d_name, t); nc++;
  }
  closedir(d); free(sums);
  char uki[300]; snprintf(uki, sizeof uki, "foilbird-deb_%s.efi", ver); snprintf(t, sizeof t, "%s/%s", dst, uki);
  size_t n, sl; unsigned char *img = (unsigned char *)read_file(t, &n);
  if (!img) result("refused", "staged release has no %s", uki);
  char *osrel = pe_section(img, n, ".osrel", &sl); free(img); char sv[64];
  if (!osrel || osrel_get(osrel, "IMAGE_VERSION", sv, sizeof sv) || strcmp(sv, ver)) result("refused", "%s: .osrel IMAGE_VERSION is not %s", uki, ver);
  free(osrel);
  /* the floor: the node's (raised by foil-var-epoch raise) and the booted image's */
  char bmin[64] = "0", fl[64] = "0"; osrel_get(osr, "FOILBIRD_MIN_VERSION", bmin, sizeof bmin);
  char *c = read_file(ST "/min_version", NULL); if (c) { snprintf(fl, sizeof fl, "%s", c); fl[strcspn(fl, "\n")] = 0; free(c); }
  const char *flo = strverscmp(fl, bmin) > 0 ? fl : bmin;
  if (strverscmp(ver, flo) < 0) result("refused", "release %s is below the floor %s (min_version %s, image %s)", ver, flo, fl, bmin);
  char tl[PATH_MAX + 80]; snprintf(tl, sizeof tl, "%s.tmp", cur); unlink(tl);
  if (symlink(ver, tl) || rename(tl, cur)) result("error", "cannot point %s at %s: %m", cur, ver);
  result("ok", "release %s staged in %s: %d files copied, %d checked against SHA256SUMS, floor %s", ver, dst, nf, nc, flo);
}

/* The only key of another epoch raise keeps is the staged release's (/var/lib/foil-agent/staging/current), verified as
   enroll verifies it (SHA256SUMS signed by the release key in /usr, the UKI copy hashed, .pcrpkey and .osrel from the copy),
   with FOILBIRD_PCR_EPOCH above the booted one. Epochs in epoch-keys/ are written under /var and decide nothing (root can rename
   0.pem to 99.pem). Checked in a child: verify_staged() ends a refusal through result(), which only exits there. */
static int staged_trusted(long booted) {
  char lnk[PATH_MAX]; ssize_t n = readlink(STAGING, lnk, sizeof lnk - 1);
  if (n <= 0) { say("no staged release (" STAGING "): no key of another epoch is kept"); return 0; }
  lnk[n] = 0; const char *b = strrchr(lnk, '/'); b = b ? b + 1 : lnk;
  int okname = *b && strlen(b) < sizeof g_staged_ver;
  for (const char *p = b; okname && *p; p++) okname = isalnum((unsigned char)*p) || strchr(".~^_+-", *p);
  if (!okname) { say("staged release name not valid: no key of another epoch is kept"); return 0; }
  make_tmpdir(); fflush(stdout);
  pid_t pid = fork(); if (pid < 0) { say("fork: %m: no key of another epoch is kept"); return 0; }
  if (pid == 0) {
    g_probe = 1; char osr[4096], kf[PATH_MAX], sv[64], p[PATH_MAX + 16];
    verify_staged(b, osr, sizeof osr, kf, sizeof kf);
    if (osrel_get(osr, "IMAGE_VERSION", sv, sizeof sv) || strcmp(sv, b)) result("refused", "UKI .osrel IMAGE_VERSION is not %s", b);
    snprintf(p, sizeof p, "%s/staged.osrel", tmpdir);
    _exit(write_atomic(p, osr, strlen(osr)) ? 1 : 0);
  }
  int st; if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st)) { say("staged release %s does not verify: its key is not kept", b); return 0; }
  char p[PATH_MAX + 16], se[16]; snprintf(p, sizeof p, "%s/staged.osrel", tmpdir); char *o = read_file(p, NULL);
  snprintf(p, sizeof p, "%s/pcr-key.pem", tmpdir); char *k = read_file(p, NULL);
  int ok = o && k && !osrel_get(o, "FOILBIRD_PCR_EPOCH", se, sizeof se) && is_number(se);
  if (ok) { g_staged_ep = atol(se); pem_body(k, g_staged_key, sizeof g_staged_key); snprintf(g_staged_ver, sizeof g_staged_ver, "%s", b); g_staged_ok = 1; }
  free(o); free(k);
  if (!ok) { say("staged release %s: no FOILBIRD_PCR_EPOCH or .pcrpkey: its key is not kept", b); return 0; }
  if (g_staged_ep <= booted) { say("staged release %s verified, epoch %ld (not above the booted %ld): no key of its own to keep", b, g_staged_ep, booted); g_staged_key[0] = 0; return 0; }
  say("staged release %s verified, epoch %ld: its key is kept", b, g_staged_ep);
  return 1;
}

/* An installed release newer than the booted one (A/B written, not booted yet) must be the verified staged release, or
   raise would wipe the key slot it boots with. Verified with an epoch not below the booted one is enough: a release of
   the booted epoch boots with the booted key, which raise never wipes. One below (a release pipeline error: enroll refuses
   it) would boot with an older key that raise wipes: refused. Entries with no tries left (+0, +0-N: failed or abandoned by a rollback) do
   not count. The ESP is read through its automount; unreadable -> refused (cannot tell). */
static void esp_guard(const char *bv) {
  DIR *d = opendir(ESP_LINUX);
  if (!d) result("refused", "cannot read " ESP_LINUX " (%m): a newer installed release could lose its key slot");
  struct dirent *e; size_t pl = strlen(UKI_PREFIX);
  while ((e = readdir(d))) {
    const char *n = e->d_name; size_t l = strlen(n);
    if (strncmp(n, UKI_PREFIX, pl) || l <= pl + 4 || strcmp(n + l - 4, ".efi")) continue;
    char v[64]; size_t k = 0; const char *q = n + pl;
    while (q < n + l - 4 && *q != '+' && k + 1 < sizeof v) v[k++] = *q++;
    v[k] = 0;
    if (*q == '+' && q[1] == '0' && (q[2] == '.' || q[2] == '-')) continue;
    if (!*v || strverscmp(v, bv) <= 0) continue;
    if (g_staged_ok && !strcmp(v, g_staged_ver)) {
      if (g_staged_ep >= g_booted) continue;
      char nn[256]; snprintf(nn, sizeof nn, "%s", n); closedir(d);
      result("refused", "release %s is installed on the ESP (%s) with PCR epoch %ld, below the booted %ld: it would boot with an older key that raise wipes; roll it back first",
             v, nn, g_staged_ep, g_booted); }
    char nn[256]; snprintf(nn, sizeof nn, "%s", n); closedir(d);
    result("refused", "release %s is installed on the ESP (%s) but is not the verified staged release (%s): raise would wipe the key slot it boots with; boot it, stage it again or roll it back first",
           v, nn, g_staged_ok ? g_staged_ver : "none");
  }
  closedir(d);
}

/* --- the record of this boot's early phase (RESDIR/early, written by early below; its keys are described there). Raise
   reads it instead of asking the TPM: after the sysinit phase the TPM no longer opens /var (--pcr-phases=early) */
#define EARLY RESDIR "/early"
#define VAR_BIND RUNDIR "/var-bind"
#ifndef BOOT_ID_FILE
#define BOOT_ID_FILE "/proc/sys/kernel/random/boot_id"
#endif
static void boot_id_now(char *out, size_t sz) {   /* /proc files report size 0: not read_file */
  FILE *f = fopen(BOOT_ID_FILE, "r"); out[0] = 0;
  if (f) { if (!fgets(out, (int)sz, f)) out[0] = 0; fclose(f); }
  out[strcspn(out, "\n")] = 0; if (!out[0]) snprintf(out, sz, "unknown");
}
struct early_rec { long epoch; int tok[MAXTOK], ntok, opens[MAXTOK], nopens, ours[MAXTOK], nours, sopen[64][2], nsopen, sshut[64][2], nsshut;
                   char sel[16]; };
/* "a,b,c" (ascending ids, empty = none) -> l; -1 on anything else */
static int parse_ids(const char *v, int *l, int max, int *n) {
  *n = 0; if (!*v) return 0;
  for (const char *p = v;;) {
    if (!isdigit((unsigned char)*p) || *n >= max) return -1;
    char *e; long x = strtol(p, &e, 10); if (x > 9999 || (*n && x <= l[*n - 1])) return -1;
    l[(*n)++] = (int)x; p = e;
    if (!*p) return 0;
    if (*p != ',') return -1;
    p++; }
}
/* "t:s,t:s" -> l; -1 on anything else */
static int parse_pairs(const char *v, int (*l)[2], int max, int *n) {
  *n = 0; if (!*v) return 0;
  for (const char *p = v;;) {
    char *e; if (!isdigit((unsigned char)*p) || *n >= max) return -1;
    long t = strtol(p, &e, 10); if (*e != ':' || !isdigit((unsigned char)e[1])) return -1;
    long sl = strtol(e + 1, &e, 10); if (t > 9999 || sl > 9999) return -1;
    l[*n][0] = (int)t; l[(*n)++][1] = (int)sl; p = e;
    if (!*p) return 0;
    if (*p != ',') return -1;
    p++; }
}
/* the record text, for the boot <bid> -> r; 0, or -1 with why. Every key once, schema 1, the boot of this run,
   verdict=ok, the lists well formed, opens and ours within the tokens, selfenroll present or added */
static int early_parse(const char *txt, const char *bid, struct early_rec *r, char *why, size_t wsz) {
  static const char *keys[] = {"schema", "boot_id", "epoch", "verdict", "reason", "opened_token", "own_tokens", "own_opens",
                               "own_ours", "own_slot_opens", "own_slot_shut", "selfenroll", "added_token"};
  enum { NK = sizeof keys / sizeof keys[0] };
  static char val[NK][512]; int seen[NK] = {0};
  memset(r, 0, sizeof *r);
  for (const char *l = txt; *l;) {
    const char *e = strchr(l, '\n'); size_t n = e ? (size_t)(e - l) : strlen(l);
    const char *eq = memchr(l, '=', n);
    if (!eq) { snprintf(why, wsz, "a line without '='"); return -1; }
    for (int k = 0; k < NK; k++) if ((size_t)(eq - l) == strlen(keys[k]) && !strncmp(l, keys[k], (size_t)(eq - l))) {
      if (seen[k]++) { snprintf(why, wsz, "%s twice", keys[k]); return -1; }
      size_t vl = n - (size_t)(eq - l) - 1; if (vl >= sizeof val[k]) { snprintf(why, wsz, "%s too long", keys[k]); return -1; }
      memcpy(val[k], eq + 1, vl); val[k][vl] = 0; }
    l += n; if (*l) l++;
  }
  for (int k = 0; k < NK; k++) if (!seen[k]) { snprintf(why, wsz, "no %s=", keys[k]); return -1; }
  if (strcmp(val[0], "1")) { snprintf(why, wsz, "schema %.20s, not 1", val[0]); return -1; }
  if (strcmp(val[1], bid)) { snprintf(why, wsz, "of another boot (%.40s)", val[1]); return -1; }
  if (!is_number(val[2])) { snprintf(why, wsz, "epoch not a number"); return -1; }
  if (strcmp(val[3], "ok")) { snprintf(why, wsz, "verdict=%.20s reason=%.40s", val[3], val[4]); return -1; }
  r->epoch = atol(val[2]);
  if (parse_ids(val[6], r->tok, MAXTOK, &r->ntok) || parse_ids(val[7], r->opens, MAXTOK, &r->nopens) ||
      parse_ids(val[8], r->ours, MAXTOK, &r->nours) || parse_pairs(val[9], r->sopen, 64, &r->nsopen) ||
      parse_pairs(val[10], r->sshut, 64, &r->nsshut)) { snprintf(why, wsz, "a malformed list"); return -1; }
  for (int i = 0; i < r->nopens; i++) if (!in_list(r->tok, r->ntok, r->opens[i])) { snprintf(why, wsz, "own_opens not within own_tokens"); return -1; }
  for (int i = 0; i < r->nours; i++) if (!in_list(r->tok, r->ntok, r->ours[i])) { snprintf(why, wsz, "own_ours not within own_tokens"); return -1; }
  if (strcmp(val[11], "present") && strcmp(val[11], "added")) { snprintf(why, wsz, "selfenroll=%.20s", val[11]); return -1; }
  snprintf(r->sel, sizeof r->sel, "%s", strcmp(val[11], "added") ? "present" : "added");   /* one of the two literals */
  return 0;
}
static struct early_rec g_er;   /* raise: this boot's record, checked before anything is wiped */
/* raise's precondition from the record: the first live token of the booted key with our policy (by its JSON now) that
   the record lists as opening /var and as ours in this boot's early phase; -1 with why. No TPM test */
static int early_gate(const char *own, long booted, char *why, size_t wsz) {
  char bid[64]; boot_id_now(bid, sizeof bid);
  char *t = read_file(EARLY, NULL);
  if (!t) { snprintf(why, wsz, "no record of this boot's early phase (" EARLY ")"); return -1; }
  char w2[160]; int pr = early_parse(t, bid, &g_er, w2, sizeof w2); free(t);
  if (pr) { snprintf(why, wsz, "record of the early phase: %s", w2); return -1; }
  if (g_er.epoch != booted) { snprintf(why, wsz, "record of the early phase is of epoch %ld, booted %ld", g_er.epoch, booted); return -1; }
  for (int i = 0; i < ntok; i++)
    if (!strcmp(toks[i].key, own) && token_live(&toks[i]) && toks[i].ours && in_list(g_er.opens, g_er.nopens, toks[i].id) && in_list(g_er.ours, g_er.nours, toks[i].id))
      return toks[i].id;
  snprintf(why, wsz, "record of the early phase: no token of the booted key with our policy opened /var");
  return -1;
}
/* through slot <sl> alone, did token <id> open /var in the early phase? 0 recorded shut; a slot the record does not
   name (a token with one slot is tested as a whole) counts as opening: it is not wiped */
static int early_slot_opens(int id, int sl) {
  for (int i = 0; i < g_er.nsshut; i++) if (g_er.sshut[i][0] == id && g_er.sshut[i][1] == sl) return 0;
  return 1;
}

/* raise: the booted epoch gets exactly one systemd-tpm2 token with exactly one key slot. Token JSON can be edited by
   root, so the TPM decides (its verdicts of this boot's early phase, the record above): a token of the booted key that does not open /var is not ours; of the tokens that do, the
   first whose JSON policy is our enroll's (PCR 7 + pubkey on PCR 11, sha256, no PIN/pcrlock; the TPM test proves the
   blob matches its JSON) is kept; of its key slots, those it does not open are not ours. An opening token with another
   policy (root: systemd-cryptenroll --tpm2-public-key=<ours> --tpm2-pcrs=, Secure Boot state unbound) is wiped like a
   fake one. Slots the kept token opens are never wiped, and are unassigned from any other token before that token's slots
   are wiped (a slot shared with a fake token). If the test cannot tell the kept token's slots apart (all open), nothing is
   wiped there and the report keeps saying so. A slot named only by tokens of another type is only reported (ADR 0010); one
   that a removed token names too is wiped (named_by_kept). */
static void reconcile_booted_epoch(const char *own) {
  int keep = -1, ok[MAXTOK], weak = 0;
  for (int i = 0; i < ntok; i++) { ok[i] = 0;
    if (strcmp(toks[i].key, own) || !token_live(&toks[i])) continue;
    ok[i] = in_list(g_er.opens, g_er.nopens, toks[i].id);
    say("token %d (booted key): in the early phase the TPM %s /var, policy %s", toks[i].id, ok[i] ? "opened" : "did NOT open",
        toks[i].ours ? "ours" : "NOT ours (tpm2-pcrs/tpm2-pcr-bank/tpm2_pubkey_pcrs/PIN/pcrlock differ)");
    if (ok[i] && !toks[i].ours) weak++;
    if (ok[i] && toks[i].ours && keep < 0) keep = i; }
  if (keep < 0) result("error", "no token of the booted key with our policy opens /var with the TPM%s, nothing wiped",
                       weak ? " (only tokens with another policy do)" : "");
  int ks[8], nk = 0, bad[8], nb = 0;   /* slots of the kept token it opens / does not open */
  for (int k = 0; k < toks[keep].nks; k++) { int sl = toks[keep].ks[k]; if (!slot_exists(sl)) continue;
    if (toks[keep].nks == 1 || early_slot_opens(toks[keep].id, sl)) ks[nk++] = sl; else bad[nb++] = sl; }
  if (!nk) result("error", "token %d opens /var but none of its key slots by itself, nothing wiped", toks[keep].id);
  int keep_id = toks[keep].id;
  int w[64] = {0}, nw = 0, rt[MAXTOK] = {0}, nr = 0;   /* zeroed: with gcc 14 -O2 the read in prepare_wipe looks uninitialized (it reads [0, nw) / [0, nr) only) */
  /* what is wiped is decided before the header is touched, and journaled (WIPING) before the first unassign */
  for (int k = 0; k < nb; k++) { say("token %d: key slot %d is not opened by it: wiped", keep_id, bad[k]); w[nw++] = bad[k]; }
  for (int i = 0; i < ntok; i++) { if (i == keep || strcmp(toks[i].key, own) || !token_live(&toks[i])) continue;
    say("token %d: %s token of the booted key: its other key slots are wiped", toks[i].id,
        !ok[i] ? "a fake" : toks[i].ours ? "a second" : "a weaker (another policy)");
    rt[nr++] = toks[i].id; }
  for (int i = 0; i < ntok; i++) { if (!in_list(rt, nr, toks[i].id)) continue;   /* ks and slots of other kept tokens stay */
    for (int k = 0; k < toks[i].nks; k++) { int sl = toks[i].ks[k];
      if (slot_exists(sl) && !in_list(w, nw, sl) && !named_by_kept(sl, rt, nr) && nw < 64) w[nw++] = sl; } }
  if (nw) wiping_write(w, nw);
  prepare_wipe(w, nw, rt, nr);   /* the removed tokens keep only slots being wiped (a removed token naming only kept slots
                                    is left with none and removed as an orphan below) */
  int rc = nw ? wipe_slots(w, nw) : 0;
  remove_orphans();
  for (int k = 0; k < nw; k++) { if (slot_exists(w[k])) result("error", "wipe of extra key slot %d failed rc=%d, " WIPING " kept", w[k], rc);
    if (nrep_xwiped < 64) rep_xwiped[nrep_xwiped++] = w[k]; }
  if (nw) wiping_drop();
  for (int k = 0; k < nr; k++) { int live = 0; for (int i = 0; i < ntok; i++) live |= toks[i].id == rt[k];
    if (!live && nrep_rmtok < MAXTOK) rep_rmtok[nrep_rmtok++] = rt[k]; }
  if (!token_for_key(own)) result("error", "after the reconciliation the booted key has no working slot");
  say("booted epoch: kept token %d (key slot(s) %d%s), %d extra key slot(s) wiped", keep_id, ks[0], nk > 1 ? " and more: the TPM test cannot tell them apart" : "", nw);
}

#ifdef FOILBIRD_VAR_EPOCH_LAB
/* Lab builds only (mkosi.build: FOILBIRD_VAR_EPOCH_CFLAGS=-DFOILBIRD_VAR_EPOCH_LAB): <tag> in <path> leaves exactly what
   a power loss between systemd-cryptenroll's keyslot and its token leaves (a keyslot without a token), then resets the
   machine. enroll: "enroll-after-keyslot" in /run/foilbird-lab/crash. early runs before anything of the running system
   could write /run, so its tag "selfenroll-after-keyslot" is read from /var/lib/foilbird-lab/crash, removed (one shot)
   before the reset. */
#ifndef LAB_VAR_DIR
#define LAB_VAR_DIR "/var/lib/foilbird-lab"   /* the unit test points it into its own tree */
#endif
#define LAB_CRASH_VAR LAB_VAR_DIR "/crash"
/* a password keyslot (no token): opened with the TPM2 token that opened /var in this phase, as selfenroll's enroll */
static int lab_add_tokenless(void) {
  setenv("NEWPASSWORD", "lab-keyslot-without-token", 1);
  char *a[] = {"/usr/bin/systemd-cryptenroll", "--unlock-tpm2-device=auto", "--password", DEV, NULL};
  int rc = run(a, NULL); unsetenv("NEWPASSWORD"); return rc;
}
static void lab_crash_after_keyslot(const char *tag, const char *path) {
  char *c = read_file(path, NULL);
  if (!c || strncmp(c, tag, strlen(tag))) { free(c); return; }
  free(c);
  if (strcmp(path, LAB_CRASH_RUN)) { unlink(path); char d[PATH_MAX]; snprintf(d, sizeof d, "%s", path); char *sl = strrchr(d, '/'); if (sl) { *sl = 0; fsync_dir(d); } }
  say("LAB: keyslot without token added rc=%d, hard reset now (journal " ENROLLING " stays)", lab_add_tokenless());
  lab_hard_reset();
}
#endif

/* --- dbx: the authenticated APPEND of a dbx update, in the early phase (the only phase whose PCR 11 the booted UKI signs,
   so the only one where a token for the next PCR 7 can be enrolled). Input: DBX_INTENT, "schema=1 step=intent var=dbx
   payload=<sha256>"; the payload only from /usr (verity): FOIL_SB_DIR/dbx/<sha256>.auth. Nothing here runs on the
   running system. The file is also the journal: each step is written (write_atomic) before it is done.
     intent       checks (no epoch transition, no stray keyslot, at most one systemd-tpm2 token; PCR 7 now from sysfs; the
                  event log replays to it), then base = dbx now, want = the APPEND model of the payload on base, pred7 =
                  the replay with dbx := want; nothing to append -> done already-applied
     predicted    + base_sha, want_sha, pred7, slots_before (LUKS2 keyslot ids), tokens_before (token ids), slot_next =
                  the lowest keyslot id not in slots_before (the one libcryptsetup gives to a new keyslot)
     enrolling    T': systemd-cryptenroll with PCR 7 = pred7 (+ PCR 12 empty, the booted key on PCR 11). The new keyslot
                  must be slot_next, its token new, ours, of the booted key, naming only it
     enrolled     + tprime_token, tprime_salt; T' is tested by its token id only: it must not open now (its PCR 7 is the
                  next boot's)
     writing      efivar_append (foil-efivar.h): dbx read first, == want -> written; not base -> base-changed (T' wiped,
                  intent kept for the next boot); else ONE write, read back
     written      + write_boot_id. Read back != want (mispredict): T' wiped, T'' enrolled for the data the firmware holds
                  (same slot_next), then written with that pred7
     tprime-wiping  T' (or T'') being wiped; then failed or intent (next=)
     failed / done  closed: reason=; never retried (an operator posts a new intent)
   A cut is taken up by the next boot's early from the step it left: predicted -> again from intent; enrolling -> its own
   keyslot (slot_next, not in slots_before, tokenless or under one new token of ours naming only it) wiped, then again;
   anything else at slot_next -> kept, failed; enrolled / writing -> on (the read first decides); written -> nothing.
   A keyslot left by a failed enroll is recorded in DBX_STRAY (id, salt, token) and blocks a new intent until it is gone.
   enroll-<v> and raise-<v> refuse dbx-pending while the journal is open; raise goes once the update is written and this
   boot runs on it (another boot, PCR 7 == pred7): it keeps T' (it opened /var in this boot's early phase), wipes T and
   closes the journal. */
#if defined(FOIL_VAR_EPOCH_TEST) && (!defined(FOIL_PCR4_FILE) || !defined(FOIL_PCR7_FILE) || !defined(FOIL_EVENTLOG) || !defined(FOIL_SB_DIR))
#error "a test build of foil-var-epoch.c must point FOIL_PCR4_FILE, FOIL_PCR7_FILE, FOIL_EVENTLOG and FOIL_SB_DIR at its own tree"
#endif
#ifndef FOIL_EVENTLOG
#define FOIL_EVENTLOG "/sys/kernel/security/tpm0/binary_bios_measurements"
#endif
#ifndef FOIL_PCR7_FILE
#define FOIL_PCR7_FILE "/sys/class/tpm/tpm0/pcr-sha256/7"
#endif
#ifndef FOIL_PCR4_FILE
#define FOIL_PCR4_FILE "/sys/class/tpm/tpm0/pcr-sha256/4"
#endif
#ifndef FOIL_SB_DIR
#define FOIL_SB_DIR "/usr/share/foilbird/secureboot"
#endif
#define DBX_INTENT ST "/dbx-intent"
#define DBX_STRAY ST "/dbx-stray"
#define DBX_REC RESDIR "/dbx"
#define DBX_LOG_MAX (16u << 20)

struct dbxj {
  char step[24], reason[96], payload[65], model[65], base_sha[65], want_sha[65], pred7[65], actual_sha[65];
  char salt[64], write_boot[64], next[24], posted_on[64];
  int slot_next, tprime, t2, sb[64], nsb, tb[2 * MAXTOK], ntb;
};
static void dbx_hex(const unsigned char *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); out[2 * n] = 0; }
static int is_hex64(const char *s) { if (strlen(s) != 64) return 0; for (; *s; s++) if (!isdigit((unsigned char)*s) && !(*s >= 'a' && *s <= 'f')) return 0; return 1; }
static int dbx_open_step(const char *s) { return strcmp(s, "intent") && strcmp(s, "failed") && strcmp(s, "done"); }

/* the journal -> *j: 1, absent 0, -1 with why. Every key at most once; schema=1, var=dbx, a step this code writes, payload */
static int dbxj_read(struct dbxj *j, char *why, size_t wsz) {
  static const char *steps[] = {"intent", "predicted", "enrolling", "enrolled", "writing", "written", "tprime-wiping", "failed", "done"};
  memset(j, 0, sizeof *j); j->slot_next = j->tprime = -1;
  char *t = read_file(DBX_INTENT, NULL); if (!t) return 0;
  static const char *keys[] = {"schema", "step", "var", "payload", "model", "reason", "base_sha", "want_sha", "pred7", "actual_sha",
                               "slots_before", "tokens_before", "slot_next", "tprime_token", "tprime_salt", "write_boot_id", "t2", "next",
                               "posted_on"};
  enum { NK = sizeof keys / sizeof keys[0] };
  char val[NK][256]; int seen[NK] = {0}, rc = -1;
  for (char *l = t, *e; l && *l; l = e ? e + 1 : NULL) {
    e = strchr(l, '\n'); if (e) *e = 0;
    char *eq = strchr(l, '='); if (!eq) { snprintf(why, wsz, "a line without '='"); goto out; }
    for (int k = 0; k < NK; k++) if ((size_t)(eq - l) == strlen(keys[k]) && !strncmp(l, keys[k], (size_t)(eq - l))) {
      if (seen[k]++) { snprintf(why, wsz, "%s twice", keys[k]); goto out; }
      if (strlen(eq + 1) >= sizeof val[k]) { snprintf(why, wsz, "%s too long", keys[k]); goto out; }
      snprintf(val[k], sizeof val[k], "%s", eq + 1); }
  }
  if (!seen[0] || strcmp(val[0], "1")) { snprintf(why, wsz, "not schema 1"); goto out; }
  if (!seen[2] || strcmp(val[2], "dbx")) { snprintf(why, wsz, "var is not dbx (only dbx is written)"); goto out; }
  if (!seen[3] || !is_hex64(val[3])) { snprintf(why, wsz, "payload is not a sha256"); goto out; }
  int ok = 0; for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) ok |= seen[1] && !strcmp(val[1], steps[i]);
  if (!ok) { snprintf(why, wsz, "unknown step"); goto out; }
  snprintf(j->step, sizeof j->step, "%.23s", val[1]); snprintf(j->payload, sizeof j->payload, "%.64s", val[3]);
  snprintf(j->model, sizeof j->model, "%.64s", seen[4] && is_hex64(val[4]) ? val[4] : val[3]);
  if (seen[5]) snprintf(j->reason, sizeof j->reason, "%.95s", val[5]);
  char *h[] = {j->base_sha, j->want_sha, j->pred7, j->actual_sha}; int hk[] = {6, 7, 8, 9};
  for (int i = 0; i < 4; i++) if (seen[hk[i]] && val[hk[i]][0]) { if (!is_hex64(val[hk[i]])) { snprintf(why, wsz, "%s is not a sha256", keys[hk[i]]); goto out; } snprintf(h[i], 65, "%.64s", val[hk[i]]); }
  if ((seen[10] && parse_ids(val[10], j->sb, 64, &j->nsb)) || (seen[11] && parse_ids(val[11], j->tb, 2 * MAXTOK, &j->ntb))) { snprintf(why, wsz, "a malformed list"); goto out; }
  if (seen[12] && val[12][0]) { if (!is_number(val[12])) { snprintf(why, wsz, "slot_next not a number"); goto out; } j->slot_next = atoi(val[12]); }
  if (seen[13] && val[13][0]) { if (!is_number(val[13])) { snprintf(why, wsz, "tprime_token not a number"); goto out; } j->tprime = atoi(val[13]); }
  if (seen[14]) { size_t o = 0; for (const char *q = val[14]; *q && o + 1 < sizeof j->salt; q++) if (isxdigit((unsigned char)*q)) j->salt[o++] = *q; j->salt[o] = 0; }
  if (seen[15]) snprintf(j->write_boot, sizeof j->write_boot, "%.63s", val[15]);
  j->t2 = seen[16] && !strcmp(val[16], "1");
  if (seen[17]) snprintf(j->next, sizeof j->next, "%.23s", val[17]);
  if (seen[18]) snprintf(j->posted_on, sizeof j->posted_on, "%.63s", val[18]);
  rc = 1;
out:
  free(t); return rc;
}
#ifdef FOILBIRD_VAR_EPOCH_LAB
/* lab builds only: one more id in the list b (size sz) at offset o; the offset never goes past the last byte (a list that
   does not fit is cut, nothing is written past b) */
static size_t lab_id_add(char *b, size_t sz, size_t o, int id) {
  if (o >= sz - 1) return sz - 1;
  int r = snprintf(b + o, sz - o, "%s%d", o ? "," : "", id);
  if (r < 0) return o;
  return o + (size_t)r < sz - 1 ? o + (size_t)r : sz - 1;
}
/* lab builds only: the header as the last load_tokens parsed it (the luksDump this run acts on), at each journal step */
static void lab_luks_line(const char *step) {
  char t[256] = "", k[256] = "", u[256] = ""; size_t ot = 0, ok = 0, ou = 0; int n = 0;
  for (int i = 0; i < ntok; i++) { n += token_live(&toks[i]); ot = lab_id_add(t, sizeof t, ot, toks[i].id); }
  for (int i = 0; i < nftok; i++) ot = lab_id_add(t, sizeof t, ot, ftok[i]);
  for (int i = 0; i < nslots; i++) { ok = lab_id_add(k, sizeof k, ok, slots[i]);
    if (slot_tokenless(slots[i])) ou = lab_id_add(u, sizeof u, ou, slots[i]); }
  say("LAB: luks step=%s tpm2=%d tokens=%s keyslots=%s untokened=%s", step, n, ot ? t : "-", ok ? k : "-", ou ? u : "-");
}
#endif
static int dbxj_write(const struct dbxj *j) {
  static char b[8192]; int s[64], t[2 * MAXTOK];
  memcpy(s, j->sb, sizeof(int) * j->nsb); qsort(s, j->nsb, sizeof(int), cmpint);
  memcpy(t, j->tb, sizeof(int) * j->ntb); qsort(t, j->ntb, sizeof(int), cmpint);
  size_t o = snprintf(b, sizeof b, "schema=1\nstep=%s\nvar=dbx\npayload=%s\nmodel=%s\nreason=%s\nbase_sha=%s\nwant_sha=%s\npred7=%s\nactual_sha=%s\n",
                      j->step, j->payload, j->model[0] ? j->model : j->payload, j->reason, j->base_sha, j->want_sha, j->pred7, j->actual_sha);
  o = emit(b, o, sizeof b, "slots_before", s, j->nsb);
  o = emit(b, o, sizeof b, "tokens_before", t, j->ntb);
  o += snprintf(b + o, sizeof b - o, "slot_next=");
  if (j->slot_next >= 0) o += snprintf(b + o, sizeof b - o, "%d", j->slot_next);
  o += snprintf(b + o, sizeof b - o, "\ntprime_token=");
  if (j->tprime >= 0) o += snprintf(b + o, sizeof b - o, "%d", j->tprime);
  o += snprintf(b + o, sizeof b - o, "\ntprime_salt=%s\nwrite_boot_id=%s\nt2=%d\nnext=%s\nposted_on=%s\n", j->salt, j->write_boot, j->t2, j->next, j->posted_on);
  if (o >= sizeof b) { say("dbx: journal too long, not written"); return -1; }
  if (write_atomic(DBX_INTENT, b, o)) { say("dbx: cannot write " DBX_INTENT ": %m"); return -1; }
#ifdef FOILBIRD_VAR_EPOCH_LAB
  lab_luks_line(j->step);
#endif
  return 0;
}
/* the report's T': the journal parses, its step is enrolled, writing, written or tprime-wiping, and it names T'. The token
   id, its step in *step; -1 otherwise */
static int dbx_update_token(char *step, size_t sz) {
  struct dbxj j; char why[160];
  if (dbxj_read(&j, why, sizeof why) != 1 || j.tprime < 0) return -1;
  if (strcmp(j.step, "enrolled") && strcmp(j.step, "writing") && strcmp(j.step, "written") && strcmp(j.step, "tprime-wiping")) return -1;
  snprintf(step, sz, "%s", j.step); return j.tprime;
}

/* a file of the kernel (sysfs, securityfs: size 0 in stat) or any file, up to max bytes; NULL with why */
static unsigned char *dbx_slurp(const char *path, size_t *len, size_t max, char *why, size_t wsz) {
  int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) { snprintf(why, wsz, "%s: %s", path, strerror(errno)); return NULL; }
  size_t cap = 65536, n = 0; unsigned char *b = malloc(cap); ssize_t r = 0;
  while (b && (r = read(fd, b + n, cap - n)) > 0) {
    n += (size_t)r;
    if (n == cap) { if (cap >= max) { free(b); b = NULL; snprintf(why, wsz, "%s: larger than %zu bytes", path, max); break; }
      unsigned char *x = realloc(b, cap * 2); if (!x) { free(b); b = NULL; snprintf(why, wsz, "%s: out of memory", path); break; } b = x; cap *= 2; } }
  int e = errno; close(fd);
  if (b && r < 0) { free(b); b = NULL; snprintf(why, wsz, "%s: %s", path, strerror(e)); }
  if (b) *len = n;
  return b;
}
/* a PCR (sha256) now, from the kernel file <path>: exactly 64 hex digits (either case), an optional newline; 0, or -1 with why */
static int pcr_now(const char *path, unsigned char out[32], char *why, size_t wsz) {
  size_t n = 0; unsigned char *b = dbx_slurp(path, &n, 4096, why, wsz); if (!b) return -1;
  if (n && b[n - 1] == '\n') n--;
  int ok = n == 64;
  for (size_t i = 0; ok && i < 32; i++) {
    int v = 0; for (int k = 0; k < 2; k++) { int c = b[2 * i + k], d = isdigit(c) ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
      if (d < 0) ok = 0;
      else v = v * 16 + d; }
    out[i] = (unsigned char)v; }
  free(b);
  if (!ok) { snprintf(why, wsz, "%s: not 64 hex digits", path); return -1; }
  return 0;
}
static int pcr7_now(unsigned char out[32], char *why, size_t wsz) { return pcr_now(FOIL_PCR7_FILE, out, why, wsz); }
/* the payload <sha>: only FOIL_SB_DIR/dbx/<sha>.auth, its sha256 == its name; NULL with why */
static unsigned char *payload_load(const char *sha, size_t *len, char *why, size_t wsz) {
  char p[PATH_MAX], h[65]; unsigned char d[32];
  snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%s.auth", sha);
  char *b = read_file(p, len);
  if (!b) { snprintf(why, wsz, "payload-missing"); return NULL; }
  sha256(b, *len, d); dbx_hex(d, 32, h);
  if (strcmp(h, sha)) { free(b); snprintf(why, wsz, "payload-mismatch"); return NULL; }
  return (unsigned char *)b;
}
#if defined(FOILBIRD_VAR_EPOCH_LAB) || defined(FOIL_VAR_EPOCH_TEST)
/* lab "dbx-mispredict": the payloads of FOIL_SB_DIR/dbx other than <sha> (names of 64 hex digits + ".auth", anything
   else ignored). Returns how many; other = the smallest such name (the choice does not depend on the directory order) */
static int dbx_other_payloads(const char *sha, char other[65]) {
  DIR *d = opendir(FOIL_SB_DIR "/dbx"); other[0] = 0; if (!d) return 0;
  struct dirent *e; int n = 0; char nm[65];
  while ((e = readdir(d))) {
    if (strlen(e->d_name) != 69 || strcmp(e->d_name + 64, ".auth")) continue;
    memcpy(nm, e->d_name, 64); nm[64] = 0;
    if (!is_hex64(nm) || !strcmp(nm, sha)) continue;
    if (!n || strcmp(nm, other) < 0) memcpy(other, nm, 65);
    n++;
  }
  closedir(d); return n;
}
#endif

/* the record of this boot's dbx step for the agent: RESDIR/dbx, schema=1 */
static int dbx_record(const char *bid, const struct dbxj *j, const char *outcome, const char *detail, const char *replaced) {
  char b[2048]; int n = snprintf(b, sizeof b, "schema=1\nboot_id=%s\nstep=%s\noutcome=%s\nreason=%s\npayload=%s\nslot_next=%d\ntprime_token=%d\ndetail=%s\nreplaced=%s\n",
                                 bid, j ? j->step : "", outcome, j ? j->reason : "", j ? j->payload : "", j ? j->slot_next : -1, j ? j->tprime : -1, detail, replaced);
  mkdir(RUNDIR, 0755); mkdir(RESDIR, 0755);
  if (n < 0 || (size_t)n >= sizeof b || write_atomic(DBX_REC, b, (size_t)n)) { say("dbx: cannot write " DBX_REC); return -1; }
  return 0;
}

static int tpm2_live(void) { int n = 0; for (int i = 0; i < ntok; i++) n += token_live(&toks[i]); return n; }
/* DBX_STRAY "slot=<id> salt=<hex> token=<id|>": the keyslot a failed enroll left; dropped once that keyslot is gone (or
   its id was reused: another salt). Returns the stray keyslot id, or -1 */
static int stray_check(void) {
  char *t = read_file(DBX_STRAY, NULL); if (!t) return -1;
  int id = -1; char salt[64] = "";
  if (sscanf(t, "slot=%d salt=%63[0-9a-f]", &id, salt) < 1 || id < 0 || id >= 64) id = -1;
  free(t);
  if (id < 0 || !slot_exists(id) || (salt[0] && strcmp(salt, slot_salt[id]))) {
    say("dbx: stray keyslot of a failed enroll is gone: " DBX_STRAY " dropped");
    if (unlink(DBX_STRAY) == 0) fsync_dir(ST);
    return -1; }
  return id;
}
static void stray_write(int sl) {
  if (sl < 0 || sl >= 64 || !slot_exists(sl)) return;
  int tk = -1; for (int i = 0; i < ntok; i++) if (in_list(toks[i].ks, toks[i].nks, sl)) tk = toks[i].id;
  char b[160]; int n = snprintf(b, sizeof b, "slot=%d salt=%s token=", sl, slot_salt[sl]);
  if (tk >= 0) n += snprintf(b + n, sizeof b - n, "%d", tk);
  n += snprintf(b + n, sizeof b - n, "\n");
  if (write_atomic(DBX_STRAY, b, (size_t)n)) say("dbx: cannot write " DBX_STRAY ": %m");
  say("dbx: keyslot %d (token %d) left by the failed enroll: kept, recorded in " DBX_STRAY, sl, tk);
}
/* wipe our own T' / T'' of journal j: keyslot slot_next, not in slots_before, the salt journaled (if any), and either
   tokenless or named by exactly one systemd-tpm2 token (and no token of another type) that is the journaled T' or a new
   token of ours of the booted key naming only it. 0 wiped or absent, 1 kept (not provably ours), -1 the wipe failed */
static int own_slot_wipe(const struct dbxj *j, const char *own) {
  int k = j->slot_next;
  if (k < 0 || !slot_exists(k)) return 0;
  if (in_list(j->sb, j->nsb, k)) { say("dbx: keyslot %d was there before the enroll: kept", k); return 1; }
  if (j->salt[0] && strcmp(j->salt, slot_salt[k])) { say("dbx: keyslot %d has another salt than the journaled T': kept", k); return 1; }
  if (in_list(fref, nfref, k)) { say("dbx: keyslot %d is named by a token of another type: kept", k); return 1; }
  int n = 0, t = -1; for (int i = 0; i < ntok; i++) if (in_list(toks[i].ks, toks[i].nks, k)) { n++; t = i; }
  if (n > 1) { say("dbx: keyslot %d is named by %d tokens: kept", k, n); return 1; }
  if (n == 1) {
    const struct tok *x = &toks[t];
    int mine = x->nks == 1 && (x->id == j->tprime || (!in_list(j->tb, j->ntb, x->id) && x->ours && !strcmp(x->key, own)));
    if (!mine) { say("dbx: keyslot %d is named by token %d, not provably our T': kept", k, x->id); return 1; } }
  int rc = wipe_slots(&k, 1); remove_orphans();
  if (slot_exists(k)) { say("dbx: wipe of keyslot %d failed rc=%d", k, rc); return -1; }
  say("dbx: our keyslot %d%s wiped", k, n ? " and its token" : " (no token yet)");
  return 0;
}
/* close the journal: failed reason=<r>; a stray keyslot of the enroll recorded */
static const char *dbx_fail(struct dbxj *j, const char *r, int stray) {
  snprintf(j->step, sizeof j->step, "failed"); snprintf(j->reason, sizeof j->reason, "%s", r);
  if (stray >= 0) stray_write(stray);
  dbxj_write(j); say("dbx: failed: %s (no retry: an operator posts a new intent)", r);
  return "failed";
}
/* T' (or T'') of j is wiped, then the journal goes to `then` (failed with reason r, or intent: tried again next boot) */
static const char *dbx_unwind(struct dbxj *j, const char *own, const char *then, const char *r) {
  snprintf(j->step, sizeof j->step, "tprime-wiping"); snprintf(j->next, sizeof j->next, "%s", then); snprintf(j->reason, sizeof j->reason, "%s", r);
  if (dbxj_write(j)) return "journal";
  int w = own_slot_wipe(j, own);
  if (w) return dbx_fail(j, w > 0 ? "kept" : "wipe-failed", j->slot_next);
  if (!strcmp(then, "intent")) {
    struct dbxj n; memset(&n, 0, sizeof n); n.slot_next = n.tprime = -1;
    snprintf(n.step, sizeof n.step, "intent"); snprintf(n.payload, sizeof n.payload, "%s", j->payload); snprintf(n.reason, sizeof n.reason, "%s", r);
    snprintf(n.posted_on, sizeof n.posted_on, "%s", j->posted_on);
    dbxj_write(&n); say("dbx: %s: T' wiped, intent kept for the next boot", r); return "intent";
  }
  return dbx_fail(j, r, -1);
}
/* epoch transition: no dbx step while an epoch's enroll or raise is under way or a token of another key is live */
static int epoch_busy(const char *own, char *why, size_t wsz) {
  if (!access(ENROLLING, F_OK)) { snprintf(why, wsz, ENROLLING " present"); return 1; }
  if (!access(WIPING, F_OK)) { snprintf(why, wsz, WIPING " present"); return 1; }
  for (int i = 0; i < ntok; i++) if (token_live(&toks[i]) && strcmp(toks[i].key, own)) { snprintf(why, wsz, "token %d of another PCR key", toks[i].id); return 1; }
  return 0;
}

#ifdef FOILBIRD_VAR_EPOCH_LAB
/* lab builds only: <tag> armed (LAB_ARMED, from the ESP in early) -> one shot, the machine reset there (dbx-before-write,
   dbx-after-write, dbx-before-t2); "dbx-mispredict" -> want and pred7 from the one other payload in FOIL_SB_DIR/dbx;
   "lab-foreign-keyslot" -> a keyslot without a token in early, no reset */
static int g_lab_mp;   /* this boot's model came from the "dbx-mispredict" tag */
static int lab_tag(const char *tag) {
  char p[PATH_MAX]; snprintf(p, sizeof p, LAB_RUN_DIR "/tag-%s", tag);
  char *c = read_file(p, NULL); int hit = c && !strncmp(c, tag, strlen(tag)); free(c);
  if (hit) { unlink(p); fsync_dir(LAB_RUN_DIR); }
  return hit;
}
static void lab_reset(const char *tag) {
  if (!lab_tag(tag)) return;
  say("LAB: hard reset at %s (journal " DBX_INTENT " stays)", tag);
  lab_hard_reset();
}
#endif

/* one enroll of T' (or T'') for j->pred7 on keyslot j->slot_next; the journal at enrolling first. 0, or the outcome */
static const char *dbx_enroll(struct dbxj *j, const char *own) {
  int n = tpm2_live();
  if (n >= 2) { char r[32]; snprintf(r, sizeof r, "tpm2-tokens %d", n); return dbx_fail(j, r, -1); }
  snprintf(j->step, sizeof j->step, "enrolling"); j->tprime = -1; j->salt[0] = 0;
  if (dbxj_write(j)) return "journal";
#ifdef FOILBIRD_VAR_EPOCH_LAB
  lab_crash_after_keyslot("dbx-after-keyslot", LAB_ARMED("dbx-after-keyslot"));
#endif
  char pcrs[200]; snprintf(pcrs, sizeof pcrs, "--tpm2-pcrs=7:" FOIL_PCR_BANK "=%s+12:" FOIL_PCR_BANK "=" FOIL_PCR12_EMPTY, j->pred7);
  char *en[] = {"/usr/bin/systemd-cryptenroll", "--unlock-tpm2-device=auto", "--tpm2-device=auto", pcrs,
                "--tpm2-public-key-pcrs=" FOIL_TPM2_PUBKEY_PCRS_ARG, "--tpm2-public-key=" OWNKEY, DEV, NULL};
  int rc = run(en, NULL);
  if (load_tokens()) result("error", "dbx: cannot read the LUKS2 header of " DEV " after systemd-cryptenroll rc=%d", rc);
  int nk[64], nn = 0; for (int k = 0; k < nslots; k++) if (!in_list(j->sb, j->nsb, slots[k]) && nn < 64) nk[nn++] = slots[k];
  if (!nn) { say("dbx: systemd-cryptenroll rc=%d added no keyslot", rc); return dbx_fail(j, "enroll-failed", -1); }
  if (nn > 1 || nk[0] != j->slot_next) {
    say("dbx: the enroll added keyslot %d (%d new), slot_next was %d: not wiped", nk[0], nn, j->slot_next);
    return dbx_fail(j, "slot-next-mismatch", nk[0]); }
  int t = -1; for (int i = 0; i < ntok; i++) if (in_list(toks[i].ks, toks[i].nks, j->slot_next)) t = i;
  if (rc || t < 0 || in_list(j->tb, j->ntb, toks[t].id) || toks[t].nks != 1 || !toks[t].ours || strcmp(toks[t].key, own)) {
    say("dbx: systemd-cryptenroll rc=%d, keyslot %d without a new token of ours", rc, j->slot_next);
    return dbx_unwind(j, own, "failed", "enroll-failed"); }
  j->tprime = toks[t].id; snprintf(j->salt, sizeof j->salt, "%s", slot_salt[j->slot_next]);
  snprintf(j->step, sizeof j->step, "enrolled");
  if (dbxj_write(j)) return "journal";
  say("dbx: %s enrolled: token %d, keyslot %d, PCR 7 %.16s", j->t2 ? "T''" : "T'", j->tprime, j->slot_next, j->pred7);
  return NULL;
}

static char g_dbx_detail[96];   /* the detail of this boot's outcome for the record (the id / the count of a refusal) */
static const unsigned char *nz(const unsigned char *b) { static const unsigned char e[1]; return b ? b : e; }
/* the step of this boot (early, after this boot's record says a token of ours opened /var); returns the outcome word */
static const char *dbx_step(const char *own, const char *bid) {
  struct dbxj j; char why[256]; g_dbx_detail[0] = 0;
  int sr = stray_check();
  int jr = dbxj_read(&j, why, sizeof why);
  if (!jr) return "none";
  if (jr < 0) { say("dbx: " DBX_INTENT ": %s: left as it is", why); return "journal-bad"; }
  if (!dbx_open_step(j.step) && strcmp(j.step, "intent")) return strcmp(j.step, "done") ? "failed" : "done";
  if (!strcmp(j.step, "written")) { say("dbx: written in boot %s, waiting for the commit (raise)", j.write_boot); return "written"; }
  if (!strcmp(j.step, "tprime-wiping")) return dbx_unwind(&j, own, j.next[0] ? j.next : "failed", j.reason[0] ? j.reason : "interrupted");
  if (!strcmp(j.step, "enrolling")) {   /* a cut inside the enroll: our own keyslot goes, then from the start */
    int w = own_slot_wipe(&j, own);
    if (w) return dbx_fail(&j, w > 0 ? "kept" : "wipe-failed", j.slot_next);
    if (j.t2) return dbx_fail(&j, "interrupted", -1);   /* inside T'' (a cut after a mispredict): never again */
    snprintf(j.step, sizeof j.step, "intent");
  }
  if (!strcmp(j.step, "predicted")) snprintf(j.step, sizeof j.step, "intent");

  unsigned char *auth = NULL, *mauth = NULL, *logb = NULL, *base = NULL, *want = NULL, *cur = NULL; size_t al = 0, ml = 0, ll = 0, bl = 0, wl = 0, cl = 0;
  struct tcglog_ev *ev = NULL; size_t nev = 0; const char *res = NULL;
  const unsigned char *pay, *mpay; size_t pl, mpl; enum efivar_err ee; enum tcglog_err te;
#define DBX_OUT(x) do { res = (x); goto out; } while (0)
  if (!(auth = payload_load(j.payload, &al, why, sizeof why))) DBX_OUT(dbx_fail(&j, why, -1));
  if (auth2_payload(auth, al, &pay, &pl, &ee, why, sizeof why)) { say("dbx: payload %s: %s", j.payload, why); DBX_OUT(dbx_fail(&j, "payload-bad", -1)); }
  mauth = auth; ml = al; mpay = pay; mpl = pl; (void)ml;

  if (!strcmp(j.step, "intent")) {
    unsigned char p7[32], r7[32];
    /* posted on another release (staged and booted since, or rolled back to): its checks were for another slot pair */
    if (strcmp(j.posted_on, g_bv)) { say("dbx: posted on release %.63s, booted %s: closed", j.posted_on[0] ? j.posted_on : "(none)", g_bv);
      DBX_OUT(dbx_fail(&j, "release-changed", -1)); }
    if (epoch_busy(own, why, sizeof why)) { say("dbx: epoch-transition-pending (%s): intent kept", why); DBX_OUT("epoch-transition-pending"); }
    if (sr >= 0) { snprintf(g_dbx_detail, sizeof g_dbx_detail, "stray-keyslot %d", sr); say("dbx: %s: intent kept, no enroll", g_dbx_detail); DBX_OUT("stray-keyslot"); }
    int n = tpm2_live();
    if (n >= 2) { snprintf(g_dbx_detail, sizeof g_dbx_detail, "tpm2-tokens %d", n); say("dbx: %s: intent kept, no enroll", g_dbx_detail); DBX_OUT("tpm2-tokens"); }
    if (pcr7_now(p7, why, sizeof why)) { say("dbx: no-pcr-sysfs (%s): intent kept", why); DBX_OUT("no-pcr-sysfs"); }
    if (!(logb = dbx_slurp(FOIL_EVENTLOG, &ll, DBX_LOG_MAX, why, sizeof why)) || tcglog_parse(logb, ll, &ev, &nev, &te, why, sizeof why, NULL, NULL)
        || tcglog_replay7(ev, nev, NULL, 0, r7, &te, why, sizeof why)) { say("dbx: replay-mismatch (%s): intent kept", why); DBX_OUT("replay-mismatch"); }
    if (memcmp(r7, p7, 32)) { char a[65], b[65]; dbx_hex(r7, 32, a); dbx_hex(p7, 32, b);
      say("dbx: replay-mismatch (the log replays to %.16s, PCR 7 is %.16s): intent kept", a, b); DBX_OUT("replay-mismatch"); }
    if (efivar_read("dbx", &base, &bl, NULL) && errno != ENOENT) { say("dbx: read-failed (%s): intent kept", strerror(errno)); DBX_OUT("read-failed"); }
    snprintf(j.model, sizeof j.model, "%s", j.payload);
#ifdef FOILBIRD_VAR_EPOCH_LAB
    /* want and pred7 from the one other payload of the image (the real payload written); not exactly one, or one that
       does not load: the tag is refused, the journal stays at intent, never a silent fallback. "dbx-before-t2" armed (and
       "dbx-mispredict" not) takes the same model, so that its point (after the readback mismatch) is reached in the boot
       of its one tag; it is only looked at here, its point uses it up */
    g_lab_mp = lab_tag("dbx-mispredict");
    const char *mt = g_lab_mp ? "dbx-mispredict" : !access(LAB_ARMED("dbx-before-t2"), F_OK) ? "dbx-before-t2" : NULL;
    if (mt) {
      char other[65]; int no = dbx_other_payloads(j.payload, other);
      if (no != 1) { snprintf(g_dbx_detail, sizeof g_dbx_detail, "other payloads %d", no);
        say("LAB: %s refused: %d payloads other than %.16s in " FOIL_SB_DIR "/dbx, exactly 1 wanted: intent kept", mt, no, j.payload);
        DBX_OUT("lab-model-refused"); }
      if (!(mauth = payload_load(other, &ml, why, sizeof why)) || auth2_payload(mauth, ml, &mpay, &mpl, &ee, why, sizeof why)) {
        snprintf(g_dbx_detail, sizeof g_dbx_detail, "model %.16s: %.40s", other, why);
        say("LAB: %s refused: model %.16s: %s: intent kept", mt, other, why); DBX_OUT("lab-model-refused"); }
      snprintf(j.model, sizeof j.model, "%s", other);
      if (g_lab_mp) say("LAB: dbx-mispredict: want and pred7 from the payload %.16s", j.model);
      else say("LAB: dbx-before-t2 armed: want and pred7 from the payload %.16s (a mismatch, then the reset before T'')", j.model); }
#endif
    unsigned na, nd;
    if (esl_append_model(nz(base), bl, mpay, mpl, &want, &wl, &na, &nd, &ee, why, sizeof why)) { say("dbx: model: %s", why); DBX_OUT(dbx_fail(&j, "model-failed", -1)); }
    if (!na) { snprintf(j.step, sizeof j.step, "done"); snprintf(j.reason, sizeof j.reason, "already-applied"); dbxj_write(&j);
      say("dbx: already-applied: the payload adds nothing (%u entries already there), no enroll, no write", nd); DBX_OUT("done"); }
    unsigned char pr[32], h[32];
    if (efivar_predict7(ev, nev, "dbx", want, wl, pr, &te, why, sizeof why)) { say("dbx: prediction: %s", why); DBX_OUT(dbx_fail(&j, "predict-failed", -1)); }
    sha256(nz(base), bl, h); dbx_hex(h, 32, j.base_sha); sha256(want, wl, h); dbx_hex(h, 32, j.want_sha); dbx_hex(pr, 32, j.pred7);
    j.nsb = 0; for (int k = 0; k < nslots && j.nsb < 64; k++) j.sb[j.nsb++] = slots[k];
    j.ntb = 0; for (int i = 0; i < ntok; i++) j.tb[j.ntb++] = toks[i].id;
    for (int i = 0; i < nftok && j.ntb < 2 * MAXTOK; i++) j.tb[j.ntb++] = ftok[i];
    j.slot_next = 0; while (in_list(j.sb, j.nsb, j.slot_next)) j.slot_next++;
    j.reason[0] = 0; j.t2 = 0; j.next[0] = 0;
    snprintf(j.step, sizeof j.step, "predicted");
    if (dbxj_write(&j)) DBX_OUT("journal");
    say("dbx: predicted PCR 7 %s (%u list(s) appended, %u entries already there), slot_next %d", j.pred7, na, nd, j.slot_next);
    const char *e = dbx_enroll(&j, own); if (e) DBX_OUT(e);
  }

  if (!strcmp(j.step, "enrolled")) {
    if (!j.t2) {   /* T' is for the next boot's PCR 7: it must not open now (tested by its token id only) */
      if (tok_opens(j.tprime, -1)) { say("dbx: T' (token %d) opens /var now: the prediction equals this boot's PCR 7", j.tprime);
        DBX_OUT(dbx_unwind(&j, own, "failed", "tprime-opens-now")); }
      snprintf(j.step, sizeof j.step, "writing");
      if (dbxj_write(&j)) DBX_OUT("journal");
    } else {   /* T'' is for the data the firmware already holds: confirm it, no write */
      unsigned char h[32]; char hh[65];
      /* only on a later boot (the boot of T'' confirms right after its enroll): a read error keeps the journal open (T''
         may be the only working token); data other than T'' was made for -> T'' recorded as stray */
      if (efivar_read("dbx", &cur, &cl, NULL)) { say("dbx: read-failed (%s): T'' kept, tried again next boot", strerror(errno)); DBX_OUT("read-failed"); }
      sha256(cur, cl, h); dbx_hex(h, 32, hh);
      if (strcmp(hh, j.want_sha)) DBX_OUT(dbx_fail(&j, "dbx-changed-again", j.slot_next));
      snprintf(j.step, sizeof j.step, "written"); snprintf(j.write_boot, sizeof j.write_boot, "before:%s", bid);
      dbxj_write(&j); say("dbx: written (T'' for the data the firmware holds), waiting for the reboot"); DBX_OUT("written");
    }
  }

  if (!strcmp(j.step, "writing")) {
    unsigned char h[32]; char hh[65]; unsigned na, nd;
#ifdef FOILBIRD_VAR_EPOCH_LAB
    lab_reset("dbx-before-write");
#endif
    free(want); want = NULL;
    if (efivar_read("dbx", &cur, &cl, NULL) && errno != ENOENT) { say("dbx: read-failed before the write: %s: tried again next boot", strerror(errno)); DBX_OUT("read-failed"); }
    sha256(nz(cur), cl, h); dbx_hex(h, 32, hh);
    if (!strcmp(hh, j.want_sha)) {   /* the write of an earlier boot was applied (a cut right after it) */
      snprintf(j.step, sizeof j.step, "written"); snprintf(j.write_boot, sizeof j.write_boot, "before:%s", bid);
      dbxj_write(&j); say("dbx: already-applied by an earlier boot's write"); DBX_OUT("written"); }
    if (strcmp(hh, j.base_sha)) DBX_OUT(dbx_unwind(&j, own, "intent", "base-changed"));
    if (strcmp(j.model, j.payload)) {   /* lab: the mispredict model, FOIL_SB_DIR/dbx/<model>.auth */
#ifdef FOILBIRD_VAR_EPOCH_LAB
      if (mauth != auth) free(mauth);
      mauth = NULL;
      if (!is_hex64(j.model) || !(mauth = payload_load(j.model, &ml, why, sizeof why)) || auth2_payload(mauth, ml, &mpay, &mpl, &ee, why, sizeof why))
        DBX_OUT(dbx_unwind(&j, own, "failed", "model-changed"));
#else
      DBX_OUT(dbx_unwind(&j, own, "failed", "model-changed"));
#endif
    }
    if (esl_append_model(nz(cur), cl, mpay, mpl, &want, &wl, &na, &nd, &ee, why, sizeof why)) DBX_OUT(dbx_unwind(&j, own, "failed", "model-failed"));
    sha256(want, wl, h); dbx_hex(h, 32, hh);
    if (strcmp(hh, j.want_sha)) DBX_OUT(dbx_unwind(&j, own, "failed", "model-changed"));
    struct efivar_report r; enum efivar_outcome o = efivar_append("dbx", auth, al, want, wl, nz(cur), cl, &r);
    say("dbx: efivar_append: %s (%s)", efivar_outcome_text(o), r.why);
    if (o == EFIVAR_APPLIED || o == EFIVAR_ALREADY_APPLIED) {
#ifdef FOILBIRD_VAR_EPOCH_LAB
      lab_reset("dbx-after-write");
#endif
      snprintf(j.step, sizeof j.step, "written"); snprintf(j.write_boot, sizeof j.write_boot, "%s", bid);
      dbxj_write(&j); say("dbx: written, T' (token %d) opens after the reboot", j.tprime); DBX_OUT("written"); }
    if (o == EFIVAR_BASE_CHANGED) DBX_OUT(dbx_unwind(&j, own, "intent", "base-changed"));
    if (o == EFIVAR_READ_FAILED) { say("dbx: read-failed after the write: tried again next boot (the read first decides)"); DBX_OUT("read-failed"); }
    if (o == EFIVAR_WRITE_REFUSED) {
      char ah[65]; dbx_hex(r.act_sha, 32, ah);
      if (r.act_len == cl && !strcmp(ah, j.base_sha)) DBX_OUT(dbx_unwind(&j, own, "failed", "write-refused"));
      say("dbx: write-refused, dbx state unknown: tried again next boot"); DBX_OUT("write-refused"); }
    if (o != EFIVAR_READBACK_MISMATCH) DBX_OUT(dbx_unwind(&j, own, "failed", efivar_outcome_text(o)));
    /* mispredict: the firmware holds other data than the model; PCR 7 of the next boot follows that data */
    free(cur); cur = NULL; unsigned char pr[32];
    if (efivar_read("dbx", &cur, &cl, NULL)) { say("dbx: mispredict, then read-failed: T' kept, tried again next boot"); DBX_OUT("read-failed"); }
    /* No PCR 7 for the data the firmware holds (the log unreadable in this boot, or no prediction): dbx has changed, T'
       is for other data and T for the old dbx, so neither opens /var at the next boot: the same window as a cut between
       the write and T'' (novar, reinstall). Closed as failed with its own reason; T' stays and is recorded as stray */
    if ((!logb && !(logb = dbx_slurp(FOIL_EVENTLOG, &ll, DBX_LOG_MAX, why, sizeof why))) || (!ev && tcglog_parse(logb, ll, &ev, &nev, &te, why, sizeof why, NULL, NULL))) {
      say("dbx: mispredict and no event log (%s): /var will not open at the next boot", why); DBX_OUT(dbx_fail(&j, "mispredict-no-log", j.slot_next)); }
    if (efivar_predict7(ev, nev, "dbx", cur, cl, pr, &te, why, sizeof why)) {
      say("dbx: mispredict and no prediction (%s): /var will not open at the next boot", why); DBX_OUT(dbx_fail(&j, "mispredict-predict-failed", j.slot_next)); }
    sha256(cur, cl, h); dbx_hex(h, 32, j.actual_sha);
    { char ph[65]; dbx_hex(pr, 32, ph);
      say("dbx: mispredict: the firmware holds %zu bytes (%.16s), expected %zu (%.16s): T' goes, T'' for PCR 7 %.16s", cl, j.actual_sha, wl, j.want_sha, ph); }
    snprintf(j.step, sizeof j.step, "tprime-wiping"); snprintf(j.next, sizeof j.next, "t2");
    if (dbxj_write(&j)) DBX_OUT("journal");
    int w = own_slot_wipe(&j, own);
    if (w) DBX_OUT(dbx_fail(&j, w > 0 ? "kept" : "wipe-failed", j.slot_next));
#ifdef FOILBIRD_VAR_EPOCH_LAB
    if (!g_lab_mp) lab_reset("dbx-before-t2");   /* not in the boot of "dbx-mispredict": that cell goes on to T'' */
#endif
    snprintf(j.want_sha, sizeof j.want_sha, "%s", j.actual_sha); dbx_hex(pr, 32, j.pred7); j.t2 = 1; j.next[0] = 0;
    const char *e = dbx_enroll(&j, own); if (e) DBX_OUT(e);
    unsigned char h2[32]; char hh2[65]; free(cur); cur = NULL;
    if (efivar_read("dbx", &cur, &cl, NULL)) { say("dbx: read-failed after T'' (%s): journal open, tried again next boot", strerror(errno)); DBX_OUT("read-failed"); }
    sha256(cur, cl, h2); dbx_hex(h2, 32, hh2);
    if (strcmp(hh2, j.want_sha)) DBX_OUT(dbx_fail(&j, "dbx-changed-again", j.slot_next));
    snprintf(j.step, sizeof j.step, "written"); snprintf(j.write_boot, sizeof j.write_boot, "%s", bid);
    dbxj_write(&j); say("dbx: written with T'' (token %d) for the data the firmware holds", j.tprime); DBX_OUT("written");
  }
  { static char st[24]; snprintf(st, sizeof st, "%s", j.step); res = st; }
out:
#undef DBX_OUT
  if (mauth != auth) free(mauth);
  free(auth); free(logb); free(ev); free(base); free(want); free(cur);
  return res ? res : "?";
}
/* dbx_step, and its record for the agent */
static const char *dbx_run(const char *own, const char *bid) {
  const char *res = dbx_step(own, bid);
  if (strcmp(res, "none")) { struct dbxj k; char w2[64]; dbx_record(bid, dbxj_read(&k, w2, sizeof w2) == 1 ? &k : NULL, res, g_dbx_detail, ""); }
  return res;
}

/* enroll and raise: refused (dbx-pending) while a dbx update is open; raise goes on a written one once this boot runs on
   it (another boot than the write's, PCR 7 == pred7): it then closes the journal (dbx_raise_done) */
static int g_dbx_close;
static const char *dbx_pending(const char *what, char *why, size_t wsz) {
  struct dbxj j; int r = dbxj_read(&j, why, wsz);
  if (!r) return NULL;
  if (r < 0) return "dbx-pending";   /* unreadable: nothing is assumed */
  /* stage: a posted update (intent) is open too, the next boot applies it; enroll and raise go on past an intent */
  if (!dbx_open_step(j.step) && !(!strcmp(what, "stage") && !strcmp(j.step, "intent"))) return NULL;
  if (!strcmp(what, "raise") && !strcmp(j.step, "written")) {
    char bid[64]; unsigned char p7[32]; char ph[65]; boot_id_now(bid, sizeof bid);
    if (!strcmp(bid, j.write_boot)) { snprintf(why, wsz, "written in this boot: PCR 7 changes with the next boot"); return "dbx-pending"; }
    if (pcr7_now(p7, why, wsz)) return "dbx-pending";
    dbx_hex(p7, 32, ph);
    if (strcmp(ph, j.pred7)) { snprintf(why, wsz, "PCR 7 is %.16s, not the predicted %.16s", ph, j.pred7); return "dbx-pending"; }
    g_dbx_close = 1; return NULL;
  }
  snprintf(why, wsz, "a dbx update is at step %s", j.step);
  return "dbx-pending";
}
static void dbx_raise_done(void) {
  if (!g_dbx_close) return;
  if (unlink(DBX_INTENT) == 0) { fsync_dir(ST); say("dbx: the update is committed (T' kept, T wiped): " DBX_INTENT " closed"); }
}

/* --- post (op dbx-<sha256>): a dbx update posted by the operator, on the running system. Checks only, then the journal
   at step intent ("schema=1 step=intent var=dbx payload=<sha256> posted_on=<booted version>"); no efivarfs, no enroll,
   no TPM. Each check is a refusal literal, nothing written:
     not-committed, epoch-transition-pending (enroll or raise under way, a token of another key, or a release that
     raises on its commit not raised yet), dbx-pending (an open journal, or one that does not parse; a closed one is
     replaced and recorded first), stray-keyslot <id>, payload-not-in-image (FOIL_SB_DIR/dbx/<sha256>.auth absent or not
     its sha256), then the history of the image and the boot chain below. */

/* FOIL_SB_DIR/history, written by the build: one line per payload "<var> <sha256> since=<version>", var dbx or db.
   Strict: any other line, an empty one, a sha256 twice -> the whole file is bad. 1 listed for dbx (*since), 0 not listed,
   -1 bad (why), -2 absent */
#define SB_HISTORY FOIL_SB_DIR "/history"
#define SB_HISTORY_MAX 4096
static int valid_ver(const char *v) {
  if (!*v || strlen(v) >= 64) return 0;
  for (; *v; v++) if (!isalnum((unsigned char)*v) && !strchr(".~^_+-", *v)) return 0;
  return 1;
}
static int hist_since(const char *sha, char *since, size_t sz, char *why, size_t wsz) {
  char *t = read_file(SB_HISTORY, NULL); if (!t) return -2;
  static char seen[SB_HISTORY_MAX][65]; int ns = 0, found = 0, rc = -1, ln = 0;
  for (char *l = t; *l;) {
    char *e = strchr(l, '\n'), *nx = e ? e + 1 : l + strlen(l); if (e) *e = 0; ln++;
    char *s1 = strchr(l, ' '), *s2 = s1 ? strchr(s1 + 1, ' ') : NULL;
    if (!s1 || !s2 || strchr(s2 + 1, ' ')) { snprintf(why, wsz, "line %d: not <var> <sha256> since=<version>", ln); goto out; }
    *s1 = 0; *s2 = 0;
    if (strcmp(l, "dbx") && strcmp(l, "db")) { snprintf(why, wsz, "line %d: unknown variable", ln); goto out; }
    if (!is_hex64(s1 + 1)) { snprintf(why, wsz, "line %d: not a sha256", ln); goto out; }
    if (strncmp(s2 + 1, "since=", 6) || !valid_ver(s2 + 7)) { snprintf(why, wsz, "line %d: no since=<version>", ln); goto out; }
    for (int i = 0; i < ns; i++) if (!strcmp(seen[i], s1 + 1)) { snprintf(why, wsz, "line %d: sha256 listed twice", ln); goto out; }
    if (ns == SB_HISTORY_MAX) { snprintf(why, wsz, "more than %d lines", SB_HISTORY_MAX); goto out; }
    snprintf(seen[ns++], 65, "%s", s1 + 1);
    if (!strcmp(l, "dbx") && !strcmp(s1 + 1, sha)) { found = 1; snprintf(since, sz, "%s", s2 + 7); }
    l = nx;
  }
  rc = found;
out:
  free(t); return rc;
}
/* the UKIs on the ESP (ESP_LINUX, UKI_PREFIX, the version up to '+', as esp_guard): the booted release's (any tries
   suffix: its last try is +0) and exactly one other release with tries left (+0 entries skipped). 0 with the other's
   version and both paths, or the refusal literal (other-slot-unknown, other-slot-newer) with why */
static const char *other_slot(const char *bv, char *ov, size_t osz, char *bp, char *op2, size_t psz, char *why, size_t wsz) {
  DIR *d = opendir(ESP_LINUX);
  if (!d) { snprintf(why, wsz, "cannot read " ESP_LINUX ": %s", strerror(errno)); return "other-slot-unknown"; }
  struct dirent *e; size_t pl = strlen(UKI_PREFIX); int nb = 0, no = 0;
  while ((e = readdir(d))) {
    const char *n = e->d_name; size_t l = strlen(n);
    if (strncmp(n, UKI_PREFIX, pl) || l <= pl + 4 || strcmp(n + l - 4, ".efi")) continue;
    char v[64]; size_t k = 0; const char *q = n + pl;
    while (q < n + l - 4 && *q != '+' && k + 1 < sizeof v) v[k++] = *q++;
    v[k] = 0; if (!*v) continue;
    if (!strcmp(v, bv)) { if (!nb++) snprintf(bp, psz, ESP_LINUX "/%s", n); continue; }
    if (*q == '+' && q[1] == '0' && (q[2] == '.' || q[2] == '-')) continue;
    if (!no++) { snprintf(ov, osz, "%s", v); snprintf(op2, psz, ESP_LINUX "/%s", n); }
  }
  closedir(d);
  if (no != 1) { snprintf(why, wsz, "%d other release(s) with tries left on " ESP_LINUX, no); return "other-slot-unknown"; }
  if (nb != 1) { snprintf(why, wsz, "%d UKI(s) of the booted release %s on " ESP_LINUX, nb, bv); return "other-slot-unknown"; }
  if (strverscmp(ov, bv) > 0) { snprintf(why, wsz, "release %s on the other slot is newer than the booted %s: it boots first, with its own history", ov, bv); return "other-slot-newer"; }
  return NULL;
}
/* the PCR key fingerprint a UKI's .pcrsig is signed with: every "pkfp" in it, 64 hex digits each, all the same; 0 and
   out (lowercase), -1 with why (pcrsig-missing, pkfp-unparsable) */
static int uki_pkfp(const char *path, char out[65], char *why, size_t wsz) {
  size_t n, sl; unsigned char *img = (unsigned char *)read_file(path, &n);
  char *sig = img ? pe_section(img, n, ".pcrsig", &sl) : NULL; free(img);
  if (!sig) { snprintf(why, wsz, "pcrsig-missing: %s", path); return -1; }
  int cnt = 0, bad = 0;
  for (const char *q = sig; !bad && (q = strstr(q, "\"pkfp\""));) {
    q += 6; while (isspace((unsigned char)*q)) q++;
    if (*q++ != ':') { bad = 1; break; }
    while (isspace((unsigned char)*q)) q++;
    if (*q++ != '"') { bad = 1; break; }
    char h[65]; for (int i = 0; i < 64; i++) { if (!isxdigit((unsigned char)q[i])) { bad = 1; break; } h[i] = (char)tolower((unsigned char)q[i]); }
    if (bad || q[64] != '"') { bad = 1; break; }
    h[64] = 0; q += 65;
    if (cnt++ && strcmp(h, out)) bad = 1;
    memcpy(out, h, 65);
  }
  free(sig);
  if (bad || !cnt) { snprintf(why, wsz, "pkfp-unparsable: %s", path); return -1; }
  return 0;
}

/* The boot chain against the payload's lists (only dbx; db is refused before). The event log is not authenticated:
   first replay(PCR 4) == the kernel's PCR 4 and replay(PCR 7) == the kernel's PCR 7, else replay-mismatch. Only the
   SHA-256 bank is read. Then each entry:
     EFI_CERT_SHA256  == the digest of an EV_EFI_BOOT_SERVICES_APPLICATION event of PCR 4 (the Authenticode hash of an
                      image loaded in this boot: systemd-boot, the UKI) -> revokes-boot-chain
     EFI_CERT_X509    == the certificate of an EV_EFI_VARIABLE_AUTHORITY event of PCR 7 (UEFI_VARIABLE_DATA whose data is
                      an EFI_SIGNATURE_DATA: 16 bytes owner, then the certificate; the owners are not compared)
                      -> revokes-boot-chain
     any other type   -> revokes-boot-chain-unchecked (when in doubt, refuse); so is a PCR 4 event without a SHA-256
                      digest, an AUTHORITY event whose lengths do not add up, lists that do not parse.
   Assumption: the boot chain is signed directly by the db certificate (mkosi.conf SecureBootKey= / SecureBootCertificate=,
   the recovery image the same key), so the AUTHORITY certificate is the signing certificate itself; an X509 entry of a
   leaf under an intermediate CA is not matched. If the signing setup changes, this check changes with it.
   Only this boot's images are seen: the other slot's UKI, a recovery or fallback loader that did not run are not.
   NULL = no hit, else the refusal literal with why */
static const unsigned char EFI_CERT_SHA256_GUID[16] = {0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28};
static const unsigned char EFI_CERT_X509_GUID[16] = {0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72};
static const char *boot_chain_check(const unsigned char *auth, size_t al, char *why, size_t wsz) {
  unsigned char *logb = NULL, r4[32], r7[32], k4[32], k7[32]; size_t ll = 0, nev = 0, nl = 0, pl; struct tcglog_ev *ev = NULL;
  struct esl_list *l = NULL; const unsigned char *pay; enum tcglog_err te; enum efivar_err ee; const char *res = NULL; int hit = 0, unk = 0;
#define BC_OUT(x) do { res = (x); goto out; } while (0)
  if (!(logb = dbx_slurp(FOIL_EVENTLOG, &ll, DBX_LOG_MAX, why, wsz)) || tcglog_parse(logb, ll, &ev, &nev, &te, why, wsz, NULL, NULL)) BC_OUT("replay-mismatch");
  if (tcglog_replay(ev, nev, 4, r4, &te, why, wsz)) BC_OUT(te == TCGLOG_E_PCR_NO_SHA256 ? "revokes-boot-chain-unchecked" : "replay-mismatch");
  if (tcglog_replay(ev, nev, 7, r7, &te, why, wsz)) BC_OUT("replay-mismatch");
  if (pcr_now(FOIL_PCR4_FILE, k4, why, wsz) || pcr_now(FOIL_PCR7_FILE, k7, why, wsz)) BC_OUT("replay-mismatch");
  if (memcmp(r4, k4, 32)) { snprintf(why, wsz, "the event log does not replay to PCR 4"); BC_OUT("replay-mismatch"); }
  if (memcmp(r7, k7, 32)) { snprintf(why, wsz, "the event log does not replay to PCR 7"); BC_OUT("replay-mismatch"); }
  if (auth2_payload(auth, al, &pay, &pl, &ee, why, wsz) || esl_parse(pay, pl, &l, &nl, &ee, why, wsz)) BC_OUT("revokes-boot-chain-unchecked");
  for (size_t i = 0; i < nl && !hit; i++) {
    int sha = !memcmp(l[i].type, EFI_CERT_SHA256_GUID, 16), x509 = !memcmp(l[i].type, EFI_CERT_X509_GUID, 16);
    if ((!sha && !x509) || (sha && l[i].ssz != 16 + 32)) { unk = 1; snprintf(why, wsz, "signature list %zu: a type this check does not compare", i + 1); continue; }
    for (uint32_t k = 0; k < l[i].n && !hit; k++) {
      const unsigned char *ent = l[i].body + (size_t)k * l[i].ssz + 16; size_t el = l[i].ssz - 16;
      for (size_t q = 0; q < nev && !hit; q++) {
        const struct tcglog_ev *e = &ev[q];
        if (sha && e->pcr == 4 && e->type == EV_EFI_BOOT_SERVICES_APPLICATION) {
          if (!e->d256) { unk = 1; continue; }
          if (!memcmp(e->d256, ent, 32)) { hit = 1; snprintf(why, wsz, "signature list %zu entry %u: the Authenticode SHA-256 of an image loaded in this boot (PCR 4 event %u)", i + 1, k + 1, e->k); }
        }
        if (x509 && e->pcr == 7 && e->type == EV_EFI_VARIABLE_AUTHORITY) {
          if (e->len < 32) { unk = 1; continue; }
          uint64_t vn = le64(e->data + 16), dl = le64(e->data + 24);
          if (vn > (e->len - 32) / 2 || dl != e->len - 32 - 2 * vn || dl < 16) { unk = 1; continue; }
          const unsigned char *cert = e->data + 32 + 2 * vn + 16;
          if (dl - 16 == el && !memcmp(cert, ent, el)) { hit = 1; snprintf(why, wsz, "signature list %zu entry %u: the certificate that verified an image of this boot (PCR 7 event %u)", i + 1, k + 1, e->k); }
        }
      }
    }
  }
  if (hit) BC_OUT("revokes-boot-chain");
  if (unk) BC_OUT("revokes-boot-chain-unchecked");
out:
#undef BC_OUT
  free(logb); free(ev); free(l); return res;
}

static void dbx_post(const char *own, const char *osr) {
  char why[256], p[PATH_MAX], rc[8] = "";
  snprintf(p, sizeof p, ST "/committed/%s", g_bv);
  if (access(p, F_OK)) result("refused", "not-committed: release %s has no %s", g_bv, p);
  if (epoch_busy(own, why, sizeof why)) result("refused", "epoch-transition-pending: %s", why);
  osrel_get(osr, "FOILBIRD_RAISE_ON_COMMIT", rc, sizeof rc); snprintf(p, sizeof p, ST "/raised/%s", g_bv);
  if (!strcmp(rc, "1") && access(p, F_OK)) result("refused", "epoch-transition-pending: release %s raises on its commit and is not raised yet (no %s)", g_bv, p);
  struct dbxj old; int jr = dbxj_read(&old, why, sizeof why);
  if (jr < 0) result("refused", "dbx-pending: " DBX_INTENT " does not parse (%s)", why);
  if (jr == 1 && strcmp(old.step, "failed") && strcmp(old.step, "done")) result("refused", "dbx-pending: a dbx update is at step %s", old.step);
  int sr = stray_check(); if (sr >= 0) result("refused", "stray-keyslot %d", sr);
  size_t al; unsigned char *auth = payload_load(g_post_sha, &al, why, sizeof why);
  if (!auth) result("refused", "payload-not-in-image: %s", why);
  /* the history of the image: the payload is in the history of the release on the other slot, of the same epoch */
  char since[64] = "", ov[64] = "", bp[PATH_MAX] = "", opth[PATH_MAX] = "", fb[65] = "", fo[65] = "";
  int h = hist_since(g_post_sha, since, sizeof since, why, sizeof why);
  if (h == -1) { free(auth); result("refused", "not-in-previous-history: history-bad: %s", why); }
  if (h == -2) { free(auth); result("refused", "not-in-previous-history: no " SB_HISTORY); }
  if (!h) { free(auth); result("refused", "not-in-previous-history: %s is not listed for dbx in " SB_HISTORY, g_post_sha); }
  const char *os = other_slot(g_bv, ov, sizeof ov, bp, opth, sizeof bp, why, sizeof why);
  if (os) { free(auth); result("refused", "%s: %s", os, why); }
  if (strverscmp(since, g_bv) >= 0 || strverscmp(since, ov) > 0) { free(auth);
    result("refused", "not-in-previous-history: since=%s, booted %s, other slot %s (wanted: before the booted, not after the other slot)", since, g_bv, ov); }
  if (uki_pkfp(opth, fo, why, sizeof why) || uki_pkfp(bp, fb, why, sizeof why)) { free(auth); result("refused", "other-slot-unknown: %s", why); }
  if (strcmp(fo, fb)) { free(auth); result("refused", "rollback-slot-other-epoch: the other slot %s is signed by PCR key %.16s, the booted by %.16s", ov, fo, fb); }
  const char *bc = boot_chain_check(auth, al, why, sizeof why); free(auth);
  if (bc) result("refused", "%s: %s", bc, why);
  /* a closed journal is recorded before it is replaced */
  if (jr == 1) {
    char bid[64], rep[256]; boot_id_now(bid, sizeof bid);
    snprintf(rep, sizeof rep, "step:%s reason:%s payload:%s", old.step, old.reason, old.payload);
    if (dbx_record(bid, &old, "replaced", "", rep)) result("error", "cannot record the closed dbx update before replacing it: nothing written");
  }
  char j[256]; int n = snprintf(j, sizeof j, "schema=1\nstep=intent\nvar=dbx\npayload=%s\nposted_on=%s\n", g_post_sha, g_bv);
  if (n < 0 || (size_t)n >= sizeof j || write_atomic(DBX_INTENT, j, (size_t)n)) result("error", "cannot write " DBX_INTENT ": %m");
  result("ok", "dbx update %s posted on release %s: the early phase of the next boot applies it", g_post_sha, g_bv);
}

/* dbxcommit-<v>: the commit of a written dbx update after the reboot onto it, for a release whose raise does not run
   (already raised, or epoch 1: raise there would write the floor). Raise without its epoch parts: no floor, no wipe of
   other epochs, no esp_guard. Only when the journal is written in another boot, PCR 7 == pred7 and this boot's early
   phase opened /var with T' (tprime_token; T'' after a mispredict): then the booted epoch is reconciled (T did not open:
   wiped; T' kept) and the journal closed */
static void dbx_commit(const char *own, long booted) {
  char why[256], p[PATH_MAX];
  if (strcmp(ver, g_bv)) result("refused", "release %s is not the booted release %s", ver, g_bv);
  snprintf(p, sizeof p, ST "/committed/%s", ver);
  if (access(p, F_OK)) result("refused", "not-committed: release %s has no %s", ver, p);
  struct dbxj j; int r = dbxj_read(&j, why, sizeof why);
  if (!r) result("noop", "no dbx update (" DBX_INTENT " absent): nothing wiped");
  if (r < 0) result("refused", "dbx-pending: " DBX_INTENT " does not parse (%s): nothing wiped", why);
  if (strcmp(j.step, "written")) result("noop", "the dbx update is at step %s, not written: nothing wiped", j.step);
  { char bid[64]; boot_id_now(bid, sizeof bid);
    if (!strcmp(bid, j.write_boot)) result("noop", "the dbx update was written in this boot: PCR 7 changes with the next boot, nothing wiped"); }
  const char *dp = dbx_pending("raise", why, sizeof why);
  if (dp) result("refused", "%s: %s: nothing wiped", dp, why);
  int good = early_gate(own, booted, why, sizeof why);
  if (good < 0) result("refused", "%s: nothing wiped", why);
  if (good != j.tprime) result("refused", "token %d opened /var in this boot's early phase, not T' (token %d) of the dbx update: nothing wiped", good, j.tprime);
  say("early phase of this boot: T' (token %d) of the dbx update opened /var", good);
  reconcile_booted_epoch(own);
  dbx_raise_done();
  write_epochs(own, booted);
  result("ok", "dbx update committed: T' (token %d) kept, %d other key slot(s) of the booted key wiped, floor unchanged", good, nrep_xwiped);
}

/* --- early: self-enrollment in the early boot phase. RESDIR/early, rewritten every boot (schema 1, key=value, lists
   ascending, empty = none):
     boot_id        this boot (raise uses the file only when it equals its own boot id)
     epoch          the booted epoch (FOILBIRD_PCR_EPOCH)
     opened_token   the token foil-var-unlock opened /var with this boot (/run/foilbird/var-bind of this boot), "" unknown
     own_tokens     live systemd-tpm2 tokens of the booted PCR key
     own_opens      of them, those the TPM opens /var through now (cryptsetup open --test-passphrase --token-only)
     own_ours       of them, those whose JSON policy is our enroll's (tok_params_ours)
     own_slot_opens / own_slot_shut   for a token of the booted key with more than one key slot: <token>:<slot> the TPM
                    opens / does not open through that slot alone (raise keeps the first, wipes the second)
     verdict        ok | refused (then reason=, and raise wipes nothing)
     reason         "" when ok; refused: own-tokens-limit (the booted key has two or more tokens and none of our policy
                    opens: no self-enrollment), enroll-failed (systemd-cryptenroll failed or added no token of the booted
                    key), added-not-opening (the added token does not open /var in this phase: its key slots are wiped
                    again, the header is back to the state before), no-opening-token (after the enrollment still none)
     selfenroll     present (a token of the booted key with our policy opens) | added (this run added and tested one) |
                    none (refused)
     added_token    the token added by this run and kept, "" otherwise
   Once per boot: a record of this boot already there -> nothing is done, the record stays (no second attempt in a boot;
   a refused self-enrollment is tried again at most once, in the next boot). A run that ends before the record (header
   unreadable) leaves none: raise then wipes nothing. */
/* <key>= of this boot's var-bind report into out: "" when absent, of another boot, or when boot_id= or <key>= is on more
   than one line (foil-var-bind writes each key once, each value on its own line: a second line of a key is no answer,
   as for the agent) */
static void var_bind_get(const char *bid, const char *key, char *out, size_t sz) {
  out[0] = 0; char *t = read_file(VAR_BIND, NULL); if (!t) return;
  char fb[64] = "", v[128] = ""; size_t kl = strlen(key); int nb = 0, nk = 0;
  for (char *l = t, *e; l && *l; l = e ? e + 1 : NULL) {
    e = strchr(l, '\n'); if (e) *e = 0;
    if (!strncmp(l, "boot_id=", 8)) { nb++; snprintf(fb, sizeof fb, "%s", l + 8); }
    else if (!strncmp(l, key, kl) && l[kl] == '=') { nk++; snprintf(v, sizeof v, "%s", l + kl + 1); }
  }
  free(t);
  if (nb == 1 && nk <= 1 && !strcmp(fb, bid)) snprintf(out, sz, "%s", v);
}
static size_t emit_pairs(char *b, size_t o, size_t sz, const char *key, const int (*l)[2], int n) {   /* key=t:s,... */
  o += snprintf(b + o, sz - o, "%s=", key);
  for (int i = 0; i < n && o < sz; i++) o += snprintf(b + o, sz - o, "%s%d:%d", i ? "," : "", l[i][0], l[i][1]);
  return o < sz ? o + snprintf(b + o, sz - o, "\n") : o;
}
/* the tokens of the booted key, tested now: lists of the record; returns the first live token of the booted key with our
   policy that opens /var, or -1 */
static int e_ot[MAXTOK], e_no, e_oo[MAXTOK], e_noo, e_ou[MAXTOK], e_nou, e_so[64][2], e_nso, e_ss[64][2], e_nss;
static int early_scan(const char *own, long booted) {
  int found = -1; e_no = e_noo = e_nou = e_nso = e_nss = 0;
  for (int i = 0; i < ntok; i++) {
    if (strcmp(toks[i].key, own) || !token_live(&toks[i])) continue;
    int o = tok_opens(toks[i].id, -1);
    e_ot[e_no++] = toks[i].id; if (o) e_oo[e_noo++] = toks[i].id; if (toks[i].ours) e_ou[e_nou++] = toks[i].id;
    say("early: token %d (booted key, epoch %ld): the TPM %s /var, policy %s", toks[i].id, booted, o ? "opens" : "does NOT open",
        toks[i].ours ? "ours" : "NOT ours");
    if (o && toks[i].ours && found < 0) found = toks[i].id;
    if (o && toks[i].nks > 1) for (int k = 0; k < toks[i].nks; k++) { int sl = toks[i].ks[k]; if (!slot_exists(sl)) continue;
      if (tok_opens(toks[i].id, sl)) { if (e_nso < 64) { e_so[e_nso][0] = toks[i].id; e_so[e_nso++][1] = sl; } }
      else if (e_nss < 64) { e_ss[e_nss][0] = toks[i].id; e_ss[e_nss++][1] = sl; } }
  }
  return found;
}
static void early_write(const char *bid, long booted, const char *verdict, const char *reason, const char *otok, const char *sel, int added) {
  /* at most 32 token ids and 2 x 64 pairs: far below 8 KiB, so emit() never runs past the end */
  char b[8192]; size_t o = snprintf(b, sizeof b, "schema=1\nboot_id=%s\nepoch=%ld\nverdict=%s\nreason=%s\nopened_token=%s\n",
                                    bid, booted, verdict, reason, otok);
  o = emit(b, o, sizeof b, "own_tokens", e_ot, e_no);
  o = emit(b, o, sizeof b, "own_opens", e_oo, e_noo);
  o = emit(b, o, sizeof b, "own_ours", e_ou, e_nou);
  o = emit_pairs(b, o, sizeof b, "own_slot_opens", (const int (*)[2])e_so, e_nso);
  o = emit_pairs(b, o, sizeof b, "own_slot_shut", (const int (*)[2])e_ss, e_nss);
  o += snprintf(b + o, sizeof b - o, "selfenroll=%s\nadded_token=", sel);
  if (added >= 0) o += snprintf(b + o, sizeof b - o, "%d", added);
  o += snprintf(b + o, sizeof b - o, "\n");
  if (o >= sizeof b) result("error", "early: record too long, nothing recorded");
  mkdir(RUNDIR, 0755); mkdir(RESDIR, 0755);
  if (write_atomic(EARLY, b, o)) result("error", "early: cannot write " EARLY ": %m");
}
#ifdef FOILBIRD_VAR_EPOCH_LAB
/* lab builds only. The closed list of the tags a host may arm through the ESP */
static const char *const LAB_TAGS[] = {"dbx-after-keyslot", "dbx-before-write", "dbx-after-write", "dbx-mispredict", "dbx-before-t2",
                                       "raise-after-unassign", "lab-foreign-keyslot"};
#ifdef FOIL_VAR_EPOCH_TEST
static int g_lab_samedev = -1;   /* the unit test's hook: 0 / 1 answers "same device as /", -1 compares */
#endif
/* once per boot (marker LAB_RUN_DIR/esp-read): the ESP is the mounted FAT when LAB_ESP_DIR (a path inside it: the lookup
   mounts the automount) is on another device than LAB_ROOT_DIR; then LAB_ESP_CRASH, a regular file of 1..64 bytes that
   holds exactly one tag of LAB_TAGS (one optional newline), is erased (always, refused or not) and arms that tag. A
   tag file of the older sources (LAB_CRASH_VAR, LAB_CRASH_RUN) at the same time: refused. Each outcome is one line */
static void lab_esp_import(const char *bid) {
  char b16[17]; snprintf(b16, sizeof b16, "%.16s", bid);
  mkdir(LAB_RUN_DIR, 0700);
  int m = open(LAB_RUN_DIR "/esp-read", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (m < 0) { say("LAB: ESP tag: already read in this boot (%s)", strerror(errno)); return; }
  if (write(m, bid, strlen(bid)) < 0) {} close(m);
  struct stat se, sr, st;
  if (stat(LAB_ESP_DIR, &se) || stat(LAB_ROOT_DIR, &sr)) { say("LAB: ESP not mounted (%s)", strerror(errno)); return; }
  int same = se.st_dev == sr.st_dev;
#ifdef FOIL_VAR_EPOCH_TEST
  if (g_lab_samedev >= 0) same = g_lab_samedev;
#endif
  if (same) { say("LAB: ESP not mounted (same device)"); return; }
  if (lstat(LAB_ESP_CRASH, &st)) {
    if (errno == ENOENT) say("LAB: ESP tag: none (boot %s)", b16);
    else say("LAB: ESP tag refused: %s: nothing armed", strerror(errno));
    return; }
  char tag[72] = "", bad[160] = "";
  if (!S_ISREG(st.st_mode)) snprintf(bad, sizeof bad, "not a regular file");
  else if (st.st_size < 1 || st.st_size > 64) snprintf(bad, sizeof bad, "size %lld", (long long)st.st_size);
  else {
    int fd = open(LAB_ESP_CRASH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC); ssize_t n = fd < 0 ? -1 : read(fd, tag, 64);
    if (fd >= 0) close(fd);
    if (n <= 0) snprintf(bad, sizeof bad, "unreadable");
    else { tag[n] = 0; if (tag[n - 1] == '\n') tag[--n] = 0;
      int known = 0; for (size_t i = 0; i < sizeof LAB_TAGS / sizeof LAB_TAGS[0]; i++) known |= !strcmp(tag, LAB_TAGS[i]);
      if (!known || strlen(tag) != (size_t)n) snprintf(bad, sizeof bad, "unknown tag"); } }
  if (!bad[0] && !access(LAB_CRASH_VAR, F_OK)) snprintf(bad, sizeof bad, "another tag source present (" LAB_CRASH_VAR ")");
  if (!bad[0] && !access(LAB_CRASH_RUN, F_OK)) snprintf(bad, sizeof bad, "another tag source present (" LAB_CRASH_RUN ")");
  if (unlink(LAB_ESP_CRASH)) { say("LAB: ESP tag not erased (%s): nothing armed", strerror(errno)); return; }
  fsync_dir(LAB_ESP_DIR);
  if (bad[0]) { say("LAB: ESP tag refused: %s: erased, nothing armed (boot %s)", bad, b16); return; }
  char p[PATH_MAX], c[80]; snprintf(p, sizeof p, LAB_RUN_DIR "/tag-%s", tag); int cn = snprintf(c, sizeof c, "%s\n", tag);
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0 || write(fd, c, cn) != cn) { say("LAB: ESP tag %s read and erased, not armed (%s)", tag, strerror(errno)); if (fd >= 0) close(fd); return; }
  close(fd);
  say("LAB: ESP tag %s read and erased (boot %s)", tag, b16);
}
/* the witnesses a host cannot read from outside: replay of PCR 7 and PCR 4 against the kernel's values, and each PCR 4
   EV_EFI_BOOT_SERVICES_APPLICATION event (digest + event data, the device path decoded by the host) */
static void lab_pcr_lines(void) {
  char why[256]; unsigned char *logb = NULL; size_t ll = 0, nev = 0; struct tcglog_ev *ev = NULL; enum tcglog_err te;
  if (!(logb = dbx_slurp(FOIL_EVENTLOG, &ll, DBX_LOG_MAX, why, sizeof why)) || tcglog_parse(logb, ll, &ev, &nev, &te, why, sizeof why, NULL, NULL)) {
    say("LAB: pcr event log unreadable (%s)", why); free(ev); free(logb); return; }
  static const uint32_t pc[2] = {7, 4};
  for (int i = 0; i < 2; i++) {
    unsigned char r[32], k[32]; char a[65] = "-", b[65] = "-";
    int rr = tcglog_replay(ev, nev, pc[i], r, &te, why, sizeof why), kr = pcr_now(pc[i] == 7 ? FOIL_PCR7_FILE : FOIL_PCR4_FILE, k, why, sizeof why);
    if (!rr) dbx_hex(r, 32, a);
    if (!kr) dbx_hex(k, 32, b);
    say("LAB: pcr%u replay=%s sysfs=%s equal=%d", (unsigned)pc[i], a, b, !rr && !kr && !memcmp(r, k, 32)); }
  for (size_t i = 0; i < nev; i++) {
    const struct tcglog_ev *e = &ev[i]; char d[65] = "-", x[1025];
    if (e->pcr != 4 || e->type != EV_EFI_BOOT_SERVICES_APPLICATION) continue;
    if (e->d256) dbx_hex(e->d256, 32, d);
    if (e->len > 512) { say("LAB: pcr4 app event=%u digest=%s data=too-long %u", e->k, d, (unsigned)e->len); continue; }
    dbx_hex(e->data, e->len, x);
    say("LAB: pcr4 app event=%u digest=%s data=%s", e->k, d, x); }
  free(ev); free(logb);
}
/* "lab-foreign-keyslot": one keyslot without a token, before dbx_run (a slot no journal of ours names); no reset */
static void lab_foreign_keyslot(void) {
  if (!lab_tag("lab-foreign-keyslot")) return;
  int sb[64], nsb = 0; for (int k = 0; k < nslots && nsb < 64; k++) sb[nsb++] = slots[k];
  int rc = lab_add_tokenless(), f = -1;
  if (load_tokens()) result("error", "early: cannot read the LUKS2 header of " DEV " after the lab foreign keyslot rc=%d", rc);
  for (int k = 0; k < nslots; k++) if (!in_list(sb, nsb, slots[k])) f = slots[k];
  say("LAB: foreign keyslot added slot=%d tokens=%d rc=%d", f, ntok + nftok, rc);
}
#endif
static void early(const char *own, long booted) {
  char bid[64], otok[16]; boot_id_now(bid, sizeof bid);
  { char *old = read_file(EARLY, NULL), fb[64] = "";
    if (old) { for (char *l = old, *e; l && *l; l = e ? e + 1 : NULL) { e = strchr(l, '\n'); if (e) *e = 0;
        if (!strncmp(l, "boot_id=", 8)) snprintf(fb, sizeof fb, "%s", l + 8); }
      free(old); }
    /* a second start in the same boot (by hand): nothing done, the record of the first run stays and keeps deciding
       (boot-check, raise); not a failure of its own */
    if (fb[0] && !strcmp(fb, bid)) result("ok", "early: already ran in this boot (" EARLY "): once per boot, nothing done");
    unlink(EARLY); }
#ifdef FOILBIRD_VAR_EPOCH_LAB
  lab_esp_import(bid); lab_pcr_lines(); lab_foreign_keyslot();
#endif
  var_bind_get(bid, "opened_token", otok, sizeof otok);
  int found = early_scan(own, booted);
  if (found >= 0) { early_write(bid, booted, "ok", "", otok, "present", -1); const char *dx = dbx_run(own, bid); write_epochs(own, booted);
    result("ok", "early: token of epoch %ld present (token %d), /var opened by token %s; dbx: %s", booted, found, otok[0] ? otok : "unknown", dx); }
  /* none of our policy opens. At most one token per key: with two or more (none of them opening) nothing is added, so a
     node cannot pile up tokens of its own key */
  if (e_no >= 2) { early_write(bid, booted, "refused", "own-tokens-limit", otok, "none", -1); write_epochs(own, booted);
    result("error", "early: the booted key (epoch %ld) has %d tokens and none of our policy opens /var: no self-enrollment", booted, e_no); }
  /* add one for the booted key. The keyslot comes before its token: the journal lets the next run (early of the next
     boot) wipe the keyslot of a cut enroll. --unlock-tpm2-device=auto opens with the token foil-var-unlock opened /var
     with (this phase: its PCR 11 signature is in /run/systemd/tpm2-pcr-signature.json) */
  int before[MAXTOK], nb = 0, sb[64], nsb = 0, added = -1;
  for (int i = 0; i < ntok; i++) before[nb++] = toks[i].id;
  for (int k = 0; k < nslots; k++) sb[nsb++] = slots[k];
  char *en[] = {"/usr/bin/systemd-cryptenroll", "--unlock-tpm2-device=auto", "--tpm2-device=auto", "--tpm2-pcrs=" FOIL_TPM2_PCRS_ARG,
                "--tpm2-public-key-pcrs=" FOIL_TPM2_PUBKEY_PCRS_ARG, "--tpm2-public-key=" OWNKEY, DEV, NULL};
  journal_write(booted);
#ifdef FOILBIRD_VAR_EPOCH_LAB
  lab_crash_after_keyslot("selfenroll-after-keyslot", LAB_CRASH_VAR);
#endif
  int rc = run(en, NULL);
  if (load_tokens()) result("error", "early: cannot read the LUKS2 header of " DEV " after systemd-cryptenroll rc=%d", rc);
  for (int i = 0; i < ntok && added < 0; i++)
    if (!in_list(before, nb, toks[i].id) && !strcmp(toks[i].key, own) && token_live(&toks[i])) added = toks[i].id;
  int ok = !rc && added >= 0 && tok_opens(added, -1);
  if (!ok) {
    /* back to the header before: every key slot this run added is wiped (systemd-cryptenroll drops the tokens naming
       them), then tokens left without a slot; the journal is dropped only when no added slot is left (else the next
       boot's recovery wipes a tokenless one) */
    int w[64], nw = 0; for (int k = 0; k < nslots; k++) if (!in_list(sb, nsb, slots[k]) && nw < 64) w[nw++] = slots[k];
    int wrc = nw ? wipe_slots(w, nw) : 0; remove_orphans();
    int left = 0; for (int k = 0; k < nw; k++) left += slot_exists(w[k]);
    if (!left) journal_drop();
    const char *why = rc || added < 0 ? "enroll-failed" : "added-not-opening";
    early_scan(own, booted); early_write(bid, booted, "refused", why, otok, "none", -1); write_epochs(own, booted);
    result("error", "early: self-enrollment refused (%s): systemd-cryptenroll rc=%d, token %d; %d added key slot(s) wiped rc=%d, %d left",
           why, rc, added, nw - left, wrc, left);
  }
  journal_drop();
  found = early_scan(own, booted);   /* every token of the booted key again, the new one included */
  if (found < 0) { early_write(bid, booted, "refused", "no-opening-token", otok, "none", -1); write_epochs(own, booted);
    result("error", "early: token %d added for epoch %ld but no token of the booted key with our policy opens /var", added, booted); }
  early_write(bid, booted, "ok", "", otok, "added", added); const char *dx = dbx_run(own, bid); write_epochs(own, booted);
  result("ok", "early: token of epoch %ld added (token %d), /var opened by token %s; dbx: %s", booted, added, otok[0] ? otok : "unknown", dx);
}

/* --- runtime: sync-booted runs after the sysinit boot phase is measured (multi-user.target, default dependencies: after
   basic.target, which systemd-pcrphase-sysinit.service precedes). There the TPM must no longer open /var: the booted UKI
   signs PCR 11 of the early phase only (--pcr-phases=early). One read-only test of one token of the booted key
   (cryptsetup open --test-passphrase --token-only, no activation), recorded in RESDIR/runtime (schema 1, rewritten by
   every sync-booted run; the agent reports it):
     boot_id               this boot
     verdict               refused | opens | error
     reason                why, by the test's exit code and stderr (LC_ALL=C), first match:
                             ""              verdict=opens: rc 0, the PCR 11 of the running system is signed (a build with
                                             --pcr-phases=all)
                             pcrsig-nomatch  verdict=refused: the token plugin prints "Failed to unseal secret using TPM2: No
                                             such device or address" (ENXIO of systemd's signature lookup: no .pcrsig entry
                                             matches the token's key and this PCR 11 value; nothing is presented to the TPM)
                             tpm-refused     verdict=refused: "Failed to unseal secret using TPM2: " with another error
                             timeout         verdict=error: no answer within 60 s (timeout rc 124)
                             no-token        verdict=error: the booted key has no live systemd-tpm2 token: no test
                             other           verdict=error: any other failure (no unseal line)
     token_id              the token tested: the one /var was opened with this boot (var-bind) if it is of the booted key,
                           else the first of the booted key with our policy, else the first of the booted key
     token_key_epoch       its key's epoch (the booted one; "" without a token)
     token_in_header       yes: the token is in the LUKS2 header read by this run
     token_ours            yes: its JSON policy is our enroll's (tok_params_ours: PCR 7 + PCR 12, the PCR key on PCR 11,
                           sha256, no PIN/pcrlock)
     opened_by_this_token  yes: var-bind of this boot names the same token as opened_token
     probe_rc              exit code of the test ("" without a test)
     probe_err             the unseal line of its stderr, else its last line (at most 160 bytes, "" without one)
   A test that cannot run or a record that cannot be written is logged; sync-booted does not fail for it. */
#define RUNTIME RESDIR "/runtime"
#define UNSEAL "Failed to unseal secret using TPM2: "
static void runtime_line(const char *err, char *out, size_t sz) {   /* the unseal line, else the last non-empty line */
  const char *pick = NULL, *u = strstr(err, UNSEAL);
  for (const char *l = err; *l; ) { const char *e = strchr(l, '\n'); if (e != l) pick = l; if (!e) break; l = e + 1; }
  if (u) { pick = u; while (pick > err && pick[-1] != '\n') pick--; }
  size_t n = 0; out[0] = 0; if (!pick) return;
  for (; pick[n] && pick[n] != '\n' && n < 160 && n < sz - 1; n++) out[n] = isprint((unsigned char)pick[n]) ? pick[n] : '?';
  out[n] = 0;
}
static const char *runtime_probe(long booted) {
  static char verdict[16];
  char bid[64], otok[16], ids[16] = "", eps[24] = "", rcs[16] = "", line[192] = "", err[4096], b[1024];
  const char *reason = "no-token";
  boot_id_now(bid, sizeof bid); var_bind_get(bid, "opened_token", otok, sizeof otok);
  int pick = -1;
  for (int i = 0; i < ntok && pick < 0; i++)
    if (!strcmp(toks[i].key, g_own) && token_live(&toks[i]) && is_number(otok) && toks[i].id == atoi(otok)) pick = i;
  for (int i = 0; i < ntok && pick < 0; i++) if (!strcmp(toks[i].key, g_own) && token_live(&toks[i]) && toks[i].ours) pick = i;
  for (int i = 0; i < ntok && pick < 0; i++) if (!strcmp(toks[i].key, g_own) && token_live(&toks[i])) pick = i;
  snprintf(verdict, sizeof verdict, "error");
  if (pick >= 0) {
    snprintf(ids, sizeof ids, "%d", toks[pick].id); snprintf(eps, sizeof eps, "%ld", booted);
    char *a[] = {"/usr/bin/timeout", "60", "/usr/sbin/cryptsetup", "open", "--test-passphrase", "--token-only", "--token-id", ids, DEV, NULL};
    int rc = run_err(a, err, sizeof err);
    snprintf(rcs, sizeof rcs, "%d", rc); runtime_line(err, line, sizeof line);
    if (rc == 0) { snprintf(verdict, sizeof verdict, "opens"); reason = ""; }
    else if (rc == 124) reason = "timeout";
    else if (strstr(err, UNSEAL "No such device or address")) { snprintf(verdict, sizeof verdict, "refused"); reason = "pcrsig-nomatch"; }
    else if (strstr(err, UNSEAL)) { snprintf(verdict, sizeof verdict, "refused"); reason = "tpm-refused"; }
    else reason = "other";
  }
  int n = snprintf(b, sizeof b, "schema=1\nboot_id=%s\nverdict=%s\nreason=%s\ntoken_id=%s\ntoken_key_epoch=%s\ntoken_in_header=%s\n"
                   "token_ours=%s\nopened_by_this_token=%s\nprobe_rc=%s\nprobe_err=%s\n", bid, verdict, reason, ids, eps, pick >= 0 ? "yes" : "no",
                   pick >= 0 && toks[pick].ours ? "yes" : "no", pick >= 0 && !strcmp(otok, ids) ? "yes" : "no", rcs, line);
  mkdir(RUNDIR, 0755); mkdir(RESDIR, 0755);
  if (n < 0 || (size_t)n >= sizeof b || write_atomic(RUNTIME, b, (size_t)n)) say("runtime: cannot write " RUNTIME);
  say("runtime: token %s (booted key, epoch %ld) after the sysinit phase: %s%s%s (rc %s: %s)", ids[0] ? ids : "none", booted, verdict,
      reason[0] ? " " : "", reason, rcs[0] ? rcs : "-", line);
  return verdict;
}

/* the instance <op>-<arg> (or <op>/<arg>, as %I passes it) -> op, ver, g_post_sha, resfile; 0, or 2 with the reason on
   stderr. dbx and db take a payload's sha256 (its own buffer; ver is "booted"); every other op a version */
static int parse_instance(const char *arg, const char *shown) {
  const char *dash = strpbrk(arg, "-/"); size_t ol = dash ? (size_t)(dash - arg) : 0;
  op[0] = ver[0] = g_post_sha[0] = 0;
  if (!dash || ol >= sizeof op || !dash[1]) { fprintf(stderr, "bad instance %s\n", shown); return 2; }
  memcpy(op, arg, ol); op[ol] = 0;
  if (!strcmp(op, "dbx") || !strcmp(op, "db")) {
    if (!is_hex64(dash + 1)) { fprintf(stderr, "bad instance %s\n", shown); return 2; }
    snprintf(g_post_sha, sizeof g_post_sha, "%s", dash + 1); snprintf(ver, sizeof ver, "booted");
    snprintf(resfile, sizeof resfile, RESDIR "/%s-%s.result", op, g_post_sha);
    return 0;
  }
  if (strlen(dash + 1) >= sizeof ver) { fprintf(stderr, "bad instance %s\n", shown); return 2; }
  snprintf(ver, sizeof ver, "%s", dash + 1);
  for (char *q = ver; *q; q++) if (*q == '/') *q = '-';
  for (const char *p = ver; *p; p++) if (!isalnum((unsigned char)*p) && !strchr(".~^_+-", *p)) { fprintf(stderr, "bad version %s\n", ver); return 2; }
  snprintf(resfile, sizeof resfile, RESDIR "/%s-%s.result", op, ver);
  return 0;
}
/* the ops that read no LUKS2 header and end here: db (refused) and dbxgate (read-only) */
static void ops_without_header(void) {
  if (!strcmp(op, "dbxgate") && strcmp(ver, "booted")) result("error", "dbxgate takes no version: dbxgate-booted");
  /* db: not updated in this release line; nothing read, nothing written */
  if (!strcmp(op, "db")) result("refused", "db-not-in-alpha5: only dbx is updated in this release line, nothing written");
  /* before StageUpdate: a release staged and booted with a dbx update open would run it against another slot pair */
  if (!strcmp(op, "dbxgate")) { char dw[256]; const char *dp = dbx_pending("stage", dw, sizeof dw);
    if (dp) result("refused", "%s: %s", dp, dw);
    result("ok", "no dbx update open"); }
}

#ifndef FOIL_VAR_EPOCH_TEST   /* foil-var-epoch-test.c has its own main */
int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 2) { fprintf(stderr, "usage: foil-var-epoch enroll-<version>|raise-<version>|stage-<version>|sync-booted|early|dbx-<sha256>|db-<sha256>|dbxgate-booted|dbxcommit-<version>\n"); return 2; }
  /* the unit passes %I (unescaped instance): "raise-1" arrives as "raise/1"; a "-" inside the version as "/" too.
     early (foil-var-selfenroll.service, not an instance) is the booted release's, like sync-booted */
  const char *arg = strcmp(argv[1], "early") ? argv[1] : "early-booted";
  /* only the bare word: foil-var-epoch@early-booted.service could run after the sysinit phase */
  if (!strncmp(argv[1], "early", 5) && strcmp(argv[1], "early")) { fprintf(stderr, "early takes no version: %s\n", argv[1]); return 2; }
  if (parse_instance(arg, argv[1])) return 2;
  if (strcmp(op, "enroll") && strcmp(op, "raise") && strcmp(op, "stage") && strcmp(op, "sync") && strcmp(op, "early") && strcmp(op, "dbx") && strcmp(op, "db")
      && strcmp(op, "dbxgate") && strcmp(op, "dbxcommit")) result("error", "unknown operation %s", op);
  ops_without_header();
  if (!strcmp(op, "sync") && strcmp(ver, "booted")) result("error", "sync takes no version: sync-booted");
  if (!strcmp(op, "early") && strcmp(ver, "booted")) result("error", "early takes no version");
  if (!strcmp(op, "stage")) { char *o = read_file(OSREL, NULL); if (!o) result("error", "no " OSREL); stage(o); }

  char *a[] = {"/usr/sbin/cryptsetup", "isLuks", DEV, NULL};
  if (access(DEV, F_OK) || run(a, NULL)) result("noop", "/var not TPM-bound (no LUKS2 var partition), nothing to do");

  char *osr = read_file(OSREL, NULL), bv[64], be[16], bmin[16];
  if (!osr || osrel_get(osr, "IMAGE_VERSION", bv, sizeof bv) || osrel_get(osr, "FOILBIRD_PCR_EPOCH", be, sizeof be) || !is_number(be))
    result("error", OSREL " lacks IMAGE_VERSION or FOILBIRD_PCR_EPOCH");
  long booted = atol(be); snprintf(g_bv, sizeof g_bv, "%s", bv);
  char *ownpem = read_file(OWNKEY, NULL), own[2048]; if (!ownpem) result("error", "no " OWNKEY); pem_body(ownpem, own, sizeof own);
  mkdir(ST, 0755); mkdir(KEYS, 0755);
  char p[PATH_MAX]; snprintf(p, sizeof p, KEYS "/%ld.pem", booted);
  if (access(p, F_OK) && write_atomic(p, ownpem, strlen(ownpem))) say("cannot record the booted epoch key: %m");
  if (load_tokens()) result("error", "cannot read the LUKS2 header of " DEV);
  snprintf(g_own, sizeof g_own, "%s", own); g_booted = booted; report_begin();
  /* dbx: before the recovery below (orphan tokens, a cut enroll or wipe), which may remove tokens and wipe key slots;
     a cut enroll or wipe refuses the post, sync-booted recovers it next boot. dbx_post does not touch key material,
     tokens or LUKS key slots. It writes the dbx-intent journal, the record of a closed journal it replaces (RESDIR/dbx)
     and its result, and drops a stale DBX_STRAY whose key slot is gone. Before it the common start only creates ST and
     KEYS, writes the public KEYS/<epoch>.pem if absent and removes RESDIR/slots (report_begin). */
  if (!strcmp(op, "dbx")) dbx_post(own, osr);
  int norph = remove_orphans();
  recover_enrolling();
  recover_wiping();
  if (!token_for_key(own)) say("the booted PCR key has no working key slot (/var was opened with another one?)");
  if (!strcmp(op, "early")) early(own, booted);
  if (!strcmp(op, "dbxcommit")) dbx_commit(own, booted);
  if (!strcmp(op, "sync")) { write_epochs(own, booted); const char *rtv = runtime_probe(booted);
    result("ok", "boot: %d orphaned token(s), %d slot(s) of an interrupted enroll removed, nothing else wiped; runtime test: %s", norph, nrep_intr, rtv); }

  if (!strcmp(op, "enroll")) {
    { char dw[256]; const char *dp = dbx_pending("enroll", dw, sizeof dw); if (dp) result("refused", "%s: %s", dp, dw); }
    char srel[4096], keyfile[PATH_MAX], sv[64], se[16];
    verify_staged(ver, srel, sizeof srel, keyfile, sizeof keyfile);
    if (osrel_get(srel, "IMAGE_VERSION", sv, sizeof sv) || strcmp(sv, ver)) result("refused", "UKI .osrel IMAGE_VERSION is not %s", ver);
    if (osrel_get(srel, "FOILBIRD_PCR_EPOCH", se, sizeof se) || !is_number(se)) result("refused", "UKI .osrel has no FOILBIRD_PCR_EPOCH");
    long e = atol(se); char *kp = read_file(keyfile, NULL), key[2048]; pem_body(kp, key, sizeof key);
    g_staged_ep = e;   /* verified: the report's upper bound for epoch-keys/ */
    if (e < booted) result("refused", "release %s has epoch %ld, older than the booted epoch %ld", ver, e, booted);
    if (e == booted && strcmp(key, own)) result("refused", "release %s claims the booted epoch %ld with another PCR key", ver, e);
    snprintf(p, sizeof p, KEYS "/%ld.pem", e);
    char *known = read_file(p, NULL);
    if (known) { char kb[2048]; pem_body(known, kb, sizeof kb); free(known);
      if (strcmp(kb, key)) result("refused", "epoch %ld already has another PCR key recorded", e); }
    if (token_for_key(key)) { write_atomic(p, kp, strlen(kp)); write_epochs(own, booted);
      result("ok", "epoch %ld of release %s already has a key slot", e, ver); }
    char *en[] = {"/usr/bin/systemd-cryptenroll", "--unlock-tpm2-device=auto", "--tpm2-device=auto", "--tpm2-pcrs=" FOIL_TPM2_PCRS_ARG,
                  "--tpm2-public-key-pcrs=" FOIL_TPM2_PUBKEY_PCRS_ARG, NULL, DEV, NULL};
    char opt[PATH_MAX + 32]; snprintf(opt, sizeof opt, "--tpm2-public-key=%s", keyfile); en[5] = opt;
    /* the key first: a power loss right after cryptenroll must not leave a slot of a key of unknown epoch */
    if (write_atomic(p, kp, strlen(kp))) result("error", "cannot record the key of epoch %ld: %m", e);
    journal_write(e);   /* the keyslot comes before its token: a cut in between is undone by the next run */
#ifdef FOILBIRD_VAR_EPOCH_LAB
    lab_crash_after_keyslot("enroll-after-keyslot", LAB_CRASH_RUN);
#endif
    int rc = run(en, NULL); load_tokens();
    const struct tok *t = token_for_key(key);
    if (rc || !t) { recover_enrolling(); write_epochs(own, booted); result("error", "systemd-cryptenroll rc=%d, slot for epoch %ld %s", rc, e, t ? "present" : "missing"); }
    journal_drop();
    write_epochs(own, booted);
    result("ok", "epoch %ld of release %s enrolled: token %d, key slot %d", e, ver, t->id, t->ks[0]);
  }

  /* raise */
  if (strcmp(ver, bv)) result("refused", "release %s is not the booted release %s", ver, bv);
  snprintf(p, sizeof p, ST "/committed/%s", ver);
  if (access(p, F_OK)) result("refused", "release %s is not committed (no %s)", ver, p);
  if (osrel_get(osr, "FOILBIRD_MIN_VERSION", bmin, sizeof bmin) || !is_number(bmin)) result("error", OSREL " lacks FOILBIRD_MIN_VERSION");
  if (!token_for_key(own)) result("refused", "the booted PCR key has no working key slot");
  { char dw[256]; const char *dp = dbx_pending("raise", dw, sizeof dw); if (dp) result("refused", "%s: %s", dp, dw); }
  /* the TPM opens /var only in the early phase: what raise needs to know of it comes from this boot's record of that
     phase (foil-var-selfenroll.service), checked before anything is wiped; no record, another boot's, a refused one, or
     no token of the booted key with our policy that opened /var there -> error, nothing wiped. No TPM test in raise */
  { char ew[256]; int good = early_gate(own, booted, ew, sizeof ew);
    if (good < 0) result("error", "%s: nothing wiped", ew);
    say("early phase of this boot: token %d of the booted key (our policy) opened /var, self-enrollment %s", good, g_er.sel); }
  int w[64], nw = 0, rt[MAXTOK], nr = 0;
  for (int i = 0; i < ntok; i++)   /* never wipe a slot whose key could not be read: it might be the own one */
    if (!toks[i].key[0] && token_live(&toks[i])) result("error", "token %d: cannot read its PCR key, nothing wiped", toks[i].id);
  int trusted = staged_trusted(booted);   /* kept besides the booted key: only the verified staged release's key */
  esp_guard(bv);
  long tep[MAXTOK];   /* epoch of each token's key from epoch-keys/: for the log and report only */
  for (int i = 0; i < ntok; i++) {
    tep[i] = strcmp(toks[i].key, own) ? epoch_of(toks[i].key, own, booted) : booted;
    if (!strcmp(toks[i].key, own) || !token_live(&toks[i])) continue;
    if (trusted && !strcmp(toks[i].key, g_staged_key)) { say("token %d: key of the verified staged release %s (epoch %ld), kept", toks[i].id, g_staged_ver, g_staged_ep); continue; }
    if (tep[i] < 0) say("token %d: key of unknown epoch (not in " KEYS ", not enrolled by us): wiped", toks[i].id);
    else if (tep[i] >= booted) say("token %d: key listed as epoch %ld in " KEYS " (unsigned), not the verified staged release: wiped", toks[i].id, tep[i]);
    rt[nr++] = toks[i].id; }
  /* A slot of a removed token that a kept systemd-tpm2 token names too is not wiped here: root can add our slot to an
     old token's keyslots, and the cascade of --wipe-slot would take our token with it. It is unassigned from the old token
     instead; a slot that is not ours under our token is wiped by the reconciliation below. Only a token of the booted key
     keeps it (named_by_kept): not one of another type, not one of the staged release's key. */
  for (int i = 0; i < ntok; i++) { if (!in_list(rt, nr, toks[i].id)) continue;
    for (int k = 0; k < toks[i].nks; k++) { int sl = toks[i].ks[k];
      if (!slot_exists(sl) || in_list(w, nw, sl)) continue;
      if (named_by_kept(sl, rt, nr)) { say("token %d: key slot %d is named by a kept systemd-tpm2 token too: unassigned, not wiped", toks[i].id, sl); continue; }
      if (nw < 64) w[nw++] = sl;
      if ((tep[i] < 0 || tep[i] >= booted) && nrep_wiped < 64) rep_wiped[nrep_wiped++] = sl; } }
  if (nr) {
    if (nw) wiping_write(w, nw);
    prepare_wipe(w, nw, rt, nr);
    int rc = nw ? wipe_slots(w, nw) : 0; remove_orphans();
    for (int i = 0; i < ntok; i++) if (strcmp(toks[i].key, own) && !(trusted && !strcmp(toks[i].key, g_staged_key)) && token_live(&toks[i])) {
      write_epochs(own, booted); result("error", "wipe of %d slot(s) rc=%d, token %d (neither the booted nor the staged key) still has a slot, " WIPING " kept", nw, rc, toks[i].id); }
    for (int k = 0; k < nw; k++) if (slot_exists(w[k])) { write_epochs(own, booted); result("error", "wipe of key slot %d failed rc=%d, " WIPING " kept", w[k], rc); }
    if (nw) wiping_drop();
    say("wiped %d key slot(s) of other epochs (not the booted, not the verified staged key), rc=%d", nw, rc);
  } else { nrep_wiped = 0; say("no key slots of other epochs to wipe"); }
  reconcile_booted_epoch(own);
  long cur = 0; char *c = read_file(ST "/min_version", NULL); if (c) { cur = atol(c); free(c); }
  long nm = atol(bmin) > cur ? atol(bmin) : cur; char mv[32]; snprintf(mv, sizeof mv, "%ld\n", nm);
  if (write_atomic(ST "/min_version", mv, strlen(mv))) { write_epochs(own, booted); result("error", "cannot write " ST "/min_version: %m"); }
  dbx_raise_done();
  write_epochs(own, booted);
  result("ok", "release %s: %s, min_version %ld", ver, nw ? "older epochs wiped" : "nothing to wipe", nm);
}
#endif
