/* SPDX-License-Identifier: Apache-2.0
 * Unit test of foil-var-epoch's early phase (foil-var-selfenroll.service), every build (mkosi.build; FAIL fails the
 * build; the binary never goes into the image). foil-var-epoch.c is compiled in with FOIL_VAR_EPOCH_TEST: its paths
 * point into ./vt and every helper it runs (cryptsetup, systemd-cryptenroll) is answered by t_run below from a model of
 * the LUKS2 header kept in ./vt/luks (key slots; systemd-tpm2 tokens with their key, key slots and whether the TPM opens
 * /var through them in this phase). Each "boot" is a child process with its own boot id that does what main does
 * before early (load the header, orphans, interrupted enroll and raise) and then early.
 *
 *   present        a token of the booted key with our policy opens          -> ok, selfenroll=present, no enroll
 *   added          only the previous epoch's token opens                    -> ok, selfenroll=added, one slot more;
 *                  the next boot                                            -> present, no enroll
 *   dead           the added token does not open, three boots              -> each: refused added-not-opening, one
 *                                                                              enroll, key slots and tokens as before,
 *                                                                              no journal left
 *   once           a second run in the same boot                            -> nothing done, no enroll, record kept
 *   limit          two tokens of the booted key, none opens                 -> refused own-tokens-limit, no enroll
 *   enroll-failed  systemd-cryptenroll fails after its keyslot             -> refused enroll-failed, slot wiped
 *   cut            journal of a cut enroll + a tokenless slot not in it     -> the slot wiped, then present
 *   other boot     a record of another boot                                -> replaced (not "already ran")
 * the slots report every run leaves (read by the agent's StageUpdate check):
 *   report-present this boot's id, our_token_keys = the booted key's token
 *   report-added   both tokens, ascending by token, each with its key
 *   report-policy  a token of the booted key with another policy, and an added token wiped again, are not listed
 *   report-cut     a report there when a run starts is removed first; a header unreadable at the end leaves none
 * raise's gate on the record (early_parse, early_gate; no TPM test):
 *   gate-ok        the record of a present boot                            -> the token of the booted key
 *   gate-refused   the record of a refused boot                            -> -1, verdict=refused reason=...
 *   gate-boot      a record of another boot / none / another epoch         -> -1 each
 *   gate-bad       duplicate key, malformed list, opens outside the tokens,
 *                  verdict=ok with selfenroll=none, schema 2               -> -1 each
 *   gate-noopen    verdict=ok but own_opens empty; or the opener's token JSON
 *                  is not ours any more (tc 90_: the last branch of early_gate) -> -1 each
 * sync-booted's runtime test (runtime_probe; the test's exit code and stderr from ./vt/probe, "<rc>\n<stderr>"):
 *   rt-refused     the unseal line with ENXIO among other lines           -> refused pcrsig-nomatch, that line kept
 *   rt-args        the command                                            -> timeout 60 cryptsetup open --test-passphrase
 *                                                                            --token-only --token-id <id> <dev>, once
 *   rt-tpm         the unseal line with another error                     -> refused tpm-refused
 *   rt-opens       rc 0                                                   -> opens, reason empty
 *   rt-timeout     rc 124                                                 -> error timeout
 *   rt-other       rc 1 without an unseal line                            -> error other
 *   rt-notoken     only a token of the previous key                       -> error no-token, no test
 *   rt-pick        the token /var was opened with, if of the booted key;
 *                  else the booted key's token with our policy            -> token_id, token_ours, opened_by_this_token
 * the var-bind reader (var_bind_get):
 *   vb-dup         opened_token= or boot_id= on two lines, another boot  -> none; a key escaped into detail= is no key
 * the dbx step of the early phase (dbx_run) and the enroll/raise gate (dbx_pending), on the data of real boots: argv[1] =
 * tools/fixtures/tcglog (event log, TPM PCR 7 and dbx of lab VM boots), argv[2] = tools/fixtures/efivar (the payload).
 * efivarfs is ./vt/efivars behind the hooks of foil-efivar.h; the test's firmware applies the APPEND as edk2 does, or
 * other data, or loses power before / right after the write. Keyslot ids differ from token ids in every cell:
 *   written        the whole step in one boot: pred7 == the TPM PCR 7 of the next real boot, dbx == that boot's dbx, T' on
 *                  the lowest free keyslot, one enroll with PCR 7 = pred7, one write; T' tested by token id; <= 2 TPM2
 *   dbx-pending    raise and enroll in the write boot, raise next boot with another PCR 7 -> refused, 0 wipe; the next
 *                  boot (PCR 7 = pred7, T' opens): raise keeps T', wipes T, closes the journal
 *   not ours       tokenless keyslots and a keyslot of a systemd-recovery token: not refused, not counted
 *   already-applied, tprime-opens-now, slot-next-mismatch (+ two boots: no retry, then stray-keyslot), tpm2-tokens 2,
 *   a cut inside the enroll (keyslot only / keyslot + token / a token not ours), a cut before / right after the write,
 *   base-changed, mispredict, an epoch transition,
 *   no-pcr-sysfs (and the retry), replay-mismatch, payload missing / not its sha256, a journal of another schema
 *   (journal-bad); the record's detail= of stray-keyslot <id> / tpm2-tokens <n>
 *   T'' read-failed (journal open; the next boot written before:<boot>, raise), dbx-changed-again (T'' stray),
 *   wipe-failed, payload-bad, model-failed, predict-failed, model-changed, mispredict-predict-failed,
 *   write-refused (dbx unchanged: failed; changed: tried again), read-failed at the intent
 *   release-changed  an intent posted on another release than the booted one: closed, 0 enroll, 0 write
 * the operator's post (op dbx-<sha256>; db-<sha256> refused db-not-in-alpha5), each refusal with nothing written: the
 * payload in ./vt/sb, its history, the other A/B slot on ./vt/esp (fake UKIs with .osrel / .pcrsig), the boot chain
 * against PCR 4 / PCR 7 of the fixture log (./vt/pcr4 is the log's own replay: the comparator and its refusals, not a
 * real PCR 4), a closed journal replaced and recorded first; the instance parse (a sha256 has its own buffer); the
 * report's dbx_update_token; dbxgate before StageUpdate; dbxcommit after the reboot onto a written update (T' kept, T
 * wiped, seen in ./vt/argv.log: every argv t_run answers, no real device; floor untouched; refused without T' opening).
 * the image's secure boot directory: argv[3] = tools/fixtures/sb-history (the build gate's selftest reads the same
 * files: good-* parse, bad-* do not, the db row of good-db-row.txt is no dbx row), argv[4] = tools/fixtures/lab-dbx-decoy
 * (the lab decoy: one AUTH2, 1 list of 1 entry, dbxhist_load reads it whole); the lab mispredict model by name (0 / 1 /
 * 2 others, names that are no <64 hex>.auth ignored). A fixture directory missing is a FAIL.
 * Built with -DFOILBIRD_VAR_EPOCH_LAB (mkosi.build, a second binary): only the lab cells, "dbx-mispredict" with 0 / 2
 * others or one that does not load -> lab-model-refused, journal unchanged, nothing written; exactly 1 -> its model; a
 * crash point (dbx-before-write) resets through LAB_SYSRQ = ./vt/sysrq and ends the boot (exit 96), never the host's;
 * every tag comes through the ESP file (LAB_ESP_CRASH = ./vt/esp/loader/foilbird-lab.crash): read once per boot,
 * erased, a closed list, other sources refused, the foreign keyslot without a token, the PCR lines.
 * Last line "VARETEST PASS|FAIL <passed>/<cases>" (lab: "VARETEST LAB PASS|FAIL"); exit 0 only on PASS. Runs in an
 * empty working directory. */
#pragma GCC diagnostic ignored "-Wunused-function"   /* the operations the test does not run (stage, raise, ...) */
#define FOIL_VAR_EPOCH_TEST
#define DEV "./vt/dev-var"
#define ST "./vt/st"
#define OWNKEY "./vt/own.pem"
#define OSREL "./vt/os-release"
#define RUNDIR "./vt/run"
#define BOOT_ID_FILE "./vt/boot_id"
#define FOIL_EFIVAR_TEST 1
#define FOIL_EFIVARS_DIR "./vt/efivars"
#define FOIL_EVENTLOG "./vt/eventlog"
#define FOIL_PCR7_FILE "./vt/pcr7"
#define FOIL_PCR4_FILE "./vt/pcr4"
#define FOIL_SB_DIR "./vt/sb"
#define ESP_LINUX "./vt/esp"
#define LAB_VAR_DIR "./vt/lab"
#define LAB_CRASH_RUN "./vt/run-crash"
#define LAB_SYSRQ "./vt/sysrq"   /* the lab hard reset writes here and ends the boot with exit 96 */
#define LAB_RUN_DIR "./vt/run-lab"   /* the armed tags and the once-per-boot marker (a boot here starts without it) */
#define LAB_ESP_DIR "./vt/esp/loader"
#define LAB_ESP_CRASH "./vt/esp/loader/foilbird-lab.crash"
#define LAB_ROOT_DIR "./vt"   /* same device as LAB_ESP_DIR: the cells set g_lab_samedev, one cell compares for real */
#include "foil-var-epoch.c"
#include "foil-dbxhist.h"   /* the decoy fixture loads as the unlock reads the history */

static const char KEY_OWN[] = "-----BEGIN PUBLIC KEY-----\n"
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvbCBYw6xmuE6T5BZxL2W\n2LInYoZkRImug279aElE+e9VhOkOv82Oi+Pn16l6h5CnUi47DvgY+hFB932e5Dsy\n"
  "uAHRwfT+QGFc4HsuWEsfK6Bkeic1gPuLHRichoJft/CvbDQ9uL28Fe9rI/WOgjgy\nRrCypR31T0+1NvgQ82PwuihOFH8egVNO1IJ6ymMzJk1Iy9ovz7nY5VU6wwAMRCr1\n"
  "d6t/K1FUUIBmcGG0FiIWG2luGUdxrg75alun22ELHVgXtfa5E2wB/yzJwNDPWa7X\nDB5+IfKwNcx5DPbtNZLR5BRnU5Ofzyy6Nb5Kd4VRvF4lWDrpidTXPlc78oEoHP3s\n"
  "4wIDAQAB\n-----END PUBLIC KEY-----\n";
static const char KEY_PREV[] = "-----BEGIN PUBLIC KEY-----\n"
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsUVLfJWuoWMeQcsrPDFo\nouSs89ngTdj0zTlUXen+0lKTmVIYgvELc82hlEFZbYOYAn8EX+Cz7zrQbs309NhX\n"
  "teyLW/P5BQyTk/Po5zQYXSvlsb0b2nRECHT6vi7E0BNF+CagGD5VZAWVm3p8cvqO\n3r0ePJsCh+BGxW2CPYL0pXb2TnYKYd4nzlQKt/AYlVjvDbhxkYP6SvBHsWOhAiZ1\n"
  "74f+EIiZOqZFZ9THw+iI7UTJ1lLiPJph34PjzYg2DvucrUdqQ+hKBv2xs3KYbfi4\nLe2vvAqsmB9E0ekmwNcVzZ0yr48Ts1V0iyr3wSOITtZIOAMKE5W+Ls+k0pCXMcu+\n"
  "EwIDAQAB\n-----END PUBLIC KEY-----\n";

/* ---- the header model: ./vt/luks, lines "slot <n>" and "tok <id> <o|O|p> <opens 0|1> <slot,slot,...>" (o: the booted
   key, O: the booted key with another policy than ours - tpm2-pcrs [7] -, p: the previous epoch's key) */
struct mtok { int id, opens, ns, s[8]; char key; };
static int m_slots[64], m_ns; static struct mtok m_tok[MAXTOK]; static int m_nt;
static void m_load(void) {
  m_ns = m_nt = 0; FILE *f = fopen("./vt/luks", "r"); if (!f) return; char l[256];
  while (fgets(l, sizeof l, f)) {
    int a, b; char k; char sl[128];
    if (sscanf(l, "slot %d", &a) == 1) m_slots[m_ns++] = a;
    else if (sscanf(l, "tok %d %c %d %127s", &a, &k, &b, sl) == 4) {
      struct mtok *t = &m_tok[m_nt++]; t->id = a; t->key = k; t->opens = b; t->ns = 0;
      for (char *p = sl; *p && t->ns < 8; p++) if (isdigit((unsigned char)*p)) { t->s[t->ns++] = (int)strtol(p, &p, 10); if (!*p) break; } }
  }
  fclose(f);
}
static void m_save(void) {
  FILE *f = fopen("./vt/luks", "w"); if (!f) return;
  for (int i = 0; i < m_ns; i++) fprintf(f, "slot %d\n", m_slots[i]);
  for (int i = 0; i < m_nt; i++) { fprintf(f, "tok %d %c %d ", m_tok[i].id, m_tok[i].key, m_tok[i].opens);
    for (int k = 0; k < m_tok[i].ns; k++) fprintf(f, "%s%d", k ? "," : "", m_tok[i].s[k]);
    fprintf(f, "%s\n", m_tok[i].ns ? "" : "-"); }
  fclose(f);
  int no = 0; for (int i = 0; i < m_nt; i++) no += m_tok[i].key == 'o' || m_tok[i].key == 'O';
  FILE *g = fopen("./vt/max_o", "r"); int mx = 0; if (g) { if (fscanf(g, "%d", &mx) != 1) mx = 0; fclose(g); }
  if (no > mx) { g = fopen("./vt/max_o", "w"); if (g) { fprintf(g, "%d\n", no); fclose(g); } }
}
static int m_has_slot(int s) { for (int i = 0; i < m_ns; i++) if (m_slots[i] == s) return 1; return 0; }
static int m_free_slot(void) { for (int s = 0;; s++) if (!m_has_slot(s)) return s; }
static int m_free_tok(void) { for (int t = 0;; t++) { int u = 0; for (int i = 0; i < m_nt; i++) u |= m_tok[i].id == t; if (!u) return t; } }
static struct mtok *m_find(int id) { for (int i = 0; i < m_nt; i++) if (m_tok[i].id == id) return &m_tok[i]; return NULL; }
static void m_drop_tok(int id) { for (int i = 0; i < m_nt; i++) if (m_tok[i].id == id) { m_tok[i] = m_tok[--m_nt]; return; } }

static void b64enc(const char *in, char *out) {
  static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t n = strlen(in), o = 0;
  for (size_t i = 0; i < n; i += 3) {
    unsigned v = (unsigned char)in[i] << 16 | (i + 1 < n ? (unsigned char)in[i + 1] << 8 : 0) | (i + 2 < n ? (unsigned char)in[i + 2] : 0);
    out[o++] = a[v >> 18 & 63]; out[o++] = a[v >> 12 & 63]; out[o++] = i + 1 < n ? a[v >> 6 & 63] : '='; out[o++] = i + 2 < n ? a[v & 63] : '='; }
  out[o] = 0;
}
static char *dupstr(const char *s) { char *r = malloc(strlen(s) + 1); strcpy(r, s); return r; }
static void count(const char *what) { FILE *f = fopen("./vt/calls", "a"); if (f) { fprintf(f, "%s\n", what); fclose(f); } }
static int flag(const char *path) { char *t = read_file(path, NULL); int v = t ? atoi(t) : 0; free(t); return v; }

static int ncalls(const char *what);
/* the helpers foil-var-epoch runs, from the model */
static int t_run(char *const argv[], char **out) {
  int n = 0; while (argv[n]) n++;
  if (out) *out = NULL;
  { FILE *f = fopen("./vt/argv.log", "a"); if (f) { for (int i = 0; i < n; i++) fprintf(f, "%s%s", i ? " " : "", argv[i]); fputc('\n', f); fclose(f); } }
  m_load();
  if (!strcmp(argv[0], "/usr/sbin/cryptsetup")) {
    if (!strcmp(argv[1], "isLuks")) return 0;
    if (!strcmp(argv[1], "luksDump")) {
      int at = flag("./vt/dump_fail_at"); if (at && ncalls("dump") + 1 >= at) return 1;   /* the at-th read and later fail */
      count("dump");
      static char b[16384]; size_t o = snprintf(b, sizeof b, "LUKS header information\nVersion:       2\n\nKeyslots:\n");
      for (int i = 0; i < m_ns; i++) o += snprintf(b + o, sizeof b - o, "  %d: luks2\n\tKey:        512 bits\n\tSalt:       %02x 11 22 33\n", m_slots[i], m_slots[i] + 0x40);
      o += snprintf(b + o, sizeof b - o, "Tokens:\n");
      for (int i = 0; i < m_nt; i++) { o += snprintf(b + o, sizeof b - o, "  %d: %s\n", m_tok[i].id, m_tok[i].key == 'f' ? "systemd-recovery" : "systemd-tpm2");
        for (int k = 0; k < m_tok[i].ns; k++) o += snprintf(b + o, sizeof b - o, "\tKeyslot:    %d\n", m_tok[i].s[k]); }
      o += snprintf(b + o, sizeof b - o, "Digests:\n");
      if (out) *out = dupstr(b);
      return 0; }
    if (!strcmp(argv[1], "token") && n >= 5) {
      int id = atoi(argv[4]); struct mtok *t = m_find(id);
      if (!strcmp(argv[2], "export")) {
        if (!t) return 1;
        static char pem64[4096], j[8192]; b64enc(t->key == 'p' ? KEY_PREV : KEY_OWN, pem64);
        size_t o = snprintf(j, sizeof j, "{\"type\":\"systemd-tpm2\",\"keyslots\":[");
        for (int k = 0; k < t->ns; k++) o += snprintf(j + o, sizeof j - o, "%s\"%d\"", k ? "," : "", t->s[k]);
        snprintf(j + o, sizeof j - o, "],\"tpm2-blob\":\"AA==\",\"tpm2-pcrs\":%s,\"tpm2-pcr-bank\":\"sha256\",\"tpm2-primary-alg\":\"ecc\","
                 "\"tpm2-policy-hash\":\"00\",\"tpm2-pin\":false,\"tpm2_pcrlock\":false,\"tpm2_pubkey_pcrs\":[11],\"tpm2_pubkey\":\"%s\"}", t->key == 'O' ? "[7]" : "[7,12]", pem64);
        if (out) *out = dupstr(j);
        return 0; }
      if (!strcmp(argv[2], "remove")) { if (!t) return 1; m_drop_tok(id); m_save(); return 0; }
      if (!strcmp(argv[2], "unassign") && n >= 7) { if (!t) return 1; int s = atoi(argv[6]);
        for (int k = 0; k < t->ns; k++) if (t->s[k] == s) { t->s[k] = t->s[--t->ns]; break; }
        m_save(); return 0; }
      return 1; }
    if (!strcmp(argv[1], "open") && n >= 6 && !strcmp(argv[2], "--test-passphrase")) {
      count("test-passphrase");
      { FILE *f = fopen("./vt/tp_argv", "a"); if (f) { for (int i = 1; i < n; i++) fprintf(f, "%s%s", i > 1 ? " " : "", argv[i]); fputc('\n', f); fclose(f); } }
      struct mtok *t = m_find(atoi(argv[5])); if (!t || !t->opens) return 2;
      if (n >= 8 && !strcmp(argv[6], "--key-slot")) { int s = atoi(argv[7]), in = 0; for (int k = 0; k < t->ns; k++) in |= t->s[k] == s; return in ? 0 : 2; }
      return 0; }
    return 127; }
  if (!strcmp(argv[0], "/usr/bin/systemd-cryptenroll")) {
#ifdef FOILBIRD_VAR_EPOCH_LAB
    for (int i = 1; i < n; i++) if (!strcmp(argv[i], "--password")) {   /* the lab keyslot without a token */
      count("password-slot");
      const char *pw = getenv("NEWPASSWORD"); if (!pw || strcmp(pw, "lab-keyslot-without-token")) return 1;
      { int s = m_free_slot(); m_slots[m_ns++] = s; } m_save(); return 0; }
#endif
    for (int i = 1; i < n; i++) if (!strncmp(argv[i], "--wipe-slot=", 12)) {
      count("wipe");
      if (flag("./vt/wipe_fail")) return 1;   /* the wipe fails: nothing removed */
      for (char *p = argv[i] + 12; *p; p++) if (isdigit((unsigned char)*p)) { int s = (int)strtol(p, &p, 10);
        for (int k = 0; k < m_ns; k++) if (m_slots[k] == s) { m_slots[k] = m_slots[--m_ns]; break; }
        for (int t = 0; t < m_nt;) { int named = 0; for (int k = 0; k < m_tok[t].ns; k++) named |= m_tok[t].s[k] == s;
          if (named) m_tok[t] = m_tok[--m_nt]; else t++; }
        if (!*p) break; }
      m_save(); return 0; }
    for (int i = 1; i < n; i++) if (!strcmp(argv[i], "--tpm2-public-key=" OWNKEY)) {
      count("enroll");
      { FILE *f = fopen("./vt/enroll_argv", "a"); if (f) { for (int k = 1; k < n; k++) fprintf(f, "%s%s", k > 1 ? " " : "", argv[k]); fputc('\n', f); fclose(f); } }
      char *es = read_file("./vt/enroll_slot", NULL);   /* the keyslot id libcryptsetup would take: the lowest free, or this */
      int s = es ? atoi(es) : m_free_slot(); free(es); m_slots[m_ns++] = s;
      int rc = flag("./vt/enroll_rc"), cut = flag("./vt/enroll_cut");
      if (cut == 1) { unlink("./vt/enroll_cut"); m_save(); _exit(97); }   /* power loss: keyslot, no token yet */
      if (!rc) { int id = m_free_tok(); struct mtok *t = &m_tok[m_nt++]; t->id = id; t->key = 'o'; t->opens = flag("./vt/enroll_opens"); t->ns = 1; t->s[0] = s; }
      if (cut == 2) { unlink("./vt/enroll_cut"); m_save(); _exit(97); }   /* power loss: keyslot and token, before the journal */
      m_save(); return rc; }
    return 127; }
  return 127;
}

/* runtime_probe's test command: argv recorded in ./vt/probe_argv, the answer from ./vt/probe ("<rc>\n<stderr>") */
static int t_run_err(char *const argv[], char *err, size_t sz) {
  count("probe");
  FILE *f = fopen("./vt/probe_argv", "w");
  if (f) { for (int i = 0; argv[i]; i++) fprintf(f, "%s%s", i ? " " : "", argv[i]); fclose(f); }
  char *p = read_file("./vt/probe", NULL); int rc = p ? atoi(p) : 0; const char *nl = p ? strchr(p, '\n') : NULL;
  snprintf(err, sz, "%s", nl ? nl + 1 : ""); free(p); return rc;
}

/* ---- the test */
static int passed, cases;
static void check(int ok, const char *what) {
  cases++; if (ok) passed++; printf("%s %s\n", ok ? "ok  " : "FAIL", what);
  if (ok) return;   /* on a FAIL: the state the case left, for the log */
  static const char *f[] = {"./vt/st/dbx-intent", "./vt/luks", "./vt/calls", "./vt/max_o", "./vt/enroll_argv"};
  for (size_t i = 0; i < sizeof f / sizeof f[0]; i++) { char *t = read_file(f[i], NULL); printf("  --- %s\n%s", f[i], t ? t : "(none)\n"); free(t); }
  char *o = read_file("./vt/out", NULL); const char *e = o ? o + strlen(o) : NULL; int nl = 0;
  while (e && e > o && nl < 25) { e--; if (*e == '\n') nl++; }
  printf("  --- ./vt/out (tail)\n%s", e ? e : "(none)\n"); free(o);
}
static void put(const char *path, const char *s) { FILE *f = fopen(path, "w"); if (f) { fputs(s, f); fclose(f); } }
static int ncalls(const char *what) {
  FILE *f = fopen("./vt/calls", "r"); if (!f) return 0; char l[64]; int n = 0;
  while (fgets(l, sizeof l, f)) { l[strcspn(l, "\n")] = 0; n += !strcmp(l, what); }
  fclose(f); return n;
}
static void reset(const char *luks) {
  char *a[] = {"/usr/bin/rm", "-rf", "--", "./vt", NULL}; pid_t p = fork(); if (p == 0) { execv(a[0], a); _exit(127); } waitpid(p, NULL, 0);
  mkdir("./vt", 0755); mkdir(ST, 0755); mkdir(RUNDIR, 0755); mkdir(RESDIR, 0755);
  put(OWNKEY, KEY_OWN); put(DEV, ""); put("./vt/luks", luks);
  put("./vt/enroll_opens", "1"); put("./vt/enroll_rc", "0");
}
/* one boot: boot id <bid>, var-bind of this boot says token <otok> opened /var; returns the exit code of the run */
static int boot(const char *bid, const char *otok) {
  char vb[256]; snprintf(vb, sizeof vb, "boot_id=%s\nbinding=bound\nopen=opened\nopened_token=%s\ndetail=x\n", bid, otok);
  put(BOOT_ID_FILE, bid); put(RUNDIR "/var-bind", vb);
#ifdef FOILBIRD_VAR_EPOCH_LAB
  { char *a[] = {"/usr/bin/rm", "-rf", "--", LAB_RUN_DIR, NULL}; pid_t q = fork(); if (q == 0) { execv(a[0], a); _exit(127); } waitpid(q, NULL, 0); }   /* a fresh /run */
#endif
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    int fd = open("./vt/out", O_WRONLY | O_CREAT | O_APPEND, 0644); if (fd >= 0) { dup2(fd, 1); close(fd); }
    snprintf(op, sizeof op, "early"); snprintf(ver, sizeof ver, "booted"); snprintf(resfile, sizeof resfile, RESDIR "/early-booted.result");
    snprintf(g_bv, sizeof g_bv, "5");   /* the booted release of every boot here */
    char own[2048]; pem_body(KEY_OWN, own, sizeof own);
    if (load_tokens()) result("error", "header");
    snprintf(g_own, sizeof g_own, "%s", own); g_booted = 2; report_begin();
    remove_orphans(); recover_enrolling(); recover_wiping();
    early(own, 2);
    _exit(99);   /* early always ends in result() */
  }
  int st; waitpid(p, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
static char *rec(void) { static char b[8192]; char *t = read_file(RESDIR "/early", NULL); snprintf(b, sizeof b, "%s", t ? t : ""); free(t); return b; }
static int has(const char *s, const char *what) { return strstr(s, what) != NULL; }
static char *slots_rep(void) { static char b[16384]; char *t = read_file(RESDIR "/slots", NULL); snprintf(b, sizeof b, "%s", t ? t : ""); free(t); return b; }
/* "our_token_keys=<id>:<body of KEY>[,<id>:<body of KEY2>]\n" */
static int keys_line(const char *rep, int id1, const char *k1, int id2, const char *k2) {
  char b1[2048], b2[2048], want[4400]; pem_body(k1, b1, sizeof b1);
  if (k2) { pem_body(k2, b2, sizeof b2); snprintf(want, sizeof want, "\nour_token_keys=%d:%s,%d:%s\n", id1, b1, id2, b2); }
  else if (k1[0]) snprintf(want, sizeof want, "\nour_token_keys=%d:%s\n", id1, b1);
  else snprintf(want, sizeof want, "\nour_token_keys=\n");
  return has(rep, want);
}

/* one sync-booted run's runtime test: boot id <bid>, var-bind says token <otok> opened /var; ./vt/probe answers the test */
static int rt_boot(const char *bid, const char *otok, const char *probe) {
  char vb[256]; snprintf(vb, sizeof vb, "boot_id=%s\nbinding=bound\nopen=opened\nopened_token=%s\ndetail=x\n", bid, otok);
  put(BOOT_ID_FILE, bid); put(RUNDIR "/var-bind", vb); put("./vt/probe", probe);
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    int fd = open("./vt/out", O_WRONLY | O_CREAT | O_APPEND, 0644); if (fd >= 0) { dup2(fd, 1); close(fd); }
    char own[2048]; pem_body(KEY_OWN, own, sizeof own);
    if (load_tokens()) _exit(98);
    snprintf(g_own, sizeof g_own, "%s", own); g_booted = 2;
    runtime_probe(2);
    _exit(0);
  }
  int st; waitpid(p, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
/* the runtime record equals the one built from these fields */
static int rt_is(const char *bid, const char *verdict, const char *reason, const char *tid, const char *ep, const char *inh,
                 const char *ours, const char *obt, const char *rc, const char *err) {
  char want[1024]; snprintf(want, sizeof want, "schema=1\nboot_id=%s\nverdict=%s\nreason=%s\ntoken_id=%s\ntoken_key_epoch=%s\n"
                            "token_in_header=%s\ntoken_ours=%s\nopened_by_this_token=%s\nprobe_rc=%s\nprobe_err=%s\n", bid, verdict, reason, tid, ep, inh,
                            ours, obt, rc, err);
  char *t = read_file(RESDIR "/runtime", NULL); int ok = t && !strcmp(t, want);
  if (!ok) printf("  runtime record:\n%s  want:\n%s", t ? t : "(none)\n", want);
  free(t); return ok;
}

/* ---- dbx: efivarfs in ./vt/efivars through the hooks of foil-efivar.h; the firmware of this test applies the APPEND
   (./vt/fw: "model" as edk2, "other" = the model with its last byte changed, "cutbefore" = power loss before the write,
   "cutafter" = power loss right after the firmware applied it, "refuse" = EINVAL with dbx unchanged, "refuse-changed" =
   EINVAL with dbx changed) */
#define VT_DBX FOIL_EFIVARS_DIR "/dbx-" EFIVAR_IMAGE_SECURITY_GUID_STR
static void vt_putvar(const unsigned char *d, size_t n) {
  FILE *f = fopen(VT_DBX, "wb"); unsigned char a[4] = {0x27, 0, 0, 0};
  if (!f || fwrite(a, 1, 4, f) != 4 || (n && fwrite(d, 1, n, f) != n) || fclose(f)) { printf("VARETEST FAIL cannot write the test dbx\n"); exit(1); }
}
static int vh_open(const char *p, int fl, int mode) {
  if (strncmp(p, FOIL_EFIVARS_DIR "/", sizeof FOIL_EFIVARS_DIR)) { count("efi-outside"); errno = EACCES; return -1; }
  if (fl & (O_WRONLY | O_RDWR)) { count("efi-open-w"); char *m = read_file("./vt/fw", NULL); int cut = m && !strncmp(m, "cutbefore", 9); free(m); if (cut) _exit(97); }
  else {   /* reads, once each, from the <n>-th enroll on: ./vt/rd_fail_after_enroll -> EIO; ./vt/rd_change_after_enroll -> the
              firmware changes dbx (its last byte) right before this read */
    int k = flag("./vt/rd_fail_after_enroll");
    if (k && ncalls("enroll") >= k) { unlink("./vt/rd_fail_after_enroll"); count("efi-read-eio"); errno = EIO; return -1; }
    k = flag("./vt/rd_change_after_enroll");
    if (k && ncalls("enroll") >= k) { unlink("./vt/rd_change_after_enroll"); count("efi-read-changed");
      size_t n; unsigned char *v = (unsigned char *)read_file(VT_DBX, &n); if (v && n > 4) { v[n - 1] ^= 0x01; vt_putvar(v + 4, n - 4); } free(v); }
  }
  return open(p, fl, mode);
}
static int vh_getflags(int fd, int *fl) { (void)fd; *fl = FS_IMMUTABLE_FL; return 0; }
static int vh_setflags(int fd, int fl) { (void)fd; (void)fl; return 0; }
static ssize_t vh_write(int fd, const void *b, size_t n) {
  (void)fd; count("efi-write");
  char *m = read_file("./vt/fw", NULL); char mode[16]; snprintf(mode, sizeof mode, "%s", m ? m : "model"); free(m);
  if (!strncmp(mode, "refuse-changed", 14)) {   /* the firmware refuses the write, and dbx is other data afterwards */
    size_t vl; unsigned char *v = (unsigned char *)read_file(VT_DBX, &vl); if (v && vl > 4) { v[vl - 1] ^= 0x01; vt_putvar(v + 4, vl - 4); } free(v);
    errno = EINVAL; return -1; }
  if (!strncmp(mode, "refuse", 6)) { errno = EINVAL; return -1; }   /* refused, dbx unchanged */
  size_t cl; unsigned char *cur = (unsigned char *)read_file(VT_DBX, &cl), *nw; const unsigned char *pay; size_t pl, nl; unsigned na, nd;
  enum efivar_err e; char why[256];
  if (!cur || cl < 4 || n < 4 || auth2_payload((const unsigned char *)b + 4, n - 4, &pay, &pl, &e, why, sizeof why) ||
      esl_append_model(cur + 4, cl - 4, pay, pl, &nw, &nl, &na, &nd, &e, why, sizeof why)) { free(cur); errno = EINVAL; return -1; }
  if (!strncmp(mode, "other", 5)) nw[nl - 1] ^= 0x01;
  vt_putvar(nw, nl); free(nw); free(cur);
  if (!strncmp(mode, "cutafter", 8)) _exit(97);
  return (ssize_t)n;
}
static void vt_hooks(void) { efivar_hook_open = vh_open; efivar_hook_getflags = vh_getflags; efivar_hook_setflags = vh_setflags; efivar_hook_write = vh_write; }

/* fixtures: argv[1] = tools/fixtures/tcglog, argv[2] = tools/fixtures/efivar */
static const char *g_fx_tcg, *g_fx_efi, *g_fx_hist, *g_fx_decoy;
static unsigned char *fx(const char *dir, const char *sub, const char *name, size_t *len) {
  char p[PATH_MAX]; snprintf(p, sizeof p, "%s/%s%s%s", dir, sub, *sub ? "/" : "", name);
  char *b = read_file(p, len); if (!b) { printf("VARETEST FAIL cannot read %s\n", p); exit(1); }
  return (unsigned char *)b;
}
static void put_bin(const char *path, const unsigned char *b, size_t n) { FILE *f = fopen(path, "wb"); if (!f || (n && fwrite(b, 1, n, f) != n) || fclose(f)) { printf("VARETEST FAIL cannot write %s\n", path); exit(1); } }
/* the TPM PCR 7 of a fixture boot, 64 lowercase hex */
static void fx_pcr7(const char *boot, char out[65]) { size_t n; unsigned char *b = fx(g_fx_tcg, boot, "pcr7.txt", &n);
  size_t o = 0; for (size_t i = 0; i < n && o < 64; i++) if (isxdigit(b[i])) out[o++] = (char)tolower(b[i]); out[o] = 0; free(b); }
/* this boot is the fixture boot <boot>: its event log, its TPM PCR 7 (as sysfs prints it), and dbx as efivarfs holds it */
static void vt_boot_is(const char *boot, int with_dbx) {
  size_t n; unsigned char *b = fx(g_fx_tcg, boot, "eventlog.bin", &n); put_bin(FOIL_EVENTLOG, b, n); free(b);
  char h[65]; fx_pcr7(boot, h); char t[80]; for (int i = 0; i < 64; i++) t[i] = (char)toupper((unsigned char)h[i]); t[64] = '\n'; t[65] = 0; put(FOIL_PCR7_FILE, t);
  if (with_dbx) { b = fx(g_fx_tcg, boot, "dbx.bin", &n); vt_putvar(b, n); free(b); }
}
static char g_paysha[65];
/* the dbx payload in /usr (./vt/sb/dbx/<sha256>.auth) and an intent for it */
static void vt_intent(void) {
  size_t n; unsigned char *b = fx(g_fx_efi, "", "dbx-append.auth", &n), d[32]; sha256(b, n, d); dbx_hex(d, 32, g_paysha);
  mkdir("./vt/sb", 0755); mkdir("./vt/sb/dbx", 0755);
  char p[PATH_MAX]; snprintf(p, sizeof p, "./vt/sb/dbx/%s.auth", g_paysha); put_bin(p, b, n); free(b);
  char j[192]; snprintf(j, sizeof j, "schema=1\nstep=intent\nvar=dbx\npayload=%s\nposted_on=5\n", g_paysha); put(DBX_INTENT, j);
}
/* the value of <key> in the dbx journal ("" absent; "-" no journal) */
static const char *jv(const char *key) {
  static char v[512]; char *t = read_file(DBX_INTENT, NULL); if (!t) return "-";
  v[0] = 0; size_t kl = strlen(key);
  for (char *l = t, *e; l && *l; l = e ? e + 1 : NULL) { e = strchr(l, '\n'); if (e) *e = 0; if (!strncmp(l, key, kl) && l[kl] == '=') snprintf(v, sizeof v, "%s", l + kl + 1); }
  free(t); return v;
}
/* the journal with <key>=<val> (the line replaced) */
static void jset(const char *key, const char *val) {
  char *t = read_file(DBX_INTENT, NULL); if (!t) return; static char o[8192]; size_t n = 0, kl = strlen(key);
  for (char *l = t, *e; l && *l; l = e ? e + 1 : NULL) { e = strchr(l, '\n'); if (e) *e = 0;
    if (!strncmp(l, key, kl) && l[kl] == '=') n += (size_t)snprintf(o + n, sizeof o - n, "%s=%s\n", key, val);
    else n += (size_t)snprintf(o + n, sizeof o - n, "%s\n", l); }
  free(t); put(DBX_INTENT, o);
}
/* the event log of fixture boot <boot> with its dbx DRIVER_CONFIG event twice (the copy right after it: no prediction
   can be made from it); with_pcr: PCR 7 = the replay of that log as it is. 0, or -1 */
static int vt_synth_log(const char *boot, int with_pcr) {
  size_t n; unsigned char *b = fx(g_fx_tcg, boot, "eventlog.bin", &n); struct tcglog_ev *ev = NULL; size_t nev = 0, i; enum tcglog_err te; char why[256];
  if (tcglog_parse(b, n, &ev, &nev, &te, why, sizeof why, NULL, NULL)) { free(b); return -1; }
  for (i = 1; i < nev && !tcglog_var(&ev[i], EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, NULL, NULL); i++) {}
  if (i >= nev) { free(ev); free(b); return -1; }
  size_t s0 = (size_t)(ev[i - 1].data + ev[i - 1].len - b), s1 = (size_t)(ev[i].data + ev[i].len - b), m = n + (s1 - s0);
  unsigned char *o = malloc(m); memcpy(o, b, s1); memcpy(o + s1, b + s0, s1 - s0); memcpy(o + s1 + (s1 - s0), b + s1, n - s1);
  free(ev); free(b); put_bin(FOIL_EVENTLOG, o, m);
  int rc = 0; unsigned char r7[32]; ev = NULL;
  if (tcglog_parse(o, m, &ev, &nev, &te, why, sizeof why, NULL, NULL) || tcglog_replay7(ev, nev, NULL, 0, r7, &te, why, sizeof why)) rc = -1;
  else if (with_pcr) { char h[65], t[80]; dbx_hex(r7, 32, h); for (int q = 0; q < 64; q++) { t[q] = (char)toupper((unsigned char)h[q]); } t[64] = '\n'; t[65] = 0; put(FOIL_PCR7_FILE, t); }
  free(ev); free(o); return rc;
}
static int max_o(void) { char *t = read_file("./vt/max_o", NULL); int n = t ? atoi(t) : 0; free(t); return n; }
static int file_has(const char *path, const char *what) { char *t = read_file(path, NULL); int h = t && strstr(t, what); free(t); return h; }
/* the model: token <id> opens /var in this phase (1) or not (0) */
static void m_opens(int id, int o) { m_load(); struct mtok *t = m_find(id); if (t) t->opens = o; m_save(); }
static int m_tok_on(int id, int slot) { m_load(); struct mtok *t = m_find(id); return t && t->ns == 1 && t->s[0] == slot; }
static void dbx_reset(const char *luks) { reset(luks); mkdir(FOIL_EFIVARS_DIR, 0755); put("./vt/enroll_opens", "0"); put("./vt/fw", "model"); }
/* raise of this boot, only its dbx part and the reconciliation of the booted epoch (child; 0 = ok) */
static int raise_boot(void) {
  fflush(stdout); pid_t p = fork();
  if (p == 0) {
    int fd = open("./vt/out", O_WRONLY | O_CREAT | O_APPEND, 0644); if (fd >= 0) { dup2(fd, 1); close(fd); }
    snprintf(op, sizeof op, "raise"); snprintf(ver, sizeof ver, "1"); snprintf(resfile, sizeof resfile, RESDIR "/raise-1.result");
    char own[2048], w[256]; pem_body(KEY_OWN, own, sizeof own);
    if (load_tokens()) _exit(98);
    snprintf(g_own, sizeof g_own, "%s", own); g_booted = 2;
    if (dbx_pending("raise", w, sizeof w)) _exit(3);
    if (early_gate(own, 2, w, sizeof w) < 0) _exit(4);
    reconcile_booted_epoch(own); dbx_raise_done(); _exit(0);
  }
  int st; waitpid(p, &st, 0); return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

/* ---- the operator's dbx update (op dbx-<sha256>), the report of T', dbxgate, dbxcommit. The booted release is BV */
static const char BV[] = "5";
static const char HDR_P[] = "slot 0\nslot 1\nslot 3\ntok 1 o 1 3\n";
static const char OSR_RC[] = "IMAGE_VERSION=5\nFOILBIRD_PCR_EPOCH=2\nFOILBIRD_MIN_VERSION=3\nFOILBIRD_RAISE_ON_COMMIT=1\n";
static const char OSR_E1[] = "IMAGE_VERSION=5\nFOILBIRD_PCR_EPOCH=1\nFOILBIRD_MIN_VERSION=0\n";
#define PKFP_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define PKFP_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
/* a UKI on the test ESP: a PE with .osrel and, unless pkfp is NULL, a .pcrsig of two PCR 11 signatures by pkfp (enough
   for pe_section) */
static void put_uki(const char *name, const char *version, const char *pkfp) {
  char osrel[96], sig[512], path[PATH_MAX]; unsigned char b[2048]; memset(b, 0, sizeof b);
  snprintf(osrel, sizeof osrel, "IMAGE_VERSION=%s\n", version);
  snprintf(sig, sizeof sig, "{\"sha256\": [{\"pcrs\": [11], \"pkfp\": \"%s\", \"pol\": \"00\", \"sig\": \"AA==\"}, "
           "{\"pcrs\": [11], \"pkfp\" : \"%s\", \"pol\": \"01\", \"sig\": \"AA==\"}]}", pkfp ? pkfp : "", pkfp ? pkfp : "");
  const char *nm[2] = {".osrel", ".pcrsig"}, *dt[2] = {osrel, sig}; int n = pkfp ? 2 : 1;
  b[0] = 'M'; b[1] = 'Z'; b[0x3c] = 0x40; memcpy(b + 0x40, "PE\0\0", 4); b[0x46] = (unsigned char)n;
  size_t off = 0x40 + 24 + 40 * (size_t)n, t = 0x40 + 24;
  for (int i = 0; i < n; i++, t += 40) { size_t l = strlen(dt[i]); memcpy(b + t, nm[i], strlen(nm[i]));
    w32(b + t + 8, (uint32_t)l); w32(b + t + 16, (uint32_t)l); w32(b + t + 20, (uint32_t)off); memcpy(b + off, dt[i], l); off += l; }
  mkdir(ESP_LINUX, 0755); snprintf(path, sizeof path, ESP_LINUX "/%s", name); put_bin(path, b, off);
}
static void uki_rm(const char *name) { char p[PATH_MAX]; snprintf(p, sizeof p, ESP_LINUX "/%s", name); unlink(p); }
/* the payload of the post cells in /usr (./vt/sb/dbx/<sha256>.auth): EFI_TIME + WIN_CERTIFICATE of the fixture, then
   <lists> (NULL: the fixture's own list, one EFI_CERT_SHA256 entry of no image of these boots); its sha256 in g_psha */
static char g_psha[65], g_ppath[PATH_MAX];
static void put_payload(const unsigned char *lists, size_t ln) {
  size_t n; unsigned char *a = fx(g_fx_efi, "", "dbx-append.auth", &n), d[32]; size_t h = 16 + le32(a + 16), m = lists ? h + ln : n;
  unsigned char *b = malloc(m); memcpy(b, a, lists ? h : n); if (lists) memcpy(b + h, lists, ln);
  sha256(b, m, d); dbx_hex(d, 32, g_psha);
  mkdir("./vt/sb", 0755); mkdir("./vt/sb/dbx", 0755); snprintf(g_ppath, sizeof g_ppath, "./vt/sb/dbx/%s.auth", g_psha); put_bin(g_ppath, b, m);
  free(a); free(b);
}
/* one signature list of <type>: ne entries, each owner[i] (16 bytes) + data[i] (dl bytes); its length */
static size_t esl1(unsigned char *out, const unsigned char type[16], const unsigned char *const *owner, const unsigned char *const *data, size_t dl, int ne) {
  uint32_t ssz = (uint32_t)(16 + dl), lsz = 28 + ssz * (uint32_t)ne;
  memcpy(out, type, 16); w32(out + 16, lsz); w32(out + 20, 0); w32(out + 24, ssz);
  for (int i = 0; i < ne; i++) { memcpy(out + 28 + (size_t)i * ssz, owner[i], 16); memcpy(out + 28 + (size_t)i * ssz + 16, data[i], dl); }
  return lsz;
}
static void put_hist(const char *text) { mkdir("./vt/sb", 0755); put(FOIL_SB_DIR "/history", text); }
static void hist_since_is(const char *since) { char t[160]; snprintf(t, sizeof t, "dbx %s since=%s\n", g_psha, since); put_hist(t); }
/* PCR 4 as the kernel shows it = the replay of the log in FOIL_EVENTLOG: the positive of the comparison is circular
   here (it checks the comparator and its refusals; a real PCR 4 is a VM cell) */
static void vt_pcr4(void) {
  size_t n; unsigned char *b = (unsigned char *)read_file(FOIL_EVENTLOG, &n), r4[32]; struct tcglog_ev *ev = NULL; size_t nev = 0; enum tcglog_err te; char why[256], h[65], t[80];
  if (!b || tcglog_parse(b, n, &ev, &nev, &te, why, sizeof why, NULL, NULL) || tcglog_replay(ev, nev, 4, r4, &te, why, sizeof why)) { printf("VARETEST FAIL PCR 4 replay of the fixture\n"); exit(1); }
  dbx_hex(r4, 32, h); for (int i = 0; i < 64; i++) t[i] = (char)toupper((unsigned char)h[i]); t[64] = '\n'; t[65] = 0; put(FOIL_PCR4_FILE, t);
  free(b); free(ev);
}
/* from the fixture log: the digest of the first PCR 4 EV_EFI_BOOT_SERVICES_APPLICATION event, and the EFI_SIGNATURE_DATA
   (owner + certificate) of the PCR 7 EV_EFI_VARIABLE_AUTHORITY event */
static unsigned char g_app[32], g_sd[4096]; static size_t g_sdl;
static void log_items(void) {
  size_t n; unsigned char *b = fx(g_fx_tcg, "ovmf-base", "eventlog.bin", &n); struct tcglog_ev *ev = NULL; size_t nev = 0; enum tcglog_err te; char why[256]; int a = 0, c = 0;
  if (tcglog_parse(b, n, &ev, &nev, &te, why, sizeof why, NULL, NULL)) { printf("VARETEST FAIL fixture log\n"); exit(1); }
  for (size_t i = 0; i < nev; i++) {
    if (!a && ev[i].pcr == 4 && ev[i].type == EV_EFI_BOOT_SERVICES_APPLICATION && ev[i].d256) { memcpy(g_app, ev[i].d256, 32); a = 1; }
    if (!c && ev[i].pcr == 7 && ev[i].type == EV_EFI_VARIABLE_AUTHORITY && ev[i].len >= 32) {
      uint64_t vn = le64(ev[i].data + 16), dl = le64(ev[i].data + 24);
      if (dl >= 17 && dl <= sizeof g_sd && 32 + 2 * vn + dl == ev[i].len) { memcpy(g_sd, ev[i].data + 32 + 2 * vn, dl); g_sdl = dl; c = 1; } } }
  free(ev); free(b);
  if (!a || !c) { printf("VARETEST FAIL fixture log: no PCR 4 application or PCR 7 authority event\n"); exit(1); }
}
/* the state of a post that passes: header T (token 1, keyslot 3, the booted key), release 5 committed and raised, the
   fixture boot's log and PCRs, the payload in /usr listed in the history since 3, the other slot 4 of the same PCR key */
static void post_reset(void) {
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 0); vt_pcr4(); put_payload(NULL, 0);
  mkdir(ST "/committed", 0755); put(ST "/committed/5", ""); mkdir(ST "/raised", 0755); put(ST "/raised/5", "");
  hist_since_is("3"); put_uki("foilbird-deb_5.efi", "5", PKFP_A); put_uki("foilbird-deb_4.efi", "4", PKFP_A);
}
/* one run of foil-var-epoch <inst> in a child, in main's order (dbx before the recovery, dbxcommit after it; osr: the
   os-release text dbx reads); the exit code */
static int op_run(const char *inst, const char *bid, const char *osr) {
  put(BOOT_ID_FILE, bid); fflush(stdout); pid_t p = fork();
  if (p == 0) {
    int fd = open("./vt/out", O_WRONLY | O_CREAT | O_APPEND, 0644); if (fd >= 0) { dup2(fd, 1); close(fd); }
    if (parse_instance(inst, inst)) _exit(2);
    snprintf(g_bv, sizeof g_bv, "%s", BV);
    ops_without_header();
    char own[2048]; pem_body(KEY_OWN, own, sizeof own);
    if (load_tokens()) result("error", "header");
    snprintf(g_own, sizeof g_own, "%s", own); g_booted = 2; report_begin();
    if (!strcmp(op, "dbx")) dbx_post(own, osr);
    remove_orphans(); recover_enrolling(); recover_wiping();
    if (!strcmp(op, "dbxcommit")) dbx_commit(own, 2);
    _exit(99);
  }
  int st; waitpid(p, &st, 0); return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
/* the result file of <inst> is result=<r> with a detail starting with <lit> */
static int res_is(const char *inst, const char *r, const char *lit) {
  char p[PATH_MAX], w[256]; snprintf(p, sizeof p, RESDIR "/%s.result", inst); snprintf(w, sizeof w, "result=%s\ndetail=%s", r, lit);
  char *t = read_file(p, NULL); int ok = t && !strncmp(t, w, strlen(w));
  if (!ok) printf("  result of %s: %s  want: %s\n", inst, t ? t : "(none)\n", w);
  free(t); return ok;
}
static char g_inst[96];
/* the header model is byte-equal to <before> and no command that changes it ran (token remove, cryptenroll, kill slot) */
static int hdr_untouched(const char *before) {
  char *a = read_file("./vt/luks", NULL); int ok = a && !strcmp(a, before) && !file_has("./vt/argv.log", " token remove ")
    && !file_has("./vt/argv.log", "systemd-cryptenroll") && !file_has("./vt/argv.log", "luksKillSlot");
  free(a); return ok;
}
static int post(const char *bid, const char *osr) { snprintf(g_inst, sizeof g_inst, "dbx-%s", g_psha); return op_run(g_inst, bid, osr); }
/* a post refused with <lit>: exit 1, the literal, no journal written */
static void post_refused(const char *bid, const char *osr, const char *lit, const char *what) {
  int r = post(bid, osr); char m[200]; snprintf(m, sizeof m, "post %s -> refused %s, nothing written", what, lit);
  check(r == 1 && res_is(g_inst, "refused", lit) && access(DBX_INTENT, F_OK), m);
}
/* a dbx update written in boot x1 and the reboot x2 onto it: T' = token 0 on keyslot 2 opens /var, T = token 1 on
   keyslot 3 does not; release 5 committed (raised: its marker too), the floor file "3"; extra: header lines added after
   the write (a token of another key) */
static void commit_setup(int raised, const char *extra) {
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); boot("x1", "1");
  if (extra) { char *l = read_file("./vt/luks", NULL); char t[1024]; snprintf(t, sizeof t, "%s%s", l ? l : "", extra); put("./vt/luks", t); free(l); }
  vt_boot_is("ovmf-dbx-append", 0); m_opens(1, 0); m_opens(0, 1); boot("x2", "0");
  mkdir(ST "/committed", 0755); put(ST "/committed/5", ""); if (raised) { mkdir(ST "/raised", 0755); put(ST "/raised/5", ""); }
  put(ST "/min_version", "3\n"); unlink("./vt/argv.log");
}
/* the early record of this boot with <from> replaced by <to> (from absent: 0) */
static int early_edit(const char *from, const char *to) {
  char *t = read_file(RESDIR "/early", NULL), *at = t ? strstr(t, from) : NULL, n[8192];
  if (at) { snprintf(n, sizeof n, "%.*s%s%s", (int)(at - t), t, to, at + strlen(from)); put(RESDIR "/early", n); }
  free(t); return at != NULL;
}

/* ---- the image's secure boot directory (FOIL_SB_DIR): the shared history fixtures, the lab decoy, the lab mispredict
   model. ./vt/sb is made anew here */
static void sb_clear(void) {
  char *a[] = {"/usr/bin/rm", "-rf", "--", "./vt/sb", NULL}; pid_t p = fork(); if (p == 0) { execv(a[0], a); _exit(127); } waitpid(p, NULL, 0);
  mkdir("./vt", 0755); mkdir("./vt/sb", 0755);
}
static void sb_cells(void) {
  char why[256], since[64], t[200];
  /* the shared fixtures (the build gate's selftest reads the same files): good-* parse (0, or 1 when the sha is a dbx
     row), bad-* do not (-1); good-db-row.txt parses and its db row is no dbx row (0 for its own sha) */
  DIR *d = opendir(g_fx_hist); struct dirent *e; int ng = 0, nb = 0;
  check(d != NULL, "sb-history fixtures: the directory opens");
  while (d && (e = readdir(d))) {
    const char *n = e->d_name; size_t l = strlen(n);
    int good = !strncmp(n, "good-", 5), bad = !strncmp(n, "bad-", 4);
    if ((!good && !bad) || l < 5 || strcmp(n + l - 4, ".txt")) continue;
    char p[PATH_MAX]; snprintf(p, sizeof p, "%s/%s", g_fx_hist, n);
    size_t fl; char *b = read_file(p, &fl);
    sb_clear(); if (b) { mkdir("./vt/sb", 0755); put_bin(FOIL_SB_DIR "/history", (const unsigned char *)b, fl); }
    char sha[65] = "0000000000000000000000000000000000000000000000000000000000000000";
    if (!strcmp(n, "good-db-row.txt") && b && sscanf(b, "db %64s ", sha) != 1) sha[0] = 0;
    int rc = b ? hist_since(sha, since, sizeof since, why, sizeof why) : -3;
    snprintf(t, sizeof t, "sb-history fixture %s: hist_since rc %d (%s)", n, rc, good ? (strcmp(n, "good-db-row.txt") ? "0 or 1 wanted" : "0 wanted") : "-1 wanted");
    check(good ? (strcmp(n, "good-db-row.txt") ? rc >= 0 : rc == 0) : rc == -1, t);
    ng += good; nb += bad; free(b);
  }
  if (d) closedir(d);
  snprintf(t, sizeof t, "sb-history fixtures present: %d good, %d bad (>= 3 and >= 10 wanted)", ng, nb); check(ng >= 3 && nb >= 10, t);
  /* the lab decoy: one AUTH2 with one EFI_CERT_SHA256 list of one entry; loads into the history whole */
  { char p[PATH_MAX] = ""; int nf = 0; d = opendir(g_fx_decoy);
    while (d && (e = readdir(d))) if (strlen(e->d_name) == 69 && !strcmp(e->d_name + 64, ".auth")) { nf++; snprintf(p, sizeof p, "%s/%s", g_fx_decoy, e->d_name); }
    if (d) closedir(d);
    size_t n = 0; unsigned char *b = nf == 1 ? (unsigned char *)read_file(p, &n) : NULL; const unsigned char *pl; size_t pn; enum efivar_err ee;
    struct esl_list *l = NULL; size_t nl = 0;
    int ok = b && !auth2_payload(b, n, &pl, &pn, &ee, why, sizeof why) && !esl_parse(pl, pn, &l, &nl, &ee, why, sizeof why) && nl == 1 && l[0].n == 1;
    check(nf == 1 && ok, "lab decoy fixture: one file, AUTH2 payload, 1 signature list of 1 entry");
    free(l); free(b);
    struct dbxhist h; memset(&h, 0, sizeof h); dbxhist_load(&h, g_fx_decoy);
    check(h.nbuf == 1 && h.nlists == 1 && h.nskipped == 0 && !h.unreadable && !h.nomem && !h.truncated, "lab decoy fixture: dbxhist_load reads 1 file, 1 list, 0 skipped");
    dbxhist_free(&h); }
  /* the lab mispredict model: the payloads of FOIL_SB_DIR/dbx other than the posted one, by name only */
  { static const char *P = "1111111111111111111111111111111111111111111111111111111111111111",
                      *A = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                      *B = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    char o[65], p[PATH_MAX]; int n;
    sb_clear(); n = dbx_other_payloads(P, o);
    check(n == 0 && !o[0], "lab model: no dbx directory -> 0 others");
    mkdir(FOIL_SB_DIR "/dbx", 0755);
    snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%s.auth", P); put(p, "x");
    snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%s.txt", A); put(p, "x");
    put(FOIL_SB_DIR "/dbx/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB.auth", "x");
    put(FOIL_SB_DIR "/dbx/short.auth", "x");
    snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%sg.auth", A + 1); put(p, "x");
    n = dbx_other_payloads(P, o);
    check(n == 0, "lab model: only the posted payload and names that are no <64 hex>.auth -> 0 others");
    snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%s.auth", A); put(p, "x");
    n = dbx_other_payloads(P, o);
    check(n == 1 && !strcmp(o, A), "lab model: exactly 1 other -> 1 and its name");
    snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%s.auth", B); put(p, "x");
    n = dbx_other_payloads(P, o);
    check(n == 2 && !strcmp(o, B), "lab model: 2 others -> 2 (the smallest name reported)");
    sb_clear(); }
}

#ifdef FOILBIRD_VAR_EPOCH_LAB
/* ---- the lab build of this test (-DFOILBIRD_VAR_EPOCH_LAB, as the lab image's foil-var-epoch): the "dbx-mispredict" tag
   takes its model from the one other payload of FOIL_SB_DIR/dbx. Not exactly one, or one that does not load: refused
   as the other intent-kept refusals are (rc 0, record outcome=lab-model-refused with its detail, the journal byte-equal,
   0 enroll, 0 write, the tag used up). "dbx-before-t2" armed takes the same model (its own line) and resets before T''.
   A tag comes as on a lab VM: in the ESP file, read and armed by early */
static void lab_esp_put(const char *tag) { mkdir("./vt/esp", 0755); mkdir(LAB_ESP_DIR, 0755); put(LAB_ESP_CRASH, tag); }
static void lab_tag_put(void) { lab_esp_put("dbx-mispredict\n"); }
static int lab_used(const char *armed) { return access(LAB_ESP_CRASH, F_OK) && access(armed, F_OK); }   /* erased and not armed */
/* early's first lab steps alone, in a child (its lines appended to ./vt/out) */
static void lab_child(int what, const char *bid) {
  fflush(stdout); pid_t p = fork();
  if (p == 0) { int fd = open("./vt/out", O_WRONLY | O_CREAT | O_APPEND, 0644); if (fd >= 0) { dup2(fd, 1); close(fd); }
    if (what) lab_pcr_lines(); else lab_esp_import(bid);
    fflush(stdout); _exit(0); }
  waitpid(p, NULL, 0);
}
static void lab_fresh(void) { reset(""); mkdir("./vt/esp", 0755); mkdir(LAB_ESP_DIR, 0755); put("./vt/out", ""); }
static int count_in(const char *path, const char *what) { char *t = read_file(path, NULL); int n = 0; for (char *q = t; q && (q = strstr(q, what)); q++) n++; free(t); return n; }
static void lab_refused(const char *bid, const char *detail, const char *what) {
  char *before = read_file(DBX_INTENT, NULL); int rc = boot(bid, "1"); char *after = read_file(DBX_INTENT, NULL), d[160], t[200];
  snprintf(d, sizeof d, "\ndetail=%s\n", detail); snprintf(t, sizeof t, "lab mispredict, %s: refused lab-model-refused (%s), journal unchanged, 0 enroll, 0 write", what, detail);
  check(rc == 0 && file_has(DBX_REC, "\noutcome=lab-model-refused\n") && file_has(DBX_REC, d) && before && after && !strcmp(before, after)
        && ncalls("enroll") == 0 && ncalls("efi-write") == 0 && lab_used(LAB_ARMED("dbx-mispredict")), t);
  free(before); free(after);
}
static void lab_cells(void) {
  char p[PATH_MAX], other[65];
  vt_hooks();   /* the efivarfs hooks, as main sets them before its dbx cells (unset: every efivar call is refused) */
  g_lab_samedev = 0;   /* the test's ESP dir counts as mounted, except in the cell that compares for real */
  /* 0 others: only the posted payload in FOIL_SB_DIR/dbx */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_tag_put();
  lab_refused("l1", "other payloads 0", "0 other payloads");
  /* 2 others */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_tag_put();
  snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%064d.auth", 0); put(p, "x");
  snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%064d.auth", 1); put(p, "y");
  lab_refused("l2", "other payloads 2", "2 other payloads");
  /* 1 other that does not load (its sha256 is not its name) */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_tag_put();
  snprintf(other, sizeof other, "%064d", 0); snprintf(p, sizeof p, FOIL_SB_DIR "/dbx/%s.auth", other); put(p, "x");
  { char d[96]; snprintf(d, sizeof d, "model %.16s: payload-mismatch", other); lab_refused("l3", d, "the one other payload does not load"); }
  /* positive: exactly 1 other that loads -> the model of the step (want and pred7 from it) */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_tag_put();
  { static const unsigned char o16[16] = {0}; unsigned char data[32], l[200]; memset(data, 0x5a, sizeof data);
    const unsigned char *ow[] = {o16}, *dt[] = {data}; size_t ln = esl1(l, EFI_CERT_SHA256_GUID, ow, dt, 32, 1);
    put_payload(l, ln); }
  { char said[120]; boot("l4", "1"); snprintf(said, sizeof said, "LAB: dbx-mispredict: want and pred7 from the payload %.16s", g_psha);
    check(!strcmp(jv("model"), g_psha) && strcmp(g_psha, g_paysha) && file_has("./vt/out", said) && !file_has(DBX_REC, "\noutcome=lab-model-refused\n") && lab_used(LAB_ARMED("dbx-mispredict")),
          "lab mispredict, exactly 1 other payload that loads: the journal's model is that payload, not refused"); }
  /* a lab crash point resets through LAB_SYSRQ, the test's own file: "dbx-before-write" -> "b" there, the boot ends
     (exit 96) before the write, the journal stays open */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_esp_put("dbx-before-write\n");
  { int rc = boot("l5", "1"); char *sq = read_file(LAB_SYSRQ, NULL);
    check(rc == 96 && sq && !strcmp(sq, "b") && !strcmp(jv("step"), "writing") && ncalls("efi-write") == 0 && lab_used(LAB_ARMED("dbx-before-write")),
          "lab crash point dbx-before-write: \"b\" to the test's LAB_SYSRQ, the boot ends before the write, journal at writing");
    free(sq); }

  /* "dbx-before-t2" alone takes the mispredict model (its own line, not the mispredict one): the write gives a readback
     mismatch, T' is wiped, the reset comes before T'' (journal tprime-wiping next=t2); the next boot, without a tag, closes
     it as failed interrupted: no enroll, no write, no second reset */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_esp_put("dbx-before-t2\n");
  { static const unsigned char o16[16] = {0}; unsigned char data[32], l[200]; memset(data, 0x5a, sizeof data);
    const unsigned char *ow[] = {o16}, *dt[] = {data}; size_t ln = esl1(l, EFI_CERT_SHA256_GUID, ow, dt, 32, 1);
    put_payload(l, ln); }
  { char said[160]; snprintf(said, sizeof said, "LAB: dbx-before-t2 armed: want and pred7 from the payload %.16s", g_psha);
    int rc = boot("l6a", "1"); char *sq = read_file(LAB_SYSRQ, NULL); m_load(); int sn = atoi(jv("slot_next"));
    int a = rc == 96 && sq && !strcmp(sq, "b") && !strcmp(jv("step"), "tprime-wiping") && !strcmp(jv("next"), "t2") && !strcmp(jv("model"), g_psha)
            && !m_has_slot(sn) && file_has("./vt/out", said) && !file_has("./vt/out", "LAB: dbx-mispredict: want")
            && file_has("./vt/out", "LAB: hard reset at dbx-before-t2") && ncalls("enroll") == 1 && ncalls("efi-write") == 1 && lab_used(LAB_ARMED("dbx-before-t2"));
    free(sq); unlink(LAB_SYSRQ); put("./vt/out", ""); rc = boot("l6b", "1");   /* boot 2 alone in ./vt/out */
    check(a && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "interrupted") && ncalls("enroll") == 1 && ncalls("efi-write") == 1
          && !file_has("./vt/out", "LAB: hard reset") && access(LAB_SYSRQ, F_OK),
          "lab dbx-before-t2: its own model line, mismatch, T' wiped, reset before T'' (tprime-wiping next=t2); the next boot: failed interrupted, no second reset"); }
  /* "dbx-before-t2" with 0 other payloads: refused as the mispredict tag is (the line names it), no reset, no write */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_esp_put("dbx-before-t2\n");
  { char *before = read_file(DBX_INTENT, NULL); int rc = boot("l7", "1"); char *after = read_file(DBX_INTENT, NULL);
    check(rc == 0 && file_has(DBX_REC, "\noutcome=lab-model-refused\n") && file_has(DBX_REC, "\ndetail=other payloads 0\n") && before && after && !strcmp(before, after)
          && file_has("./vt/out", "LAB: dbx-before-t2 refused: 0 payloads other than") && !file_has("./vt/out", "LAB: hard reset")
          && ncalls("enroll") == 0 && ncalls("efi-write") == 0 && access(LAB_ESP_CRASH, F_OK),
          "lab dbx-before-t2, 0 other payloads: refused lab-model-refused naming the tag, journal unchanged, no reset, 0 enroll, 0 write");
    free(before); free(after); }

  /* ---- the ESP tag (early's import): read once per boot, always erased, a closed list, other sources refused */
  lab_fresh(); lab_esp_put("dbx-before-write\n"); lab_child(0, "e1000000000000000000");
  check(file_has("./vt/out", "LAB: ESP tag dbx-before-write read and erased (boot e100000000000000)") && access(LAB_ESP_CRASH, F_OK)
        && file_has(LAB_ARMED("dbx-before-write"), "dbx-before-write\n"), "lab ESP tag: a known tag is read, erased from the ESP and armed");
  lab_fresh(); rmdir(LAB_ESP_DIR); lab_child(0, "e2");
  check(file_has("./vt/out", "LAB: ESP not mounted (") && !file_has("./vt/out", "same device") && access(LAB_RUN_DIR "/tag-dbx-before-write", F_OK),
        "lab ESP tag: no loader dir -> ESP not mounted (errno), nothing armed");
  g_lab_samedev = -1; lab_fresh(); lab_esp_put("dbx-before-write\n"); lab_child(0, "e3"); g_lab_samedev = 0;
  check(file_has("./vt/out", "LAB: ESP not mounted (same device)") && !access(LAB_ESP_CRASH, F_OK) && access(LAB_ARMED("dbx-before-write"), F_OK),
        "lab ESP tag: the loader dir on the device of / -> ESP not mounted (same device), the file not read, nothing armed");
  lab_fresh(); lab_child(0, "e4000000000000000000");
  check(file_has("./vt/out", "LAB: ESP tag: none (boot e400000000000000)"), "lab ESP tag: ESP mounted, no file -> none");
  lab_fresh(); lab_esp_put("dbx-before-writ\n"); lab_child(0, "e5");
  check(file_has("./vt/out", "LAB: ESP tag refused: unknown tag: erased, nothing armed") && lab_used(LAB_ARMED("dbx-before-write")),
        "lab ESP tag: a tag outside the closed list -> refused, erased, nothing armed");
  lab_fresh(); lab_esp_put("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); lab_child(0, "e6");
  check(file_has("./vt/out", "LAB: ESP tag refused: size 65: erased, nothing armed") && access(LAB_ESP_CRASH, F_OK), "lab ESP tag: 65 bytes -> refused, erased");
  lab_fresh(); put("./vt/esp/x", "dbx-before-write\n"); if (symlink("../x", LAB_ESP_CRASH)) {} lab_child(0, "e7");
  check(file_has("./vt/out", "LAB: ESP tag refused: not a regular file: erased, nothing armed") && access(LAB_ESP_CRASH, F_OK) && !access("./vt/esp/x", F_OK)
        && access(LAB_ARMED("dbx-before-write"), F_OK), "lab ESP tag: a symlink -> refused, the link erased (not its target), nothing armed");
  lab_fresh(); mkdir(LAB_VAR_DIR, 0755); put(LAB_CRASH_VAR, "selfenroll-after-keyslot\n"); lab_esp_put("dbx-before-write\n"); lab_child(0, "e8");
  check(file_has("./vt/out", "LAB: ESP tag refused: another tag source present (" LAB_CRASH_VAR ")") && lab_used(LAB_ARMED("dbx-before-write")) && !access(LAB_CRASH_VAR, F_OK),
        "lab ESP tag: a tag in LAB_CRASH_VAR too -> refused, the ESP file erased, the other file kept");
  lab_fresh(); put(LAB_CRASH_RUN, "enroll-after-keyslot\n"); lab_esp_put("dbx-before-write\n"); lab_child(0, "e9");
  check(file_has("./vt/out", "LAB: ESP tag refused: another tag source present (" LAB_CRASH_RUN ")") && lab_used(LAB_ARMED("dbx-before-write")) && !access(LAB_CRASH_RUN, F_OK),
        "lab ESP tag: a tag in LAB_CRASH_RUN too -> refused, the ESP file erased, the other file kept");
  lab_fresh(); lab_esp_put("dbx-before-write\n"); lab_child(0, "e10"); lab_esp_put("dbx-after-write\n"); lab_child(0, "e10");
  check(file_has("./vt/out", "LAB: ESP tag: already read in this boot") && !access(LAB_ESP_CRASH, F_OK) && access(LAB_ARMED("dbx-after-write"), F_OK),
        "lab ESP tag: once per boot -> a second read in the same boot reads nothing, the new file stays");
  /* fires once: the crash point resets once; the next boot finds no tag (the ESP file erased, /run fresh) */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_esp_put("dbx-before-write\n");
  { int r1 = boot("e11a", "1"), r2 = boot("e11b", "1");
    check(r1 == 96 && r2 != 96 && count_in("./vt/out", "LAB: hard reset at dbx-before-write") == 1 && file_has("./vt/out", "LAB: ESP tag: none (boot e11b)"),
          "lab ESP tag: a tag fires once -> one reset; the next boot reads none and does not reset"); }
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_esp_put("dbx-before-writ\n");
  { int rc = boot("e12", "1");
    check(rc != 96 && !file_has("./vt/out", "LAB: hard reset") && file_has("./vt/out", "LAB: ESP tag refused: unknown tag"),
          "lab ESP tag: a refused tag arms nothing -> the boot runs without a crash point"); }
  /* "lab-foreign-keyslot": one keyslot without a token in early, no reset; tokens unchanged */
  dbx_reset(HDR_P); lab_esp_put("lab-foreign-keyslot\n"); m_load();
  { int ns0 = m_ns, nt0 = m_nt, rc = boot("e13", "1"); m_load();
    check(rc != 96 && m_ns == ns0 + 1 && m_nt == nt0 && m_has_slot(2) && ncalls("password-slot") == 1 && !file_has("./vt/out", "LAB: hard reset")
          && file_has("./vt/out", "LAB: foreign keyslot added slot=2 tokens=1 rc=0"), "lab foreign keyslot: keyslot 2 added without a token, tokens unchanged, no reset"); }
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); lab_esp_put("lab-foreign-keyslot\n");
  { int rc = boot("e14", "1"); m_load();
    check(rc == 0 && !strcmp(jv("slot_next"), "4") && strstr(jv("slots_before"), "2") && m_has_slot(2) && m_tok_on(0, 4),
          "lab foreign keyslot before a dbx step: slot_next = 4 (after the foreign keyslot 2), keyslot 2 kept without a token"); }
  /* the PCR lines: replay == the kernel file for PCR 7 and 4; the PCR 4 application events with their digests; a changed PCR 4 -> equal=0 */
  lab_fresh(); vt_boot_is("ovmf-base", 0); vt_pcr4(); log_items(); lab_child(1, "e15");
  { char p7[65], a[65], l7[200], la[120]; fx_pcr7("ovmf-base", p7); dbx_hex(g_app, 32, a);
    snprintf(l7, sizeof l7, "LAB: pcr7 replay=%s sysfs=%s equal=1", p7, p7); snprintf(la, sizeof la, " digest=%s data=", a);
    int pos = file_has("./vt/out", l7) && count_in("./vt/out", "LAB: pcr4 replay=") == 1 && file_has("./vt/out", "equal=1\n") && file_has("./vt/out", la);
    char t[80]; for (int i = 0; i < 64; i++) t[i] = 'A'; t[64] = '\n'; t[65] = 0; put(FOIL_PCR4_FILE, t); put("./vt/out", ""); lab_child(1, "e15");
    check(pos && file_has("./vt/out", "LAB: pcr4 replay=") && file_has("./vt/out", " sysfs=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa equal=0"),
          "lab PCR lines: PCR 7 and PCR 4 replay == the kernel file, the PCR 4 application digests printed; a changed PCR 4 -> equal=0"); }
}
#endif

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 5) { printf("VARETEST FAIL usage: %s <fixtures/tcglog> <fixtures/efivar> <fixtures/sb-history> <fixtures/lab-dbx-decoy>\n", argv[0]); return 1; }
  g_fx_tcg = argv[1]; g_fx_efi = argv[2]; g_fx_hist = argv[3]; g_fx_decoy = argv[4];
  { struct stat sh, sd; if (stat(g_fx_hist, &sh) || !S_ISDIR(sh.st_mode) || stat(g_fx_decoy, &sd) || !S_ISDIR(sd.st_mode)) {
      printf("VARETEST FAIL fixtures: %s or %s is not a directory\n", g_fx_hist, g_fx_decoy); return 1; } }
#ifdef FOILBIRD_VAR_EPOCH_LAB
  lab_cells();
  { char *a[] = {"/usr/bin/rm", "-rf", "--", "./vt", NULL}; pid_t p = fork(); if (p == 0) { execv(a[0], a); _exit(127); } waitpid(p, NULL, 0); }
  printf("VARETEST LAB %s %d/%d\n", passed == cases ? "PASS" : "FAIL", passed, cases);
  return passed == cases ? 0 : 1;
#endif
  char *r;
  /* present */
  reset("slot 0\nslot 1\ntok 0 o 1 1\n");
  int rc = boot("b1", "0"); r = rec();
  check(rc == 0 && has(r, "\nverdict=ok\n") && has(r, "\nselfenroll=present\n") && has(r, "\nown_opens=0\n") && has(r, "\nopened_token=0\n") && has(r, "boot_id=b1\n"), "present: ok, selfenroll=present, own_opens=0");
  check(ncalls("enroll") == 0, "present: no enroll");
  /* added, then present */
  reset("slot 0\nslot 1\ntok 0 p 1 1\n");
  rc = boot("b1", "0"); r = rec(); m_load();
  check(rc == 0 && has(r, "\nselfenroll=added\n") && has(r, "\nadded_token=1\n") && has(r, "\nown_tokens=1\n") && has(r, "\nown_opens=1\n"), "added: ok, selfenroll=added, added_token=1");
  check(m_ns == 3 && m_nt == 2 && ncalls("enroll") == 1 && access(ST "/enrolling", F_OK), "added: one slot and one token more, one enroll, no journal left");
  rc = boot("b2", "1"); r = rec();
  check(rc == 0 && has(r, "\nselfenroll=present\n") && has(r, "boot_id=b2\n") && ncalls("enroll") == 1, "added: next boot present, no second enroll");
  /* dead: the added token does not open; three boots */
  reset("slot 0\nslot 1\ntok 0 p 1 1\n"); put("./vt/enroll_opens", "0");
  int okall = 1;
  for (int b = 1; b <= 3; b++) {
    char bid[8]; snprintf(bid, sizeof bid, "d%d", b);
    rc = boot(bid, "0"); r = rec(); m_load();
    int ok = rc == 1 && has(r, "\nverdict=refused\n") && has(r, "\nreason=added-not-opening\n") && has(r, "\nselfenroll=none\n") && has(r, "\nadded_token=\n")
             && m_ns == 2 && m_nt == 1 && m_tok[0].key == 'p' && ncalls("enroll") == b && access(ST "/enrolling", F_OK);
    char t[120]; snprintf(t, sizeof t, "dead boot %d: refused added-not-opening, slots 2 / tokens 1 as before, %d enroll(s), no journal", b, b);
    check(ok, t); okall &= ok; }
  check(okall && ncalls("wipe") == 3, "dead: every boot wiped what it added (3 wipes), the header never grows");
  /* once per boot: the same boot again */
  char before[8192]; snprintf(before, sizeof before, "%s", rec());
  rc = boot("d3", "0");
  check(rc == 0 && ncalls("enroll") == 3 && !strcmp(before, rec()), "once: a second run in the same boot does nothing (no enroll, record kept)");
  /* raise's gate on that refused record (boot d3, tokens of the model as they are) */
  { char why[256]; char own[2048]; pem_body(KEY_OWN, own, sizeof own); load_tokens();
    int g = early_gate(own, 2, why, sizeof why);
    check(g == -1 && has(why, "verdict=refused reason=added-not-opening"), "gate-refused: raise refuses on a refused record"); }
  /* limit: two tokens of the booted key, none opens */
  reset("slot 0\nslot 1\nslot 2\nslot 3\ntok 0 o 0 1\ntok 1 o 0 2\ntok 2 p 1 3\n");
  rc = boot("l1", "2"); r = rec();
  check(rc == 1 && has(r, "\nreason=own-tokens-limit\n") && has(r, "\nown_tokens=0,1\n") && has(r, "\nown_opens=\n") && ncalls("enroll") == 0, "limit: two dead tokens of the booted key -> refused own-tokens-limit, no enroll");
  /* enroll fails after its keyslot */
  reset("slot 0\nslot 1\ntok 0 p 1 1\n"); put("./vt/enroll_rc", "1");
  rc = boot("f1", "0"); r = rec(); m_load();
  check(rc == 1 && has(r, "\nreason=enroll-failed\n") && m_ns == 2 && m_nt == 1 && access(ST "/enrolling", F_OK), "enroll-failed: refused, the tokenless slot wiped, no journal");
  /* cut enroll of an earlier boot: journal + a tokenless slot not in it */
  reset("slot 0\nslot 1\nslot 2\ntok 0 o 1 1\n"); put(ST "/enrolling", "epoch=2\nslots=0,1\n");
  rc = boot("c1", "0"); r = rec(); m_load();
  check(rc == 0 && has(r, "\nselfenroll=present\n") && m_ns == 2 && !m_has_slot(2) && access(ST "/enrolling", F_OK), "cut: the slot of the cut enroll wiped, journal dropped, then present");
  /* raise's gate on a present record and on broken ones */
  { reset("slot 0\nslot 1\ntok 0 o 1 1\n"); rc = boot("g1", "0");
    char why[256], own[2048]; pem_body(KEY_OWN, own, sizeof own); load_tokens();
    char good[8192]; snprintf(good, sizeof good, "%s", rec());
    int g = early_gate(own, 2, why, sizeof why);
    check(rc == 0 && g == 0, "gate-ok: a present record of this boot -> token 0 of the booted key");
    g = early_gate(own, 3, why, sizeof why);
    check(g == -1 && has(why, "epoch 2, booted 3"), "gate-boot: a record of another epoch -> refused");
    put(BOOT_ID_FILE, "g2"); g = early_gate(own, 2, why, sizeof why);
    check(g == -1 && has(why, "of another boot"), "gate-boot: a record of another boot -> refused");
    put(BOOT_ID_FILE, "g1"); unlink(RESDIR "/early"); g = early_gate(own, 2, why, sizeof why);
    check(g == -1 && has(why, "no record"), "gate-boot: no record -> refused");
    static const struct { const char *from, *to, *what, *want; } B[] = {
      {"\nepoch=2\n", "\nepoch=2\nepoch=2\n", "a key twice", "epoch twice"},
      {"\nown_opens=0\n", "\nown_opens=0,x\n", "a malformed list", "malformed list"},
      {"\nown_opens=0\n", "\nown_opens=0,5\n", "opens outside the tokens", "own_opens not within own_tokens"},
      {"\nselfenroll=present\n", "\nselfenroll=none\n", "verdict=ok with selfenroll=none", "selfenroll=none"},
      {"schema=1\n", "schema=2\n", "schema 2", "schema 2"}};
    for (size_t i = 0; i < sizeof B / sizeof B[0]; i++) {
      char t[8192], *at = strstr(good, B[i].from), msg[160];
      if (!at) { snprintf(msg, sizeof msg, "gate-bad: %s (fixture: no %s in the record)", B[i].what, B[i].from); check(0, msg); continue; }
      snprintf(t, sizeof t, "%.*s%s%s", (int)(at - good), good, B[i].to, at + strlen(B[i].from));
      put(RESDIR "/early", t); g = early_gate(own, 2, why, sizeof why);
      snprintf(msg, sizeof msg, "gate-bad: %s -> refused (%s)", B[i].what, B[i].want);
      check(g == -1 && has(why, B[i].want), msg); }
    /* the last branch of early_gate: a record that parses (verdict=ok) but names no opener that is ours now */
    { char t[8192], *at = strstr(good, "\nown_opens=0\n");
      if (at) { snprintf(t, sizeof t, "%.*s\nown_opens=\n%s", (int)(at - good), good, at + strlen("\nown_opens=0\n")); put(RESDIR "/early", t); }
      g = at ? early_gate(own, 2, why, sizeof why) : 0;
      check(at && g == -1 && has(why, "no token of the booted key with our policy opened /var"), "gate-noopen: verdict=ok, own_opens empty -> refused");
      put(RESDIR "/early", good); put("./vt/luks", "slot 0\nslot 1\ntok 0 O 1 1\n"); load_tokens();
      g = early_gate(own, 2, why, sizeof why);
      check(g == -1 && has(why, "no token of the booted key with our policy opened /var"), "gate-noopen: the opener's token JSON not ours any more -> refused"); } }
  /* the slots report */
  reset("slot 0\nslot 1\ntok 0 o 1 1\n");
  rc = boot("s1", "0"); r = slots_rep();
  check(rc == 0 && has(r, "schema=1\n") && has(r, "\nboot_id=s1\n") && has(r, "\ntime_unix=") && keys_line(r, 0, KEY_OWN, 0, NULL), "report-present: boot_id of this boot, our_token_keys=0:<booted key>");
  reset("slot 0\nslot 1\ntok 1 p 1 1\n");
  rc = boot("s2", "1"); r = slots_rep();
  check(rc == 0 && keys_line(r, 0, KEY_OWN, 1, KEY_PREV), "report-added: our_token_keys=0:<booted key>,1:<previous key>, ascending");
  reset("slot 0\nslot 1\nslot 2\ntok 0 p 1 1\ntok 1 O 1 2\n");
  rc = boot("s3", "0"); r = slots_rep(); m_load();
  int ok3 = rc == 0 && m_nt == 3 && keys_line(r, 0, KEY_PREV, 2, KEY_OWN);
  reset("slot 0\nslot 1\ntok 0 p 1 1\n"); put("./vt/enroll_opens", "0");
  rc = boot("s4", "0"); r = slots_rep();
  check(ok3 && rc == 1 && keys_line(r, 0, KEY_PREV, 0, NULL), "report-policy: another policy (token 1) and a wiped added token not listed");
  /* the header reads of a present boot: the last one is the report's; make that one (and only it) fail */
  reset("slot 0\nslot 1\ntok 0 o 1 1\n"); rc = boot("s5", "0"); int nd = ncalls("dump"); char fa[16]; snprintf(fa, sizeof fa, "%d", nd);
  reset("slot 0\nslot 1\ntok 0 o 1 1\n"); put(RESDIR "/slots", "schema=1\nboot_id=s5\nour_token_keys=7:x\n"); put("./vt/dump_fail_at", fa);
  rc = boot("s5", "0");
  check(nd >= 2 && rc == 0 && access(RESDIR "/slots", F_OK) && ncalls("dump") == nd - 1 && has(rec(), "\nselfenroll=present\n"),
        "report-cut: the old report removed at the start, none written when the header cannot be read again");

  /* a record of another boot is replaced */
  reset("slot 0\nslot 1\ntok 0 o 1 1\n"); put(RESDIR "/early", "schema=1\nboot_id=old\nverdict=refused\n");
  rc = boot("n1", "0"); r = rec();
  check(rc == 0 && has(r, "boot_id=n1\n") && has(r, "\nverdict=ok\n"), "other boot: an old record is replaced");

  /* sync-booted's runtime test */
  const char *ENX = "Failed to unseal secret using TPM2: No such device or address";
  char pr[512];
  reset("slot 0\nslot 1\ntok 0 o 1 1\n");
  snprintf(pr, sizeof pr, "1\nWARNING: a line before\n%s\nNo usable token is available.\n", ENX);
  rc = rt_boot("r1", "0", pr);
  check(rc == 0 && rt_is("r1", "refused", "pcrsig-nomatch", "0", "2", "yes", "yes", "yes", "1", ENX), "rt-refused: ENXIO unseal line -> refused pcrsig-nomatch, that line kept, token_ours=yes");
  { char *v = read_file("./vt/probe_argv", NULL);
    check(v && !strcmp(v, "/usr/bin/timeout 60 /usr/sbin/cryptsetup open --test-passphrase --token-only --token-id 0 " DEV) && ncalls("probe") == 1,
          "rt-args: timeout 60 cryptsetup open --test-passphrase --token-only --token-id 0 <dev>, once"); free(v); }
  rc = rt_boot("r2", "0", "1\nFailed to unseal secret using TPM2: Operation not permitted\n");
  check(rc == 0 && rt_is("r2", "refused", "tpm-refused", "0", "2", "yes", "yes", "yes", "1", "Failed to unseal secret using TPM2: Operation not permitted"), "rt-tpm: another unseal error -> refused tpm-refused");
  rc = rt_boot("r3", "0", "0\n");
  check(rc == 0 && rt_is("r3", "opens", "", "0", "2", "yes", "yes", "yes", "0", ""), "rt-opens: rc 0 -> opens, reason empty");
  rc = rt_boot("r4", "0", "124\n");
  check(rc == 0 && rt_is("r4", "error", "timeout", "0", "2", "yes", "yes", "yes", "124", ""), "rt-timeout: rc 124 -> error timeout");
  rc = rt_boot("r5", "0", "1\nNo usable token is available.\n");
  check(rc == 0 && rt_is("r5", "error", "other", "0", "2", "yes", "yes", "yes", "1", "No usable token is available."), "rt-other: no unseal line -> error other");
  reset("slot 0\nslot 1\ntok 0 p 1 1\n");
  rc = rt_boot("r6", "0", "0\n");
  check(rc == 0 && rt_is("r6", "error", "no-token", "", "", "no", "no", "no", "", "") && ncalls("probe") == 0, "rt-notoken: no token of the booted key -> error no-token, no test");
  reset("slot 0\nslot 1\nslot 2\ntok 0 O 1 1\ntok 1 o 1 2\n");
  rc = rt_boot("r7", "0", "1\n");
  check(rc == 0 && rt_is("r7", "error", "other", "0", "2", "yes", "no", "yes", "1", ""), "rt-pick: the token /var was opened with (booted key, another policy) is tested, token_ours=no");
  rc = rt_boot("r8", "9", "1\n"); int okp = rc == 0 && rt_is("r8", "error", "other", "1", "2", "yes", "yes", "no", "1", "");
  reset("slot 0\nslot 1\nslot 2\ntok 0 p 1 1\ntok 1 o 1 2\n");
  rc = rt_boot("r9", "0", "1\n");
  check(okp && rc == 0 && rt_is("r9", "error", "other", "1", "2", "yes", "yes", "no", "1", ""), "rt-pick: opener unknown or of another key -> the booted key's token with our policy, opened_by_this_token=no");

  /* var-bind reader: one line per key; a second boot_id= or opened_token= line gives nothing; a key line escaped into the
     detail (as foil-var-bind writes it) is not a key */
  { char o1[16], o2[16], o3[16], o4[16];
    reset("slot 0\n");
    put(RUNDIR "/var-bind", "boot_id=d1\nopened_token=3\ndetail=on va\\x0aopened_token=7\n"); var_bind_get("d1", "opened_token", o1, sizeof o1);
    put(RUNDIR "/var-bind", "boot_id=d1\nopened_token=3\ndetail=on va\nopened_token=7\n"); var_bind_get("d1", "opened_token", o2, sizeof o2);
    put(RUNDIR "/var-bind", "boot_id=d0\nboot_id=d1\nopened_token=3\n"); var_bind_get("d1", "opened_token", o3, sizeof o3);
    put(RUNDIR "/var-bind", "boot_id=d0\nopened_token=3\n"); var_bind_get("d1", "opened_token", o4, sizeof o4);
    check(!strcmp(o1, "3") && !o2[0] && !o3[0] && !o4[0], "vb-dup: opened_token once -> 3; twice or boot_id twice -> none; another boot -> none"); }

  /* ---- dbx (the early phase's dbx step; enroll/raise gate). Header of these cells: T = token 1 on keyslot 3; keyslots 0
     and 1 tokenless (a recovery key / passphrase: not ours, never counted); the lowest free keyslot is 2, the next token id
     0: keyslot id != token id, so a mix-up of the two numberings fails */
  vt_hooks();
  const char *HDR = "slot 0\nslot 1\nslot 3\ntok 1 o 1 3\n";
  char p_base[65], p_next[65], zero12[80], want_pcrs[200];
  fx_pcr7("ovmf-base", p_base); fx_pcr7("ovmf-dbx-append", p_next);
  snprintf(zero12, sizeof zero12, "%s", FOIL_PCR12_EMPTY);
  snprintf(want_pcrs, sizeof want_pcrs, "--tpm2-pcrs=7:sha256=%s+12:sha256=%s", p_next, zero12);
  size_t nb1; unsigned char *dbx1 = fx(g_fx_tcg, "ovmf-dbx-append", "dbx.bin", &nb1);
  /* written: the whole path in one boot, on the data of a real boot */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent();
  rc = boot("x1", "1"); m_load();
  { size_t n; unsigned char *v = (unsigned char *)read_file(VT_DBX, &n);
    check(rc == 0 && !strcmp(jv("step"), "written") && !strcmp(jv("pred7"), p_next) && !strcmp(jv("write_boot_id"), "x1")
          && v && n == nb1 + 4 && !memcmp(v + 4, dbx1, nb1), "dbx written: journal written, pred7 == the TPM PCR 7 of the next real boot, dbx == that boot's dbx");
    free(v); }
  check(!strcmp(jv("slot_next"), "2") && !strcmp(jv("tprime_token"), "0") && m_tok_on(0, 2) && m_tok_on(1, 3), "dbx written: T' = token 0 on keyslot 2 (slot_next = lowest free keyslot id, not the token id), T kept");
  check(file_has("./vt/enroll_argv", want_pcrs) && ncalls("enroll") == 1 && ncalls("efi-write") == 1, "dbx written: one enroll with --tpm2-pcrs=7:sha256=<pred7>+12:sha256=<empty>, one write");
  check(file_has("./vt/tp_argv", "--test-passphrase --token-only --token-id 0 ") && max_o() == 2, "dbx written: T' tested by its token id only (not opening now); TPM2 tokens never above 2");
  check(file_has(DBX_REC, "\noutcome=written\n") && ncalls("efi-outside") == 0, "dbx written: record outcome=written; no efivarfs open outside the test dir");
  /* dbx-pending: enroll and raise in the write boot; raise in the next boot with the wrong PCR 7 */
  { char w[256]; int wipes = ncalls("wipe");
    const char *a = dbx_pending("raise", w, sizeof w), *b = dbx_pending("enroll", w, sizeof w);
    check(a && !strcmp(a, "dbx-pending") && b && !strcmp(b, "dbx-pending") && raise_boot() == 3 && ncalls("wipe") == wipes,
          "dbx-pending: raise and enroll in the write boot refused, 0 wipe");
    put(BOOT_ID_FILE, "x2"); a = dbx_pending("raise", w, sizeof w);
    check(a && has(w, "not the predicted"), "dbx-pending: next boot but PCR 7 != pred7 -> raise refused"); }
  /* the next boot: PCR 7 = pred7, T' opens, T does not; raise keeps T', wipes T, closes the journal */
  vt_boot_is("ovmf-dbx-append", 0); m_opens(1, 0); m_opens(0, 1);
  rc = boot("x2", "0"); r = rec();
  check(rc == 0 && has(r, "\nselfenroll=present\n") && !strcmp(jv("step"), "written") && ncalls("enroll") == 1, "dbx next boot: T' opens /var, nothing enrolled, journal still written");
  rc = raise_boot(); m_load();
  check(rc == 0 && m_tok_on(0, 2) && !m_find(1) && !m_has_slot(3) && !strcmp(jv("step"), "-"), "dbx raise after the reboot: T' kept, T wiped, journal closed");
  /* a slot under a token of another type: not refused, not counted as a TPM2 token */
  dbx_reset("slot 0\nslot 1\nslot 3\ntok 1 o 1 3\ntok 5 f 0 0\n"); vt_boot_is("ovmf-base", 1); vt_intent();
  rc = boot("y1", "1");
  check(rc == 0 && !strcmp(jv("step"), "written") && !strcmp(jv("slot_next"), "2"), "dbx not ours: keyslot 0 under a systemd-recovery token -> not refused, not a TPM2 token");
  /* already-applied: the payload adds nothing */
  dbx_reset(HDR); vt_boot_is("ovmf-dbx-append", 1); vt_intent();
  rc = boot("z1", "1");
  check(rc == 0 && !strcmp(jv("step"), "done") && !strcmp(jv("reason"), "already-applied") && ncalls("enroll") == 0 && ncalls("efi-write") == 0, "dbx already-applied: done, 0 enroll, 0 write");
  /* tprime-opens-now */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/enroll_opens", "1");
  rc = boot("t1", "1"); m_load();
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "tprime-opens-now") && !m_has_slot(2) && m_tok_on(1, 3) && ncalls("efi-write") == 0,
        "dbx tprime-opens-now: T' wiped, T kept, failed, 0 write");
  /* slot-next-mismatch, then two more boots */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/enroll_slot", "4");
  rc = boot("s1", "1"); m_load();
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "slot-next-mismatch") && ncalls("wipe") == 0 && m_has_slot(4) && file_has(DBX_STRAY, "slot=4 "),
        "dbx slot-next-mismatch: failed, 0 wipe, keyslot 4 kept and recorded in dbx-stray");
  unlink("./vt/enroll_slot"); rc = boot("s2", "1");
  { char w[256]; check(rc == 0 && ncalls("enroll") == 1 && !strcmp(jv("step"), "failed") && !dbx_pending("enroll", w, sizeof w) && !dbx_pending("raise", w, sizeof w),
          "dbx failed: next boot 0 enroll (no retry); enroll and raise not refused"); }
  { char *before = read_file(DBX_STRAY, NULL); vt_intent(); rc = boot("s3", "1"); char *after = read_file(DBX_STRAY, NULL);
    check(rc == 0 && ncalls("enroll") == 1 && !strcmp(jv("step"), "intent") && file_has(DBX_REC, "\noutcome=stray-keyslot\n") && file_has(DBX_REC, "\ndetail=stray-keyslot 4\n") && before && after && !strcmp(before, after) && max_o() == 2,
          "dbx stray-keyslot: a new intent refused before enroll, record detail=stray-keyslot 4, dbx-stray byte-equal, TPM2 tokens <= 2");
    free(before); free(after); }
  /* T + a stray systemd-tpm2 token not in dbx-stray */
  dbx_reset("slot 0\nslot 1\nslot 3\nslot 4\ntok 1 o 1 3\ntok 4 o 0 4\n"); vt_boot_is("ovmf-base", 1); vt_intent();
  rc = boot("u1", "1");
  check(rc == 0 && file_has(DBX_REC, "\noutcome=tpm2-tokens\n") && file_has(DBX_REC, "\ndetail=tpm2-tokens 2\n") && !strcmp(jv("step"), "intent") && ncalls("enroll") == 0,
        "dbx tpm2-tokens 2: refused before enroll, record detail=tpm2-tokens 2, intent kept");
  /* a cut inside the enroll, keyslot only; keyslot + token before the journal; a token not provably ours */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/enroll_cut", "1");
  rc = boot("c1", "1"); m_load(); int c3a = rc == 97 && !strcmp(jv("step"), "enrolling") && m_has_slot(2) && m_nt == 1;
  rc = boot("c2", "1");
  check(c3a && rc == 0 && ncalls("wipe") == 1 && ncalls("enroll") == 2 && !strcmp(jv("step"), "written") && m_tok_on(0, 2), "dbx cut in the enroll (keyslot, no token): own keyslot wiped, enrolled again, written");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/enroll_cut", "2");
  rc = boot("c3", "1"); m_load(); int c3b = rc == 97 && !strcmp(jv("tprime_token"), "") && m_tok_on(0, 2);
  rc = boot("c4", "1");
  check(c3b && rc == 0 && ncalls("wipe") == 1 && !strcmp(jv("step"), "written") && !strcmp(jv("tprime_token"), "0") && m_tok_on(0, 2) && max_o() == 2,
        "dbx cut in the enroll (keyslot + token, not journaled): own T' wiped with its token, enrolled again, written");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/enroll_cut", "2");
  rc = boot("c5", "1");
  { char *t = read_file(DBX_INTENT, NULL), *at = t ? strstr(t, "\ntokens_before=1\n") : NULL;
    if (at) { char n[8192]; snprintf(n, sizeof n, "%.*s\ntokens_before=0,1\n%s", (int)(at - t), t, at + strlen("\ntokens_before=1\n")); put(DBX_INTENT, n); }
    rc = boot("c6", "1"); m_load();
    check(at && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "kept") && ncalls("wipe") == 0 && m_tok_on(0, 2) && file_has(DBX_STRAY, "slot=2 "),
          "dbx cut in the enroll (the token was there before): kept, failed, 0 wipe, recorded in dbx-stray");
    free(t); }
  /* a cut before the write; a cut right after the firmware applied it */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "cutbefore");
  rc = boot("w1", "1"); int c4 = rc == 97 && !strcmp(jv("step"), "writing") && ncalls("efi-write") == 0;
  put("./vt/fw", "model"); rc = boot("w2", "1");
  check(c4 && rc == 0 && !strcmp(jv("step"), "written") && !strcmp(jv("write_boot_id"), "w2") && ncalls("efi-write") == 1 && ncalls("enroll") == 1, "dbx cut before the write -> next boot writes once, written");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "cutafter");
  rc = boot("w3", "1"); int c5 = rc == 97 && !strcmp(jv("step"), "writing");
  put("./vt/fw", "model"); vt_boot_is("ovmf-dbx-append", 0); m_opens(1, 0); m_opens(0, 1);
  rc = boot("w4", "0");
  check(c5 && rc == 0 && !strcmp(jv("step"), "written") && !strncmp(jv("write_boot_id"), "before:", 7) && ncalls("efi-write") == 1, "dbx cut after the write: applied before the cut -> next boot (T' opens) written, no second write");
  /* dbx changed between the model and the write -> no write, T' wiped, intent kept */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "cutbefore");
  rc = boot("n1", "1"); int n2a = rc == 97;
  { size_t n; unsigned char *o = fx(g_fx_tcg, "ovmf-dbx-dedup-partial", "dbx.bin", &n); vt_putvar(o, n); free(o); }
  put("./vt/fw", "model"); int ow = ncalls("efi-open-w"); rc = boot("n2", "1"); m_load();
  check(n2a && rc == 0 && !strcmp(jv("step"), "intent") && !strcmp(jv("reason"), "base-changed") && !m_has_slot(2) && ncalls("efi-open-w") == ow && ncalls("efi-write") == 0,
        "dbx base-changed: no open for writing, T' wiped, intent kept for the next boot");
  /* mispredict: the firmware holds other data -> T' wiped, T'' for that data, written */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "other");
  rc = boot("p1", "1"); m_load();
  { size_t n; unsigned char *v = (unsigned char *)read_file(VT_DBX, &n), pr[32], h[32]; char ph[65] = "", ah[65] = "", want2[200] = "";
    size_t ln; unsigned char *lg = fx(g_fx_tcg, "ovmf-base", "eventlog.bin", &ln); struct tcglog_ev *ev = NULL; size_t nev = 0; enum tcglog_err te; char why[256];
    int okp = v && n > 4 && !tcglog_parse(lg, ln, &ev, &nev, &te, why, sizeof why, NULL, NULL) && !efivar_predict7(ev, nev, "dbx", v + 4, n - 4, pr, &te, why, sizeof why);
    if (okp) { dbx_hex(pr, 32, ph); sha256(v + 4, n - 4, h); dbx_hex(h, 32, ah); snprintf(want2, sizeof want2, "--tpm2-pcrs=7:sha256=%s+", ph); }
    check(okp && rc == 0 && !strcmp(jv("step"), "written") && !strcmp(jv("t2"), "1") && !strcmp(jv("pred7"), ph) && strcmp(ph, p_next) && !strcmp(jv("actual_sha"), ah),
          "dbx mispredict: readback-mismatch -> written with T'' for the data the firmware holds (pred7 of that data)");
    check(okp && ncalls("enroll") == 2 && ncalls("efi-write") == 1 && file_has("./vt/enroll_argv", want2) && m_tok_on(0, 2) && m_tok_on(1, 3) && max_o() == 2,
          "dbx mispredict: T' wiped before T'' (same keyslot 2), tpm2-tokens guard not hit (1 token then), TPM2 tokens never above 2");
    free(v); free(lg); free(ev); }
  /* mispredict in a later boot whose event log cannot be read: failed with its reason, T' recorded as stray, <= 2 TPM2 */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "cutbefore");
  rc = boot("k1", "1"); int k1 = rc == 97 && !strcmp(jv("step"), "writing");
  put("./vt/fw", "other"); unlink(FOIL_EVENTLOG); rc = boot("k2", "1"); m_load();
  check(k1 && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "mispredict-no-log") && file_has(DBX_REC, "\nreason=mispredict-no-log\n")
        && file_has(DBX_STRAY, "slot=2 ") && m_tok_on(0, 2) && m_tok_on(1, 3) && ncalls("efi-write") == 1 && ncalls("enroll") == 1 && max_o() == 2,
        "dbx mispredict without an event log: failed mispredict-no-log, T' kept and recorded as stray, one write, TPM2 tokens <= 2");
  /* an epoch transition, no-pcr-sysfs (then the retry), replay-mismatch, payload */
  dbx_reset("slot 0\nslot 1\nslot 3\nslot 4\ntok 1 o 1 3\ntok 4 p 0 4\n"); vt_boot_is("ovmf-base", 1); vt_intent();
  rc = boot("e1", "1");
  check(rc == 0 && file_has(DBX_REC, "\noutcome=epoch-transition-pending\n") && !strcmp(jv("step"), "intent") && ncalls("enroll") == 0, "dbx epoch transition: a token of another key live -> skipped, intent kept, 0 enroll");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); unlink(FOIL_PCR7_FILE);
  rc = boot("q1", "1"); int q1 = rc == 0 && file_has(DBX_REC, "\noutcome=no-pcr-sysfs\n") && !strcmp(jv("step"), "intent") && ncalls("enroll") == 0;
  put(FOIL_PCR7_FILE, "not hex\n"); rc = boot("q2", "1"); int q2 = rc == 0 && file_has(DBX_REC, "\noutcome=no-pcr-sysfs\n");
  vt_boot_is("ovmf-base", 0); rc = boot("q3", "1");
  check(q1 && q2 && rc == 0 && !strcmp(jv("step"), "written"), "dbx no-pcr-sysfs: missing / not hex -> intent kept, 0 enroll; with sysfs PCR 7 the next boot goes on");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent();
  { char t[80]; for (int i = 0; i < 64; i++) t[i] = (char)toupper((unsigned char)p_next[i]); t[64] = '\n'; t[65] = 0; put(FOIL_PCR7_FILE, t); }
  rc = boot("m1", "1");
  check(rc == 0 && file_has(DBX_REC, "\noutcome=replay-mismatch\n") && !strcmp(jv("step"), "intent") && ncalls("enroll") == 0, "dbx replay-mismatch: the log does not replay to PCR 7 -> intent kept, 0 enroll");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent();
  { char p[PATH_MAX]; snprintf(p, sizeof p, "./vt/sb/dbx/%s.auth", g_paysha); unlink(p); }
  rc = boot("v1", "1"); int pm = !strcmp(jv("reason"), "payload-missing");
  vt_intent(); { char p[PATH_MAX]; snprintf(p, sizeof p, "./vt/sb/dbx/%s.auth", g_paysha); put(p, "not the payload"); }
  rc = boot("v2", "1");
  check(pm && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "payload-mismatch") && ncalls("enroll") == 0, "dbx payload: missing / not its sha256 -> failed, 0 enroll");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); put(DBX_INTENT, "schema=2\nstep=intent\nvar=dbx\n");
  rc = boot("j1", "1");
  check(rc == 0 && file_has(DBX_INTENT, "schema=2") && file_has(DBX_REC, "\noutcome=journal-bad\n") && ncalls("enroll") == 0, "dbx journal not schema 1: outcome journal-bad, left as it is, 0 enroll");
  /* T'' (after a mispredict), then the read that confirms it fails: the journal stays open (enrolled, t2); the next boot
     (T'' opens, PCR 7 = pred7) confirms it: written before:<that boot>, raise allowed in it, T wiped, journal closed */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "other"); put("./vt/rd_fail_after_enroll", "2");
  rc = boot("h1", "1"); m_load();
  { char p7[80]; snprintf(p7, sizeof p7, "%s", jv("pred7"));
    check(rc == 0 && file_has(DBX_REC, "\noutcome=read-failed\n") && !strcmp(jv("step"), "enrolled") && !strcmp(jv("t2"), "1") && ncalls("efi-read-eio") == 1
          && ncalls("enroll") == 2 && m_tok_on(0, 2) && m_tok_on(1, 3) && !file_has(DBX_STRAY, "slot="), "dbx T'' then read-failed: outcome read-failed, journal open (enrolled, t2=1), T'' and T kept, no stray");
    for (int i = 0; i < 64; i++) { p7[i] = (char)toupper((unsigned char)p7[i]); }
    p7[64] = '\n'; p7[65] = 0; put(FOIL_PCR7_FILE, p7);
    m_opens(0, 1); m_opens(1, 0); rc = boot("h2", "0");
    char w[256]; const char *pd = dbx_pending("raise", w, sizeof w);
    check(rc == 0 && !strcmp(jv("step"), "written") && !strcmp(jv("write_boot_id"), "before:h2") && file_has(DBX_REC, "\noutcome=written\n") && !pd && ncalls("enroll") == 2 && ncalls("efi-write") == 1,
          "dbx T'' read-failed, next boot: written before:<boot>, raise not refused in that boot, no enroll, no write");
    rc = raise_boot(); m_load();
    check(rc == 0 && m_tok_on(0, 2) && !m_find(1) && !m_has_slot(3) && !strcmp(jv("step"), "-"), "dbx T'' read-failed, raise in the next boot: T'' kept, T wiped, journal closed"); }
  /* T'', then dbx changes again before the read that confirms it: failed dbx-changed-again, T'' recorded as stray */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "other"); put("./vt/rd_change_after_enroll", "2");
  rc = boot("h3", "1"); m_load();
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "dbx-changed-again") && file_has(DBX_REC, "\nreason=dbx-changed-again\n") && ncalls("efi-read-changed") == 1
        && file_has(DBX_STRAY, "slot=2 ") && m_tok_on(0, 2) && m_tok_on(1, 3) && max_o() == 2, "dbx T'' then dbx changed again: failed dbx-changed-again, T'' kept and recorded as stray, TPM2 tokens <= 2");
  /* the wipe of T' fails (T' opens now): failed wipe-failed, its keyslot recorded as stray */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/enroll_opens", "1"); put("./vt/wipe_fail", "1");
  rc = boot("i1", "1"); m_load();
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "wipe-failed") && m_has_slot(2) && file_has(DBX_STRAY, "slot=2 ") && ncalls("wipe") == 1 && ncalls("efi-write") == 0,
        "dbx wipe-failed: T' opens now, its wipe fails -> failed wipe-failed, keyslot 2 recorded in dbx-stray, 0 write");
  /* the payload is its sha256 but no authenticated variable */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1);
  { static const char G[] = "not an authenticated variable"; unsigned char d[32]; char h[65], pth[PATH_MAX], j[160]; sha256(G, sizeof G - 1, d); dbx_hex(d, 32, h);
    mkdir("./vt/sb", 0755); mkdir("./vt/sb/dbx", 0755); snprintf(pth, sizeof pth, "./vt/sb/dbx/%s.auth", h); put(pth, G);
    snprintf(j, sizeof j, "schema=1\nstep=intent\nvar=dbx\npayload=%s\nposted_on=5\n", h); put(DBX_INTENT, j); }
  rc = boot("i2", "1");
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "payload-bad") && ncalls("enroll") == 0, "dbx payload-bad: sha256 matches, not an authenticated variable -> failed payload-bad, 0 enroll");
  /* dbx holds data that are no signature lists: no model */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 0); vt_intent(); vt_putvar((const unsigned char *)"abc", 3);
  rc = boot("i3", "1");
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "model-failed") && ncalls("enroll") == 0, "dbx model-failed: dbx is no signature lists -> failed model-failed, 0 enroll");
  /* the log has the dbx event twice (and replays to PCR 7): no prediction */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); int sy = vt_synth_log("ovmf-base", 1);
  rc = boot("i4", "1");
  check(sy == 0 && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "predict-failed") && ncalls("enroll") == 0,
        "dbx predict-failed: two dbx events in the log (it replays to PCR 7) -> failed predict-failed, 0 enroll");
  /* a cut before the write, then the journaled expected data are not what the model gives now */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "cutbefore");
  rc = boot("i5", "1"); int i5 = rc == 97 && !strcmp(jv("step"), "writing");
  jset("want_sha", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); put("./vt/fw", "model");
  rc = boot("i6", "1"); m_load();
  check(i5 && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "model-changed") && !m_has_slot(2) && m_tok_on(1, 3) && ncalls("efi-write") == 0,
        "dbx model-changed: the model differs from the journaled want_sha -> T' wiped, failed model-changed, 0 write");
  /* a cut before the write; the next boot: the firmware holds other data and its log gives no prediction */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "cutbefore");
  rc = boot("i7", "1"); int i7 = rc == 97;
  put("./vt/fw", "other"); sy = vt_synth_log("ovmf-base", 0); rc = boot("i8", "1"); m_load();
  check(i7 && sy == 0 && rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "mispredict-predict-failed") && file_has(DBX_STRAY, "slot=2 ") && m_tok_on(0, 2) && m_tok_on(1, 3)
        && ncalls("efi-write") == 1 && ncalls("enroll") == 1, "dbx mispredict without a prediction: failed mispredict-predict-failed, T' kept and recorded as stray, one write");
  /* the firmware refuses the write: dbx unchanged -> failed, T' wiped; dbx changed -> state unknown, tried again */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "refuse");
  rc = boot("i9", "1"); m_load();
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "write-refused") && file_has(DBX_REC, "\noutcome=failed\n") && !m_has_slot(2) && m_tok_on(1, 3) && ncalls("efi-write") == 1,
        "dbx write-refused, dbx unchanged: failed write-refused, T' wiped, T kept");
  dbx_reset(HDR); vt_boot_is("ovmf-base", 1); vt_intent(); put("./vt/fw", "refuse-changed");
  rc = boot("ia", "1"); m_load();
  check(rc == 0 && file_has(DBX_REC, "\noutcome=write-refused\n") && !strcmp(jv("step"), "writing") && m_tok_on(0, 2) && ncalls("efi-write") == 1,
        "dbx write-refused, dbx changed: outcome write-refused, journal at writing (tried again next boot), T' kept");
  /* dbx cannot be read at the intent (a directory: EISDIR) */
  dbx_reset(HDR); vt_boot_is("ovmf-base", 0); vt_intent(); mkdir(VT_DBX, 0755);
  rc = boot("ib", "1");
  check(rc == 0 && file_has(DBX_REC, "\noutcome=read-failed\n") && !strcmp(jv("step"), "intent") && ncalls("enroll") == 0, "dbx read-failed at the intent: outcome read-failed, intent kept, 0 enroll");
  /* ---- the instance: dbx / db take a sha256 into their own buffer, ver "booted"; the other ops keep their version */
  { char s64[80], s65[80], up[80]; snprintf(s64, sizeof s64, "dbx-%s", PKFP_A); snprintf(s65, sizeof s65, "dbx-%s0", PKFP_A);
    snprintf(up, sizeof up, "dbx-%s", PKFP_A); for (char *q = up + 4; *q; q++) *q = (char)toupper((unsigned char)*q);
    int pi1 = parse_instance(s64, s64) == 0 && !strcmp(op, "dbx") && !strcmp(ver, "booted") && !strcmp(g_post_sha, PKFP_A) && !strcmp(resfile, RESDIR "/dbx-" PKFP_A ".result");
    s64[3] = '/'; int pi2 = parse_instance(s64, s64) == 0 && !strcmp(g_post_sha, PKFP_A);
    snprintf(s64, sizeof s64, "db-%s", PKFP_A); int pi3 = parse_instance(s64, s64) == 0 && !strcmp(op, "db") && !strcmp(resfile, RESDIR "/db-" PKFP_A ".result");
    int pi4 = parse_instance(s65, s65) == 2 && parse_instance(up, up) == 2 && parse_instance("dbx-", "dbx-") == 2;
    int pi5 = parse_instance("raise/1.2", "raise/1.2") == 0 && !strcmp(op, "raise") && !strcmp(ver, "1.2") && !g_post_sha[0] && !strcmp(resfile, RESDIR "/raise-1.2.result");
    check(pi1 && pi2 && pi3 && pi4 && pi5, "instance: dbx-<sha256> (also dbx/<sha256>) and db-<sha256> -> sha256 buffer, ver booted, result file by sha256; 65 hex, upper case, empty -> bad; raise/1.2 -> version 1.2"); }

  /* ---- post */
  log_items();
  post_reset(); rc = post("p1", OSR_RC);
  { char want[256], *t = read_file(DBX_INTENT, NULL); snprintf(want, sizeof want, "schema=1\nstep=intent\nvar=dbx\npayload=%s\nposted_on=5\n", g_psha);
    check(rc == 0 && res_is(g_inst, "ok", "dbx update ") && t && !strcmp(t, want) && ncalls("enroll") == 0 && ncalls("wipe") == 0 && ncalls("efi-open-w") == 0 && ncalls("efi-write") == 0,
          "post ok: journal byte-equal schema/step=intent/var=dbx/payload/posted_on=5; no enroll, no wipe, no efivarfs write");
    free(t); }
  post_reset(); unlink(ST "/raised/5"); rc = post("p2", OSR_E1);
  check(rc == 0 && res_is(g_inst, "ok", "dbx update ") && !strcmp(jv("step"), "intent"), "post ok on a release of epoch 1 (no raise on commit, no raised marker)");
  post_reset(); snprintf(g_inst, sizeof g_inst, "db-%s", g_psha); rc = op_run(g_inst, "p3", OSR_RC);
  check(rc == 1 && res_is(g_inst, "refused", "db-not-in-alpha5") && access(DBX_INTENT, F_OK) && ncalls("dump") == 0, "post db -> refused db-not-in-alpha5, nothing read, nothing written");
  post_reset(); unlink(g_ppath); post_refused("p4", OSR_RC, "payload-not-in-image", "payload absent");
  post_reset(); put(g_ppath, "other bytes"); post_refused("p5", OSR_RC, "payload-not-in-image", "payload not its sha256");
  post_reset(); unlink(g_ppath); mkdir(g_ppath, 0755); post_refused("p6", OSR_RC, "payload-not-in-image", "payload unreadable (a directory)");
  post_reset(); unlink(FOIL_SB_DIR "/history"); post_refused("h1", OSR_RC, "not-in-previous-history", "history absent");
  post_reset(); put_hist("dbx zz since=3\n"); post_refused("h2", OSR_RC, "not-in-previous-history: history-bad", "history with a bad line");
  { char t[300]; post_reset(); snprintf(t, sizeof t, "dbx %s since=3\ndbx %s since=2\n", g_psha, g_psha); put_hist(t); post_refused("h3", OSR_RC, "not-in-previous-history: history-bad", "history with a sha256 twice");
    post_reset(); snprintf(t, sizeof t, "kek %s since=3\n", g_psha); put_hist(t); post_refused("h4", OSR_RC, "not-in-previous-history: history-bad", "history with an unknown variable");
    post_reset(); snprintf(t, sizeof t, "dbx %s since=3\n\n", g_psha); put_hist(t); post_refused("h5", OSR_RC, "not-in-previous-history: history-bad", "history with an empty line"); }
  post_reset(); put_hist("dbx " PKFP_B " since=3\n"); post_refused("h6", OSR_RC, "not-in-previous-history", "payload not listed in the history");
  post_reset(); hist_since_is("5"); post_refused("h7", OSR_RC, "not-in-previous-history", "since == the booted release");
  post_reset(); hist_since_is("4.1"); post_refused("h8", OSR_RC, "not-in-previous-history", "since after the other slot's release");
  post_reset(); hist_since_is("4"); rc = post("h9", OSR_RC);
  check(rc == 0 && res_is(g_inst, "ok", "dbx update ") && !strcmp(jv("step"), "intent"), "post: since == the other slot's release (boundary) -> ok");
  post_reset(); uki_rm("foilbird-deb_4.efi"); post_refused("o1", OSR_RC, "other-slot-unknown", "no other slot");
  post_reset(); put_uki("foilbird-deb_3.efi", "3", PKFP_A); post_refused("o2", OSR_RC, "other-slot-unknown", "two other releases");
  post_reset(); uki_rm("foilbird-deb_4.efi"); put_uki("foilbird-deb_4+0-3.efi", "4", PKFP_A); post_refused("o3", OSR_RC, "other-slot-unknown", "the other slot has no tries left (+0)");
  post_reset(); put_uki("foilbird-deb_4.efi", "4", NULL); post_refused("o4", OSR_RC, "other-slot-unknown: pcrsig-missing", "the other slot has no .pcrsig");
  post_reset(); put_uki("foilbird-deb_4.efi", "4", "zz"); post_refused("o5", OSR_RC, "other-slot-unknown: pkfp-unparsable", "the other slot's pkfp does not parse");
  post_reset(); uki_rm("foilbird-deb_4.efi"); put_uki("foilbird-deb_6+3.efi", "6", PKFP_A); hist_since_is("3"); post_refused("o6", OSR_RC, "other-slot-newer", "the other slot is newer");
  post_reset(); put_uki("foilbird-deb_4.efi", "4", PKFP_B); post_refused("o7", OSR_RC, "rollback-slot-other-epoch", "the other slot is signed by another PCR key");
  post_reset(); uki_rm("foilbird-deb_5.efi"); post_refused("o8", OSR_RC, "other-slot-unknown", "no UKI of the booted release");
  { const char *jf[] = {ST "/enrolling", ST "/wiping"}, *jt[] = {"epoch=3\nslots=0,1,3\n", "slot=9 salt=00\n"}; char m[160];
    for (int i = 0; i < 2; i++) { post_reset(); put(jf[i], jt[i]); rc = post("tp1", OSR_RC);
      snprintf(m, sizeof m, "post with %s present -> refused epoch-transition-pending before any recovery: header and journal kept", jf[i]);
      check(rc == 1 && res_is(g_inst, "refused", "epoch-transition-pending") && access(DBX_INTENT, F_OK) && !access(jf[i], F_OK) && hdr_untouched(HDR_P), m); }
    post_reset(); put(ST "/enrolling", "epoch=3\nslots=0,1,3\n"); rc = post("tp2", OSR_RC);
    check(rc == 1 && res_is(g_inst, "refused", "epoch-transition-pending") && access(DBX_INTENT, F_OK) && !access(ST "/enrolling", F_OK) && hdr_untouched(HDR_P),
          "post with an interrupted enroll that left nothing over -> refused epoch-transition-pending, the enroll journal kept (sync-booted recovers it)"); }
  { static const char H[] = "slot 0\nslot 1\nslot 3\ntok 1 o 1 3\ntok 5 p 0 7\n";
    post_reset(); put("./vt/luks", H); rc = post("tp6", OSR_RC);
    check(rc == 0 && res_is(g_inst, "ok", "dbx update ") && !strcmp(jv("step"), "intent") && hdr_untouched(H),
          "post with an orphan token (no key slot) in the header -> ok, the orphan left in place, no token remove"); }
  post_reset(); put("./vt/luks", "slot 0\nslot 1\nslot 3\nslot 4\ntok 1 o 1 3\ntok 4 p 0 4\n"); post_refused("tp3", OSR_RC, "epoch-transition-pending", "a token of another PCR key live");
  post_reset(); unlink(ST "/raised/5"); post_refused("tp4", OSR_RC, "epoch-transition-pending", "a release that raises on its commit, not raised yet");
  post_reset(); unlink(ST "/committed/5"); post_refused("tp5", OSR_RC, "not-committed", "not committed");
  post_reset(); put(DBX_INTENT, "schema=1\nstep=intent\nvar=dbx\npayload=" PKFP_B "\n");
  rc = post("j1", OSR_RC); check(rc == 1 && res_is(g_inst, "refused", "dbx-pending") && file_has(DBX_INTENT, "payload=" PKFP_B), "post with an open journal (intent) -> refused dbx-pending, journal unchanged");
  post_reset(); put(DBX_INTENT, "schema=1\nstep=written\nvar=dbx\npayload=" PKFP_B "\n");
  rc = post("j2", OSR_RC); check(rc == 1 && res_is(g_inst, "refused", "dbx-pending") && file_has(DBX_INTENT, "step=written"), "post with an open journal (written) -> refused dbx-pending, journal unchanged");
  post_reset(); put(DBX_INTENT, "schema=2\nstep=failed\n");
  rc = post("j3", OSR_RC); check(rc == 1 && res_is(g_inst, "refused", "dbx-pending") && file_has(DBX_INTENT, "schema=2"), "post with a journal that does not parse -> refused dbx-pending, journal unchanged");
  { const char *cl[] = {"failed", "done"};
    for (int i = 0; i < 2; i++) { char j[256], m[160], w2[160]; post_reset(); snprintf(j, sizeof j, "schema=1\nstep=%s\nvar=dbx\npayload=%s\nreason=write-refused\n", cl[i], PKFP_B); put(DBX_INTENT, j);
      rc = post("j4", OSR_RC); snprintf(w2, sizeof w2, "\nreplaced=step:%s reason:write-refused payload:%s\n", cl[i], PKFP_B);
      snprintf(m, sizeof m, "post over a closed journal (%s): replaced by the intent, the old one recorded first (replaced=step/reason/payload)", cl[i]);
      check(rc == 0 && !strcmp(jv("step"), "intent") && !strcmp(jv("payload"), g_psha) && file_has(DBX_REC, w2) && file_has(DBX_REC, "\noutcome=replaced\n"), m); } }
  post_reset(); put(DBX_STRAY, "slot=0 salt=40112233 token=\n"); post_refused("s1", OSR_RC, "stray-keyslot 0", "a stray keyslot of a failed enroll still there");
  { unsigned char lists[8192], own0[16], own1[16], other[4096], x256[32]; const unsigned char *ow[1], *dt[1]; size_t ln;
    static const unsigned char X509_SHA256_GUID[16] = {0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed};
    memset(own1, 0x5a, 16); memcpy(own0, g_sd, 16); memset(x256, 0x11, 32);
    post_reset(); ow[0] = own1; dt[0] = g_app; ln = esl1(lists, EFI_CERT_SHA256_GUID, ow, dt, 32, 1); put_payload(lists, ln); hist_since_is("3");
    post_refused("rb1", OSR_RC, "revokes-boot-chain:", "an EFI_CERT_SHA256 entry == the digest of a PCR 4 application event");
    post_reset(); ow[0] = own0; dt[0] = g_sd + 16; ln = esl1(lists, EFI_CERT_X509_GUID, ow, dt, g_sdl - 16, 1); put_payload(lists, ln); hist_since_is("3");
    post_refused("rb2", OSR_RC, "revokes-boot-chain:", "an EFI_CERT_X509 entry == the certificate of the PCR 7 authority event (same owner)");
    post_reset(); ow[0] = own1; ln = esl1(lists, EFI_CERT_X509_GUID, ow, dt, g_sdl - 16, 1); put_payload(lists, ln); hist_since_is("3");
    post_refused("rb3", OSR_RC, "revokes-boot-chain:", "the same certificate under another owner");
    post_reset(); memcpy(other, g_sd + 16, g_sdl - 16); other[g_sdl / 2] ^= 0x01; ow[0] = own0; dt[0] = other; ln = esl1(lists, EFI_CERT_X509_GUID, ow, dt, g_sdl - 16, 1);
    { const unsigned char *d2[1] = {x256}; ln += esl1(lists + ln, EFI_CERT_SHA256_GUID, ow, d2, 32, 1); }
    put_payload(lists, ln); hist_since_is("3"); rc = post("rb4", OSR_RC);
    check(rc == 0 && res_is(g_inst, "ok", "dbx update ") && !strcmp(jv("step"), "intent"), "post: the authority's owner with another certificate, and an unrelated SHA-256 entry -> ok (control)");
    post_reset(); ow[0] = own1; dt[0] = x256; ln = esl1(lists, X509_SHA256_GUID, ow, dt, 32, 1); put_payload(lists, ln); hist_since_is("3");
    post_refused("rb5", OSR_RC, "revokes-boot-chain-unchecked", "an entry of a type the check does not compare (X509_SHA256)");
    post_reset(); { char t[80]; for (int i = 0; i < 64; i++) t[i] = 'A'; t[64] = '\n'; t[65] = 0; put(FOIL_PCR4_FILE, t); }
    post_refused("rb6", OSR_RC, "replay-mismatch", "PCR 4 of the kernel != the replay of the log");
    post_reset(); { char t[80]; for (int i = 0; i < 64; i++) t[i] = (char)toupper((unsigned char)p_next[i]); t[64] = '\n'; t[65] = 0; put(FOIL_PCR7_FILE, t); }
    post_refused("rb7", OSR_RC, "replay-mismatch", "PCR 7 of the kernel != the replay of the log");
    /* a log (Spec ID: SHA-1, SHA-256) with one PCR 4 application event that carries only its SHA-1 digest */
    { unsigned char lg[128]; size_t o = 0;
#define LG32(v) do { uint32_t v_ = (v); for (int b_ = 0; b_ < 4; b_++) lg[o++] = (unsigned char)(v_ >> (8 * b_)); } while (0)
#define LG16(v) do { lg[o++] = (unsigned char)((v) & 0xff); lg[o++] = (unsigned char)((v) >> 8); } while (0)
      LG32(0); LG32(EV_NO_ACTION); memset(lg + o, 0, 20); o += 20; LG32(28 + 4 * 2 + 1);
      memcpy(lg + o, "Spec ID Event03", 16); o += 16; LG32(0); LG32(0x00000202); LG32(2); LG16(0x0004); LG16(20); LG16(0x000B); LG16(32); lg[o++] = 0;
      LG32(4); LG32(EV_EFI_BOOT_SERVICES_APPLICATION); LG32(1); LG16(0x0004); memset(lg + o, 0x22, 20); o += 20; LG32(0);
#undef LG32
#undef LG16
      post_reset(); put_bin(FOIL_EVENTLOG, lg, o); }
    post_refused("rb8", OSR_RC, "revokes-boot-chain-unchecked", "a PCR 4 event without a SHA-256 digest");
    { unsigned char r7[32], k7[32]; char why[256]; size_t n; unsigned char *b = fx(g_fx_tcg, "ovmf-base", "eventlog.bin", &n); struct tcglog_ev *ev = NULL; size_t nev = 0; enum tcglog_err te; char h[65];
      int ok = !tcglog_parse(b, n, &ev, &nev, &te, why, sizeof why, NULL, NULL) && !tcglog_replay(ev, nev, 7, r7, &te, why, sizeof why) && !tcglog_replay7(ev, nev, NULL, 0, k7, &te, why, sizeof why);
      dbx_hex(r7, 32, h); check(ok && !memcmp(r7, k7, 32) && !strcmp(h, p_base), "tcglog_replay(7) == tcglog_replay7 without substitution == the TPM PCR 7 of the fixture boot"); free(ev); free(b); } }

  /* ---- the report: T' of an open dbx update is dbx_update_token, not a duplicate of the booted epoch */
  { char own[2048]; pem_body(KEY_OWN, own, sizeof own); snprintf(g_own, sizeof g_own, "%s", own); g_booted = 2;
    dbx_reset("slot 0\nslot 1\nslot 2\nslot 3\ntok 1 o 1 3\ntok 0 o 0 2\n");
    put(DBX_INTENT, "schema=1\nstep=written\nvar=dbx\npayload=" PKFP_B "\ntprime_token=0\n"); load_tokens(); write_report(); r = slots_rep();
    int ok1 = has(r, "\nduplicate_epoch_tokens=\n") && has(r, "\ndbx_update_token=0\n") && has(r, "\ndbx_update_step=written\n");
    unlink(DBX_INTENT); write_report(); r = slots_rep();
    int ok2 = !has(r, "\nduplicate_epoch_tokens=\n") && has(r, "\ndbx_update_token=\n") && has(r, "\ndbx_update_step=\n");
    put(DBX_INTENT, "schema=1\nstep=written\nvar=dbx\npayload=" PKFP_B "\ntprime_token=7\n"); write_report(); r = slots_rep();
    int ok3 = !has(r, "\nduplicate_epoch_tokens=\n") && has(r, "\ndbx_update_token=\n");
    put(DBX_INTENT, "schema=1\nstep=failed\nvar=dbx\npayload=" PKFP_B "\ntprime_token=0\n"); write_report(); r = slots_rep();
    int ok4 = !has(r, "\nduplicate_epoch_tokens=\n") && has(r, "\ndbx_update_token=\n");
    check(ok1 && ok2, "report: journal written with tprime_token = T' -> T' not in duplicate_epoch_tokens, dbx_update_token=T', step written; control: no journal -> T' a duplicate");
    check(ok3 && ok4, "report: tprime_token of no token, or a closed journal -> the second token stays in duplicate_epoch_tokens"); }

  /* ---- dbxgate (before StageUpdate) */
  { const char *J[] = {"schema=1\nstep=intent\nvar=dbx\npayload=" PKFP_B "\n", "schema=1\nstep=written\nvar=dbx\npayload=" PKFP_B "\n",
                       "schema=1\nstep=failed\nvar=dbx\npayload=" PKFP_B "\n", "schema=1\nstep=done\nvar=dbx\npayload=" PKFP_B "\n", "schema=9\n", NULL};
    const int W[] = {1, 1, 0, 0, 1, 0}; int ok = 1;
    for (int i = 0; i < 6; i++) { dbx_reset(HDR_P); if (J[i]) put(DBX_INTENT, J[i]);
      rc = op_run("dbxgate-booted", "g1", NULL);
      ok &= W[i] ? rc == 1 && res_is("dbxgate-booted", "refused", "dbx-pending") : rc == 0 && res_is("dbxgate-booted", "ok", "no dbx update open");
      ok &= ncalls("dump") == 0; }
    check(ok, "dbxgate: journal intent / written / unparsable -> refused dbx-pending; failed / done / absent -> ok; no header read"); }

  /* ---- the early phase: an intent posted on another release is closed, nothing enrolled or written */
  dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); jset("posted_on", "4");
  rc = boot("rc1", "1");
  check(rc == 0 && !strcmp(jv("step"), "failed") && !strcmp(jv("reason"), "release-changed") && ncalls("enroll") == 0 && ncalls("efi-write") == 0,
        "dbx release-changed: intent posted on release 4, booted 5 -> failed, 0 enroll, 0 write");

  /* ---- dbxcommit: the commit after the reboot onto a written dbx update, when raise does not run */
  { int wb; char *fl;
    commit_setup(1, NULL); wb = ncalls("wipe"); rc = op_run("dbxcommit-5", "x2", NULL); m_load(); fl = read_file(ST "/min_version", NULL);
    check(rc == 0 && res_is("dbxcommit-5", "ok", "dbx update committed") && m_tok_on(0, 2) && !m_find(1) && !m_has_slot(3) && !strcmp(jv("step"), "-")
          && fl && !strcmp(fl, "3\n") && ncalls("wipe") == wb + 1 && file_has("./vt/argv.log", "/usr/bin/systemd-cryptenroll --wipe-slot=3 " DEV "\n"),
          "dbxcommit (raised release): T' kept, T wiped (argv --wipe-slot=3), journal closed, floor file byte-equal");
    free(fl);
    { char w[256]; wb = ncalls("wipe");
      check(!dbx_pending("enroll", w, sizeof w) && raise_boot() == 0 && ncalls("wipe") == wb, "dbxcommit, then: enroll not dbx-pending, raise passes and wipes nothing"); } }
  commit_setup(0, NULL); rc = op_run("dbxcommit-5", "x2", NULL); m_load();
  check(rc == 0 && res_is("dbxcommit-5", "ok", "dbx update committed") && m_tok_on(0, 2) && !m_find(1) && !strcmp(jv("step"), "-") && file_has(ST "/min_version", "3\n"),
        "dbxcommit (release of epoch 1, no raised marker): the same, floor unchanged");
  { int wb; dbx_reset(HDR_P); vt_boot_is("ovmf-base", 1); vt_intent(); boot("x1", "1"); mkdir(ST "/committed", 0755); put(ST "/committed/5", ""); wb = ncalls("wipe");
    rc = op_run("dbxcommit-5", "x1", NULL);
    check(rc == 0 && res_is("dbxcommit-5", "noop", "the dbx update was written in this boot") && ncalls("wipe") == wb && !strcmp(jv("step"), "written"), "dbxcommit in the write boot -> noop, 0 wipe, journal written");
    rc = op_run("dbxcommit-5", "x2", NULL);
    check(rc == 1 && res_is("dbxcommit-5", "refused", "dbx-pending") && ncalls("wipe") == wb && !strcmp(jv("step"), "written"), "dbxcommit, next boot but PCR 7 != pred7 -> refused dbx-pending, 0 wipe");
    dbx_reset(HDR_P); mkdir(ST "/committed", 0755); put(ST "/committed/5", ""); rc = op_run("dbxcommit-5", "x3", NULL);
    check(rc == 0 && res_is("dbxcommit-5", "noop", "no dbx update") && ncalls("wipe") == 0, "dbxcommit without a journal -> noop, 0 wipe");
    dbx_reset(HDR_P); rc = op_run("dbxcommit-5", "x3", NULL); int nc = rc == 1 && res_is("dbxcommit-5", "refused", "not-committed");
    rc = op_run("dbxcommit-4", "x3", NULL);
    check(nc && rc == 1 && res_is("dbxcommit-4", "refused", "release 4 is not the booted release 5"), "dbxcommit: not committed / not the booted release -> refused"); }
  { const char *what[] = {"the early record says T' did not open", "no early record of this boot", "another token of the booted key opened, not T'"}; char m[160];
    for (int i = 0; i < 3; i++) {
      commit_setup(1, NULL); int ed = i == 0 ? early_edit("\nown_opens=0\n", "\nown_opens=\n") : i == 1 ? !unlink(RESDIR "/early") : early_edit("\nown_opens=0\n", "\nown_opens=1\n");
      int wb = ncalls("wipe"); rc = op_run("dbxcommit-5", "x2", NULL); m_load();
      snprintf(m, sizeof m, "dbxcommit: %s -> refused, 0 wipe, journal kept", what[i]);
      check(ed && rc == 1 && res_is("dbxcommit-5", "refused", "") && ncalls("wipe") == wb && !file_has("./vt/argv.log", "--wipe-slot") && !strcmp(jv("step"), "written") && m_find(1) && m_find(0), m); } }
  commit_setup(1, "slot 6\ntok 7 p 1 6\n"); rc = op_run("dbxcommit-5", "x2", NULL); m_load();
  check(rc == 0 && res_is("dbxcommit-5", "ok", "dbx update committed") && m_tok_on(0, 2) && m_tok_on(7, 6) && !m_find(1) && !file_has("./vt/argv.log", "--wipe-slot=6") && file_has("./vt/argv.log", "--wipe-slot=3 "),
        "dbxcommit with a token of another key (a staged release): that token and its keyslot untouched");
  free(dbx1);
  sb_cells();
  char *a[] = {"/usr/bin/rm", "-rf", "--", "./vt", NULL}; pid_t p = fork(); if (p == 0) { execv(a[0], a); _exit(127); } waitpid(p, NULL, 0);
  printf("VARETEST %s %d/%d\n", passed == cases ? "PASS" : "FAIL", passed, cases);
  return passed == cases ? 0 : 1;
}
