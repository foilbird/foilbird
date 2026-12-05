/* SPDX-License-Identifier: Apache-2.0
 * Unit test of foil-tcglog.h (the TCG crypto-agile event log parser and the SHA-256 PCR 7 replay with substituted
 * db/dbx data), built and run by mkosi.build on every build; FAIL fails the build, the binary never goes into the image.
 *
 * Real logs: tools/fixtures/tcglog/<name>/ (argv[1] = that directory), each the event log of one boot of OVMF with
 * Secure Boot on in a lab VM, with the PCR 7 the TPM reported in the same boot (pcr7.txt, read from the TPM, not computed)
 * and the db/dbx data efivarfs held then (db.bin, dbx.bin). In boot order: ovmf-base; ovmf-dbx-append (an authenticated
 * APPEND of one new dbx entry); ovmf-dbx-dedup-full (the same APPEND again: nothing new); ovmf-dbx-dedup-partial (one entry
 * already in dbx and one new); ovmf-db-append (one certificate appended to db). Expectations come from the TPM:
 *   - each log replays to its own TPM PCR 7;
 *   - the log of one boot with db or dbx replaced by the data of the next boot replays to the TPM PCR 7 of the next boot;
 *   - controls: no substitution, a substitution with one flipped byte, a variable without an event -> differ / refused.
 * Synthetic logs: every refusal of tcglog_parse and tcglog_replay7 by its code and text, each at least once (checked at
 * the end), the per-event callback (order, refusal), plus a sound synthetic log as the positive control.
 * Last line "TCGLOGTEST PASS <passed>/<cases>" or "TCGLOGTEST FAIL ..."; exit 0 only on PASS. Reads only its fixtures. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* efivarfs is never read or written by a test; a test build points it at a temp dir and refuses the real one */
#define FOIL_EFIVARS_DIR "./tt/efivars"

/* allocation failures for the out-of-memory branches */
static int g_nomem;
static void *t_realloc(void *p, size_t n) { return g_nomem ? NULL : realloc(p, n); }
static void *t_malloc(size_t n) { return g_nomem ? NULL : malloc(n); }
#define realloc t_realloc
#define malloc t_malloc
#include "foil-tcglog.h"
#undef realloc
#undef malloc

static int npass, ncase;
static void check(int ok, const char *what) { ncase++; if (ok) npass++; printf("%s %s\n", ok ? "PASS" : "FAIL", what); }
static int seen[TCGLOG_E_SUBST_COUNT + 1];

static unsigned char *rd(const char *dir, const char *name, size_t *len) {
  char p[512]; snprintf(p, sizeof p, "%s/%s", dir, name);
  FILE *f = fopen(p, "rb"); if (!f) { printf("FAIL cannot open %s\n", p); exit(1); }
  size_t cap = 1 << 16, n = 0; unsigned char *b = malloc(cap); size_t r;
  while (b && (r = fread(b + n, 1, cap - n, f)) > 0) { n += r; if (n == cap) { cap *= 2; b = realloc(b, cap); } }
  fclose(f); if (!b) { printf("FAIL out of memory\n"); exit(1); }
  *len = n; return b;
}
static void hex(const unsigned char *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); }

struct fx { const char *name; unsigned char *log, *db, *dbx; size_t nlog, ndb, ndbx; char pcr7[65]; struct tcglog_ev *ev; size_t nev; };
static struct fx FX[] = {{.name = "ovmf-base"}, {.name = "ovmf-dbx-append"}, {.name = "ovmf-dbx-dedup-full"}, {.name = "ovmf-dbx-dedup-partial"}, {.name = "ovmf-db-append"}};
#define NFX (sizeof FX / sizeof FX[0])

static int replay_hex(const struct fx *f, const struct tcglog_subst *s, size_t ns, char out[65]) {
  unsigned char p7[32]; enum tcglog_err e; char why[256];
  if (tcglog_replay7(f->ev, f->nev, s, ns, p7, &e, why, sizeof why)) { printf("     replay %s: %s\n", f->name, why); return -1; }
  hex(p7, 32, out); return 0;
}
static struct tcglog_subst sub_dbx(const unsigned char *d, size_t n) { return (struct tcglog_subst){"dbx", EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, d, n}; }
static struct tcglog_subst sub_db(const unsigned char *d, size_t n) { return (struct tcglog_subst){"db", EFI_IMAGE_SECURITY_GUID, DB_NAME16, 2, d, n}; }

/* ---- synthetic logs ---- */
static unsigned char LG[4096]; static size_t lgn;
static void put(const void *p, size_t n) { memcpy(LG + lgn, p, n); lgn += n; }
static void u32(uint32_t v) { unsigned char b[4] = {v, v >> 8, v >> 16, v >> 24}; put(b, 4); }
static void u16(uint16_t v) { unsigned char b[2] = {v, v >> 8}; put(b, 2); }
/* the Spec ID event with the algorithms a[] (sizes s[]) */
static void start(const uint16_t *a, const uint16_t *s, uint32_t na) {
  lgn = 0; u32(0); u32(EV_NO_ACTION); unsigned char z[20] = {0}; put(z, 20);
  u32(28 + 4 * na + 1);
  put("Spec ID Event03", 16); u32(0); u32(0x00000202); /* platformClass, spec version, uintn size: not read */
  u32(na); for (uint32_t i = 0; i < na; i++) { u16(a[i]); u16(s[i]); } unsigned char vs = 0; put(&vs, 1);
}
static const uint16_t ALG_SHA1_256[] = {0x0004, 0x000B}, SIZE_SHA1_256[] = {20, 32};
static void sound(void) { start(ALG_SHA1_256, SIZE_SHA1_256, 2); }
/* an event with the SHA-1 and SHA-256 digests of its data */
static void event(uint32_t pcr, uint32_t type, const void *data, uint32_t n) {
  u32(pcr); u32(type); u32(2); unsigned char d1[20] = {0}, d2[32]; sha256(data, n, d2);
  u16(0x0004); put(d1, 20); u16(0x000B); put(d2, 32); u32(n); put(data, n);
}
static void uvd(unsigned char *out, size_t *n, const unsigned char *guid, const unsigned char *name16, uint64_t nl, const void *d, uint64_t dl) {
  memcpy(out, guid, 16); for (int q = 0; q < 8; q++) { out[16 + q] = (unsigned char)(nl >> (8 * q)); out[24 + q] = (unsigned char)(dl >> (8 * q)); }
  memcpy(out + 32, name16, 2 * nl); memcpy(out + 32 + 2 * nl, d, dl); *n = 32 + 2 * nl + dl;
}

struct cbs { unsigned calls, inorder, stop_at, silent; };
static int cb_order(const struct tcglog_ev *e, void *ctx, char *why, size_t wsz) {
  struct cbs *c = ctx; c->calls++; c->inorder = (c->calls == 1 || c->inorder) && e->k == c->calls;
  if (c->stop_at && e->k == c->stop_at) { if (!c->silent) snprintf(why, wsz, "caller refused event %u", e->k); return -1; }
  return 0;
}
static void refuse(enum tcglog_err want, const char *text, const char *what) {
  struct tcglog_ev *ev = NULL; size_t nev = 0; enum tcglog_err e; char why[256] = "";
  int r = tcglog_parse(LG, lgn, &ev, &nev, &e, why, sizeof why, NULL, NULL);
  int ok = r == -1 && e == want && !strcmp(why, text) && !ev && !nev;
  if (ok) seen[want]++;
  char t[200]; snprintf(t, sizeof t, "refuse: %s -> code %d \"%s\"", what, want, text); check(ok, t);
  if (!ok) printf("     got r=%d code %d \"%s\"\n", r, e, why);
  free(ev);
}

int main(int argc, char **argv) {
  if (strstr(FOIL_EFIVARS_DIR, "/sys/")) { printf("TCGLOGTEST FAIL efivarfs path of a test build points at sysfs\n"); return 1; }
  if (argc != 2) { printf("TCGLOGTEST FAIL usage: %s <fixtures/tcglog>\n", argv[0]); return 1; }
  char why[256], dir[400], h[65]; enum tcglog_err e;

  /* ---- real logs ---- */
  for (size_t i = 0; i < NFX; i++) {
    struct fx *f = &FX[i]; snprintf(dir, sizeof dir, "%s/%s", argv[1], f->name);
    f->log = rd(dir, "eventlog.bin", &f->nlog); f->db = rd(dir, "db.bin", &f->ndb); f->dbx = rd(dir, "dbx.bin", &f->ndbx);
    size_t n; unsigned char *p = rd(dir, "pcr7.txt", &n); memcpy(f->pcr7, p, 64); f->pcr7[64] = 0; free(p);
    int r = tcglog_parse(f->log, f->nlog, &f->ev, &f->nev, &e, why, sizeof why, NULL, NULL);
    char t[200]; snprintf(t, sizeof t, "real %s: parsed to the end of %zu bytes, %zu events", f->name, f->nlog, f->nev); check(r == 0 && f->nev > 0, t);
    if (r) { printf("     %s\n", why); continue; }
    const unsigned char *v; uint64_t dl; unsigned cdb = 0, cdbx = 0; int jdb = 0, jdbx = 0;
    for (size_t k = 0; k < f->nev; k++) {
      if (tcglog_var(&f->ev[k], EFI_IMAGE_SECURITY_GUID, DB_NAME16, 2, &v, &dl)) { cdb++; jdb = dl == f->ndb && !memcmp(v, f->db, dl); }
      if (tcglog_var(&f->ev[k], EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, &v, &dl)) { cdbx++; jdbx = dl == f->ndbx && !memcmp(v, f->dbx, dl); }
    }
    snprintf(t, sizeof t, "real %s: one db and one dbx event, their data == efivarfs of that boot", f->name); check(cdb == 1 && cdbx == 1 && jdb && jdbx, t);
    snprintf(t, sizeof t, "real %s: replay == TPM PCR 7 %.16s", f->name, f->pcr7); check(replay_hex(f, NULL, 0, h) == 0 && !strcmp(h, f->pcr7), t);
  }
  /* the log of one boot + the variable data of the next boot -> the TPM PCR 7 of the next boot */
  static const struct { int from, to; int db; const char *what; } P[] = {
    {0, 1, 0, "dbx: one new entry appended"},
    {1, 2, 0, "dbx: the same append again (full dedup, nothing changes)"},
    {2, 3, 0, "dbx: one entry already there, one new (partial dedup)"},
    {3, 4, 1, "db: one certificate appended"},
  };
  for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
    struct fx *a = &FX[P[i].from], *b = &FX[P[i].to];
    struct tcglog_subst s = P[i].db ? sub_db(b->db, b->ndb) : sub_dbx(b->dbx, b->ndbx);
    char t[240]; snprintf(t, sizeof t, "next boot: log %s with %s of %s -> TPM PCR 7 of %s %.16s (%s)", a->name, P[i].db ? "db" : "dbx",
                          b->name, b->name, b->pcr7, P[i].what);
    check(replay_hex(a, &s, 1, h) == 0 && !strcmp(h, b->pcr7), t);
  }
  { struct fx *a = &FX[0], *b = &FX[1]; char t[200];
    snprintf(t, sizeof t, "control: log %s without substitution != TPM PCR 7 of %s", a->name, b->name);
    check(replay_hex(a, NULL, 0, h) == 0 && strcmp(h, b->pcr7), t);
    unsigned char *x = malloc(b->ndbx); memcpy(x, b->dbx, b->ndbx); x[b->ndbx - 1] ^= 1;
    struct tcglog_subst s = sub_dbx(x, b->ndbx);
    snprintf(t, sizeof t, "control: dbx of %s with its last byte flipped -> != TPM PCR 7 of %s", b->name, b->name);
    check(replay_hex(a, &s, 1, h) == 0 && strcmp(h, b->pcr7), t); free(x);
    static const unsigned char KEK16[6] = {'K', 0, 'E', 0, 'K', 0};
    struct tcglog_subst k = {"KEK", EFI_IMAGE_SECURITY_GUID, KEK16, 3, a->dbx, a->ndbx}; unsigned char p7[32];
    int r = tcglog_replay7(a->ev, a->nev, &k, 1, p7, &e, why, sizeof why);
    int ok = r == -1 && e == TCGLOG_E_SUBST_COUNT && !strcmp(why, "PCR 7 event log: 0 DRIVER_CONFIG events of KEK (want 1)");
    if (ok) seen[TCGLOG_E_SUBST_COUNT]++;
    check(ok, "refuse: substitution of a variable without an event (KEK under the db/dbx GUID) -> code SUBST_COUNT");
    if (!ok) printf("     got r=%d code %d \"%s\"\n", r, e, why);
    struct tcglog_subst two[2] = {sub_dbx(b->dbx, b->ndbx), sub_dbx(a->dbx, a->ndbx)};
    r = tcglog_replay7(a->ev, a->nev, two, 2, p7, &e, why, sizeof why);
    ok = r == -1 && e == TCGLOG_E_SUBST_DUP && !strcmp(why, "PCR 7 event log: dbx substituted twice");
    if (ok) seen[TCGLOG_E_SUBST_DUP]++;
    check(ok, "refuse: dbx substituted twice -> code SUBST_DUP (never the last one silently)");
    struct tcglog_subst both[2] = {sub_db(b->db, b->ndb), sub_dbx(b->dbx, b->ndbx)};
    check(replay_hex(a, both, 2, h) == 0 && !strcmp(h, b->pcr7), "control: db and dbx substituted together (db unchanged) -> TPM PCR 7 of the next boot");
    g_nomem = 1; s = sub_dbx(b->dbx, b->ndbx); r = tcglog_replay7(a->ev, a->nev, &s, 1, p7, &e, why, sizeof why); g_nomem = 0;
    ok = r == -1 && e == TCGLOG_E_NOMEM && !strcmp(why, "PCR 7 event log: out of memory");
    check(ok, "refuse: replay with a substitution, allocation fails -> code NOMEM"); }

  /* ---- synthetic logs ---- */
  unsigned char u[256] = {0}; size_t un; static const unsigned char SB16[20] = {'S', 0, 'e', 0, 'c', 0, 'u', 0, 'r', 0, 'e', 0, 'B', 0, 'o', 0, 'o', 0, 't', 0};
  static const unsigned char GG[16] = {0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c};
  unsigned char one = 1;
  { /* positive control: a sound log, its replay computed here from the digests written */
    sound(); uvd(u, &un, GG, SB16, 10, &one, 1); event(7, EV_EFI_VARIABLE_DRIVER_CONFIG, u, (uint32_t)un);
    event(0, 0x8, "x", 1); event(7, 0x4, "sep", 3); event(7, EV_NO_ACTION, "n", 1);
    struct tcglog_ev *ev; size_t nev; unsigned char p7[32], want[32] = {0}, x[64], d[32];
    int r = tcglog_parse(LG, lgn, &ev, &nev, &e, why, sizeof why, NULL, NULL);
    sha256(u, un, d); memcpy(x, want, 32); memcpy(x + 32, d, 32); sha256(x, 64, want);
    sha256("sep", 3, d); memcpy(x, want, 32); memcpy(x + 32, d, 32); sha256(x, 64, want);
    check(r == 0 && nev == 4 && tcglog_replay7(ev, nev, NULL, 0, p7, &e, why, sizeof why) == 0 && !memcmp(p7, want, 32),
          "synthetic sound log: 4 events, PCR 7 = extend(SecureBoot event, separator); PCR 0 and EV_NO_ACTION not in it");
    if (r == 0) free(ev);
    g_nomem = 1; refuse(TCGLOG_E_NOMEM, "PCR 7 event log: out of memory", "sound log, allocation fails"); g_nomem = 0;
    /* the callback: sees the events in log order with their index; a refusal stops the walk there */
    struct cbs c = {0, 0, 0, 0}; r = tcglog_parse(LG, lgn, &ev, &nev, &e, why, sizeof why, cb_order, &c);
    check(r == 0 && c.calls == 4 && c.inorder, "callback: called once per event, in log order (k = 1..4)");
    if (r == 0) free(ev);
    c = (struct cbs){0, 0, 3, 0}; ev = NULL; why[0] = 0; r = tcglog_parse(LG, lgn, &ev, &nev, &e, why, sizeof why, cb_order, &c);
    int ok = r == -1 && e == TCGLOG_E_CALLER && !strcmp(why, "caller refused event 3") && c.calls == 3 && !ev && !nev;
    if (ok) seen[TCGLOG_E_CALLER]++;
    check(ok, "refuse: the callback refuses event 3 -> code CALLER, its text, the walk stops there");
    /* a callback that refuses without a text: a generic one, never a stale text from before */
    c = (struct cbs){0, 0, 2, 1}; snprintf(why, sizeof why, "stale text"); r = tcglog_parse(LG, lgn, &ev, &nev, &e, why, sizeof why, cb_order, &c);
    check(r == -1 && e == TCGLOG_E_CALLER && !strcmp(why, "PCR 7 event log: event 2 refused"),
          "refuse: the callback refuses event 2 without a text -> \"PCR 7 event log: event 2 refused\", not the stale text"); }

  sound(); lgn = 20; refuse(TCGLOG_E_HDR_CUT, "PCR 7 event log: header cut", "20 bytes");
  sound(); LG[28] = 0xff; LG[29] = 0xff; refuse(TCGLOG_E_HDR_CUT, "PCR 7 event log: header cut", "Spec ID EventSize past the buffer");
  sound(); LG[32] ^= 1; refuse(TCGLOG_E_NOT_AGILE, "PCR 7 event log: not crypto-agile (no Spec ID Event03)", "signature changed");
  sound(); LG[4] = 4; refuse(TCGLOG_E_NOT_AGILE, "PCR 7 event log: not crypto-agile (no Spec ID Event03)", "first event type not EV_NO_ACTION");
  sound(); memset(LG + 56, 0, 4); refuse(TCGLOG_E_NALGS, "PCR 7 event log: 0 algorithms", "0 algorithms");
  sound(); LG[56] = 17; refuse(TCGLOG_E_NALGS, "PCR 7 event log: 17 algorithms", "17 algorithms");
  sound(); LG[56] = 3; refuse(TCGLOG_E_NALGS, "PCR 7 event log: 3 algorithms", "3 algorithms listed, room for 2");
  sound(); LG[62] = 0; refuse(TCGLOG_E_DIGEST_SIZE, "PCR 7 event log: digest size 0 of algorithm 0x4", "SHA-1 size 0");
  sound(); LG[66] = 20; refuse(TCGLOG_E_DIGEST_SIZE, "PCR 7 event log: digest size 20 of algorithm 0xb", "SHA-256 size 20");
  sound(); LG[62] = 65; refuse(TCGLOG_E_DIGEST_SIZE, "PCR 7 event log: digest size 65 of algorithm 0x4", "SHA-1 size 65 (> 64)");
  { static const uint16_t a[] = {0x0004}, s[] = {20}; start(a, s, 1); }
  refuse(TCGLOG_E_NO_SHA256, "PCR 7 event log: no SHA-256", "SHA-1 only");
  sound(); event(7, 4, "sep", 3); u32(7); refuse(TCGLOG_E_EV_HEAD_CUT, "PCR 7 event log: event 2 cut", "4 bytes after the last event");
  sound(); u32(7); u32(4); u32(0); u32(0); refuse(TCGLOG_E_DIGEST_COUNT, "PCR 7 event log: event 1 has 0 digests", "0 digests");
  sound(); u32(7); u32(4); u32(0xffffffffu); refuse(TCGLOG_E_DIGEST_COUNT, "PCR 7 event log: event 1 has 4294967295 digests", "digest count 2^32-1");
  sound(); u32(7); u32(4); u32(1); unsigned char b1 = 0x0b; put(&b1, 1); refuse(TCGLOG_E_ALG_CUT, "PCR 7 event log: event 1 cut", "ends inside an algorithm id");
  sound(); u32(7); u32(4); u32(1); u16(0x0012); put(u, 32); u32(0); refuse(TCGLOG_E_ALG_UNKNOWN, "PCR 7 event log: event 1: algorithm 0x12 not in the Spec ID event", "SM3 digest, not listed");
  sound(); u32(7); u32(4); u32(1); u16(0x000B); put(u, 10); refuse(TCGLOG_E_DIGEST_CUT, "PCR 7 event log: event 1 cut", "ends inside a digest");
  sound(); u32(7); u32(4); u32(2); u16(0x000B); put(u, 32); u16(0x000B); put(u, 32); u32(0); refuse(TCGLOG_E_TWO_SHA256, "PCR 7 event log: event 1: two SHA-256 digests", "two SHA-256 digests");
  sound(); u32(7); u32(4); u32(1); u16(0x000B); put(u, 32); u16(0); refuse(TCGLOG_E_SIZE_CUT, "PCR 7 event log: event 1 cut", "EventSize missing");
  sound(); u32(7); u32(4); u32(1); u16(0x000B); put(u, 32); u32(0xffffffffu); put("abc", 3); refuse(TCGLOG_E_SIZE_CUT, "PCR 7 event log: event 1 cut", "EventSize 2^32-1, 3 bytes left");
  sound(); u32(7); u32(4); u32(1); u16(0x0004); put(u, 20); u32(3); put("sep", 3); refuse(TCGLOG_E_PCR7_NO_SHA256, "PCR 7 event log: event 1 has no SHA-256 digest", "PCR 7 event with SHA-1 only");
  sound(); event(7, EV_EFI_VARIABLE_DRIVER_CONFIG, u, 20); refuse(TCGLOG_E_UVD_CUT, "PCR 7 event log: event 1: UEFI_VARIABLE_DATA cut", "DRIVER_CONFIG of 20 bytes");
  sound(); uvd(u, &un, GG, SB16, 10, &one, 1); u[16 + 7] = 0x80; event(7, EV_EFI_VARIABLE_DRIVER_CONFIG, u, (uint32_t)un);
  refuse(TCGLOG_E_UVD_LENGTHS, "PCR 7 event log: event 1: UEFI_VARIABLE_DATA lengths do not add up", "UnicodeNameLength 2^63+10");
  sound(); uvd(u, &un, GG, SB16, 10, &one, 1); u[24] = 2; event(7, EV_EFI_VARIABLE_DRIVER_CONFIG, u, (uint32_t)un);
  refuse(TCGLOG_E_UVD_LENGTHS, "PCR 7 event log: event 1: UEFI_VARIABLE_DATA lengths do not add up", "VariableDataLength 2, 1 byte there");
  /* the same faults outside PCR 7 or in EV_NO_ACTION are not refused: only extended PCR 7 events are checked */
  { sound(); u32(0); u32(4); u32(1); u16(0x0004); put(u, 20); u32(3); put("sep", 3);
    event(7, EV_NO_ACTION, u, 20);
    struct tcglog_ev *ev; size_t nev; int r = tcglog_parse(LG, lgn, &ev, &nev, &e, why, sizeof why, NULL, NULL);
    check(r == 0 && nev == 2, "control: PCR 0 event with SHA-1 only and a cut DRIVER_CONFIG under EV_NO_ACTION -> parsed");
    if (r == 0) free(ev); }

  for (int c = TCGLOG_E_HDR_CUT; c <= TCGLOG_E_SUBST_COUNT; c++) {
    char t[80]; snprintf(t, sizeof t, "every refusal hit at least once: code %d (%d times)", c, seen[c]); check(seen[c] > 0, t); }
  for (size_t i = 0; i < NFX; i++) { free(FX[i].ev); free(FX[i].log); free(FX[i].db); free(FX[i].dbx); }
  printf("TCGLOGTEST %s %d/%d\n", npass == ncase ? "PASS" : "FAIL", npass, ncase);
  return npass == ncase ? 0 : 1;
}
