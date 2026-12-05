/* SPDX-License-Identifier: Apache-2.0
 * Unit test of foil-efivar.h (signature lists, the shape of an authenticated variable, the APPEND model, the PCR 7
 * prediction and the one write of dbx through efivarfs), built and run by mkosi.build on every build; FAIL fails the
 * build, the binary never goes into the image.
 *
 * Real data: argv[1] = tools/fixtures/tcglog (five boots of OVMF in a lab VM: the db/dbx data efivarfs held and the PCR 7
 * the TPM reported), argv[2] = tools/fixtures/efivar (the three .auth payloads written between those boots, signed with
 * throwaway lab test keys). Expectations come from the firmware and the TPM:
 *   - the model of each APPEND on the data of one boot == the data of the next boot (one new dbx entry; the same again:
 *     nothing appended; one entry already there and one new: the shorter list; one certificate appended to db);
 *   - the log of one boot with the variable replaced by the model's data replays to the TPM PCR 7 of the next boot.
 * Synthetic: every refusal of esl_parse and auth2_payload by its code and text (each at least once, checked at the end).
 * The write path: on a directory in this test's temp dir, through hooks that stand for the kernel and the firmware (the
 * only way this build reaches open/ioctl/write); every outcome by its literal, the write buffer byte by byte, the
 * immutable flag put back on every path that cleared it, no open() for a refused name, no open() outside the directory.
 * The dbx history (foil-dbxhist.h), on the same real data: the history = .auth files in a directory of this test's temp
 * dir; the candidates of the log of one boot are compared value by value with the TPM PCR 7 of the earlier boots (or
 * with the replay of the log with the dbx data of an earlier boot, where no boot measured that state); every note the
 * history can leave, by its literal; the count printed and never above min(L, H) + 1. The number of these cases is
 * printed apart ("history cases").
 * Last line "EFIVARTEST PASS <passed>/<cases>" or "EFIVARTEST FAIL ..."; exit 0 only on PASS. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define FOIL_EFIVAR_TEST 1
#define FOIL_EFIVARS_DIR "./ft/efivars"

/* allocation failures for the out-of-memory branches */
static int g_nomem;
static void *t_realloc(void *p, size_t n) { return g_nomem ? NULL : realloc(p, n); }
static void *t_malloc(size_t n) { return g_nomem ? NULL : malloc(n); }
#define realloc t_realloc
#define malloc t_malloc
#include <dirent.h>
#include "foil-efivar.h"
#include "foil-dbxhist.h"
#undef realloc
#undef malloc

static int npass, ncase;
static void check(int ok, const char *what) { ncase++; if (ok) npass++; printf("%s %s\n", ok ? "PASS" : "FAIL", what); }
static int seen[EFIVAR_E_COUNT], seen_out[EFIVAR_OUTCOME_COUNT];

static unsigned char *rd(const char *dir, const char *name, size_t *len) {
  char p[512]; snprintf(p, sizeof p, "%s/%s", dir, name);
  FILE *f = fopen(p, "rb"); if (!f) { printf("EFIVARTEST FAIL cannot open %s\n", p); exit(1); }
  size_t cap = 1 << 16, n = 0, r; unsigned char *b = malloc(cap);
  while (b && (r = fread(b + n, 1, cap - n, f)) > 0) { n += r; if (n == cap) { cap *= 2; b = realloc(b, cap); } }
  fclose(f); if (!b) { printf("EFIVARTEST FAIL out of memory\n"); exit(1); }
  *len = n; return b;
}

/* ---- the hooks: kernel + firmware of this test -------------------------------------------------------------------- */
#define VARPATH FOIL_EFIVARS_DIR "/dbx-" EFIVAR_IMAGE_SECURITY_GUID_STR
enum fw { FW_MODEL, FW_OTHER, FW_NONE, FW_REFUSE, FW_VANISH };
static enum fw g_fw; static int g_getflags_fail, g_clear_fail, g_flags = FS_IMMUTABLE_FL;
static unsigned n_open, n_open_w, n_open_outside, n_write, n_clear, n_restore;
static unsigned char g_base[8192]; static size_t g_nbase;   /* the data the expected data was modelled on */
static uint32_t g_fstype; static int g_fstype_fail;
static unsigned char g_wbuf[8192]; static size_t g_wlen;

static void put_var(const unsigned char *d, size_t n) {
  FILE *f = fopen(VARPATH, "wb"); unsigned char a[4] = {0x27, 0, 0, 0};
  if (!f || fwrite(a, 1, 4, f) != 4 || (n && fwrite(d, 1, n, f) != n) || fclose(f)) { printf("EFIVARTEST FAIL cannot write the test variable\n"); exit(1); }
}
static int h_open(const char *p, int fl, int mode) {
  n_open++; if (fl & (O_WRONLY | O_RDWR)) n_open_w++;
  if (strncmp(p, FOIL_EFIVARS_DIR "/", sizeof FOIL_EFIVARS_DIR)) { n_open_outside++; errno = EACCES; return -1; }
  return open(p, fl, mode);
}
static int h_getflags(int fd, int *fl) { (void)fd; if (g_getflags_fail) { errno = ENOTTY; return -1; } *fl = g_flags; return 0; }
static int h_setflags(int fd, int fl) {
  (void)fd;
  if (!(fl & FS_IMMUTABLE_FL)) { if (g_clear_fail) { errno = EPERM; return -1; } n_clear++; } else n_restore++;
  g_flags = fl; return 0;
}
static ssize_t h_write(int fd, const void *b, size_t n) {
  (void)fd; n_write++; g_wlen = n < sizeof g_wbuf ? n : sizeof g_wbuf; memcpy(g_wbuf, b, g_wlen);
  if (g_fw == FW_REFUSE) { errno = EINVAL; return -1; }
  if (g_fw == FW_NONE) return (ssize_t)n;
  /* the firmware: the model of the APPEND on the data it holds */
  size_t cl, pl; unsigned char *cur = rd(FOIL_EFIVARS_DIR, "dbx-" EFIVAR_IMAGE_SECURITY_GUID_STR, &cl), *nw; const unsigned char *pay;
  unsigned na, nd; enum efivar_err e; char why[256];
  if (auth2_payload((const unsigned char *)b + 4, n - 4, &pay, &pl, &e, why, sizeof why) ||
      esl_append_model(cur + 4, cl - 4, pay, pl, &nw, &cl, &na, &nd, &e, why, sizeof why)) { free(cur); errno = EINVAL; return -1; }
  if (g_fw == FW_OTHER) nw[cl - 1] ^= 0x01;   /* the firmware holds something else than the model said */
  put_var(nw, cl); free(nw); free(cur);
  if (g_fw == FW_VANISH) unlink(VARPATH);
  return (ssize_t)n;
}
/* the variable as a test case sets it: also the base the expected data is modelled on */
static void set_var(const unsigned char *d, size_t n) {
  if (n > sizeof g_base) { printf("EFIVARTEST FAIL base too long\n"); exit(1); }
  put_var(d, n); memcpy(g_base, d, n); g_nbase = n;
}
static int h_fstype(uint32_t *t) { if (g_fstype_fail) { errno = EIO; return -1; } *t = g_fstype; return 0; }
static void hooks(int on) {
  efivar_hook_open = on ? h_open : NULL; efivar_hook_getflags = on ? h_getflags : NULL;
  efivar_hook_setflags = on ? h_setflags : NULL; efivar_hook_write = on ? h_write : NULL;
}

static void outcome(const char *name, const unsigned char *auth, size_t alen, const unsigned char *exp, size_t elen,
                    enum efivar_outcome want, const char *text, const char *what) {
  struct efivar_report r; unsigned c0 = n_clear, r0 = n_restore;
  enum efivar_outcome o = efivar_append(name, auth, alen, exp, elen, g_base, g_nbase, &r);
  int pairs = (n_clear - c0) == (n_restore - r0) && r.flag_cleared == r.flag_restored;
  int ok = o == want && r.outcome == want && !strcmp(r.why, text) && pairs;
  if (ok) seen_out[want]++;
  char t[300]; snprintf(t, sizeof t, "%s -> %s \"%s\"", what, efivar_outcome_text(want), text); check(ok, t);
  if (!ok) printf("     got %s \"%s\" err=%d cleared=%d restored=%d\n", efivar_outcome_text(o), r.why, r.err, r.flag_cleared, r.flag_restored);
}
static void refuse_esl(const unsigned char *b, size_t n, enum efivar_err want, const char *text, const char *what) {
  struct esl_list *l = NULL; size_t nl = 0; enum efivar_err e; char why[256] = "";
  int r = esl_parse(b, n, &l, &nl, &e, why, sizeof why);
  int ok = r == -1 && e == want && !strcmp(why, text) && !l && !nl;
  if (ok) seen[want]++;
  char t[300]; snprintf(t, sizeof t, "refuse: %s -> code %d \"%s\"", what, want, text); check(ok, t);
  if (!ok) printf("     got r=%d code %d \"%s\"\n", r, e, why);
  free(l);
}
static void refuse_auth(const unsigned char *b, size_t n, enum efivar_err want, const char *text, const char *what) {
  const unsigned char *p; size_t pl; enum efivar_err e; char why[256] = "";
  int r = auth2_payload(b, n, &p, &pl, &e, why, sizeof why);
  int ok = r == -1 && e == want && !strcmp(why, text);
  if (ok) seen[want]++;
  char t[300]; snprintf(t, sizeof t, "refuse: %s -> code %d \"%s\"", what, want, text); check(ok, t);
  if (!ok) printf("     got r=%d code %d \"%s\"\n", r, e, why);
}
static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

struct boot { const char *name; unsigned char *db, *dbx, *log; size_t ndb, ndbx, nlog; char pcr7[65]; struct tcglog_ev *ev; size_t nev; };

/* ---- the dbx history ------------------------------------------------------------------------------------------------ */
#define HDIR "./ft/sb/dbx"
static void hx32(const unsigned char *p, char *o) { for (int i = 0; i < 32; i++) snprintf(o + 2 * i, 3, "%02x", p[i]); }
static void hd_clear(void) {
  DIR *d = opendir(HDIR); struct dirent *e; char p[512];
  if (d) { while ((e = readdir(d))) if (e->d_name[0] != '.') { snprintf(p, sizeof p, HDIR "/%s", e->d_name); unlink(p); } closedir(d); }
  mkdir("./ft/sb", 0700); mkdir(HDIR, 0700);
}
static void hd_named(const char *name, const unsigned char *a, size_t n) {
  char p[512]; snprintf(p, sizeof p, HDIR "/%s", name);
  FILE *f = fopen(p, "wb"); if (!f || (n && fwrite(a, 1, n, f) != n) || fclose(f)) { printf("EFIVARTEST FAIL cannot write %s\n", p); exit(1); }
}
/* a history file named by its sha256 */
static void hd_put(const unsigned char *a, size_t n) {
  unsigned char d[32]; char name[80]; sha256(a, n, d); hx32(d, name); strcpy(name + 64, ".auth"); hd_named(name, a, n);
}
struct hres { struct dbxhist h; struct dbxhist_cand *c; size_t n, L, bound; char note[DBXHIST_NOTE_MAX + 1]; char hex[72][65]; };
/* load HDIR (or dir), the candidates of ev for pcr7; r->hex[i] the hex of candidate i */
static void hrun(struct hres *r, const char *dir, const struct tcglog_ev *ev, size_t nev, const unsigned char pcr7[32]) {
  dbxhist_load(&r->h, dir); r->c = NULL; r->n = 0;
  if (dbxhist_candidates(ev, nev, pcr7, &r->h, &r->c, &r->n, &r->L, &r->bound)) { printf("EFIVARTEST FAIL candidates: out of memory\n"); exit(1); }
  dbxhist_note(&r->h, r->note, sizeof r->note);
  for (size_t i = 0; i < r->n && i < 72; i++) hx32(r->c[i].p7, r->hex[i]);
  printf("     history: H %zu, L %zu, k0 %zu, candidates %zu, bound %zu, note \"%s\"\n", r->h.nlists, r->L, r->n ? r->L - (r->n - 1) : 0, r->n, r->bound, r->note);
  for (size_t i = 0; i < r->n && i < 72; i++) printf("       cand %zu cut %u %s\n", i, r->c[i].cut, r->hex[i]);
}
static void hfree(struct hres *r) { free(r->c); r->c = NULL; dbxhist_free(&r->h); }
static void unhex32(const char *h, unsigned char *o) { for (int i = 0; i < 32; i++) sscanf(h + 2 * i, "%2hhx", &o[i]); }
/* the record of event k of a parsed log inside buf: [start, end) (start = end of the event before, or the Spec ID end) */
static void ev_span(const unsigned char *buf, const struct tcglog_ev *ev, size_t k, size_t *st, size_t *en) {
  *en = (size_t)(ev[k].data - buf) + ev[k].len;
  *st = k ? (size_t)(ev[k - 1].data - buf) + ev[k - 1].len : 32 + (size_t)le32(buf + 28);
}

int main(int argc, char **argv) {
  if (argc != 3) { printf("EFIVARTEST FAIL usage: %s <fixtures/tcglog> <fixtures/efivar>\n", argv[0]); return 1; }
  printf("uid %u\n", (unsigned)getuid());
  if (mkdir("./ft", 0700) && errno != EEXIST) { printf("EFIVARTEST FAIL mkdir ./ft\n"); return 1; }
  if (mkdir(FOIL_EFIVARS_DIR, 0700) && errno != EEXIST) { printf("EFIVARTEST FAIL mkdir %s\n", FOIL_EFIVARS_DIR); return 1; }
  struct statfs sf;
  if (statfs(FOIL_EFIVARS_DIR, &sf) || (uint32_t)sf.f_type == EFIVARFS_MAGIC_NUMBER) { printf("EFIVARTEST FAIL the test directory is efivarfs or unreadable\n"); return 1; }
  char why[256]; enum efivar_err e; enum tcglog_err te;

  /* ---- real data ---- */
  struct boot B[] = {{.name = "ovmf-base"}, {.name = "ovmf-dbx-append"}, {.name = "ovmf-dbx-dedup-full"}, {.name = "ovmf-dbx-dedup-partial"}, {.name = "ovmf-db-append"}};
  for (size_t i = 0; i < 5; i++) {
    char d[512]; size_t n; snprintf(d, sizeof d, "%s/%s", argv[1], B[i].name);
    B[i].db = rd(d, "db.bin", &B[i].ndb); B[i].dbx = rd(d, "dbx.bin", &B[i].ndbx); B[i].log = rd(d, "eventlog.bin", &B[i].nlog);
    unsigned char *p = rd(d, "pcr7.txt", &n); memcpy(B[i].pcr7, p, 64); B[i].pcr7[64] = 0; free(p);
    if (tcglog_parse(B[i].log, B[i].nlog, &B[i].ev, &B[i].nev, &te, why, sizeof why, NULL, NULL)) { printf("EFIVARTEST FAIL %s: %s\n", B[i].name, why); return 1; }
  }
  size_t la1, la3, la4; unsigned char *auth_app = rd(argv[2], "dbx-append.auth", &la1), *auth_part = rd(argv[2], "dbx-partial.auth", &la3), *auth_db = rd(argv[2], "db-append.auth", &la4);
  struct { int from, to; const char *var; unsigned char *auth; size_t alen; unsigned napp, ndrop; const char *what; } T[] = {
    {0, 1, "dbx", auth_app, la1, 1, 0, "one new dbx entry"},
    {1, 2, "dbx", auth_app, la1, 0, 1, "the same dbx entry again: nothing appended"},
    {2, 3, "dbx", auth_part, la3, 1, 1, "one dbx entry already there, one new: the shorter list"},
    {3, 4, "db", auth_db, la4, 1, 0, "one certificate appended to db"}};
  for (size_t i = 0; i < 4; i++) {
    struct boot *a = &B[T[i].from], *b = &B[T[i].to]; int isdbx = !strcmp(T[i].var, "dbx");
    const unsigned char *pay; size_t pl, nl; unsigned char *nw = NULL, p7[32]; char h[65] = ""; unsigned na = 99, nd = 99;
    int r = auth2_payload(T[i].auth, T[i].alen, &pay, &pl, &e, why, sizeof why);
    if (!r) r = esl_append_model(isdbx ? a->dbx : a->db, isdbx ? a->ndbx : a->ndb, pay, pl, &nw, &nl, &na, &nd, &e, why, sizeof why);
    char t[300];
    snprintf(t, sizeof t, "real %s -> %s: %s: model == %s of the next boot (lists appended %u, entries dropped %u)", a->name, b->name, T[i].what, T[i].var, T[i].napp, T[i].ndrop);
    check(!r && nl == (isdbx ? b->ndbx : b->ndb) && !memcmp(nw, isdbx ? b->dbx : b->db, nl) && na == T[i].napp && nd == T[i].ndrop, t);
    if (r) printf("     %s\n", why);
    r = r ? r : efivar_predict7(a->ev, a->nev, T[i].var, nw, nl, p7, &te, why, sizeof why);
    if (!r) for (int k = 0; k < 32; k++) sprintf(h + 2 * k, "%02x", p7[k]);
    snprintf(t, sizeof t, "real %s -> %s: replay with the model's %s == TPM PCR 7 of the next boot", a->name, b->name, T[i].var);
    check(!r && !strcmp(h, b->pcr7), t);
    free(nw);
  }
  { unsigned char p7[32]; int r = efivar_predict7(B[0].ev, B[0].nev, "KEK", B[0].dbx, B[0].ndbx, p7, &te, why, sizeof why);
    check(r == -1 && !strcmp(why, "PCR 7 prediction: variable KEK is not db or dbx"), "predict: KEK -> refused"); }

  /* ---- synthetic refusals ---- */
  unsigned char L[256]; memset(L, 0, sizeof L);
  w32(L + 16, 28 + 32); w32(L + 20, 0); w32(L + 24, 32);                    /* one list, one 32-byte entry: sound */
  { struct esl_list *l; size_t nl; check(!esl_parse(L, 60, &l, &nl, &e, why, sizeof why) && nl == 1 && l[0].n == 1, "control: a sound list of one entry parses"); free(l); }
  refuse_esl(L, 20, ESL_E_HDR_CUT, "signature list 1: header cut", "20 bytes");
  w32(L + 16, 27); refuse_esl(L, 60, ESL_E_LIST_SIZE, "signature list 1: size 27 below its header", "ListSize 27");
  w32(L + 16, 60); w32(L + 24, 15); refuse_esl(L, 60, ESL_E_SIG_SIZE, "signature list 1: signature size 15", "SignatureSize 15");
  w32(L + 24, 32); w32(L + 16, 61); refuse_esl(L, 60, ESL_E_PAST_END, "signature list 1: size 61 past the data", "ListSize past the buffer");
  refuse_esl(L, 61, ESL_E_BODY, "signature list 1: 33 bytes are not whole entries of 32", "33 bytes of 32-byte entries");
  w32(L + 16, 28); refuse_esl(L, 28, ESL_E_EMPTY, "signature list 1: no entries", "a list without entries");
  w32(L + 16, 60); g_nomem = 1; refuse_esl(L, 60, EFIVAR_E_NOMEM, "signature lists: out of memory", "allocation fails"); g_nomem = 0;
  unsigned char AU[64]; memcpy(AU, auth_app, 40);
  refuse_auth(AU, 39, AUTH_E_CUT, "authenticated variable: 39 bytes, cut", "39 bytes");
  w32(AU + 16, 23); refuse_auth(AU, 64, AUTH_E_LENGTH, "authenticated variable: certificate length 23", "dwLength 23");
  w32(AU + 16, 49); refuse_auth(AU, 64, AUTH_E_LENGTH, "authenticated variable: certificate length 49", "dwLength past the buffer");
  w32(AU + 16, 24); AU[21] = 0x01; refuse_auth(AU, 64, AUTH_E_REVISION, "authenticated variable: certificate revision 0x0100", "revision 0x0100");
  AU[21] = 0x02; AU[22] = 0x02; refuse_auth(AU, 64, AUTH_E_TYPE, "authenticated variable: certificate type 0x0e02", "type 0x0e02");
  AU[22] = 0xf1; AU[39] ^= 0xff; refuse_auth(AU, 64, AUTH_E_CERT_TYPE, "authenticated variable: certificate is not PKCS7", "CertType not PKCS7");
  { const unsigned char *p; size_t pl; check(!auth2_payload(auth_app, la1, &p, &pl, &e, why, sizeof why) && pl == 76, "control: the dbx .auth carries 76 bytes of lists"); }
  { unsigned char *nw; size_t nl; unsigned na, nd;
    int r = esl_append_model(L, 60, L, 61, &nw, &nl, &na, &nd, &e, why, sizeof why);
    check(r == -1 && e == ESL_E_HDR_CUT && !nw, "model: a broken payload -> refused, nothing built"); }

  /* ---- the write path ---- */
  const unsigned char *pay; size_t pl, nl; unsigned na, nd; unsigned char *exp1, *exp3;
  auth2_payload(auth_app, la1, &pay, &pl, &e, why, sizeof why); esl_append_model(B[0].dbx, B[0].ndbx, pay, pl, &exp1, &nl, &na, &nd, &e, why, sizeof why);
  size_t nexp1 = nl;
  auth2_payload(auth_part, la3, &pay, &pl, &e, why, sizeof why); esl_append_model(B[2].dbx, B[2].ndbx, pay, pl, &exp3, &nl, &na, &nd, &e, why, sizeof why);
  size_t nexp3 = nl;
  char t1[64]; snprintf(t1, sizeof t1, "dbx: applied, %zu bytes", nexp1);

  /* no hooks: refused before open() */
  hooks(0); unsigned o0 = n_open;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_NO_WRITER, "a test build without its write hooks", "no hooks");
  { unsigned char *d; size_t n; check(efivar_read("dbx", &d, &n, NULL) == -1 && errno == EPERM && n_open == o0, "no hooks: efivar_read refused, no open"); }
  hooks(1);
  o0 = n_open; unsigned w0 = n_write;
  outcome("db", auth_db, la4, B[4].db, B[4].ndb, EFIVAR_DB_NOT_WRITABLE, "db: not written by this writer", "db (slice: only dbx)");
  outcome("KEK", auth_app, la1, exp1, nexp1, EFIVAR_NAME_REFUSED, "KEK: only dbx is written", "KEK");
  outcome("PK", auth_app, la1, exp1, nexp1, EFIVAR_NAME_REFUSED, "PK: only dbx is written", "PK");
  outcome("../dbx", auth_app, la1, exp1, nexp1, EFIVAR_NAME_REFUSED, "../dbx: only dbx is written", "a path as the name");
  check(n_open == o0 && n_write == w0, "db, KEK, PK, a path: no open, no write");

  set_var(B[0].dbx, B[0].ndbx); g_fw = FW_MODEL; g_flags = FS_IMMUTABLE_FL; w0 = n_write;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_APPLIED, t1, "one new dbx entry, the firmware as the model");
  check(n_write == w0 + 1 && g_wlen == 4 + la1 && g_wbuf[0] == 0x67 && !g_wbuf[1] && !g_wbuf[2] && !g_wbuf[3] && !memcmp(g_wbuf + 4, auth_app, la1),
        "applied: ONE write of 4 bytes 0x00000067 (NV|BS|RT|TIME_BASED_AUTH|APPEND) + the .auth");
  check(g_flags & FS_IMMUTABLE_FL, "applied: the immutable flag is back on the file");
  w0 = n_write;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_ALREADY_APPLIED, "dbx already holds the expected data", "the same again (after a crash before the journal)");
  check(n_write == w0, "already-applied: no write");
  set_var(B[2].dbx, B[2].ndbx); w0 = n_write;
  { char t3[64]; snprintf(t3, sizeof t3, "dbx: applied, %zu bytes", nexp3);
    outcome("dbx", auth_part, la3, exp3, nexp3, EFIVAR_APPLIED, t3, "one entry already there, one new"); }
  check(n_write == w0 + 1, "partial: one write");
  char tm[96]; snprintf(tm, sizeof tm, "dbx: read back %zu bytes, expected %zu", nexp1, nexp1);
  set_var(B[0].dbx, B[0].ndbx); g_fw = FW_OTHER; w0 = n_write;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_READBACK_MISMATCH, tm, "the firmware holds other data than the model");
  check(n_write == w0 + 1, "readback-mismatch: one write, no second (final in this part)");
  { struct efivar_report r; set_var(B[0].dbx, B[0].ndbx); efivar_append("dbx", auth_app, la1, exp1, nexp1, g_base, g_nbase, &r);
    unsigned char s[32]; sha256(exp1, nexp1, s);
    check(r.outcome == EFIVAR_READBACK_MISMATCH && r.exp_len == nexp1 && r.act_len == nexp1 && !memcmp(r.exp_sha, s, 32) && memcmp(r.act_sha, s, 32),
          "readback-mismatch: the report has length and sha256 of expected and actual"); }
  snprintf(tm, sizeof tm, "dbx: read back %zu bytes, expected %zu", B[0].ndbx, nexp1);
  set_var(B[0].dbx, B[0].ndbx); g_fw = FW_NONE;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_READBACK_MISMATCH, tm, "the firmware took the write but kept the data");
  set_var(B[0].dbx, B[0].ndbx); g_fw = FW_VANISH;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_READ_FAILED, "dbx: read back: No such file or directory", "the variable cannot be read back");
  set_var(B[0].dbx, B[0].ndbx); g_fw = FW_REFUSE; w0 = n_write;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_WRITE_REFUSED, "dbx: write: Invalid argument", "the firmware refuses the .auth (EINVAL)");
  check(n_write == w0 + 1 && (g_flags & FS_IMMUTABLE_FL), "write-refused: one write, no second; the flag is back");
  g_fw = FW_MODEL; g_getflags_fail = 1; w0 = n_write;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_FLAG_FAILED, "dbx: read the file flags: Inappropriate ioctl for device", "the file flags cannot be read");
  g_getflags_fail = 0; g_clear_fail = 1;
  outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_FLAG_FAILED, "dbx: clear the immutable flag: Operation not permitted", "the immutable flag cannot be cleared");
  g_clear_fail = 0;
  check(n_write == w0, "flag-failed: no write");
  { unsigned char *d; size_t n; unlink(VARPATH); mkdir(VARPATH, 0700);
    outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_READ_FAILED, "dbx: read before the write: Is a directory", "the variable cannot be read before the write");
    rmdir(VARPATH); (void)d; (void)n; }
  /* the base: data that is neither the expected nor the base it was modelled on -> no open for writing, no write */
  { char tb[128]; unsigned ow = n_open_w; w0 = n_write; g_fw = FW_MODEL;
    set_var(B[0].dbx, B[0].ndbx); put_var(B[3].dbx, B[3].ndbx);   /* neither the base nor the expected data (B[1], B[2] == exp1) */
    snprintf(tb, sizeof tb, "dbx: %zu bytes now, not the %zu bytes the expected data was built on", B[3].ndbx, B[0].ndbx);
    outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_BASE_CHANGED, tb, "dbx changed between the model and the call");
    set_var(B[0].dbx, B[0].ndbx); unlink(VARPATH);
    snprintf(tb, sizeof tb, "dbx: absent now, not the %zu bytes the expected data was built on", B[0].ndbx);
    outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_BASE_CHANGED, tb, "dbx gone between the model and the call");
    check(n_open_w == ow && n_write == w0, "base-changed: no open for writing, no write"); }
  /* the product's filesystem check, through the fstype hook (the test directory itself stays non-efivarfs) */
  { unsigned ow = n_open_w; w0 = n_write; efivar_hook_fstype = h_fstype;
    set_var(B[0].dbx, B[0].ndbx); g_fstype = 0x01021994u;   /* tmpfs */
    outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_NOT_EFIVARFS, FOIL_EFIVARS_DIR ": not efivarfs", "the efivarfs directory is tmpfs");
    g_fstype_fail = 1;
    outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_NOT_EFIVARFS, FOIL_EFIVARS_DIR ": statfs: Input/output error", "statfs of the efivarfs directory fails");
    g_fstype_fail = 0;
    check(n_open_w == ow && n_write == w0, "not-efivarfs: no open for writing, no write");
    g_fstype = EFIVARFS_MAGIC_NUMBER; char ta[64]; snprintf(ta, sizeof ta, "dbx: applied, %zu bytes", nexp1);
    outcome("dbx", auth_app, la1, exp1, nexp1, EFIVAR_APPLIED, ta, "control: efivarfs -> written");
    efivar_hook_fstype = NULL; }
  check(n_open_outside == 0, "no open outside the test's efivarfs directory");
  check(n_clear == n_restore, "the immutable flag: every clear has its restore");

  /* ---- the dbx history ---- */
  int hc0 = ncase;
  { struct hres R; unsigned char p7[32]; char t[300];
    size_t ix = 0; for (size_t i = 0; i < B[1].nev; i++) if (tcglog_var(&B[1].ev[i], EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, NULL, NULL)) ix = i;
    /* one dbx APPEND: the log after it + the appended payload -> {now, base} */
    hd_clear(); hd_put(auth_app, la1); unhex32(B[1].pcr7, p7); hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
    check(R.n == 2 && !strcmp(R.hex[0], B[1].pcr7) && !strcmp(R.hex[1], B[0].pcr7) && R.c[1].cut == 1 && R.bound == 2 && R.n <= R.bound && !R.note[0],
          "history: log after one dbx APPEND, the payload in the history -> exactly {now, ovmf-base} (2, bound 2)");
    hfree(&R);
    /* the partial APPEND: the log after both + both payloads -> {now, dedup-full, base}; the lists of OVMF are not cut */
    hd_clear(); hd_put(auth_app, la1); hd_put(auth_part, la3); unhex32(B[3].pcr7, p7); hrun(&R, HDIR, B[3].ev, B[3].nev, p7);
    check(R.n == 3 && !strcmp(R.hex[0], B[3].pcr7) && !strcmp(R.hex[1], B[2].pcr7) && !strcmp(R.hex[2], B[0].pcr7) && R.L >= 3 && R.n <= R.bound && !R.note[0],
          "history: log after the partial APPEND, both payloads -> exactly {now, dedup-full, ovmf-base} (3), base lists not cut");
    hfree(&R);
    /* negatives: only the partial payload (one history list: at most one list cut) -> base not reached; no history -> now */
    hd_clear(); hd_put(auth_part, la3); hrun(&R, HDIR, B[3].ev, B[3].nev, p7);
    check(R.n == 2 && !strcmp(R.hex[0], B[3].pcr7) && !strcmp(R.hex[1], B[2].pcr7) && R.bound == 2,
          "history: only the partial payload -> exactly {now, dedup-full}, ovmf-base not among them");
    hfree(&R);
    hd_clear(); hrun(&R, HDIR, B[3].ev, B[3].nev, p7);
    check(R.n == 1 && !strcmp(R.hex[0], B[3].pcr7) && R.bound == 1 && !R.note[0], "history: empty directory -> the current PCR 7 only, no note");
    hfree(&R);
    hrun(&R, "./ft/sb/none", B[3].ev, B[3].nev, p7);
    check(R.n == 1 && !R.h.unreadable && !R.note[0], "history: absent directory -> the current PCR 7 only, no note (normal)");
    hfree(&R);
    /* db is never cut: the log after the db APPEND, history with all three payloads (the db one under dbx/) */
    { hd_clear(); hd_put(auth_app, la1); hd_put(auth_part, la3); hd_put(auth_db, la4); unhex32(B[4].pcr7, p7); hrun(&R, HDIR, B[4].ev, B[4].nev, p7);
      unsigned char w1[32], w2[32]; char h1[65] = "", h2[65] = "";
      if (!efivar_predict7(B[4].ev, B[4].nev, "dbx", B[2].dbx, B[2].ndbx, w1, &te, why, sizeof why)) hx32(w1, h1);
      if (!efivar_predict7(B[4].ev, B[4].nev, "dbx", B[0].dbx, B[0].ndbx, w2, &te, why, sizeof why)) hx32(w2, h2);
      int none_old = 1; for (size_t i = 0; i < R.n; i++) for (int b = 0; b < 4; b++) if (!strcmp(R.hex[i], B[b].pcr7)) none_old = 0;
      check(R.n == 3 && !strcmp(R.hex[0], B[4].pcr7) && !strcmp(R.hex[1], h1) && !strcmp(R.hex[2], h2) && none_old && R.h.nlists == 3,
            "history: log after a db APPEND -> exactly {now, dbx of dedup-full, dbx of base} with db as now; no PCR 7 of a boot before the db APPEND");
      hfree(&R); }
    /* the digest of the dbx event is not SHA-256 of its data (one byte of the data changed, digest kept: replay unchanged) */
    { unsigned char *lb = malloc(B[1].nlog); memcpy(lb, B[1].log, B[1].nlog);
      size_t st, en; ev_span(B[1].log, B[1].ev, ix, &st, &en); lb[en - 1] ^= 0x01;
      struct tcglog_ev *ev; size_t nev;
      if (tcglog_parse(lb, B[1].nlog, &ev, &nev, &te, why, sizeof why, NULL, NULL)) { ev = NULL; nev = 0; }
      hd_clear(); hd_put(auth_app, la1); unhex32(B[1].pcr7, p7); hrun(&R, HDIR, ev, nev, p7);
      check(ev && R.n == 1 && !strcmp(R.note, "dbx-event-digest"), "history: dbx data changed under its digest -> the current PCR 7 only, note dbx-event-digest");
      hfree(&R);
      /* the same data with its digest fixed, but not signature lists any more -> dbx-data-bad (PCR 7 = the new replay) */
      unsigned char *ub = malloc(B[1].nlog); memcpy(ub, B[1].log, B[1].nlog); struct tcglog_ev *uv; size_t nu;
      size_t ds = (size_t)(B[1].ev[ix].data - B[1].log), dl = B[1].ev[ix].len, dd = (size_t)(B[1].ev[ix].d256 - B[1].log);
      w32(ub + ds + 32 + 6 + 16, 27);   /* SignatureListSize of the first list below its header */
      sha256(ub + ds, dl, ub + dd);
      int ok = 0;
      if (!tcglog_parse(ub, B[1].nlog, &uv, &nu, &te, why, sizeof why, NULL, NULL)) {
        unsigned char q[32]; tcglog_replay7(uv, nu, NULL, 0, q, &te, why, sizeof why); hrun(&R, HDIR, uv, nu, q);
        ok = R.n == 1 && !strcmp(R.note, "dbx-data-bad"); hfree(&R); free(uv); }
      check(ok, "history: dbx data that are not signature lists (digest right) -> the current PCR 7 only, note dbx-data-bad");
      /* two dbx events (the dbx event once more at the end) / none (its name changed) -> dbx-events <n> */
      unsigned char *tb = malloc(B[1].nlog + (en - st)); memcpy(tb, B[1].log, B[1].nlog); memcpy(tb + B[1].nlog, B[1].log + st, en - st);
      ok = 0;
      if (!tcglog_parse(tb, B[1].nlog + (en - st), &uv, &nu, &te, why, sizeof why, NULL, NULL)) {
        unsigned char q[32]; tcglog_replay7(uv, nu, NULL, 0, q, &te, why, sizeof why); hrun(&R, HDIR, uv, nu, q);
        ok = R.n == 1 && !strcmp(R.note, "dbx-events 2"); hfree(&R); free(uv); }
      check(ok, "history: two dbx events -> the current PCR 7 only, note dbx-events 2");
      memcpy(tb, B[1].log, B[1].nlog); tb[ds + 32 + 4] = 'z';   /* "dbx" -> "dbz" */
      ok = 0;
      if (!tcglog_parse(tb, B[1].nlog, &uv, &nu, &te, why, sizeof why, NULL, NULL)) {
        unsigned char q[32]; tcglog_replay7(uv, nu, NULL, 0, q, &te, why, sizeof why); hrun(&R, HDIR, uv, nu, q);
        ok = R.n == 1 && !strcmp(R.note, "dbx-events 0"); hfree(&R); free(uv); }
      check(ok, "history: no dbx event -> the current PCR 7 only, note dbx-events 0");
      /* the log does not replay to the PCR 7 given -> log-replay */
      unhex32(B[1].pcr7, p7); p7[0] ^= 1; hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
      check(R.n == 1 && !memcmp(R.c[0].p7, p7, 32) && !strcmp(R.note, "log-replay"), "history: replay != the PCR 7 of the policy's PCR_Read -> that PCR 7 only, note log-replay");
      hfree(&R);
      free(ev); free(lb); free(ub); free(tb); }
    /* the history files: wrong sha, bad name, not an .auth, too big, too many; unreadable; notes in one capped line */
    { unhex32(B[1].pcr7, p7); char zero[80]; memset(zero, '0', 64); strcpy(zero + 64, ".auth");
      hd_clear(); hd_put(auth_app, la1); hd_named(zero, auth_app, la1);
      hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
      snprintf(t, sizeof t, "history-skipped %s", zero);
      check(R.n == 2 && R.h.nlists == 1 && !strcmp(R.note, t), "history: a file whose sha256 is not its name -> skipped with its name, the rest read");
      hfree(&R);
      hd_clear(); hd_named("x.auth", auth_app, la1); static const unsigned char junk[10] = "not a var"; hd_put(junk, sizeof junk);
      hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
      unsigned char jd[32]; char jn[80]; sha256(junk, sizeof junk, jd); hx32(jd, jn); strcpy(jn + 64, ".auth");
      char want[300]; snprintf(want, sizeof want, "history-skipped %s history-skipped x.auth", jn);
      check(R.n == 1 && R.h.nlists == 0 && !strcmp(R.note, want), "history: a name that is not <sha256>.auth and a file that is not an .auth -> both skipped, sorted, no history");
      hfree(&R);
      hd_clear(); { size_t big = DBXHIST_MAX_FILE + 1; unsigned char *bb = calloc(1, big); if (bb) { hd_put(bb, big); free(bb); } }
      hd_put(auth_app, la1); hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
      check(R.n == 2 && !strcmp(R.note, "history-truncated 1"), "history: a file over 1 MiB -> not read, history-truncated 1, the rest read");
      hfree(&R);
      hd_clear(); for (int i = 0; i < 65; i++) { unsigned char *a2 = malloc(la1); if (!a2) exit(1); memcpy(a2, auth_app, la1); a2[0] = (unsigned char)i; hd_put(a2, la1); free(a2); }
      hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
      check(R.h.nbuf == 64 && R.h.nlists == 64 && R.n == 2 && !strcmp(R.note, "history-truncated 1"), "history: 65 files -> the first 64 by name read, history-truncated 1");
      hfree(&R);
      hd_clear(); for (int i = 0; i < 3; i++) { char nm[80]; memset(nm, 'a' + i, 64); strcpy(nm + 64, ".auth"); hd_named(nm, junk, sizeof junk); }
      hrun(&R, HDIR, B[1].ev, B[1].nev, p7);
      check(strlen(R.note) <= DBXHIST_NOTE_MAX && strstr(R.note, "history-skipped aaaa") && strstr(R.note, "...+") && !strstr(R.note, "cccc"),
            "history: notes longer than 200 bytes -> cut with a visible ...+<n>");
      hfree(&R);
      hd_clear(); hd_put(auth_app, la1); g_nomem = 1; dbxhist_load(&R.h, HDIR); g_nomem = 0;
      R.c = NULL; int rn = dbxhist_candidates(B[1].ev, B[1].nev, p7, &R.h, &R.c, &R.n, &R.L, &R.bound); dbxhist_note(&R.h, R.note, sizeof R.note);
      check(rn == 0 && R.n == 1 && R.h.nlists == 0 && !strcmp(R.note, "history-nomem"), "history: memory runs out while loading -> no history, note history-nomem, current only");
      hfree(&R);
      FILE *f = fopen("./ft/sb/file", "w"); if (f) fclose(f);
      hrun(&R, "./ft/sb/file", B[1].ev, B[1].nev, p7);
      check(R.n == 1 && R.h.unreadable && !strcmp(R.note, "history-unreadable"), "history: the directory cannot be opened (not a directory) -> history-unreadable, current only");
      hfree(&R); unlink("./ft/sb/file"); }
    hd_clear(); rmdir(HDIR); rmdir("./ft/sb"); }
  printf("history cases %d (of %d)\n", ncase - hc0, ncase);

  /* every refusal code and every outcome at least once */
  int all = 1;
  for (int c = 1; c < EFIVAR_E_COUNT; c++) if (!seen[c]) { printf("     refusal code %d never seen\n", c); all = 0; }
  for (int c = 0; c < EFIVAR_OUTCOME_COUNT; c++) if (!seen_out[c]) { printf("     outcome %s never seen\n", efivar_outcome_text(c)); all = 0; }
  check(all, "every refusal code and every outcome at least once");
  printf("%s %d/%d\n", npass == ncase ? "EFIVARTEST PASS" : "EFIVARTEST FAIL", npass, ncase);
  return npass == ncase ? 0 : 1;
}
