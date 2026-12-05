/* SPDX-License-Identifier: Apache-2.0
 * The dbx history of the image and the PCR 7 values this node may have measured before a planned dbx update,
 * header-only, read-only (no write of any kind).
 *
 * dbxhist_load        the history: every <dir>/<sha256>.auth (names sorted, at most DBXHIST_MAX_FILES, each at most
 *                     DBXHIST_MAX_FILE bytes, sha256 of the file == its name), the signature lists of each
 *                     (auth2_payload + esl_parse). An absent directory is no history (normal). Anything else that is not
 *                     read narrows the history and leaves a note; nothing widens it.
 * dbxhist_candidates  the PCR 7 values an NV policy made before a dbx APPEND may hold: [0] the current PCR 7, then for
 *                     cut = 1, 2, ... the replay of this boot's log with the dbx data cut back by `cut` signature lists
 *                     from its end. A cut is taken only when every list cut off is, entry by entry (SignatureOwner +
 *                     data, same SignatureType and SignatureSize), a subset of ONE history list: the firmware keeps old
 *                     data as a prefix and drops entries it already holds, so a list it appended can be shorter than the
 *                     payload's list but never holds an entry the payload did not. At most H lists are cut (H = history
 *                     lists), so the count is at most min(L, H) + 1 (L = dbx lists now). `cut` counts the lists cut
 *                     off, not the lists kept (L - cut).
 *                     Only the dbx DRIVER_CONFIG event is substituted; db, SecureBoot, PK and KEK never are. Before any
 *                     history candidate: the log replays to the given PCR 7 (that of the PCR_Read the policy is
 *                     computed from), PCR 7 holds exactly one dbx DRIVER_CONFIG event, its digest is SHA-256 of its
 *                     UEFI_VARIABLE_DATA (the log is not authenticated: data under another digest would let a cut
 *                     rebuild an old PCR 7), and its data parse as signature lists. Otherwise only the current one.
 * dbxhist_note        the notes, one line, in a fixed order (history-unreadable, history-nomem, history-truncated <n>,
 *                     history-skipped <name>..., dbx-events <n>, dbx-event-digest, dbx-data-bad, log-replay), at most
 *                     DBXHIST_NOTE_MAX bytes; what does not fit ends in "...+<n>" (n notes left out).
 * Needs foil-sha256.h, foil-tcglog.h and foil-esl.h. */
#ifndef FOIL_DBXHIST_H
#define FOIL_DBXHIST_H
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "foil-sha256.h"
#include "foil-tcglog.h"
#include "foil-esl.h"

#define DBXHIST_MAX_FILES 64u
#define DBXHIST_MAX_FILE (1u << 20)
#define DBXHIST_MAX_NAMES 4096u
#define DBXHIST_NOTE_MAX 200u
#define DBXHIST_NAME_LEN 69u   /* 64 hex digits + ".auth" */

struct dbxhist {
  unsigned char *buf[DBXHIST_MAX_FILES]; size_t nbuf;   /* the files read; the lists point into them */
  struct esl_list *l; size_t nlists;                     /* the history lists (H = nlists) */
  int unreadable, nomem; unsigned truncated, nskipped;
  char skipped[DBXHIST_MAX_FILES][DBXHIST_NAME_LEN + 1];
  int events_bad; unsigned events; int digest_bad, data_bad, replay_bad;
};

static void dbxhist_free(struct dbxhist *h) {
  for (size_t i = 0; i < h->nbuf; i++) free(h->buf[i]);
  free(h->l); h->l = NULL; h->nlists = 0; h->nbuf = 0;
}

static int dbxhist_name_ok(const char *n) {
  if (strlen(n) != DBXHIST_NAME_LEN || strcmp(n + 64, ".auth")) return 0;
  for (int i = 0; i < 64; i++) if (!((n[i] >= '0' && n[i] <= '9') || (n[i] >= 'a' && n[i] <= 'f'))) return 0;
  return 1;
}
static int dbxhist_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
static void dbxhist_skip(struct dbxhist *h, const char *name) {
  if (h->nskipped < DBXHIST_MAX_FILES) snprintf(h->skipped[h->nskipped], sizeof h->skipped[0], "%.*s", (int)DBXHIST_NAME_LEN, name);
  h->nskipped++;
}

/* one file: 1 its lists were added, 0 skipped (noted), -1 out of memory */
static int dbxhist_file(struct dbxhist *h, const char *dir, const char *name) {
  char p[4096]; int fd = -1; unsigned char *b = NULL; struct stat st;
  if (!dbxhist_name_ok(name)) { dbxhist_skip(h, name); return 0; }
  if ((size_t)snprintf(p, sizeof p, "%s/%s", dir, name) >= sizeof p) { dbxhist_skip(h, name); return 0; }
  if ((fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) { if (fd >= 0) close(fd); dbxhist_skip(h, name); return 0; }
  if (st.st_size > (off_t)DBXHIST_MAX_FILE) { close(fd); h->truncated++; return 0; }
  size_t n = (size_t)st.st_size, got = 0;
  if (!(b = malloc(n ? n : 1))) { close(fd); return -1; }
  while (got < n) { ssize_t r = read(fd, b + got, n - got); if (r <= 0) break; got += (size_t)r; }
  close(fd);
  if (got != n) { free(b); dbxhist_skip(h, name); return 0; }
  unsigned char d[32]; char hx[65]; sha256(b, n, d);
  for (int i = 0; i < 32; i++) snprintf(hx + 2 * i, 3, "%02x", d[i]);
  const unsigned char *pl; size_t pn, nl = 0; struct esl_list *l = NULL; enum efivar_err e = EFIVAR_E_OK; char why[160];
  if (memcmp(hx, name, 64) || auth2_payload(b, n, &pl, &pn, &e, why, sizeof why) || esl_parse(pl, pn, &l, &nl, &e, why, sizeof why)) {
    free(b); if (e == EFIVAR_E_NOMEM) return -1; dbxhist_skip(h, name); return 0; }
  if (nl) {
    struct esl_list *x = realloc(h->l, (h->nlists + nl) * sizeof *x);
    if (!x) { free(l); free(b); return -1; }
    h->l = x; memcpy(h->l + h->nlists, l, nl * sizeof *l); h->nlists += nl;
  }
  free(l); h->buf[h->nbuf++] = b; return 1;
}

static void dbxhist_load(struct dbxhist *h, const char *dir) {
  memset(h, 0, sizeof *h);
  DIR *d = opendir(dir);
  if (!d) { if (errno != ENOENT) h->unreadable = 1; return; }
  char **names = NULL; size_t nn = 0, cap = 0; struct dirent *e; int oom = 0;
  while ((e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if (nn == DBXHIST_MAX_NAMES) { h->truncated++; continue; }
    if (nn == cap) { size_t nc = cap ? 2 * cap : 16; char **x = realloc(names, nc * sizeof *x); if (!x) { oom = 1; break; } names = x; cap = nc; }
    if (!(names[nn] = strdup(e->d_name))) { oom = 1; break; }
    nn++;
  }
  closedir(d);
  if (!oom) {
    qsort(names, nn, sizeof *names, dbxhist_cmp);
    for (size_t i = 0; i < nn; i++) {
      if (i >= DBXHIST_MAX_FILES) { h->truncated++; continue; }
      if (dbxhist_file(h, dir, names[i]) < 0) { oom = 1; break; }
    }
  }
  for (size_t i = 0; i < nn; i++) free(names[i]);
  free(names);
  if (oom) { dbxhist_free(h); h->nomem = 1; }
}

/* the list t is, entry by entry, a subset of one history list */
static int dbxhist_list_in(const struct esl_list *t, const struct dbxhist *h) {
  for (size_t j = 0; j < h->nlists; j++) {
    const struct esl_list *q = &h->l[j];
    if (q->ssz != t->ssz || memcmp(q->type, t->type, 16)) continue;
    int all = 1;
    for (uint32_t a = 0; a < t->n && all; a++) {
      int have = 0;
      for (uint32_t b = 0; b < q->n && !have; b++) have = !memcmp(t->body + (size_t)a * t->ssz, q->body + (size_t)b * q->ssz, t->ssz);
      all = have;
    }
    if (all) return 1;
  }
  return 0;
}

struct dbxhist_cand { unsigned char p7[32]; unsigned cut; };

/* *out (malloc'd, *nout >= 1, [0] = pcr7 with cut 0), *L the dbx lists now, *bound min(L, H) + 1; notes in h.
   -1 only when not even the current one could be allocated */
static int dbxhist_candidates(const struct tcglog_ev *ev, size_t nev, const unsigned char pcr7[32], struct dbxhist *h,
                              struct dbxhist_cand **out, size_t *nout, size_t *L, size_t *bound) {
  *nout = 0; *L = 0; *bound = 1;
  struct dbxhist_cand *c = malloc(sizeof *c);
  if (!c) return -1;
  memcpy(c[0].p7, pcr7, 32); c[0].cut = 0; *out = c; *nout = 1;
  if (!h->nlists) return 0;                                /* no history: the current one only, no note */
  enum tcglog_err te; char why[160]; unsigned char p7[32];
  if (tcglog_replay7(ev, nev, NULL, 0, p7, &te, why, sizeof why) || memcmp(p7, pcr7, 32)) { h->replay_bad = 1; return 0; }
  const struct tcglog_ev *dx = NULL; unsigned ne = 0; const unsigned char *data = NULL; uint64_t dl = 0;
  for (size_t i = 0; i < nev; i++) if (tcglog_var(&ev[i], EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, &data, &dl)) { ne++; dx = &ev[i]; }
  if (ne != 1) { h->events_bad = 1; h->events = ne; return 0; }
  tcglog_var(dx, EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, &data, &dl);
  unsigned char dg[32]; sha256(dx->data, dx->len, dg);
  if (memcmp(dg, dx->d256, 32)) { h->digest_bad = 1; return 0; }
  struct esl_list *l = NULL; size_t nl = 0; enum efivar_err e;
  if (!dl || esl_parse(data, (size_t)dl, &l, &nl, &e, why, sizeof why) || !nl) { free(l); h->data_bad = 1; return 0; }
  *L = nl; *bound = (nl < h->nlists ? nl : h->nlists) + 1;
  size_t cmax = 0;
  while (cmax < nl && cmax < h->nlists && dbxhist_list_in(&l[nl - 1 - cmax], h)) cmax++;
  if (cmax) {
    struct dbxhist_cand *x = realloc(c, (cmax + 1) * sizeof *x);
    if (!x) { free(l); h->nomem = 1; return 0; }
    c = x; *out = c;
    for (size_t k = 1; k <= cmax; k++) {
      struct tcglog_subst s = {"dbx", EFI_IMAGE_SECURITY_GUID, DBX_NAME16, 3, data, (size_t)(l[nl - k].type - data)};
      if (tcglog_replay7(ev, nev, &s, 1, c[k].p7, &te, why, sizeof why)) { h->replay_bad = 1; break; }
      c[k].cut = (unsigned)k; *nout = k + 1;
    }
  }
  free(l); return 0;
}

/* the notes into out (sz > DBXHIST_NOTE_MAX), "" when none */
static void dbxhist_note(const struct dbxhist *h, char *out, size_t sz) {
  char t[DBXHIST_MAX_FILES + 8][96]; size_t nt = 0, w = 0;
  if (h->unreadable) snprintf(t[nt++], sizeof t[0], "history-unreadable");
  if (h->nomem) snprintf(t[nt++], sizeof t[0], "history-nomem");
  if (h->truncated) snprintf(t[nt++], sizeof t[0], "history-truncated %u", h->truncated);
  for (unsigned i = 0; i < h->nskipped && i < DBXHIST_MAX_FILES; i++) snprintf(t[nt++], sizeof t[0], "history-skipped %s", h->skipped[i]);
  if (h->events_bad) snprintf(t[nt++], sizeof t[0], "dbx-events %u", h->events);
  if (h->digest_bad) snprintf(t[nt++], sizeof t[0], "dbx-event-digest");
  if (h->data_bad) snprintf(t[nt++], sizeof t[0], "dbx-data-bad");
  if (h->replay_bad) snprintf(t[nt++], sizeof t[0], "log-replay");
  out[0] = 0;
  size_t cap = sz - 1 < DBXHIST_NOTE_MAX ? sz - 1 : DBXHIST_NOTE_MAX;
  for (size_t i = 0; i < nt; i++) {
    size_t need = strlen(t[i]) + (w ? 1 : 0);
    char m[24]; int ml = snprintf(m, sizeof m, "%s...+%zu", w ? " " : "", nt - i);
    /* this note fits, and so does a marker after it unless it is the last */
    if (w + need <= cap && (i + 1 == nt || w + need + 24 <= cap)) { w += (size_t)snprintf(out + w, sz - w, "%s%s", w ? " " : "", t[i]); continue; }
    if (w + (size_t)ml <= cap) snprintf(out + w, sz - w, "%s", m);
    return;
  }
}
#endif
