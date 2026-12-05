/* SPDX-License-Identifier: Apache-2.0
 * The authenticated APPEND of the Secure Boot dbx through efivarfs, and its model, header-only, no library.
 *
 * (esl_parse and auth2_payload are in foil-esl.h, shared with the read-only dbx history of foil-dbxhist.h.)
 * esl_parse          an EFI_SIGNATURE_LIST chain, fail-closed: each refusal has its own code (enum efivar_err) and text.
 * auth2_payload      the signature lists of an EFI_VARIABLE_AUTHENTICATION_2 buffer (a .auth file): EFI_TIME, then a
 *                    WIN_CERTIFICATE_UEFI_GUID of type PKCS7, then the lists. Only the shape is checked here; the firmware
 *                    checks the signature.
 * esl_append_model   the data the firmware holds after an APPEND of a payload, as edk2 (AuthVariableLib,
 *                    FilterSignatureList) builds it: every entry of a payload list (SignatureOwner + data) that a list of
 *                    the same SignatureType and SignatureSize of the OLD data already holds is dropped, a payload list left
 *                    without entries is dropped, the rest is appended in order. Old data stays a prefix of the new.
 *                    Nothing appended = the variable and PCR 7 stay as they are, no write is needed.
 * efivar_predict7    the SHA-256 PCR 7 of the next boot: the replay of this boot's log (foil-tcglog.h) with the
 *                    variable's DRIVER_CONFIG data replaced by the data of the model.
 * efivar_read        the data of a variable from efivarfs (the 4 attribute bytes efivarfs puts first are cut off).
 * efivar_append      the one write of an authenticated APPEND of dbx: read first (already there = no write; not the base
 *                    the expected data was modelled on = no write either), clear the immutable flag of that one file, ONE
 *                    write of the attributes NV|BS|RT|TIME_BASED_AUTH|APPEND and the .auth bytes, the flag put back on
 *                    every path, then read back and compare with the expected data.
 *                    Only dbx under EFI_IMAGE_SECURITY_DATABASE_GUID is written; db, KEK, PK and any other name are
 *                    refused before any open. The outcome is one of the literals of efivar_outcome_text.
 * The efivarfs directory is FOIL_EFIVARS_DIR. A test build (FOIL_EFIVAR_TEST) must point it at a temp dir and must
 * route open/ioctl/write through the test's hooks: without them every call is refused before the open.
 * Needs foil-sha256.h and foil-tcglog.h. */
#ifndef FOIL_EFIVAR_H
#define FOIL_EFIVAR_H
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/statfs.h>
#include <linux/fs.h>
#include "foil-sha256.h"
#include "foil-tcglog.h"
#include "foil-esl.h"

#if defined(FOIL_EFIVAR_TEST) && !defined(FOIL_EFIVARS_DIR)
#error "a test build of foil-efivar.h must define FOIL_EFIVARS_DIR (a temp dir)"
#endif
#ifndef FOIL_EFIVARS_DIR
#define FOIL_EFIVARS_DIR "/sys/firmware/efi/efivars"
#endif
#define EFIVARFS_MAGIC_NUMBER 0xde5e81e4u
/* NV | BS | RT | TIME_BASED_AUTHENTICATED_WRITE_ACCESS | APPEND_WRITE */
#define EFIVAR_APPEND_ATTRS 0x00000067u

/* EFI_IMAGE_SECURITY_DATABASE_GUID d719b2cb-3d3a-4596-a3bc-dad00e67656f, as efivarfs names it */
#define EFIVAR_IMAGE_SECURITY_GUID_STR "d719b2cb-3d3a-4596-a3bc-dad00e67656f"

/* *out (malloc'd, *olen) = old + the payload lists filtered as edk2 does; *napp lists appended, *ndrop entries dropped;
   0, or -1 with *err / why (either buffer not a list chain, out of memory) */
static int esl_append_model(const unsigned char *old, size_t on, const unsigned char *pay, size_t pn, unsigned char **out, size_t *olen,
                            unsigned *napp, unsigned *ndrop, enum efivar_err *err, char *why, size_t wsz) {
  struct esl_list *ol = NULL, *pl = NULL; size_t nol = 0, npl = 0;
  *out = NULL; *olen = 0; *napp = 0; *ndrop = 0;
  if (esl_parse(old, on, &ol, &nol, err, why, wsz)) return -1;
  if (esl_parse(pay, pn, &pl, &npl, err, why, wsz)) { free(ol); return -1; }
  unsigned char *o = malloc(on + pn ? on + pn : 1);
  if (!o) { free(ol); free(pl); *err = EFIVAR_E_NOMEM; snprintf(why, wsz, "signature lists: out of memory"); return -1; }
  memcpy(o, old, on); size_t w = on;
  for (size_t i = 0; i < npl; i++) {
    const struct esl_list *p = &pl[i]; size_t start = w, kept = 0;
    memcpy(o + w, p->type, 28 + p->hsz); w += 28 + p->hsz;          /* header of the list, its size fixed below */
    for (uint32_t e = 0; e < p->n; e++) {
      const unsigned char *ent = p->body + (size_t)e * p->ssz; int have = 0;
      for (size_t j = 0; j < nol && !have; j++) {
        const struct esl_list *q = &ol[j];
        if (q->ssz != p->ssz || memcmp(q->type, p->type, 16)) continue;
        for (uint32_t f = 0; f < q->n && !have; f++) have = !memcmp(q->body + (size_t)f * q->ssz, ent, p->ssz);
      }
      if (have) { (*ndrop)++; continue; }
      memcpy(o + w, ent, p->ssz); w += p->ssz; kept++;
    }
    if (!kept) { w = start; continue; }
    uint32_t lsz = (uint32_t)(w - start);
    o[start + 16] = (unsigned char)lsz; o[start + 17] = (unsigned char)(lsz >> 8); o[start + 18] = (unsigned char)(lsz >> 16); o[start + 19] = (unsigned char)(lsz >> 24);
    (*napp)++;
  }
  free(ol); free(pl); *out = o; *olen = w; return 0;
}

/* PCR 7 of the next boot: the replay of ev with the data of var ("db" or "dbx") := data; 0, or -1 with *err / why */
static int efivar_predict7(const struct tcglog_ev *ev, size_t nev, const char *var, const unsigned char *data, size_t len,
                           unsigned char out[32], enum tcglog_err *err, char *why, size_t wsz) {
  struct tcglog_subst s = {var, EFI_IMAGE_SECURITY_GUID, NULL, 0, data, len};
  if (!strcmp(var, "dbx")) { s.name16 = DBX_NAME16; s.namelen = 3; }
  else if (!strcmp(var, "db")) { s.name16 = DB_NAME16; s.namelen = 2; }
  else { *err = TCGLOG_E_SUBST_COUNT; snprintf(why, wsz, "PCR 7 prediction: variable %s is not db or dbx", var); return -1; }
  return tcglog_replay7(ev, nev, &s, 1, out, err, why, wsz);
}

/* ---- efivarfs ----------------------------------------------------------------------------------------------------------- */
/* Every system call of the write path goes through these. A test build gets the test's hooks (function pointers the test
   sets; unset = refused before open()); the product calls the kernel. */
#ifdef FOIL_EFIVAR_TEST
static int (*efivar_hook_open)(const char *path, int flags, int mode);
/* optional: the filesystem type the product check sees (the test's own directory is never efivarfs: that guard keeps
   the real statfs) */
static int (*efivar_hook_fstype)(uint32_t *type);
static int (*efivar_hook_getflags)(int fd, int *fl);
static int (*efivar_hook_setflags)(int fd, int fl);
static ssize_t (*efivar_hook_write)(int fd, const void *b, size_t n);
static int efivar_sys_ready(void) { return efivar_hook_open && efivar_hook_getflags && efivar_hook_setflags && efivar_hook_write; }
#define EFIVAR_OPEN(p, f, m) efivar_hook_open((p), (f), (m))
#define EFIVAR_GETFLAGS(fd, fl) efivar_hook_getflags((fd), (fl))
#define EFIVAR_SETFLAGS(fd, fl) efivar_hook_setflags((fd), (fl))
#define EFIVAR_WRITE(fd, b, n) efivar_hook_write((fd), (b), (n))
#else
static int efivar_sys_ready(void) { return 1; }
#define EFIVAR_OPEN(p, f, m) open((p), (f), (m))
#define EFIVAR_GETFLAGS(fd, fl) ioctl((fd), FS_IOC_GETFLAGS, (fl))
#define EFIVAR_SETFLAGS(fd, fl) ioctl((fd), FS_IOC_SETFLAGS, &(fl))
#define EFIVAR_WRITE(fd, b, n) write((fd), (b), (n))
#endif

enum efivar_outcome {
  EFIVAR_APPLIED = 0,       /* written, read back == expected */
  EFIVAR_ALREADY_APPLIED,   /* the data already == expected: no write */
  EFIVAR_READBACK_MISMATCH, /* written, read back != expected (final here: no retry, no second write) */
  EFIVAR_READ_FAILED,       /* the variable could not be read (before or after the write) */
  EFIVAR_FLAG_FAILED,       /* the immutable flag could not be read or cleared: no write */
  EFIVAR_WRITE_REFUSED,     /* open for writing or the one write failed (the firmware refused the .auth, ...) */
  EFIVAR_DB_NOT_WRITABLE,   /* db: never written by this writer */
  EFIVAR_NAME_REFUSED,      /* KEK, PK or any other name */
  EFIVAR_NOT_EFIVARFS,      /* FOIL_EFIVARS_DIR is not efivarfs (a test build: it IS efivarfs) */
  EFIVAR_NO_WRITER,         /* a test build without its hooks */
  EFIVAR_BASE_CHANGED,      /* the data now is neither the expected data nor the base it was modelled on: no write */
  EFIVAR_OUTCOME_COUNT
};
static const char *efivar_outcome_text(enum efivar_outcome o) {
  static const char *t[EFIVAR_OUTCOME_COUNT] = {"applied", "already-applied", "readback-mismatch", "read-failed", "flag-failed",
                                                "write-refused", "db-not-writable", "name-refused", "not-efivarfs", "no-writer",
                                                "base-changed"};
  return (unsigned)o < EFIVAR_OUTCOME_COUNT ? t[o] : "?";
}

struct efivar_report {
  enum efivar_outcome outcome;
  int err;                            /* errno of the failed call, 0 if none */
  int flag_cleared, flag_restored;    /* the immutable flag of the file: cleared by us / put back by us */
  int restore_err;                    /* errno of a failed restore (the outcome stays) */
  size_t exp_len, act_len;            /* read back: expected and actual data */
  unsigned char exp_sha[32], act_sha[32];
  char why[256];
};

/* path of a variable under FOIL_EFIVARS_DIR */
static int efivar_path(char *p, size_t n, const char *name) {
  int r = snprintf(p, n, "%s/%s-%s", FOIL_EFIVARS_DIR, name, EFIVAR_IMAGE_SECURITY_GUID_STR);
  return r > 0 && (size_t)r < n ? 0 : -1;
}

/* the data of a variable (attributes cut off); 0, or -1 with errno (ENODATA: shorter than the attributes) */
static int efivar_read(const char *name, unsigned char **data, size_t *len, uint32_t *attrs) {
  char p[256]; *data = NULL; *len = 0;
  if (efivar_path(p, sizeof p, name)) { errno = ENAMETOOLONG; return -1; }
  if (!efivar_sys_ready()) { errno = EPERM; return -1; }
  int fd = EFIVAR_OPEN(p, O_RDONLY | O_CLOEXEC, 0);
  if (fd < 0) return -1;
  size_t cap = 4096, n = 0; unsigned char *b = malloc(cap);
  for (;;) {
    if (!b) { close(fd); errno = ENOMEM; return -1; }
    if (n == cap) { unsigned char *x = realloc(b, cap * 2); if (!x) { free(b); close(fd); errno = ENOMEM; return -1; } b = x; cap *= 2; }
    ssize_t r = read(fd, b + n, cap - n);
    if (r < 0) { if (errno == EINTR) continue; int e = errno; free(b); close(fd); errno = e; return -1; }
    if (!r) break;
    n += (size_t)r;
  }
  close(fd);
  if (n < 4) { free(b); errno = ENODATA; return -1; }
  if (attrs) *attrs = le32(b);
  memmove(b, b + 4, n - 4); *data = b; *len = n - 4; return 0;
}

static int efivar_fs_ok(struct efivar_report *r) {
  struct statfs s;
  if (statfs(FOIL_EFIVARS_DIR, &s)) { r->err = errno; snprintf(r->why, sizeof r->why, "%s: statfs: %s", FOIL_EFIVARS_DIR, strerror(errno)); return 0; }
  uint32_t t = (uint32_t)s.f_type;
#ifdef FOIL_EFIVAR_TEST
  if (t == EFIVARFS_MAGIC_NUMBER || strstr(FOIL_EFIVARS_DIR, "/sys/")) {
    snprintf(r->why, sizeof r->why, "%s: a test build on efivarfs", FOIL_EFIVARS_DIR); return 0; }
  if (!efivar_hook_fstype) return 1;
  if (efivar_hook_fstype(&t)) { r->err = errno; snprintf(r->why, sizeof r->why, "%s: statfs: %s", FOIL_EFIVARS_DIR, strerror(errno)); return 0; }
#endif
  if (t != EFIVARFS_MAGIC_NUMBER) { snprintf(r->why, sizeof r->why, "%s: not efivarfs", FOIL_EFIVARS_DIR); return 0; }
  return 1;
}

/* the authenticated APPEND of auth[0..alen) to `name`: expected data afterwards want[0..elen), modelled on the data
   base[0..blen) (empty: the variable absent); the outcome in *r. The data read first decides: the expected data -> no
   write; anything but the base -> no write either (the expected data and the PCR 7 predicted from it were built on
   other data) */
static enum efivar_outcome efivar_append(const char *name, const unsigned char *auth, size_t alen, const unsigned char *want, size_t elen,
                                         const unsigned char *base, size_t blen, struct efivar_report *r) {
  memset(r, 0, sizeof *r); r->exp_len = elen; sha256(want, elen, r->exp_sha);
#define EFIVAR_END(o, ...) do { r->outcome = (o); snprintf(r->why, sizeof r->why, __VA_ARGS__); goto end; } while (0)
  unsigned char *cur = NULL, *buf = NULL; size_t cl = 0; int fd = -1, fl = 0, we = 0; ssize_t w = -1; char p[256];
  if (!strcmp(name, "db")) EFIVAR_END(EFIVAR_DB_NOT_WRITABLE, "db: not written by this writer");
  if (strcmp(name, "dbx")) EFIVAR_END(EFIVAR_NAME_REFUSED, "%.64s: only dbx is written", name);
  if (!efivar_sys_ready()) EFIVAR_END(EFIVAR_NO_WRITER, "a test build without its write hooks");
  if (!efivar_fs_ok(r)) { r->outcome = EFIVAR_NOT_EFIVARFS; goto end; }
  if (efivar_path(p, sizeof p, name)) EFIVAR_END(EFIVAR_NAME_REFUSED, "%.64s: path too long", name);
  /* read first: the expected data already there = no write (also after a crash between the write and the journal); data
     that is not the base = no write */
  if (efivar_read(name, &cur, &cl, NULL) == 0) {
    r->act_len = cl; sha256(cur, cl, r->act_sha);
    if (cl == elen && !memcmp(cur, want, elen)) EFIVAR_END(EFIVAR_ALREADY_APPLIED, "dbx already holds the expected data");
    if (cl != blen || memcmp(cur, base, blen)) EFIVAR_END(EFIVAR_BASE_CHANGED, "dbx: %zu bytes now, not the %zu bytes the expected data was built on", cl, blen);
  } else if (errno != ENOENT) { r->err = errno; EFIVAR_END(EFIVAR_READ_FAILED, "dbx: read before the write: %s", strerror(errno)); }
  else if (blen) EFIVAR_END(EFIVAR_BASE_CHANGED, "dbx: absent now, not the %zu bytes the expected data was built on", blen);
  free(cur); cur = NULL; r->act_len = 0; memset(r->act_sha, 0, sizeof r->act_sha);
  fd = EFIVAR_OPEN(p, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  if (fd < 0) { r->err = errno; EFIVAR_END(EFIVAR_WRITE_REFUSED, "dbx: open for writing: %s", strerror(errno)); }
  if (EFIVAR_GETFLAGS(fd, &fl)) { r->err = errno; EFIVAR_END(EFIVAR_FLAG_FAILED, "dbx: read the file flags: %s", strerror(errno)); }
  if (fl & FS_IMMUTABLE_FL) {
    int nf = fl & ~FS_IMMUTABLE_FL;
    if (EFIVAR_SETFLAGS(fd, nf)) { r->err = errno; EFIVAR_END(EFIVAR_FLAG_FAILED, "dbx: clear the immutable flag: %s", strerror(errno)); }
    r->flag_cleared = 1;
  }
  buf = malloc(4 + alen);
  if (!buf) { r->err = ENOMEM; EFIVAR_END(EFIVAR_WRITE_REFUSED, "dbx: out of memory"); }
  buf[0] = (unsigned char)EFIVAR_APPEND_ATTRS; buf[1] = buf[2] = buf[3] = 0; memcpy(buf + 4, auth, alen);
  w = EFIVAR_WRITE(fd, buf, 4 + alen);
  we = errno;
  if (r->flag_cleared) { if (EFIVAR_SETFLAGS(fd, fl)) r->restore_err = errno; else r->flag_restored = 1; }
  close(fd); fd = -1;
  if (w != (ssize_t)(4 + alen)) {
    r->err = w < 0 ? we : EIO;
    if (efivar_read(name, &cur, &cl, NULL) == 0) { r->act_len = cl; sha256(cur, cl, r->act_sha); }   /* for the report only */
    EFIVAR_END(EFIVAR_WRITE_REFUSED, "dbx: write: %s", w < 0 ? strerror(we) : "short write");
  }
  if (efivar_read(name, &cur, &cl, NULL)) { r->err = errno; EFIVAR_END(EFIVAR_READ_FAILED, "dbx: read back: %s", strerror(errno)); }
  r->act_len = cl; sha256(cur, cl, r->act_sha);
  if (cl != elen || memcmp(cur, want, elen)) EFIVAR_END(EFIVAR_READBACK_MISMATCH, "dbx: read back %zu bytes, expected %zu", cl, elen);
  EFIVAR_END(EFIVAR_APPLIED, "dbx: applied, %zu bytes", cl);
end:
  if (fd >= 0) {
    if (r->flag_cleared && !r->flag_restored) { if (EFIVAR_SETFLAGS(fd, fl)) r->restore_err = errno; else r->flag_restored = 1; }
    close(fd);
  }
  free(cur); free(buf);
#undef EFIVAR_END
  return r->outcome;
}
#endif
