/* SPDX-License-Identifier: Apache-2.0
 * The firmware's TCG crypto-agile event log (TCG PC Client PFP: Spec ID Event03, TCG_PCR_EVENT2) and the SHA-256
 * replay of PCR 7, header-only, no library, no paths: it works on a buffer the caller has read.
 *
 * tcglog_parse    the whole buffer into a list of events, fail-closed: a header that is not crypto-agile, no SHA-256 bank,
 *                 a digest of an algorithm the Spec ID event does not list, a cut event or one that runs past the buffer,
 *                 a PCR 7 event (other than EV_NO_ACTION) without a SHA-256 digest, a PCR 7 EV_EFI_VARIABLE_DRIVER_CONFIG
 *                 whose UEFI_VARIABLE_DATA lengths do not add up. The walk ends exactly at the end of the buffer or the
 *                 log is refused. Each refusal has its own code (enum tcglog_err) and a text for the operator. An
 *                 optional callback sees each event right after its own checks, in log order, and may refuse it: a
 *                 caller's check then stops the walk exactly where it would have stopped had it been part of the parser.
 * tcglog_replay7  the SHA-256 PCR 7 the log extends to: every PCR 7 event but EV_NO_ACTION, in order. With substitutions:
 *                 the EV_EFI_VARIABLE_DRIVER_CONFIG event of a named variable gets other variable data, its digest is
 *                 SHA-256 of the rebuilt UEFI_VARIABLE_DATA (as the firmware measures it, PFP 10.4.4); each substituted
 *                 variable must have exactly one such event. This is how the PCR 7 of the next boot is computed from
 *                 the log of this boot and the variable data the firmware will measure then.
 * tcglog_replay   the SHA-256 value of any PCR the log extends to: every event of that PCR but EV_NO_ACTION, in order, no
 *                 substitution; an extended event without a SHA-256 digest is refused (TCGLOG_E_PCR_NO_SHA256).
 * Needs foil-sha256.h. */
#ifndef FOIL_TCGLOG_H
#define FOIL_TCGLOG_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "foil-sha256.h"

#define EV_NO_ACTION 0x00000003u
#define EV_EFI_VARIABLE_DRIVER_CONFIG 0x80000001u
#define EV_EFI_BOOT_SERVICES_APPLICATION 0x80000003u
#define EV_EFI_VARIABLE_AUTHORITY 0x800000E0u
#define TCGLOG_ALG_SHA256 0x000Bu
#define TCGLOG_MAX_ALGS 16u

/* EFI_IMAGE_SECURITY_DATABASE_GUID d719b2cb-3d3a-4596-a3bc-dad00e67656f as EFI_GUID bytes (first three fields little
   endian): the owner of db and dbx */
static const unsigned char EFI_IMAGE_SECURITY_GUID[16] = {0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f};
/* "db" and "dbx" in UTF-16LE */
static const unsigned char DB_NAME16[4] = {'d', 0, 'b', 0};
static const unsigned char DBX_NAME16[6] = {'d', 0, 'b', 0, 'x', 0};

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

enum tcglog_err {
  TCGLOG_OK = 0,
  TCGLOG_E_HDR_CUT,        /* shorter than the first event, or its EventSize runs past the buffer */
  TCGLOG_E_NOT_AGILE,      /* the first event is not EV_NO_ACTION "Spec ID Event03" */
  TCGLOG_E_NALGS,          /* 0 or more than 16 algorithms, or the list runs past the Spec ID event */
  TCGLOG_E_DIGEST_SIZE,    /* an algorithm with digest size 0 or > 64, or SHA-256 not 32 */
  TCGLOG_E_NO_SHA256,      /* no SHA-256 in the Spec ID event */
  TCGLOG_E_EV_HEAD_CUT,    /* fewer than 12 bytes left for PCRIndex, EventType, digest count */
  TCGLOG_E_DIGEST_COUNT,   /* digest count 0 or more than the algorithms of the Spec ID event */
  TCGLOG_E_ALG_CUT,        /* the buffer ends inside an algorithm id */
  TCGLOG_E_ALG_UNKNOWN,    /* a digest of an algorithm the Spec ID event does not list */
  TCGLOG_E_DIGEST_CUT,     /* the buffer ends inside a digest */
  TCGLOG_E_TWO_SHA256,     /* two SHA-256 digests in one event */
  TCGLOG_E_SIZE_CUT,       /* EventSize missing or runs past the buffer */
  TCGLOG_E_PCR7_NO_SHA256, /* a PCR 7 event that is extended has no SHA-256 digest */
  TCGLOG_E_UVD_CUT,        /* a PCR 7 DRIVER_CONFIG event shorter than the UEFI_VARIABLE_DATA header */
  TCGLOG_E_UVD_LENGTHS,    /* its UnicodeNameLength / VariableDataLength do not add up to EventSize */
  TCGLOG_E_NOMEM,
  TCGLOG_E_CALLER,         /* the callback refused an event (its text, or a generic one when it wrote none) */
  TCGLOG_E_SUBST_DUP,      /* replay: the same variable substituted twice */
  TCGLOG_E_SUBST_COUNT,    /* replay: a substituted variable has not exactly one DRIVER_CONFIG event in PCR 7 */
  TCGLOG_E_PCR_NO_SHA256,  /* tcglog_replay: an extended event of the PCR has no SHA-256 digest */
};

struct tcglog_ev {
  unsigned k;                   /* 1 = the first event after the Spec ID event */
  uint32_t pcr, type;
  const unsigned char *d256;    /* the SHA-256 digest (NULL when the event has none; never for an extended PCR 7 event) */
  const unsigned char *data;    /* the event data, len bytes, inside the caller's buffer */
  uint32_t len;
};

/* cb(event, ctx, why, wsz): 0 = go on, nonzero = refuse with the text it wrote */
typedef int (*tcglog_cb)(const struct tcglog_ev *e, void *ctx, char *why, size_t wsz);

/* 0 and *ev (malloc'd, the caller frees; points into b) / *nev; -1 with *err and why. cb may be NULL */
static int tcglog_parse(const unsigned char *b, size_t n, struct tcglog_ev **evp, size_t *nevp, enum tcglog_err *err, char *why, size_t wsz,
                        tcglog_cb cb, void *ctx) {
  uint16_t alg[TCGLOG_MAX_ALGS] = {0}, dsz[TCGLOG_MAX_ALGS] = {0}; uint32_t na = 0; size_t o = 0, nev = 0, cap = 0;
  struct tcglog_ev *ev = NULL;
  *evp = NULL; *nevp = 0; *err = TCGLOG_OK;
#define TCGLOG_FAIL(code, ...) do { *err = (code); snprintf(why, wsz, __VA_ARGS__); free(ev); return -1; } while (0)
  /* TCG_PCClientPCREvent: PCRIndex, EventType, SHA1 digest (20), EventSize, Event = TCG_EfiSpecIDEvent */
  if (n < 32 || le32(b + 28) > n - 32) TCGLOG_FAIL(TCGLOG_E_HDR_CUT, "PCR 7 event log: header cut");
  { const unsigned char *e = b + 32; uint32_t hs = le32(b + 28); o = 32 + (size_t)hs;
    if (le32(b + 4) != EV_NO_ACTION || hs < 28 || memcmp(e, "Spec ID Event03", 16)) TCGLOG_FAIL(TCGLOG_E_NOT_AGILE, "PCR 7 event log: not crypto-agile (no Spec ID Event03)");
    na = le32(e + 24);
    if (na == 0 || na > TCGLOG_MAX_ALGS || hs < 28 + 4 * na) TCGLOG_FAIL(TCGLOG_E_NALGS, "PCR 7 event log: %u algorithms", na);
    int have = 0;
    for (uint32_t i = 0; i < na; i++) {
      alg[i] = (uint16_t)(e[28 + 4 * i] | e[29 + 4 * i] << 8); dsz[i] = (uint16_t)(e[30 + 4 * i] | e[31 + 4 * i] << 8);
      if (dsz[i] == 0 || dsz[i] > 64 || (alg[i] == TCGLOG_ALG_SHA256 && dsz[i] != 32)) TCGLOG_FAIL(TCGLOG_E_DIGEST_SIZE, "PCR 7 event log: digest size %u of algorithm 0x%x", dsz[i], alg[i]);
      if (alg[i] == TCGLOG_ALG_SHA256) have = 1;
    }
    if (!have) TCGLOG_FAIL(TCGLOG_E_NO_SHA256, "PCR 7 event log: no SHA-256"); }
  /* TCG_PCR_EVENT2: PCRIndex, EventType, TPML_DIGEST_VALUES (count, {alg, digest}...), EventSize, Event. Every step checks
     what is left of the buffer first, so the walk can only end at n */
  for (unsigned k = 1; o < n; k++) {
    if (n - o < 12) TCGLOG_FAIL(TCGLOG_E_EV_HEAD_CUT, "PCR 7 event log: event %u cut", k);
    uint32_t pcr = le32(b + o), type = le32(b + o + 4), cnt = le32(b + o + 8); o += 12;
    if (cnt == 0 || cnt > na) TCGLOG_FAIL(TCGLOG_E_DIGEST_COUNT, "PCR 7 event log: event %u has %u digests", k, cnt);
    const unsigned char *d256 = NULL;
    for (uint32_t i = 0; i < cnt; i++) {
      if (n - o < 2) TCGLOG_FAIL(TCGLOG_E_ALG_CUT, "PCR 7 event log: event %u cut", k);
      uint16_t a = (uint16_t)(b[o] | b[o + 1] << 8); o += 2; uint32_t j = 0;
      while (j < na && alg[j] != a) j++;
      if (j == na) TCGLOG_FAIL(TCGLOG_E_ALG_UNKNOWN, "PCR 7 event log: event %u: algorithm 0x%x not in the Spec ID event", k, a);
      if (n - o < dsz[j]) TCGLOG_FAIL(TCGLOG_E_DIGEST_CUT, "PCR 7 event log: event %u cut", k);
      if (a == TCGLOG_ALG_SHA256) { if (d256) TCGLOG_FAIL(TCGLOG_E_TWO_SHA256, "PCR 7 event log: event %u: two SHA-256 digests", k); d256 = b + o; }
      o += dsz[j];
    }
    if (n - o < 4 || le32(b + o) > n - o - 4) TCGLOG_FAIL(TCGLOG_E_SIZE_CUT, "PCR 7 event log: event %u cut", k);
    uint32_t es = le32(b + o); const unsigned char *e = b + o + 4; o += 4 + (size_t)es;
    if (pcr == 7 && type != EV_NO_ACTION) {
      if (!d256) TCGLOG_FAIL(TCGLOG_E_PCR7_NO_SHA256, "PCR 7 event log: event %u has no SHA-256 digest", k);
      if (type == EV_EFI_VARIABLE_DRIVER_CONFIG) {
        /* UEFI_VARIABLE_DATA: VariableName (GUID), UnicodeNameLength, VariableDataLength (UINT64, in CHAR16 / bytes), name, data */
        if (es < 32) TCGLOG_FAIL(TCGLOG_E_UVD_CUT, "PCR 7 event log: event %u: UEFI_VARIABLE_DATA cut", k);
        uint64_t nl = le64(e + 16), dl = le64(e + 24);
        if (nl > (es - 32) / 2 || dl != es - 32 - 2 * nl) TCGLOG_FAIL(TCGLOG_E_UVD_LENGTHS, "PCR 7 event log: event %u: UEFI_VARIABLE_DATA lengths do not add up", k);
      }
    }
    if (nev == cap) {
      size_t nc = cap ? cap * 2 : 64; struct tcglog_ev *ne = realloc(ev, nc * sizeof *ev);
      if (!ne) TCGLOG_FAIL(TCGLOG_E_NOMEM, "PCR 7 event log: out of memory");
      ev = ne; cap = nc;
    }
    ev[nev++] = (struct tcglog_ev){k, pcr, type, d256, e, es};
    if (cb) {
      if (wsz) why[0] = 0;
      if (cb(&ev[nev - 1], ctx, why, wsz)) {
        if (wsz && !why[0]) snprintf(why, wsz, "PCR 7 event log: event %u refused", k);
        *err = TCGLOG_E_CALLER; free(ev); return -1; }
    }
  }
#undef TCGLOG_FAIL
  *evp = ev; *nevp = nev; return 0;
}

/* A PCR 7 EV_EFI_VARIABLE_DRIVER_CONFIG event of tcglog_parse (lengths checked there) of the variable guid/name16
   (UTF-16LE, nl CHAR16): 1 and *data / *dl the variable data; 0 for any other event */
static int tcglog_var(const struct tcglog_ev *e, const unsigned char guid[16], const unsigned char *name16, uint64_t nl,
                      const unsigned char **data, uint64_t *dl) {
  if (e->pcr != 7 || e->type != EV_EFI_VARIABLE_DRIVER_CONFIG) return 0;
  if (memcmp(e->data, guid, 16) || le64(e->data + 16) != nl || memcmp(e->data + 32, name16, 2 * nl)) return 0;
  if (data) *data = e->data + 32 + 2 * nl;
  if (dl) *dl = le64(e->data + 24);
  return 1;
}

struct tcglog_subst {
  const char *label;                 /* for the text: "db", "dbx" */
  const unsigned char *guid, *name16;
  uint64_t namelen;                  /* name length in CHAR16 */
  const unsigned char *data;         /* the variable data the firmware will measure */
  size_t len;
};

/* out = the SHA-256 PCR 7 of the events of tcglog_parse, with the substitutions s[0..ns-1]; 0, or -1 with *err / why
   (TCGLOG_E_SUBST_DUP, TCGLOG_E_SUBST_COUNT, TCGLOG_E_NOMEM) */
static int tcglog_replay7(const struct tcglog_ev *ev, size_t nev, const struct tcglog_subst *s, size_t ns, unsigned char out[32],
                          enum tcglog_err *err, char *why, size_t wsz) {
  *err = TCGLOG_OK;
  for (size_t j = 0; j < ns; j++)
    for (size_t q = 0; q < j; q++)
      if (!memcmp(s[q].guid, s[j].guid, 16) && s[q].namelen == s[j].namelen && !memcmp(s[q].name16, s[j].name16, 2 * s[j].namelen)) {
        *err = TCGLOG_E_SUBST_DUP; snprintf(why, wsz, "PCR 7 event log: %s substituted twice", s[j].label); return -1; }
  for (size_t j = 0; j < ns; j++) {
    unsigned c = 0;
    for (size_t i = 0; i < nev; i++) c += (unsigned)tcglog_var(&ev[i], s[j].guid, s[j].name16, s[j].namelen, NULL, NULL);
    if (c != 1) { *err = TCGLOG_E_SUBST_COUNT; snprintf(why, wsz, "PCR 7 event log: %u DRIVER_CONFIG events of %s (want 1)", c, s[j].label); return -1; }
  }
  unsigned char p7[32], x[64]; memset(p7, 0, 32);
  for (size_t i = 0; i < nev; i++) {
    const struct tcglog_ev *e = &ev[i];
    if (e->pcr != 7 || e->type == EV_NO_ACTION) continue;
    unsigned char d[32]; memcpy(d, e->d256, 32);
    for (size_t j = 0; j < ns; j++) {
      if (!tcglog_var(e, s[j].guid, s[j].name16, s[j].namelen, NULL, NULL)) continue;
      size_t m = 32 + 2 * s[j].namelen + s[j].len; unsigned char *u = malloc(m);
      if (!u) { *err = TCGLOG_E_NOMEM; snprintf(why, wsz, "PCR 7 event log: out of memory"); return -1; }
      memcpy(u, s[j].guid, 16);
      for (int q = 0; q < 8; q++) { u[16 + q] = (unsigned char)(s[j].namelen >> (8 * q)); u[24 + q] = (unsigned char)((uint64_t)s[j].len >> (8 * q)); }
      memcpy(u + 32, s[j].name16, 2 * s[j].namelen); if (s[j].len) memcpy(u + 32 + 2 * s[j].namelen, s[j].data, s[j].len);
      sha256(u, m, d); free(u);
    }
    memcpy(x, p7, 32); memcpy(x + 32, d, 32); sha256(x, 64, p7);
  }
  memcpy(out, p7, 32); return 0;
}

/* out = the SHA-256 value of PCR <pcr> the events of tcglog_parse extend to; 0, or -1 with *err / why (unused: the
   tests of the parser include this header without calling it) */
__attribute__((unused)) static int tcglog_replay(const struct tcglog_ev *ev, size_t nev, uint32_t pcr, unsigned char out[32], enum tcglog_err *err, char *why, size_t wsz) {
  unsigned char p[32], x[64]; memset(p, 0, 32); *err = TCGLOG_OK;
  for (size_t i = 0; i < nev; i++) {
    const struct tcglog_ev *e = &ev[i];
    if (e->pcr != pcr || e->type == EV_NO_ACTION) continue;
    if (!e->d256) { *err = TCGLOG_E_PCR_NO_SHA256; snprintf(why, wsz, "PCR %u event log: event %u has no SHA-256 digest", pcr, e->k); return -1; }
    memcpy(x, p, 32); memcpy(x + 32, e->d256, 32); sha256(x, 64, p);
  }
  memcpy(out, p, 32); return 0;
}
#endif
