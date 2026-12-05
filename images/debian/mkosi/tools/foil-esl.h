/* SPDX-License-Identifier: Apache-2.0
 * EFI signature lists and the shape of an authenticated variable, header-only, no library, no I/O: parsing only.
 *
 * esl_parse          an EFI_SIGNATURE_LIST chain, fail-closed: each refusal has its own code (enum efivar_err) and text.
 * auth2_payload      the signature lists of an EFI_VARIABLE_AUTHENTICATION_2 buffer (a .auth file): EFI_TIME, then a
 *                    WIN_CERTIFICATE_UEFI_GUID of type PKCS7, then the lists. Only the shape is checked here; the firmware
 *                    checks the signature.
 * Used by foil-efivar.h (the write of dbx) and by foil-dbxhist.h (the dbx history read at unlock), so that a reader of
 * the lists does not compile the write path in. Needs foil-tcglog.h (le32). */
#ifndef FOIL_ESL_H
#define FOIL_ESL_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "foil-tcglog.h"

/* EFI_CERT_TYPE_PKCS7_GUID 4aafd29d-68df-49ee-8aa9-347d375665a7, little-endian bytes */
static const unsigned char EFI_CERT_TYPE_PKCS7_GUID[16] = {0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7};

enum efivar_err {
  EFIVAR_E_OK = 0,
  ESL_E_HDR_CUT,           /* fewer than 28 bytes left for an EFI_SIGNATURE_LIST header */
  ESL_E_LIST_SIZE,         /* SignatureListSize smaller than the header + SignatureHeaderSize */
  ESL_E_SIG_SIZE,          /* SignatureSize below 16 (the SignatureOwner alone) */
  ESL_E_BODY,              /* the body is not a whole number of SignatureSize entries */
  ESL_E_PAST_END,          /* SignatureListSize runs past the buffer */
  ESL_E_EMPTY,             /* a list without entries */
  AUTH_E_CUT,              /* shorter than EFI_TIME + WIN_CERTIFICATE_UEFI_GUID */
  AUTH_E_LENGTH,           /* dwLength below the WIN_CERTIFICATE_UEFI_GUID header or past the buffer */
  AUTH_E_REVISION,         /* wRevision not 0x0200 */
  AUTH_E_TYPE,             /* wCertificateType not WIN_CERT_TYPE_EFI_GUID */
  AUTH_E_CERT_TYPE,        /* CertType not EFI_CERT_TYPE_PKCS7_GUID */
  EFIVAR_E_NOMEM,
  EFIVAR_E_COUNT
};

/* ---- signature lists ------------------------------------------------------------------------------------------------ */
struct esl_list { const unsigned char *type, *hdr, *body; uint32_t hsz, ssz, n; };

/* every list of b[0..n) into *out (malloc'd, *nout lists); 0, or -1 with *err / why. An empty buffer is no list. */
static int esl_parse(const unsigned char *b, size_t n, struct esl_list **out, size_t *nout, enum efivar_err *err, char *why, size_t wsz) {
  struct esl_list *l = NULL; size_t nl = 0, cap = 0, off = 0;
  *out = NULL; *nout = 0; *err = EFIVAR_E_OK;
#define ESL_FAIL(code, ...) do { *err = (code); snprintf(why, wsz, __VA_ARGS__); free(l); return -1; } while (0)
  while (off < n) {
    if (n - off < 28) ESL_FAIL(ESL_E_HDR_CUT, "signature list %zu: header cut", nl + 1);
    uint32_t lsz = le32(b + off + 16), hsz = le32(b + off + 20), ssz = le32(b + off + 24);
    if ((uint64_t)lsz < 28u + (uint64_t)hsz) ESL_FAIL(ESL_E_LIST_SIZE, "signature list %zu: size %u below its header", nl + 1, lsz);
    if (ssz < 16) ESL_FAIL(ESL_E_SIG_SIZE, "signature list %zu: signature size %u", nl + 1, ssz);
    if (lsz > n - off) ESL_FAIL(ESL_E_PAST_END, "signature list %zu: size %u past the data", nl + 1, lsz);
    uint32_t body = lsz - 28 - hsz;
    if (body % ssz) ESL_FAIL(ESL_E_BODY, "signature list %zu: %u bytes are not whole entries of %u", nl + 1, body, ssz);
    if (!body) ESL_FAIL(ESL_E_EMPTY, "signature list %zu: no entries", nl + 1);
    if (nl == cap) {
      size_t nc = cap ? 2 * cap : 8; struct esl_list *x = realloc(l, nc * sizeof *x);
      if (!x) ESL_FAIL(EFIVAR_E_NOMEM, "signature lists: out of memory");
      l = x; cap = nc;
    }
    l[nl++] = (struct esl_list){b + off, b + off + 28, b + off + 28 + hsz, hsz, ssz, body / ssz};
    off += lsz;
  }
#undef ESL_FAIL
  *out = l; *nout = nl; return 0;
}

/* the lists of an EFI_VARIABLE_AUTHENTICATION_2 buffer: *pl / *plen point into a; 0, or -1 with *err / why */
static int auth2_payload(const unsigned char *a, size_t n, const unsigned char **pl, size_t *plen, enum efivar_err *err, char *why, size_t wsz) {
  *err = EFIVAR_E_OK; *pl = NULL; *plen = 0;
  if (n < 16 + 24) { *err = AUTH_E_CUT; snprintf(why, wsz, "authenticated variable: %zu bytes, cut", n); return -1; }
  uint32_t dw = le32(a + 16); uint16_t rev = (uint16_t)(a[20] | a[21] << 8), typ = (uint16_t)(a[22] | a[23] << 8);
  if (dw < 24 || dw > n - 16) { *err = AUTH_E_LENGTH; snprintf(why, wsz, "authenticated variable: certificate length %u", dw); return -1; }
  if (rev != 0x0200) { *err = AUTH_E_REVISION; snprintf(why, wsz, "authenticated variable: certificate revision 0x%04x", rev); return -1; }
  if (typ != 0x0EF1) { *err = AUTH_E_TYPE; snprintf(why, wsz, "authenticated variable: certificate type 0x%04x", typ); return -1; }
  if (memcmp(a + 24, EFI_CERT_TYPE_PKCS7_GUID, 16)) { *err = AUTH_E_CERT_TYPE; snprintf(why, wsz, "authenticated variable: certificate is not PKCS7"); return -1; }
  *pl = a + 16 + dw; *plen = n - 16 - dw; return 0;
}

#endif
