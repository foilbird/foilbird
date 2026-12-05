/* SPDX-License-Identifier: Apache-2.0
 * Unit test of the var partition lookup of foil-var-bind (var_partitions, part_resolve, the start of create and unlock),
 * built and run by mkosi.build on every build; FAIL fails the build, the binary never goes into the image.
 *
 * The disks: a fake sysfs tree ./gt/cNN/sys (<disk>/{dev,uevent}, <disk>/<child>/{partition,start,size,dev,uevent}, and the
 * top level links <child> -> <disk>/<child> as in /sys/class/block) and their nodes ./gt/cNN/dev/<disk>, regular files
 * holding the disk image (foil-var-bind accepts a regular file as a disk node only when built with FOIL_VAR_BIND_TEST).
 * The images: protective MBR + primary and backup GPT (128 entries of 128 bytes, CRC32 of header and array) written here;
 * a wrong image makes libblkid see no GPT, so the positive cases also check the writer. The real libblkid reads them;
 * failures of libblkid calls are injected through -Wl,--wrap (mkosi.build). Not covered here (VM): part_node (a real
 * /dev node and its rdev), the rdev check of a disk node.
 * create's var= (absent/present/unknown) at each exit: the TPM state and systemd-repart are replaced through the two test
 * calls of foil-var-bind (t_nv_state, t_repart); a fake repart may write a var partition or break the tree.
 * Last line "GPTTEST PASS <passed>/<cases>" or "GPTTEST FAIL ..."; exit 0 only on PASS. Runs in an empty working dir. */
#define FOIL_VAR_BIND_TEST
#define REPORT_DIR "./gt/run"
#define FOIL_TPM_DEVICE "./gt/no-tpmrm0"
#define FOIL_PCR_SIG_JSON "./gt/no-tpm2-pcr-signature.json"
#define FOIL_PCR_KEY_FILE "./gt/no-pcr-key.pem"
#define FOIL_PCR_KEYS_DIR "./gt/no-pcr-keys"
#define FOIL_EVENTLOG "./gt/eventlog"
#define FOIL_EFIVARS_DIR "./gt/efivars"
#define FOIL_SB_DIR "./gt/sb"
static char g_sys[256], g_dev[256];
#define FOIL_SYSFS_BLOCK g_sys
#define FOIL_DEV_DIR g_dev
#include "foil-var-bind.c"

/* ---- injected libblkid failures ---- */
static const char *g_inj;
static int inj(const char *n) { return g_inj && !strcmp(g_inj, n); }
blkid_probe __real_blkid_new_probe(void);
blkid_probe __wrap_blkid_new_probe(void) { return inj("new_probe") ? NULL : __real_blkid_new_probe(); }
int __real_blkid_probe_set_device(blkid_probe pr, int fd, blkid_loff_t off, blkid_loff_t size);
int __wrap_blkid_probe_set_device(blkid_probe pr, int fd, blkid_loff_t off, blkid_loff_t size) {
  return inj("set_device") ? -1 : __real_blkid_probe_set_device(pr, fd, off, size);
}
int __real_blkid_do_safeprobe(blkid_probe pr);
int __wrap_blkid_do_safeprobe(blkid_probe pr) {
  if (inj("safeprobe-1")) return -1;
  if (inj("safeprobe-2")) return -2;
  return __real_blkid_do_safeprobe(pr);
}
blkid_partlist __real_blkid_probe_get_partitions(blkid_probe pr);
blkid_partlist __wrap_blkid_probe_get_partitions(blkid_probe pr) { return inj("get_partitions") ? NULL : __real_blkid_probe_get_partitions(pr); }
int __real_blkid_partition_get_partno(blkid_partition par);
int __wrap_blkid_partition_get_partno(blkid_partition par) { return inj("get_partno") ? -1 : __real_blkid_partition_get_partno(par); }

/* ---- checks ---- */
static int passed, cases;
static void check(int ok, const char *t) { cases++; if (ok) passed++; else printf("FAIL %s\n", t); }

/* ---- image writer ---- */
#define SECT 512
#define NSECT 16384   /* 8 MiB */
#define F_NO_PMBR 1
#define F_BAD_PRIMARY 2
#define F_MBR 4
#define F_EMPTY 8
#define F_NVME 16
static uint32_t crc32b(const unsigned char *p, size_t n) {
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; i++) { c ^= p[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & -(c & 1u)); }
  return ~c;
}
static void p32(unsigned char *b, uint32_t v) { for (int i = 0; i < 4; i++) b[i] = v >> (8 * i); }
static void p64(unsigned char *b, uint64_t v) { for (int i = 0; i < 8; i++) b[i] = v >> (8 * i); }
struct gp { const char *name; const uint16_t *u16; int nu; uint64_t first, last; };
static void gpt_hdr(unsigned char *h, uint64_t my, uint64_t alt, uint64_t entlba, uint32_t ecrc) {
  memcpy(h, "EFI PART", 8); p32(h + 8, 0x00010000); p32(h + 12, 92); p32(h + 16, 0);
  p64(h + 24, my); p64(h + 32, alt); p64(h + 40, 34); p64(h + 48, NSECT - 34);
  for (int i = 0; i < 16; i++) h[56 + i] = 0xA0 + i;
  p64(h + 72, entlba); p32(h + 80, 128); p32(h + 84, 128); p32(h + 88, ecrc);
  p32(h + 16, crc32b(h, 92));
}
static int write_image(const char *path, const struct gp *g, int ng, int flags) {
  unsigned char *img = calloc(NSECT, SECT); if (!img) return -1;
  if (flags & F_MBR) {
    unsigned char *e = img + 446; e[4] = 0x83; p32(e + 8, 2048); p32(e + 12, 4096); img[510] = 0x55; img[511] = 0xAA;
  } else if (!(flags & F_EMPTY)) {
    if (!(flags & F_NO_PMBR)) {
      unsigned char *e = img + 446; e[1] = 0; e[2] = 2; e[3] = 0; e[4] = 0xEE; e[5] = e[6] = e[7] = 0xFF;
      p32(e + 8, 1); p32(e + 12, NSECT - 1); img[510] = 0x55; img[511] = 0xAA;
    }
    static unsigned char ents[128 * 128];
    memset(ents, 0, sizeof ents);
    static const unsigned char linux_fs[16] = {0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};
    for (int i = 0; i < ng; i++) {
      unsigned char *e = ents + 128 * i;
      memcpy(e, linux_fs, 16);
      for (int k = 0; k < 16; k++) e[16 + k] = (unsigned char)(0x10 * (i + 1) + k);
      p64(e + 32, g[i].first); p64(e + 40, g[i].last);
      if (g[i].u16) for (int k = 0; k < g[i].nu && k < 36; k++) { e[56 + 2 * k] = g[i].u16[k] & 0xff; e[57 + 2 * k] = g[i].u16[k] >> 8; }
      else for (int k = 0; g[i].name[k] && k < 36; k++) e[56 + 2 * k] = (unsigned char)g[i].name[k];
    }
    uint32_t ec = crc32b(ents, sizeof ents);
    memcpy(img + 2 * SECT, ents, sizeof ents);
    memcpy(img + (uint64_t)(NSECT - 33) * SECT, ents, sizeof ents);
    gpt_hdr(img + SECT, 1, NSECT - 1, 2, ec);
    gpt_hdr(img + (uint64_t)(NSECT - 1) * SECT, NSECT - 1, 1, NSECT - 33, ec);
    if (flags & F_BAD_PRIMARY) img[SECT + 60] ^= 0xFF;   /* disk GUID byte: the header CRC no longer matches */
  }
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  int ok = fd >= 0 && write(fd, img, (size_t)NSECT * SECT) == (ssize_t)NSECT * SECT;
  if (fd >= 0) close(fd);
  free(img); return ok ? 0 : -1;
}

/* ---- fake sysfs ---- */
static int g_case;
static int g_setup_ok = 1;
static void wfile(const char *path, const char *s) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s)) g_setup_ok = 0;
  if (fd >= 0) close(fd);
}
static void mkd(const char *p) { if (mkdir(p, 0755) && errno != EEXIST) g_setup_ok = 0; }
static void new_case(void) {
  char r[64]; snprintf(r, sizeof r, "./gt/c%02d", ++g_case); mkd(r);
  snprintf(g_sys, sizeof g_sys, "%s/sys", r); snprintf(g_dev, sizeof g_dev, "%s/dev", r); mkd(g_sys); mkd(g_dev);
}
static void add_child(const char *disk, const char *child, int partno, long long start, long long size, int maj, int min) {
  char p[PATH_MAX], v[128];
  snprintf(p, sizeof p, "%s/%s/%s", g_sys, disk, child); mkd(p);
  snprintf(p, sizeof p, "%s/%s/%s/partition", g_sys, disk, child); snprintf(v, sizeof v, "%d\n", partno); wfile(p, v);
  snprintf(p, sizeof p, "%s/%s/%s/start", g_sys, disk, child); snprintf(v, sizeof v, "%lld\n", start); wfile(p, v);
  snprintf(p, sizeof p, "%s/%s/%s/size", g_sys, disk, child); snprintf(v, sizeof v, "%lld\n", size); wfile(p, v);
  snprintf(p, sizeof p, "%s/%s/%s/dev", g_sys, disk, child); snprintf(v, sizeof v, "%d:%d\n", maj, min); wfile(p, v);
  snprintf(p, sizeof p, "%s/%s/%s/uevent", g_sys, disk, child);
  snprintf(v, sizeof v, "MAJOR=%d\nMINOR=%d\nDEVNAME=%s\nDEVTYPE=partition\nPARTN=%d\n", maj, min, child, partno); wfile(p, v);
  char t[PATH_MAX]; snprintf(t, sizeof t, "%s/%s", disk, child); snprintf(p, sizeof p, "%s/%s", g_sys, child);
  if (symlink(t, p)) g_setup_ok = 0;
}
/* a disk with an image; kids: sysfs children for the GPT entries (0: none, as a loop device without partscan; MBR and
   empty disks get one child so that they are looked at) */
static void add_disk(const char *disk, int maj, const struct gp *g, int ng, int flags, int kids) {
  char p[PATH_MAX], v[128];
  snprintf(p, sizeof p, "%s/%s", g_sys, disk); mkd(p);
  snprintf(p, sizeof p, "%s/%s/queue", g_sys, disk); mkd(p);   /* a child without "partition" */
  snprintf(p, sizeof p, "%s/%s/dev", g_sys, disk); snprintf(v, sizeof v, "%d:0\n", maj); wfile(p, v);
  snprintf(p, sizeof p, "%s/%s/uevent", g_sys, disk); snprintf(v, sizeof v, "MAJOR=%d\nMINOR=0\nDEVNAME=%s\nDEVTYPE=disk\n", maj, disk); wfile(p, v);
  snprintf(p, sizeof p, "%s/%s", g_dev, disk); if (write_image(p, g, ng, flags)) g_setup_ok = 0;
  if (!kids) return;
  char c[96];
  if (flags & (F_MBR | F_EMPTY)) { snprintf(c, sizeof c, "%s1", disk); add_child(disk, c, 1, 2048, 4096, maj, 1); return; }
  for (int i = 0; i < ng; i++) {
    snprintf(c, sizeof c, (flags & F_NVME) ? "%sp%d" : "%s%d", disk, i + 1);
    add_child(disk, c, i + 1, (long long)g[i].first, (long long)(g[i].last - g[i].first + 1), maj, i + 1);
  }
}

static struct part ps[4];
static const char *vr;
static char why[512];
static int scan(void) { vr = NULL; why[0] = 0; memset(ps, 0, sizeof ps); return var_partitions(ps, 4, &vr, why, sizeof why); }
static int resolve0(void) { why[0] = 0; return part_resolve(&ps[0], why, sizeof why); }
/* the <key> line of the report file ("reason=", "var="), "" if none */
static void report_key(const char *key, char *out, size_t sz) {
  out[0] = 0; char *t = read_file(REPORT, NULL); if (!t) return;
  size_t kl = strlen(key);
  for (char *l = strtok(t, "\n"); l; l = strtok(NULL, "\n")) if (!strncmp(l, key, kl)) snprintf(out, sz, "%s", l + kl);
  free(t);
}
static void report_reason(char *out, size_t sz) { report_key("reason=", out, sz); }

/* stand-ins for the TPM state and systemd-repart of create */
static int fake_nv; static const char *fake_nv_reason;
static int f_nv_state(const char **reason, char *w, size_t wsz) {
  if (fake_nv == NV_ERROR) { *reason = fake_nv_reason; snprintf(w, wsz, "fake %s", fake_nv_reason); }
  return fake_nv;
}
/* the state call with Secure Boot off: the real sb_state on a PCR 7 event log with SecureBoot=0 (SHA-256 only, two PCR 7
   events: SecureBoot, separator; written by a separate python generator, 01.12), as tpm_nv_state calls it right after
   its PCR_Read */
static const unsigned char SBOFF_LOG[222] = {
  0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x53, 0x70, 0x65, 0x63, 0x20, 0x49, 0x44, 0x20, 0x45, 0x76, 0x65, 0x6e, 0x74, 0x30, 0x33, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x20, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
  0x80, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x11, 0x5a, 0xa8, 0x27, 0xdb, 0xcc, 0xfb, 0x44, 0xd2, 0x16, 0xad, 0x9e, 0xcf, 0xda, 0x56, 0xbd, 0xea,
  0x62, 0x0b, 0x86, 0x0a, 0x94, 0xbe, 0xd5, 0xb7, 0xa2, 0x7b, 0xba, 0x1c, 0x4d, 0x02, 0xd8, 0x35, 0x00, 0x00, 0x00, 0x61, 0xdf, 0xe4, 0x8b, 0xca,
  0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x53, 0x00, 0x65, 0x00, 0x63, 0x00, 0x75, 0x00, 0x72, 0x00, 0x65, 0x00, 0x42, 0x00, 0x6f, 0x00, 0x6f, 0x00, 0x74, 0x00, 0x00,
  0x07, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x00, 0xdf, 0x3f, 0x61, 0x98, 0x04, 0xa9, 0x2f, 0xdb, 0x40, 0x57,
  0x19, 0x2d, 0xc4, 0x3d, 0xd7, 0x48, 0xea, 0x77, 0x8a, 0xdc, 0x52, 0xbc, 0x49, 0x8c, 0xe8, 0x05, 0x24, 0xc0, 0x14, 0xb8, 0x11, 0x19, 0x04, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const char SBOFF_PCR7[] = "25f01af5d39925c6c7fbcee8819de8a4e9e422dd831a7bb5bd52b2762ea928f9";
static int f_nv_state_sboff(const char **reason, char *w, size_t wsz) {
  FILE *f = fopen(FOIL_EVENTLOG, "w"); if (f) { fwrite(SBOFF_LOG, 1, sizeof SBOFF_LOG, f); fclose(f); }
  unsigned char p7[32]; for (int i = 0; i < 32; i++) sscanf(SBOFF_PCR7 + 2 * i, "%2hhx", &p7[i]);
  return sb_state(p7, reason, w, wsz) ? NV_ERROR : NV_ABSENT;
}
enum { R_NOTHING, R_WRITE_VAR, R_BREAK_SYSFS };
static int fake_repart_rc, fake_repart_does, fake_repart_calls;
static const struct gp ESP, USR, VAR;
static int f_repart(char *const argv[]) {
  (void)argv; fake_repart_calls++;
  if (fake_repart_does == R_WRITE_VAR) { new_case(); struct gp g[] = {ESP, USR, VAR}; add_disk("tvda", 252, g, 3, 0, 1); }
  if (fake_repart_does == R_BREAK_SYSFS) snprintf(g_sys, sizeof g_sys, "./gt/no-such-sys");
  return fake_repart_rc;
}

static const struct gp ESP = {"esp", NULL, 0, 2048, 4095};
static const struct gp USR = {"usr", NULL, 0, 4096, 8191};
static const struct gp VAR = {"var", NULL, 0, 8192, 12287};
static const struct gp VAR2 = {"var", NULL, 0, 12288, 16000};

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (mkdir("./gt", 0755)) { printf("GPTTEST FAIL ./gt exists or cannot be made\n"); return 1; }
  mkd(REPORT_DIR);
  char t[1024], rr[64], rv[32]; int n;

  /* 1: no var */
  new_case(); { struct gp g[] = {ESP, USR}; add_disk("tvda", 252, g, 2, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "1 no var: n=%d why=%s", n, why); check(n == 0, t);
  /* 2: one var, resolved */
  new_case(); { struct gp g[] = {ESP, USR, VAR}; add_disk("tvda", 252, g, 3, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "2 one var: n=%d why=%s", n, why); check(n == 1 && ps[0].partno == 3 && !strcmp(ps[0].disk, "tvda"), t);
  snprintf(t, sizeof t, "2 resolve: %s", why);
  check(n == 1 && !resolve0() && !strcmp(ps[0].name, "tvda3") && !strcmp(ps[0].devname, "tvda3") && ps[0].maj == 252 && ps[0].min == 3 &&
        ps[0].start == 8192 && ps[0].size == 4096, t);
  check(g_test_regular_disk != NULL, "2 test-only node relaxation used (marker present in the test binary)");
  /* 3: two var on one disk */
  new_case(); { struct gp g[] = {ESP, VAR, VAR2}; add_disk("tvda", 252, g, 3, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "3 two var one disk: n=%d", n); check(n == 2, t);
  /* 4: near names. libblkid drops trailing white space (blkid_partition_set_utf8name -> blkid_rtrim_whitespace), as udev's
     by-partlabel does: "var ", "var\t", "var\n" are var; leading space, prefix, suffix, case, short are not */
  { static const char *const tw[] = {"var ", "var\t", "var\n"};
    for (int i = 0; i < 3; i++) {
      new_case(); { struct gp g[] = {ESP, {tw[i], NULL, 0, 8192, 12287}}; add_disk("tvda", 252, g, 2, 0, 1); }
      n = scan(); snprintf(t, sizeof t, "4a trailing white space %d is var: n=%d why=%s", i, n, why); check(n == 1 && ps[0].partno == 2, t);
    } }
  new_case(); { struct gp g[] = {{" var", NULL, 0, 2048, 4095}, {"xvar", NULL, 0, 4096, 6143}, {"var2", NULL, 0, 6144, 8191}, {"VAR", NULL, 0, 8192, 10239}, {"va", NULL, 0, 10240, 12287}};
    add_disk("tvda", 252, g, 5, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "4b ' var'/xvar/var2/VAR/va: n=%d why=%s", n, why); check(n == 0, t);
  new_case(); { struct gp g[] = {VAR, {"var ", NULL, 0, 12288, 16000}}; add_disk("tvda", 252, g, 2, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "4c var + 'var ' on one disk: n=%d", n); check(n == 2, t);
  snprintf(g_op, sizeof g_op, "unlock"); unlink(REPORT); n = do_unlock(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "4c unlock: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "two-var-partitions"), t);
  new_case(); { struct gp g[] = {ESP, {"var \t \n", NULL, 0, 8192, 12287}}; add_disk("tvda", 252, g, 2, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "4d 'var \\t \\n' (several trailing white space) is var: n=%d why=%s", n, why); check(n == 1 && ps[0].partno == 2, t);
  new_case(); { struct gp a[] = {ESP, {"var ", NULL, 0, 8192, 12287}}, b[] = {{"var\t", NULL, 0, 2048, 4095}};
    add_disk("tvda", 252, a, 2, 0, 1); add_disk("tvdb", 253, b, 1, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "4e 'var ' + 'var\\t' on two disks: n=%d", n); check(n == 2, t);
  unlink(REPORT); n = do_unlock(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "4e unlock: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "two-var-partitions"), t);
  /* 5: UTF-16 that the kernel folds to "var" (& 0x7f), and "var" NUL garbage */
  new_case(); { static const uint16_t oe[] = {0x00F6, 0x0061, 0x0072}, ovar[] = {0x0176, 0x0161, 0x0172};
    struct gp g[] = {{NULL, oe, 3, 2048, 4095}, {NULL, ovar, 3, 4096, 6143}}; add_disk("tvda", 252, g, 2, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "5a non-ASCII var-alikes: n=%d why=%s", n, why); check(n == 0, t);
  new_case(); { static const uint16_t vz[] = {'v', 'a', 'r', 0, 'x'}; struct gp g[] = {{NULL, vz, 5, 2048, 4095}}; add_disk("tvda", 252, g, 1, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "5b var NUL x: n=%d why=%s", n, why); check(n == 1, t);
  /* 6: var on the second disk; var on both */
  new_case(); { struct gp a[] = {ESP, USR}, b[] = {VAR}; add_disk("tvda", 252, a, 2, 0, 1); add_disk("tvdb", 253, b, 1, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "6a var on second disk: n=%d why=%s", n, why); check(n == 1 && !strcmp(ps[0].disk, "tvdb") && !resolve0() && !strcmp(ps[0].name, "tvdb1"), t);
  new_case(); { struct gp a[] = {ESP, VAR}, b[] = {VAR}; add_disk("tvda", 252, a, 2, 0, 1); add_disk("tvdb", 253, b, 1, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "6b var on both disks: n=%d", n); check(n == 2, t);
  /* 7: MBR disk, empty disk (each with a kernel partition) next to a GPT disk without var */
  new_case(); { struct gp a[] = {ESP}; add_disk("tvda", 252, a, 1, 0, 1); add_disk("tvdb", 253, NULL, 0, F_MBR, 1); add_disk("tvdc", 254, NULL, 0, F_EMPTY, 1); }
  n = scan(); snprintf(t, sizeof t, "7 MBR + empty disk: n=%d reason=%s why=%s", n, vr ? vr : "-", why); check(n == 0, t);
  /* 8: broken primary GPT, good backup -> found (as the kernel); no protective MBR -> no GPT */
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, F_BAD_PRIMARY, 1); }
  n = scan(); snprintf(t, sizeof t, "8a bad primary, backup: n=%d why=%s", n, why); check(n == 1, t);
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, F_NO_PMBR, 1); }
  n = scan(); snprintf(t, sizeof t, "8b no PMBR: n=%d why=%s", n, why); check(n == 0, t);
  /* 9: GPT with var but no kernel partitions (loop without partscan, dm): not looked at */
  new_case(); { struct gp g[] = {VAR}; add_disk("tloop0", 7, g, 1, 0, 0); }
  n = scan(); snprintf(t, sizeof t, "9 disk without children: n=%d", n); check(n == 0, t);
  /* 10: part_resolve */
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 0); add_child("tvda", "tvda1", 1, 2048, 2048, 252, 1); }
  n = scan(); snprintf(t, sizeof t, "10a var not in sysfs: n=%d resolve why=%s", n, why);
  check(n == 1 && resolve0() && strstr(why, "partition 2 of tvda not in sysfs"), t);
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 1); add_child("tvda", "tvdax", 2, 8192, 4096, 252, 9); }
  n = scan(); snprintf(t, sizeof t, "10b two entries with partition 2: why=%s", why); check(n == 1 && resolve0() && strstr(why, "2 entries with partition 2"), t);
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 0); add_child("tvda", "tvda1", 1, 2048, 2048, 252, 1);
    add_child("tvda", "tvda2", 2, 8192, 4000, 252, 2); }
  n = scan(); snprintf(t, sizeof t, "10c size mismatch: why=%s", why); check(n == 1 && resolve0() && strstr(why, "start/size 8192/4000 != GPT 8192/4096"), t);
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 0); add_child("tvda", "tvda1", 1, 2048, 2048, 252, 1);
    add_child("tvda", "tvda2", 2, 8200, 4096, 252, 2); }
  n = scan(); snprintf(t, sizeof t, "10d start mismatch: why=%s", why); check(n == 1 && resolve0() && strstr(why, "start/size 8200/4096"), t);
  new_case(); { struct gp g[] = {ESP, USR, VAR}; add_disk("tnvme0n1", 259, g, 3, F_NVME, 1); }
  n = scan(); snprintf(t, sizeof t, "10e nvme child names: n=%d why=%s", n, why); check(n == 1 && !resolve0() && !strcmp(ps[0].name, "tnvme0n1p3"), t);
  /* 11: disk node missing */
  new_case(); { struct gp g[] = {VAR}; add_disk("tvda", 252, g, 1, 0, 1); char p[PATH_MAX]; snprintf(p, sizeof p, "%s/tvda", g_dev); unlink(p); }
  n = scan(); snprintf(t, sizeof t, "11 disk node missing: n=%d reason=%s why=%s", n, vr ? vr : "-", why); check(n < 0 && vr && !strcmp(vr, "gpt-read") && why[0], t);
  /* 12: injected libblkid failures, var on the disk: each refuses; also when the failing disk is the second one */
  static const struct { const char *f, *reason; } I[] = {{"new_probe", "gpt-read"}, {"set_device", "gpt-read"}, {"safeprobe-1", "gpt-read"},
    {"safeprobe-2", "gpt-ambivalent"}, {"get_partitions", "gpt-read"}, {"get_partno", "gpt-read"}};
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 1); }
  for (size_t i = 0; i < sizeof I / sizeof I[0]; i++) {
    g_inj = I[i].f; n = scan(); g_inj = NULL;
    snprintf(t, sizeof t, "12 inject %s: n=%d reason=%s why=%s", I[i].f, n, vr ? vr : "-", why);
    check(n < 0 && vr && !strcmp(vr, I[i].reason) && why[0], t);
  }
  new_case(); { struct gp a[] = {VAR}, b[] = {ESP}; add_disk("tvda", 252, a, 1, 0, 1); add_disk("tvdb", 253, b, 1, 0, 1);
    char p[PATH_MAX]; snprintf(p, sizeof p, "%s/tvdb", g_dev); unlink(p); }
  n = scan(); snprintf(t, sizeof t, "12 var on disk 1, disk 2 unreadable: n=%d reason=%s", n, vr ? vr : "-"); check(n < 0 && vr && !strcmp(vr, "gpt-read"), t);
  /* 13: live control after the injections */
  new_case(); { struct gp g[] = {ESP, USR, VAR}; add_disk("tvda", 252, g, 3, 0, 1); }
  n = scan(); snprintf(t, sizeof t, "13 control after injections: n=%d why=%s", n, why); check(n == 1 && !resolve0(), t);

  /* 14: create and unlock up to the lookup (no repart, no TPM reached) */
  snprintf(g_op, sizeof g_op, "create");
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 0); add_child("tvda", "tvda1", 1, 2048, 2048, 252, 1); }
  unlink(REPORT); n = do_create(); report_reason(rr, sizeof rr);
  report_key("var=", rv, sizeof rv);
  snprintf(t, sizeof t, "14a create, var in GPT not in sysfs: rc=%d reason=%s var=%s", n, rr, rv); check(n != 0 && !strcmp(rr, "device") && !strcmp(rv, "present"), t);
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 1); }
  unlink(REPORT); n = do_create(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "14b create, var exists and resolves: rc=%d reason=%s", n, rr); check(n == 0 && !rr[0], t);
  unlink(REPORT); g_inj = "safeprobe-1"; n = do_create(); g_inj = NULL; report_reason(rr, sizeof rr);
  report_key("var=", rv, sizeof rv);
  snprintf(t, sizeof t, "14c create, libblkid fails: rc=%d reason=%s var=%s", n, rr, rv); check(n != 0 && !strcmp(rr, "gpt-read") && !strcmp(rv, "unknown"), t);
  snprintf(g_op, sizeof g_op, "unlock");
  new_case(); { struct gp g[] = {ESP, USR}; add_disk("tvda", 252, g, 2, 0, 1); }
  unlink(REPORT); n = do_unlock(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "14d unlock, no var: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "no-var-partition"), t);
  new_case(); { struct gp g[] = {VAR, VAR2}; add_disk("tvda", 252, g, 2, 0, 1); }
  unlink(REPORT); n = do_unlock(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "14e unlock, two var: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "two-var-partitions"), t);
  unlink(REPORT); g_inj = "safeprobe-2"; n = do_unlock(); g_inj = NULL; report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "14f unlock, ambivalent: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "gpt-ambivalent"), t);
  new_case(); { struct gp g[] = {ESP, VAR}; add_disk("tvda", 252, g, 2, 0, 0); add_child("tvda", "tvda1", 1, 2048, 2048, 252, 1);
    add_child("tvda", "tvda2", 2, 8192, 1, 252, 2); }
  unlink(REPORT); n = do_unlock(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "14g unlock, size mismatch: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "device"), t);
  snprintf(g_sys, sizeof g_sys, "./gt/no-such-sys");
  unlink(REPORT); n = do_unlock(); report_reason(rr, sizeof rr);
  snprintf(t, sizeof t, "14h unlock, no sysfs: rc=%d reason=%s", n, rr); check(n != 0 && !strcmp(rr, "sysfs"), t);

  /* 15: create's var= at each exit past the lookup. No var in the GPT before; t_nv_state / t_repart stand in */
  snprintf(g_op, sizeof g_op, "create");
  static const struct { const char *what; int nv; const char *nvr; int rc, does; const char *reason, *var; int repart; } V[] = {
    {"15a no TPM (the real state call, no device)", 99, NULL, 0, R_NOTHING, "no-tpm", "absent", 0},
    {"15b index without var", NV_PRESENT, NULL, 0, R_NOTHING, "index-without-var", "absent", 0},
    {"15c PCR 12 not empty", NV_ERROR, "pcr12", 0, R_NOTHING, "pcr12", "absent", 0},
    {"15d handle in use", NV_ERROR, "handle-in-use", 0, R_NOTHING, "handle-in-use", "absent", 0},
    {"15e repart rc=1, no var written", NV_ABSENT, NULL, 1, R_NOTHING, "repart", "absent", 1},
    {"15f repart rc=1 after writing var", NV_ABSENT, NULL, 1, R_WRITE_VAR, "repart", "present", 1},
    {"15g repart rc=1, count after it fails", NV_ABSENT, NULL, 1, R_BREAK_SYSFS, "repart", "unknown", 1},
    {"15h repart rc=0, no var", NV_ABSENT, NULL, 0, R_NOTHING, "no-var-partition", "absent", 1},
    {"15i repart rc=77 (no GPT), no var", NV_ABSENT, NULL, 77, R_NOTHING, "no-var-partition", "absent", 1},
    {"15j repart rc=0, count after it fails", NV_ABSENT, NULL, 0, R_BREAK_SYSFS, "sysfs", "unknown", 1},
  };
  for (size_t i = 0; i < sizeof V / sizeof V[0]; i++) {
    new_case(); { struct gp g[] = {ESP, USR}; add_disk("tvda", 252, g, 2, 0, 1); }
    t_nv_state = V[i].nv == 99 ? tpm_nv_state : f_nv_state; fake_nv = V[i].nv; fake_nv_reason = V[i].nvr;
    t_repart = f_repart; fake_repart_rc = V[i].rc; fake_repart_does = V[i].does; fake_repart_calls = 0;
    unlink(REPORT); n = do_create(); report_reason(rr, sizeof rr); report_key("var=", rv, sizeof rv);
    snprintf(t, sizeof t, "%s: rc=%d reason=%s var=%s repart=%d", V[i].what, n, rr, rv, fake_repart_calls);
    check(n != 0 && !strcmp(rr, V[i].reason) && !strcmp(rv, V[i].var) && fake_repart_calls == V[i].repart, t);
  }
  /* 15n Secure Boot off: the state call refuses with sb-off before systemd-repart; no var partition (absent, so
     foil-var-absent masks and nothing waits for the var devices) */
  new_case(); { struct gp g[] = {ESP, USR}; add_disk("tvda", 252, g, 2, 0, 1); }
  t_nv_state = f_nv_state_sboff; t_repart = f_repart; fake_repart_rc = 0; fake_repart_does = R_WRITE_VAR; fake_repart_calls = 0;
  unlink(REPORT); n = do_create(); report_reason(rr, sizeof rr); report_key("var=", rv, sizeof rv);
  { char dt[256]; report_key("detail=", dt, sizeof dt);
    snprintf(t, sizeof t, "15n Secure Boot off (real sb_state): rc=%d reason=%s var=%s repart=%d", n, rr, rv, fake_repart_calls);
    check(n != 0 && !strcmp(rr, "sb-off") && !strcmp(rv, "absent") && fake_repart_calls == 0 && strstr(dt, "Secure Boot is off"), t); }
  unlink(FOIL_EVENTLOG);
  /* 15k repart rc=0 writes var: past the count (the fake node is not a LUKS volume, part_node/binding_of refuse) the
     verdict is present */
  new_case(); { struct gp g[] = {ESP, USR}; add_disk("tvda", 252, g, 2, 0, 1); }
  t_nv_state = f_nv_state; fake_nv = NV_ABSENT; t_repart = f_repart; fake_repart_rc = 0; fake_repart_does = R_WRITE_VAR; fake_repart_calls = 0;
  unlink(REPORT); n = do_create(); report_reason(rr, sizeof rr); report_key("var=", rv, sizeof rv);
  snprintf(t, sizeof t, "15k repart rc=0 writes var: rc=%d reason=%s var=%s", n, rr, rv);
  check(n != 0 && (!strcmp(rr, "device") || !strcmp(rr, "header")) && !strcmp(rv, "present") && fake_repart_calls == 1, t);
  /* 15l unlock in the same boot keeps create's var= (absent from 15b), computes none of its own */
  new_case(); { struct gp g[] = {ESP, USR}; add_disk("tvda", 252, g, 2, 0, 1); }
  t_nv_state = f_nv_state; fake_nv = NV_PRESENT; unlink(REPORT); g_var[0] = 0; do_create();
  snprintf(g_op, sizeof g_op, "unlock"); g_var[0] = 0; n = do_unlock(); report_reason(rr, sizeof rr); report_key("var=", rv, sizeof rv);
  snprintf(t, sizeof t, "15l unlock after create: rc=%d reason=%s var=%s", n, rr, rv);
  check(n != 0 && !strcmp(rr, "no-var-partition") && !strcmp(rv, "absent"), t);
  /* 15m a var= of another boot is not carried */
  { FILE *f = fopen(REPORT, "w"); if (f) { fputs("boot_id=not-this-boot\nvar=absent\n", f); fclose(f); } }
  g_var[0] = 0; n = do_unlock(); report_key("var=", rv, sizeof rv);
  snprintf(t, sizeof t, "15m unlock, var= of another boot: var=%s", rv); check(n != 0 && !rv[0], t);
  t_nv_state = tpm_nv_state; t_repart = NULL;

  check(g_setup_ok, "fake tree and images written");
  printf("GPTTEST %s %d/%d\n", passed == cases ? "PASS" : "FAIL", passed, cases);
  return passed == cases ? 0 : 1;
}
