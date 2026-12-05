/* SPDX-License-Identifier: Apache-2.0
 * foil-var-bind: create /var at first boot and open it at every boot, both bound to the TPM of this node (docs
 * disk-encryption.md). A LUKS2 volume whose token passes the TPM policy is not enough: anyone who can write the disk and
 * seal against this TPM can plant one. The node therefore records the volume it created in an NV index of its TPM,
 * written only by the boot that created /var and write-locked right after, and opens only that volume.
 *
 * Both refuse unless Secure Boot is on by the PCR 7 event log of this boot (sb_state): the index policy holds the PCR 7
 * measured at create, so a node created under Secure Boot off would carry a policy anyone booting with it off meets.
 *   create  foil-repart.service, first boot. No var partition and no NV index: run systemd-repart (slot B, state, /var
 *           with the token policy of foil-tpm-policy.h), then define the index, write the binding of the new volume and
 *           write-lock it. An index without a var partition means this node was installed before: /var is NOT created
 *           (a reinstall clears the TPM or removes the index first). A taken handle refuses the same way.
 *   unlock  foil-var-unlock.service, every boot. Exactly one partition labelled var; its header is read and the volume
 *           opened through the same device (major:minor), never through two lookups by label. The index must exist with
 *           our attributes, be written and write-locked, carry the write policy computed from the CURRENT PCR 7 and the
 *           PCR key of one of the deployment's epochs, and hold the binding of this header. Only then are the TPM2
 *           tokens tried; after the open the dm-crypt device must sit on that partition.
 *
 * The binding: SHA-256 of "<LUKS2 UUID>\n<salt>:<digest>\n" of the first entry of the header's "digests" (the key
 * digest cryptsetup checks the volume key against on every open). Not secret.
 * Verdicts go to /run/foilbird/var-bind (root only; read by the agent for the cause of an unopened /var and, later, by
 * the first boot bridge) and one line on stdout. No shell: helpers are run with fork/exec. */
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
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tcti_device.h>
#include <blkid/blkid.h>

#include "foil-tpm-policy.h"
#include "foil-sha256.h"
#include "foil-tcglog.h"
#include "foil-esl.h"
#include "foil-dbxhist.h"

/* where the block devices are listed and their nodes live (the GPT test points both at a fake tree) */
#ifndef FOIL_SYSFS_BLOCK
#define FOIL_SYSFS_BLOCK "/sys/class/block"
#endif
#ifndef FOIL_DEV_DIR
#define FOIL_DEV_DIR "/dev"
#endif

/* efivarfs: a test build must point it at a temp dir (the tests never touch the firmware variables of the machine that
   builds or runs them); the product default is the kernel's */
#if defined(FOIL_VAR_BIND_TEST) && !defined(FOIL_EFIVARS_DIR)
#error "a test build of foil-var-bind must define FOIL_EFIVARS_DIR (a temp dir, never /sys/firmware)"
#endif
#ifndef FOIL_EFIVARS_DIR
#define FOIL_EFIVARS_DIR "/sys/firmware/efi/efivars"
#endif
/* the dbx history of the image (verity /usr, read-only, foil-dbxhist.h): FOIL_SB_DIR/dbx/<sha256>.auth. A test build
   points it at a temp dir */
#if defined(FOIL_VAR_BIND_TEST) && !defined(FOIL_SB_DIR)
#error "a test build of foil-var-bind must define FOIL_SB_DIR (a temp dir)"
#endif
#ifndef FOIL_SB_DIR
#define FOIL_SB_DIR "/usr/share/foilbird/secureboot"
#endif

#ifndef REPORT_DIR
#define REPORT_DIR "/run/foilbird"
#endif
#define REPORT REPORT_DIR "/var-bind"
#define MAPNAME "var"
/* token ids 0-7, not just one per live epoch: a power loss while a keyslot is wiped can leave its token behind with no
   keyslot, and cryptenroll gives the next enrolled token the next free id */
#define NTOKENS 8

static char g_op[16];
static char g_created[64], g_create[64];   /* create's lines, kept by unlock in the same boot */
/* create's var= line, also kept by unlock: whether a partition labelled var exists when create exits. absent: create
   counted none (before systemd-repart, or after it, also when repart failed); present: one or more; unknown: the count
   failed. Only absent lets the boot stop waiting for the var devices (foil-var-absent.service) */
static char g_var[16];
/* create's reason= when create refused (create_reason= in the report), also kept by unlock: the root of an unopened /var
   in this boot. Unlock writes its own reason= over the one of create; without this a create refused for pcr-sig (then
   no index) shows as unlock's no-index */
static char g_create_reason[40];
/* the SHA-256 PCR 12 as the last TPM step of this run read it (hex; "" when not read): in the report and the line, so
   a refusal pcr12 shows what was measured and a pass shows it empty */
static char g_pcr12[65];
/* unlock, after an open on the var partition: the token that opened /var, the hex SHA-256 of the DER
   SubjectPublicKeyInfo of its PCR key (its tpm2_pubkey; the SHA-256 of the DER whose base64 is a line of the deployment's
   epoch-keys list) and its key slots.
   In the report as opened_token=, opened_key=, opened_slots= for the readers of this boot (foil-var-epoch, the agent);
   a key or slots that cannot be read are left out, never guessed */
static char g_opened_token[8], g_opened_key[65], g_opened_slots[64];
/* the PCR 7 the index policy matched at unlock: "current" or "history:<lists cut>" (tpm_nv_check sets g_check_matched,
   do_unlock carries it into the report as matched=) */
static char g_matched[32], g_check_matched[32];

static void say(const char *fmt, ...) {
  va_list a; va_start(a, fmt); fputs("foil-var-bind: ", stdout); vprintf(fmt, a); putchar('\n'); va_end(a); fflush(stdout);
}

static char *read_file(const char *path, size_t *len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return NULL;
  struct stat s; if (fstat(fd, &s) || !S_ISREG(s.st_mode)) { close(fd); return NULL; }
  char *b = malloc(s.st_size + 1); size_t n = 0; ssize_t r;
  while (b && n < (size_t)s.st_size && (r = read(fd, b + n, s.st_size - n)) > 0) n += r;
  close(fd); if (!b || n != (size_t)s.st_size) { free(b); return NULL; }
  b[n] = 0; if (len) *len = n; return b;
}
/* first line of a small sysfs/proc file, newline stripped. One read(): their st_size says nothing (proc 0, sysfs 4096) */
static int read_line(const char *path, char *out, size_t sz) {
  int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return -1;
  ssize_t r = read(fd, out, sz - 1); close(fd); if (r <= 0) return -1;
  out[r] = 0; out[strcspn(out, "\n")] = 0; return out[0] ? 0 : -1;
}

/* run argv; stdout captured into *out (NUL-terminated, malloc'd) unless out is NULL; stderr goes to the journal */
/* Out of memory: the captured output is dropped (*out stays NULL) and the result is -1, the child is still reaped. */
static int run(char *const argv[], char **out) {
  int fd[2]; if (out) { *out = NULL; if (pipe(fd)) return -1; }
  pid_t p = fork();
  if (p < 0) { if (out) { close(fd[0]); close(fd[1]); } return -1; }
  if (p == 0) {
    if (out) { dup2(fd[1], 1); close(fd[0]); close(fd[1]); }
    execv(argv[0], argv); _exit(127);
  }
  int oom = 0;
  if (out) {
    close(fd[1]); size_t n = 0, cap = 8192; char *b = malloc(cap); ssize_t r;
    if (!b) oom = 1;
    while (!oom && (r = read(fd[0], b + n, cap - n - 1)) > 0) {
      n += r;
      if (cap - n < 4096) { char *nb = realloc(b, cap * 2); if (!nb) { oom = 1; break; } b = nb; cap *= 2; }
    }
    close(fd[0]);   /* a child still writing gets EPIPE */
    if (oom) free(b); else { b[n] = 0; *out = b; }
  }
  int st; if (waitpid(p, &st, 0) < 0 || oom) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static void hex(const unsigned char *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); }

/* ---- the report ---- */
/* A report value as one line of printable ASCII: control bytes (\n, \r, ...), DEL, bytes >= 0x80 (a partition name,
   header fields, strerror) and the backslash itself become \xHH, so no value can end its line and start a key of its own
   for the readers of the report (the agent, foil-var-epoch), and a text "\x0a" in a name stays apart from an escaped
   newline. line_unsafe is its inverse: the values read back from the report (load_create_lines) are stored raw and
   escaped once when written again. */
static void line_safe(const char *s, char *out, size_t sz) {
  size_t o = 0;
  for (; *s && o + 5 < sz; s++) {
    unsigned char c = (unsigned char)*s;
    if (c < 0x20 || c >= 0x7f || c == '\\') o += (size_t)snprintf(out + o, sz - o, "\\x%02x", c); else out[o++] = (char)c;
  }
  out[o] = 0;
}
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static void line_unsafe(const char *s, char *out, size_t sz) {   /* \xHH -> the byte; anything else as it is */
  size_t o = 0;
  while (*s && o + 1 < sz) {
    int h, l;
    if (s[0] == '\\' && s[1] == 'x' && (h = hexval(s[2])) >= 0 && (l = hexval(s[3])) >= 0) { out[o++] = (char)(h * 16 + l); s += 4; }
    else out[o++] = *s++;
  }
  out[o] = 0;
}
/* /run/foilbird/var-bind: boot_id, created=, create=, var= and create_reason= (create), pcr12= (the PCR 12 read by this
   step), binding= and reason= (the last verdict), open= (unlock), opened_token=, opened_key=, opened_slots= (unlock,
   opened), detail=. A file of another boot is ignored (tmpfs, but the boot id makes it explicit for the readers). */
static void boot_id(char *out, size_t sz) { if (read_line("/proc/sys/kernel/random/boot_id", out, sz)) snprintf(out, sz, "unknown"); }
static void load_create_lines(void) {
  char *t = read_file(REPORT, NULL), bid[64], fb[64] = ""; if (!t) return;
  boot_id(bid, sizeof bid);
  for (char *l = strtok(t, "\n"); l; l = strtok(NULL, "\n")) {
    if (!strncmp(l, "boot_id=", 8)) snprintf(fb, sizeof fb, "%s", l + 8);
    else if (!strncmp(l, "created=", 8)) line_unsafe(l + 8, g_created, sizeof g_created);
    else if (!strncmp(l, "create=", 7)) line_unsafe(l + 7, g_create, sizeof g_create);
    else if (!strncmp(l, "var=", 4)) line_unsafe(l + 4, g_var, sizeof g_var);
    else if (!strncmp(l, "create_reason=", 14)) line_unsafe(l + 14, g_create_reason, sizeof g_create_reason);
  }
  if (strcmp(fb, bid)) g_created[0] = g_create[0] = g_var[0] = g_create_reason[0] = 0;
  free(t);
}
static void kv(FILE *f, const char *k, const char *v) { char b[4096]; line_safe(v, b, sizeof b); fprintf(f, "%s=%s\n", k, b); }
static void report(const char *binding, const char *reason, const char *open_res, const char *fmt, ...) {
  char raw[1024], d[4096], bid[64]; va_list a; va_start(a, fmt); vsnprintf(raw, sizeof raw, fmt, a); va_end(a);
  line_safe(raw, d, sizeof d);
  if (!strcmp(g_op, "create") && reason) snprintf(g_create_reason, sizeof g_create_reason, "%s", reason);
  boot_id(bid, sizeof bid);
  mkdir(REPORT_DIR, 0755);
  char t[PATH_MAX]; snprintf(t, sizeof t, "%s.tmp", REPORT);
  int fd = open(t, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd >= 0) {
    FILE *f = fdopen(fd, "w");
    if (f) {
      kv(f, "boot_id", bid);
      if (g_created[0]) kv(f, "created", g_created);
      if (g_create[0]) kv(f, "create", g_create);
      if (g_var[0]) kv(f, "var", g_var);
      if (g_create_reason[0]) kv(f, "create_reason", g_create_reason);
      if (g_pcr12[0]) kv(f, "pcr12", g_pcr12);
      if (binding) kv(f, "binding", binding);
      if (reason) kv(f, "reason", reason);
      if (open_res) kv(f, "open", open_res);
      if (g_opened_token[0]) kv(f, "opened_token", g_opened_token);
      if (g_opened_key[0]) kv(f, "opened_key", g_opened_key);
      if (g_opened_slots[0]) kv(f, "opened_slots", g_opened_slots);
      if (g_matched[0]) kv(f, "matched", g_matched);
      kv(f, "detail", raw);   /* escaped once here; d is the escaped form for the journal line */
      if (fclose(f) == 0) rename(t, REPORT); else unlink(t);
    } else { close(fd); unlink(t); }
  }
  /* create's own line is unchanged; unlock adds create_reason= of this boot's create when create refused */
  int cr = strcmp(g_op, "create") && g_create_reason[0];
  say("%s: binding=%s%s%s%s%s%s%s%s%s%s%s: %s", g_op, binding ? binding : "-", reason ? " reason=" : "", reason ? reason : "",
      g_var[0] ? " var=" : "", g_var, open_res ? " open=" : "", open_res ? open_res : "", g_pcr12[0] ? " pcr12=" : "", g_pcr12,
      cr ? " create_reason=" : "", cr ? g_create_reason : "", d);
}

/* ---- the var partition ---- */
/* a var partition: found in the GPT of <disk> as entry <partno> (start/size in 512-byte sectors); name/devname/maj:min
   are those of its sysfs entry, filled by part_resolve */
struct part { char disk[256]; int partno; long long start, size; char name[256], devname[64]; unsigned maj, min; };
/* DEVNAME= of a sysfs uevent file; "" when absent */
static void uevent_devname(const char *path, char *out, size_t sz) {
  char ue[4096] = ""; out[0] = 0;
  int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return;
  ssize_t r = read(fd, ue, sizeof ue - 1); close(fd); if (r <= 0) return; ue[r] = 0;
  for (char *l = strtok(ue, "\n"); l; l = strtok(NULL, "\n")) if (!strncmp(l, "DEVNAME=", 8)) snprintf(out, sz, "%s", l + 8);
}
/* "a/b[/c[/d]]" into o; -1 when it does not fit: a path is refused, never cut */
static int pjoin(char *o, size_t n, const char *a, const char *b, const char *c, const char *d) {
  const char *s[4] = {a, b, c, d}; size_t k = 0;
  for (int i = 0; i < 4; i++) {
    if (!s[i]) continue;
    size_t l = strlen(s[i]);
    if (k + (k ? 1 : 0) + l + 1 > n) { if (n) o[0] = 0; return -1; }
    if (k) o[k++] = '/';
    memcpy(o + k, s[i], l); k += l;
  }
  o[k] = 0; return 0;
}
/* 1 if dir/a[/b]/partition exists, 0 if not, -1 if the path does not fit */
static int has_file(const char *dir, const char *a, const char *b) {
  char p[PATH_MAX]; struct stat s;
  if (pjoin(p, sizeof p, dir, a, b ? b : "partition", b ? "partition" : NULL)) return -1;
  return stat(p, &s) == 0;
}
#ifdef FOIL_VAR_BIND_TEST
static const char *g_test_regular_disk;   /* set when the test's regular file stood in for a disk node */
#endif
/* read-only fd of the node of whole disk <disk>: FOIL_DEV_DIR/<DEVNAME of its uevent>, a block device whose rdev is
   <disk>/dev. -1 and why otherwise */
static int disk_open(const char *disk, char *why, size_t wsz) {
  char p[PATH_MAX], dev[32], dn[64]; unsigned ma, mi;
  if (pjoin(p, sizeof p, FOIL_SYSFS_BLOCK, disk, "dev", NULL) || read_line(p, dev, sizeof dev) || sscanf(dev, "%u:%u", &ma, &mi) != 2) {
    snprintf(why, wsz, "%.100s: %.200s unreadable", disk, p); return -1; }
  if (pjoin(p, sizeof p, FOIL_SYSFS_BLOCK, disk, "uevent", NULL)) { snprintf(why, wsz, "%.100s: path too long", disk); return -1; }
  uevent_devname(p, dn, sizeof dn);
  if (!dn[0] || strstr(dn, "..")) { snprintf(why, wsz, "%.100s: no usable DEVNAME", disk); return -1; }
  if (pjoin(p, sizeof p, FOIL_DEV_DIR, dn, NULL, NULL)) { snprintf(why, wsz, "%.100s: path too long", disk); return -1; }
  int fd = open(p, O_RDONLY | O_CLOEXEC);
  if (fd < 0) { snprintf(why, wsz, "%.100s: cannot open %.200s: %s", disk, p, strerror(errno)); return -1; }
  struct stat s; int ok = !fstat(fd, &s) && S_ISBLK(s.st_mode) && major(s.st_rdev) == ma && minor(s.st_rdev) == mi;
#ifdef FOIL_VAR_BIND_TEST
  if (!ok && !fstat(fd, &s) && S_ISREG(s.st_mode)) { ok = 1; g_test_regular_disk = "FOILBIRD-TEST-ONLY regular file accepted as disk node"; }
#endif
  if (!ok) { close(fd); snprintf(why, wsz, "%.100s: %.200s is not the block device %u:%u", disk, p, ma, mi); return -1; }
  return fd;
}
/* GPT entries named "var" on one disk, appended to out[*n] (counted past max). 0, or -1 with reason and why: every
   libblkid failure refuses (an unread disk could hide a second var). The name is libblkid's: UTF-8 of the UTF-16 entry
   name with trailing white space removed (util-linux 2.41 partitions.c blkid_partition_set_utf8name ->
   blkid_rtrim_whitespace), so "var " and "var\t" are var here, as they are for udev (ID_PART_ENTRY_NAME, the
   by-partlabel/var link comes from the same libblkid value) */
static int gpt_var(const char *disk, struct part *out, int max, int *n, const char **reason, char *why, size_t wsz) {
  int fd = disk_open(disk, why, wsz); if (fd < 0) { *reason = "gpt-read"; return -1; }
  int ret = -1; *reason = "gpt-read";
  blkid_probe pr = blkid_new_probe();
  if (!pr) { snprintf(why, wsz, "%.100s: blkid_new_probe failed", disk); close(fd); return -1; }
  if (blkid_probe_set_device(pr, fd, 0, 0)) { snprintf(why, wsz, "%.100s: blkid_probe_set_device failed", disk); goto out; }
  if (blkid_probe_enable_superblocks(pr, 0) || blkid_probe_enable_partitions(pr, 1)) {
    snprintf(why, wsz, "%.100s: blkid_probe_enable_* failed", disk); goto out; }
  int r = blkid_do_safeprobe(pr);
  if (r == -2) { *reason = "gpt-ambivalent"; snprintf(why, wsz, "%.100s: more than one partition table", disk); goto out; }
  if (r < 0) { snprintf(why, wsz, "%.100s: blkid_do_safeprobe failed", disk); goto out; }
  if (r == 1) { ret = 0; goto out; }   /* no partition table: no var here */
  blkid_partlist ls = blkid_probe_get_partitions(pr);
  blkid_parttable tab = ls ? blkid_partlist_get_table(ls) : NULL;
  if (!tab) { snprintf(why, wsz, "%.100s: no partition list", disk); goto out; }
  const char *ty = blkid_parttable_get_type(tab);
  if (!ty || strcmp(ty, "gpt")) { ret = 0; goto out; }   /* MBR and others carry no partition names */
  int np = blkid_partlist_numof_partitions(ls);
  if (np < 0) { snprintf(why, wsz, "%.100s: blkid_partlist_numof_partitions failed", disk); goto out; }
  for (int i = 0; i < np; i++) {
    blkid_partition pa = blkid_partlist_get_partition(ls, i);
    if (!pa) { snprintf(why, wsz, "%.100s: entry %d unreadable", disk, i); goto out; }
    const char *nm = blkid_partition_get_name(pa);   /* NULL: empty name */
    if (!nm || strcmp(nm, "var")) continue;
    int no = blkid_partition_get_partno(pa); long long st = blkid_partition_get_start(pa), sz = blkid_partition_get_size(pa);
    if (no <= 0 || st < 0 || sz <= 0) { snprintf(why, wsz, "%.100s: entry %d: partno %d start %lld size %lld", disk, i, no, st, sz); goto out; }
    if (*n < max) {
      struct part *p = &out[*n]; memset(p, 0, sizeof *p);
      if (strlen(disk) >= sizeof p->disk) { snprintf(why, wsz, "%.100s: disk name too long", disk); goto out; }
      memcpy(p->disk, disk, strlen(disk) + 1); p->partno = no; p->start = st; p->size = sz;
    }
    (*n)++;
  }
  ret = 0;
out:
  blkid_free_probe(pr); close(fd); return ret;
}
/* every GPT entry named "var" on the whole disks the kernel has partitions of: the sysfs entries without a "partition"
   file that have a child with one (the same disks whose partitions the earlier PARTNAME lookup saw; dm-*, sr*, zram*,
   loop without partscan have none). From the GPT, not from the kernel: a partition systemd-repart adds through BLKPG has
   no PARTNAME in sysfs until the next boot, and not from the by-partlabel link either (two partitions with the label give
   one link, and which one wins is up to udev). The type GUID is not checked (it never was). Returns the count, or -1 with
   reason ("sysfs", "gpt-read", "gpt-ambivalent") and why */
static int var_partitions(struct part *out, int max, const char **reason, char *why, size_t wsz) {
  DIR *d = opendir(FOIL_SYSFS_BLOCK);
  if (!d) { *reason = "sysfs"; snprintf(why, wsz, "cannot list %.200s", FOIL_SYSFS_BLOCK); return -1; }
  int n = 0; struct dirent *e;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.') continue;
    char p[PATH_MAX]; int hf = has_file(FOIL_SYSFS_BLOCK, e->d_name, NULL);
    DIR *c = NULL;
    if (hf < 0 || (!hf && (pjoin(p, sizeof p, FOIL_SYSFS_BLOCK, e->d_name, NULL, NULL) || !(c = opendir(p))))) {
      closedir(d); *reason = "sysfs"; snprintf(why, wsz, "cannot list %.200s/%.100s", FOIL_SYSFS_BLOCK, e->d_name); return -1; }
    if (hf) continue;
    int parts = 0, bad = 0; struct dirent *ce;
    while ((ce = readdir(c))) {
      if (ce->d_name[0] == '.') continue;
      int h = has_file(FOIL_SYSFS_BLOCK, e->d_name, ce->d_name);
      if (h < 0) bad = 1; else parts += h;
    }
    closedir(c);
    if (bad) { closedir(d); *reason = "sysfs"; snprintf(why, wsz, "%.100s: path too long", e->d_name); return -1; }
    if (!parts) continue;
    if (gpt_var(e->d_name, out, max, &n, reason, why, wsz)) { closedir(d); return -1; }
  }
  closedir(d); return n;
}
/* the sysfs entry of a var partition: the one child of <disk> whose "partition" is the GPT entry number, its start and
   size equal to the GPT's; fills name, devname, maj:min. -1 and why otherwise (reason "device") */
static int part_resolve(struct part *p, char *why, size_t wsz) {
  char dir[PATH_MAX], f[PATH_MAX], v[32], name[256] = "";
  if (pjoin(dir, sizeof dir, FOIL_SYSFS_BLOCK, p->disk, NULL, NULL)) { snprintf(why, wsz, "%.100s: path too long", p->disk); return -1; }
  DIR *d = opendir(dir); if (!d) { snprintf(why, wsz, "cannot list %.200s", dir); return -1; }
  int hits = 0, bad = 0; struct dirent *e;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.') continue;
    int no;
    if (pjoin(f, sizeof f, dir, e->d_name, "partition", NULL)) { bad = 1; continue; }
    if (read_line(f, v, sizeof v) || sscanf(v, "%d", &no) != 1 || no != p->partno) continue;
    hits++; memcpy(name, e->d_name, strlen(e->d_name) + 1);   /* d_name: at most 255 bytes + NUL */
  }
  closedir(d);
  if (bad) { snprintf(why, wsz, "%.100s: path too long", p->disk); return -1; }
  if (!hits) { snprintf(why, wsz, "partition %d of %.100s not in sysfs", p->partno, p->disk); return -1; }
  if (hits > 1) { snprintf(why, wsz, "%d entries with partition %d under %.100s", hits, p->partno, p->disk); return -1; }
  char dev[32]; long long st, sz; unsigned ma, mi;
  if (pjoin(f, sizeof f, dir, name, "start", NULL) || read_line(f, v, sizeof v) || sscanf(v, "%lld", &st) != 1) {
    snprintf(why, wsz, "%.100s: start unreadable", name); return -1; }
  if (pjoin(f, sizeof f, dir, name, "size", NULL) || read_line(f, v, sizeof v) || sscanf(v, "%lld", &sz) != 1) {
    snprintf(why, wsz, "%.100s: size unreadable", name); return -1; }
  if (st != p->start || sz != p->size) {
    snprintf(why, wsz, "%.100s: sysfs start/size %lld/%lld != GPT %lld/%lld", name, st, sz, p->start, p->size); return -1; }
  if (pjoin(f, sizeof f, dir, name, "dev", NULL) || read_line(f, dev, sizeof dev) || sscanf(dev, "%u:%u", &ma, &mi) != 2) {
    snprintf(why, wsz, "%.100s/dev unreadable", name); return -1; }
  if (pjoin(f, sizeof f, dir, name, "uevent", NULL)) { snprintf(why, wsz, "%.100s: path too long", name); return -1; }
  memcpy(p->name, name, sizeof p->name); uevent_devname(f, p->devname, sizeof p->devname);
  p->maj = ma; p->min = mi; return 0;
}
/* /dev/<DEVNAME> of the uevent, checked to be the block device M:m. devtmpfs: the kernel creates the node itself when it
   adds the device, so it exists as soon as sysfs shows the partition; the udev links (/dev/block/M:m, by-partlabel) come
   later and asynchronously, right after systemd-repart they may be missing yet */
static int part_node(const struct part *p, char *path, size_t sz) {
  if (!p->devname[0] || strstr(p->devname, "..")) { snprintf(path, sz, "/dev/?"); return -1; }   /* counted, never opened */
  snprintf(path, sz, "/dev/%s", p->devname);
  struct stat s; if (stat(path, &s) || !S_ISBLK(s.st_mode) || major(s.st_rdev) != p->maj || minor(s.st_rdev) != p->min) return -1;
  return 0;
}

/* raw text of the value of a TOP-LEVEL "key" of a JSON object, spaces outside strings dropped; "" if absent (as in
   foil-var-epoch.c: only the top level counts) */
static void json_raw(const char *j, const char *key, char *out, size_t sz) {
  out[0] = 0; int d = 0; size_t kl = strlen(key);
  for (const char *p = j; *p; p++) {
    if (*p == '"') {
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
static void unquote(char *s) { size_t n = strlen(s); if (n >= 2 && s[0] == '"' && s[n - 1] == '"') { memmove(s, s + 1, n - 2); s[n - 2] = 0; } }

/* the binding of the LUKS2 volume on <node>: SHA-256 of "<UUID>\n<salt>:<digest>\n" of the lowest-numbered digest */
static int binding_of(const char *node, unsigned char out[32], char *why, size_t wsz) {
  char *u = NULL, *j = NULL; int rc = -1;
  char *a1[] = {"/usr/sbin/cryptsetup", "luksUUID", (char *)node, NULL};
  char *a2[] = {"/usr/sbin/cryptsetup", "luksDump", "--dump-json-metadata", (char *)node, NULL};
  if (run(a1, &u) || !u || !*u) { snprintf(why, wsz, "cryptsetup luksUUID %s failed", node); goto out; }
  u[strcspn(u, "\n")] = 0;
  if (run(a2, &j) || !j) { snprintf(why, wsz, "cryptsetup luksDump %s failed", node); goto out; }
  static char dg[65536]; json_raw(j, "digests", dg, sizeof dg);
  if (dg[0] != '{') { snprintf(why, wsz, "no digests in the LUKS2 header of %s", node); goto out; }
  /* keys of the digests object at its top level: pick the smallest number */
  long best = -1; char bestv[8192] = "";
  int d = 0;
  for (const char *p = dg; *p; p++) {
    if (*p == '"') {
      const char *st = ++p; while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
      if (!*p) break;
      if (d == 1 && p[1] == ':') {
        char k[32]; size_t kl = (size_t)(p - st); if (kl == 0 || kl >= sizeof k) continue;
        memcpy(k, st, kl); k[kl] = 0; char *e; long v = strtol(k, &e, 10);
        if (*e || v < 0) continue;
        if (best < 0 || v < best) { best = v; char wrap[64]; snprintf(wrap, sizeof wrap, "%s", k);
          char obj[8192]; json_raw(dg, wrap, obj, sizeof obj); snprintf(bestv, sizeof bestv, "%s", obj); }
      }
      continue;
    }
    if (*p == '{' || *p == '[') d++; else if (*p == '}' || *p == ']') d--;
  }
  char salt[512], dig[512]; json_raw(bestv, "salt", salt, sizeof salt); json_raw(bestv, "digest", dig, sizeof dig);
  unquote(salt); unquote(dig);
  if (best < 0 || !*salt || !*dig) { snprintf(why, wsz, "no key digest in the LUKS2 header of %s", node); goto out; }
  char txt[2048]; int n = snprintf(txt, sizeof txt, "%s\n%s:%s\n", u, salt, dig);
  if (n <= 0 || (size_t)n >= sizeof txt) { snprintf(why, wsz, "LUKS2 header fields of %s too long", node); goto out; }
  sha256(txt, (size_t)n, out); rc = 0;
out:
  free(u); free(j); return rc;
}

/* ---- TPM2 NV, through libtss2-esys in this process (no tpm2-tools: it pulls libtss2-fapi, libcurl and json-c into the
   early boot phase). Nothing is written to any file: sessions and the loaded key live in the TPM and are flushed on every
   way out, errors included (/dev/tpmrm0 flushes them anyway when the connection closes).

   The write policy of the index (authPolicy), computed here, never by trial sessions (those take the CURRENT PCR 12, the
   policy needs it empty), TPM 2.0 Part 3 23.x; all hashes SHA-256:
     branch(CC) = PolicyCommandCode(CC) . PolicyPCR({7,12}, H(PCR7 || 0^32)) . PolicyAuthorize(name of the PCR key, ref "")
     authPolicy = PolicyOR(branch(NV_Write), branch(NV_WriteLock))
   PolicyAuthorize resets the digest, so it comes first. The PCR key is loaded into the owner hierarchy (a NULL-hierarchy
   key gives a NULL ticket) with the public template systemd uses (RSA, SHA-256, decrypt|sign|userwithauth, no scheme,
   exponent stated); its name is computed here AND taken from the TPM, a mismatch refuses. The approved policy of the
   PolicyAuthorize is PolicyPCR({11}, H(PCR11)) of this boot phase; its signature comes from the UKI's .pcrsig as systemd
   puts it into /run (tmpfiles 20-systemd-stub from /.extra), the entry for PCR 11 whose "pol" is that digest. In the
   phases after sysinit PCR 11 has no signed entry, so the binding cannot be written there. */
#ifndef FOIL_TPM_DEVICE
#define FOIL_TPM_DEVICE "/dev/tpmrm0"
#endif
#ifndef FOIL_PCR_SIG_JSON
#define FOIL_PCR_SIG_JSON "/run/systemd/tpm2-pcr-signature.json"
#endif
#ifndef FOIL_PCR_KEY_FILE
#define FOIL_PCR_KEY_FILE "/usr/lib/foilbird/pcr-key.pem"
#endif
#define MAXKEYS 32
#define MAXOBJ 8

static const unsigned char ZERO32[32];

/* --- one connection: every TSS2 call goes through tpm_ok(), the first failure is kept (name and code) */
struct tpm {
  TSS2_TCTI_CONTEXT *tcti; ESYS_CONTEXT *ctx;
  ESYS_TR obj[MAXOBJ]; int nobj;     /* sessions and loaded keys: Esys_FlushContext */
  ESYS_TR nv;                        /* the index: Esys_TR_Close */
  const char *fail; TSS2_RC rc;
};
static int tpm_ok(struct tpm *t, const char *name, TSS2_RC rc) {
  if (rc == TSS2_RC_SUCCESS) return 1;
  if (!t->fail) { t->fail = name; t->rc = rc; }
  return 0;
}
#define TPM(t, fn, ...) tpm_ok((t), #fn, fn(__VA_ARGS__))
static void tpm_why(const struct tpm *t, char *why, size_t wsz) {
  if (t->fail && t->rc == TSS2_RC_SUCCESS) { snprintf(why, wsz, "%s", t->fail); return; }   /* not a TSS2 code (tpm_track) */
  snprintf(why, wsz, "%s failed: 0x%x %s", t->fail ? t->fail : "?", (unsigned)t->rc, t->fail ? Tss2_RC_Decode(t->rc) : "");
}
/* 0, or -1 when the table is full: the object is flushed at once and the step fails, never kept open untracked */
static int tpm_track(struct tpm *t, ESYS_TR h) {
  if (t->nobj < MAXOBJ) { t->obj[t->nobj++] = h; return 0; }
  if (!TPM(t, Esys_FlushContext, t->ctx, h)) { ESYS_TR x = h; TPM(t, Esys_TR_Close, t->ctx, &x); }
  if (!t->fail) { t->fail = "too many TPM objects open in one step"; t->rc = TSS2_RC_SUCCESS; }
  return -1;
}
/* flush one session or key now (keys of the unlock loop); a failed flush still drops the handle from this process */
static int tpm_flush(struct tpm *t, ESYS_TR h) {
  int ok = 1;
  for (int i = 0; i < t->nobj; i++) if (t->obj[i] == h) {
    if (!TPM(t, Esys_FlushContext, t->ctx, h)) { ok = 0; ESYS_TR x = h; TPM(t, Esys_TR_Close, t->ctx, &x); }
    t->obj[i] = t->obj[--t->nobj]; break;
  }
  return ok;
}
/* 0 connected; -1 no TPM device (*why), -2 a TSS2 call failed */
static int tpm_open(struct tpm *t, char *why, size_t wsz) {
  memset(t, 0, sizeof *t); t->nv = ESYS_TR_NONE; g_pcr12[0] = 0;   /* each TPM step reports only its own read */
  if (access(FOIL_TPM_DEVICE, F_OK)) { snprintf(why, wsz, "no TPM: %s: %s", FOIL_TPM_DEVICE, strerror(errno)); return -1; }
  size_t sz = 0;
  if (!TPM(t, Tss2_Tcti_Device_Init, NULL, &sz, NULL)) { tpm_why(t, why, wsz); return -2; }
  t->tcti = calloc(1, sz ? sz : 1);
  if (!t->tcti) { snprintf(why, wsz, "out of memory"); return -2; }
  if (!TPM(t, Tss2_Tcti_Device_Init, t->tcti, &sz, FOIL_TPM_DEVICE)) { tpm_why(t, why, wsz); free(t->tcti); t->tcti = NULL; return -2; }
  if (!TPM(t, Esys_Initialize, &t->ctx, t->tcti, NULL)) { tpm_why(t, why, wsz); Tss2_Tcti_Finalize(t->tcti); free(t->tcti); t->tcti = NULL; t->ctx = NULL; return -2; }
  return 0;
}
/* flushes and closes everything; 0 or -1 when a call failed here or before (the first failure stays in t->fail) */
static int tpm_close(struct tpm *t) {
  while (t->nobj) tpm_flush(t, t->obj[t->nobj - 1]);
  if (t->nv != ESYS_TR_NONE) { TPM(t, Esys_TR_Close, t->ctx, &t->nv); t->nv = ESYS_TR_NONE; }
  if (t->ctx) Esys_Finalize(&t->ctx);
  if (t->tcti) { Tss2_Tcti_Finalize(t->tcti); free(t->tcti); t->tcti = NULL; }
  return t->fail ? -1 : 0;
}

/* end of a create/unlock TPM step: closes the connection. A failed TSS2 call in the step itself names the result
   (reason tpm-nv); a step refused for its own reason keeps it even when the close then fails; a step that passed but
   whose close failed is a failure too (tpm-nv). 0 or -1 */
static int tpm_end(struct tpm *t, int ok, const char **reason, char *why, size_t wsz, const char *dflt) {
  const char *f0 = t->fail; int c = tpm_close(t);
  if (ok && !c) return 0;
  if (f0 || (ok && c)) { *reason = "tpm-nv"; tpm_why(t, why, wsz); }
  else if (!why[0]) snprintf(why, wsz, "%s", dflt);
  return -1;
}

/* --- PCR: SHA-256 bank only. A TPM without an active SHA-256 bank returns an empty selection */
static void pcr_sel(TPML_PCR_SELECTION *s, uint32_t mask) {
  memset(s, 0, sizeof *s); s->count = 1; s->pcrSelections[0].hash = TPM2_ALG_SHA256; s->pcrSelections[0].sizeofSelect = 3;
  for (int i = 0; i < 24; i++) if (mask & (1u << i)) s->pcrSelections[0].pcrSelect[i / 8] |= (uint8_t)(1u << (i % 8));
}
/* values of the PCRs in <mask> (ascending), 32 bytes each; 0, -1 call failed, -3 no SHA-256 bank */
static int pcr_read(struct tpm *t, uint32_t mask, unsigned char out[][32]) {
  TPML_PCR_SELECTION in, *got = NULL; TPML_DIGEST *v = NULL; UINT32 cnt; pcr_sel(&in, mask);
  if (!TPM(t, Esys_PCR_Read, t->ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &in, &cnt, &got, &v)) return -1;
  int n = 0, rc = 0; for (int i = 0; i < 24; i++) if (mask & (1u << i)) n++;
  if (!got || got->count != 1 || got->pcrSelections[0].hash != TPM2_ALG_SHA256 || got->pcrSelections[0].sizeofSelect < 3 ||
      memcmp(got->pcrSelections[0].pcrSelect, in.pcrSelections[0].pcrSelect, 3) || !v || v->count != (UINT32)n) rc = -3;
  for (int i = 0; !rc && i < n; i++) { if (v->digests[i].size != 32) rc = -3; else memcpy(out[i], v->digests[i].buffer, 32); }
  Esys_Free(got); Esys_Free(v); return rc;
}

/* --- policy digests (Part 3: PolicyPCR 23.7, PolicyAuthorize 23.16, PolicyCommandCode 23.11, PolicyOR 23.6) */
static void be32(unsigned char *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void pol_ext(unsigned char d[32], uint32_t cc, const unsigned char *arg, size_t n) {
  unsigned char b[32 + 4 + 600]; memcpy(b, d, 32); be32(b + 32, cc); memcpy(b + 36, arg, n); sha256(b, 36 + n, d);
}
/* PolicyPCR of <mask> with the given values (ascending PCR order) concatenated */
static void pol_pcr(unsigned char d[32], uint32_t mask, const unsigned char *vals, size_t n) {
  unsigned char a[10 + 32]; be32(a, 1); a[4] = 0; a[5] = TPM2_ALG_SHA256; a[6] = 3; a[7] = a[8] = a[9] = 0;
  for (int i = 0; i < 24; i++) if (mask & (1u << i)) a[7 + i / 8] |= (unsigned char)(1u << (i % 8));
  sha256(vals, n, a + 10); pol_ext(d, TPM2_CC_PolicyPCR, a, sizeof a);
}
static void pol_authorize(unsigned char d[32], const TPM2B_NAME *key) {
  memset(d, 0, 32); pol_ext(d, TPM2_CC_PolicyAuthorize, key->name, key->size); sha256(d, 32, d);   /* policyRef empty */
}
static void pol_cc(unsigned char d[32], uint32_t code) { unsigned char a[4]; be32(a, code); pol_ext(d, TPM2_CC_PolicyCommandCode, a, 4); }
/* the branch for <code> and the OR of both: PCR <mask> with <vals> as the measured values the policy demands */
static void pol_branch(unsigned char d[32], const TPM2B_NAME *key, uint32_t mask, const unsigned char *vals, size_t n, uint32_t code) {
  pol_authorize(d, key); pol_pcr(d, mask, vals, n); pol_cc(d, code);
}
static void pol_or(unsigned char out[32], const unsigned char w[32], const unsigned char l[32]) {
  unsigned char a[64]; memcpy(a, w, 32); memcpy(a + 32, l, 32); memset(out, 0, 32); pol_ext(out, TPM2_CC_PolicyOR, a, 64);
}
/* the product's index policy: PCR 7 as measured now, PCR 12 empty */
#define VAR_PCRS ((1u << 7) | (1u << 12))
static void var_policy(const TPM2B_NAME *key, const unsigned char p7[32], unsigned char w[32], unsigned char l[32], unsigned char pol[32]) {
  unsigned char v[64]; memcpy(v, p7, 32); memcpy(v + 32, ZERO32, 32);
  pol_branch(w, key, VAR_PCRS, v, 64, TPM2_CC_NV_Write); pol_branch(l, key, VAR_PCRS, v, 64, TPM2_CC_NV_WriteLock); pol_or(pol, w, l);
}

/* --- the PCR key: PEM SubjectPublicKeyInfo, RSA only, strict DER (definite lengths, nothing trailing) */
struct rsakey { unsigned char n[512]; size_t nlen; uint32_t e; unsigned char fp[32]; };
static int b64val(int c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}
/* strict base64 (whitespace skipped, '=' only at the end); bytes or -1 */
static long b64dec(const char *s, size_t sl, unsigned char *out, size_t max) {
  size_t o = 0; uint32_t acc = 0; int bits = 0, pad = 0, q = 0;
  for (size_t i = 0; i < sl; i++) {
    int c = (unsigned char)s[i]; if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
    if (c == '=') { pad++; q++; continue; }
    int v = b64val(c); if (v < 0 || pad) return -1;
    acc = acc << 6 | (uint32_t)v; bits += 6; q++;
    if (bits >= 8) { bits -= 8; if (o >= max) return -1; out[o++] = (unsigned char)(acc >> bits); }
  }
  if (q % 4 || pad > 2 || (acc & ((1u << bits) - 1))) return -1;
  return (long)o;
}
/* one DER element at p[0..n): tag, content [*c, *cl), returns bytes used or 0 */
static size_t der(const unsigned char *p, size_t n, unsigned tag, const unsigned char **c, size_t *cl) {
  if (n < 2 || p[0] != tag) return 0;
  size_t l = p[1], h = 2;
  if (l & 0x80) {
    size_t k = l & 0x7f; if (k == 0 || k > 2 || n < 2 + k || p[2] == 0) return 0;
    l = 0; for (size_t i = 0; i < k; i++) l = l << 8 | p[2 + i];
    if (l < 128 || (k == 2 && l < 256)) return 0;   /* DER: shortest form */
    h += k;
  }
  if (l > n - h) return 0;
  *c = p + h; *cl = l; return h + l;
}
/* the PCR key and key slots of a systemd-tpm2 token's JSON (cryptsetup token export). tpm2_pubkey is the base64 of the
   PEM file given to systemd-cryptenroll --tpm2-public-key; key = hex SHA-256 of the DER of its one PUBLIC KEY block
   (exactly one DER SEQUENCE). slots = "keyslots" as "a,b" (in the order stored). 0, or -1 with key "" (slots filled
   either way). json-c may write '/' as "\/": that escape only, any other in the value refuses */
static int token_key(const char *json, char key[65], char *slots, size_t ssz) {
  static char v[8192]; static char pem[6144]; unsigned char d[2048];
  key[0] = 0; slots[0] = 0;
  json_raw(json, "keyslots", v, sizeof v);
  size_t o = 0;
  for (char *p = v; *p; p++) if (isdigit((unsigned char)*p)) {
    long n = strtol(p, &p, 10); int r = snprintf(slots + o, ssz - o, "%s%ld", o ? "," : "", n);
    if (r < 0 || (size_t)r >= ssz - o) { slots[0] = 0; break; }
    o += (size_t)r; if (!*p) break; }
  json_raw(json, "tpm2_pubkey", v, sizeof v);
  size_t vl = strlen(v); if (vl < 2 || v[0] != '"' || v[vl - 1] != '"') return -1;
  size_t w = 0;
  for (size_t i = 1; i + 1 < vl; i++) {
    if (v[i] == '\\') { if (v[i + 1] != '/') return -1; i++; }
    v[w++] = v[i]; }
  v[w] = 0;
  long pl = b64dec(v, w, (unsigned char *)pem, sizeof pem - 1); if (pl <= 0) return -1;
  pem[pl] = 0; if (strlen(pem) != (size_t)pl) return -1;
  const char *b = strstr(pem, "-----BEGIN PUBLIC KEY-----"), *e;
  if (!b || !(e = strstr(b, "-----END PUBLIC KEY-----")) || strstr(e + 1, "-----BEGIN")) return -1;
  b += strlen("-----BEGIN PUBLIC KEY-----");
  long dl = b64dec(b, (size_t)(e - b), d, sizeof d); if (dl <= 0) return -1;
  const unsigned char *c; size_t cl; if (der(d, (size_t)dl, 0x30, &c, &cl) != (size_t)dl) return -1;
  unsigned char h[32]; sha256(d, (size_t)dl, h); hex(h, 32, key);
  return 0;
}
static const unsigned char OID_RSA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
/* 0 or -1 with *why */
static int pem_rsa(const char *pem, struct rsakey *k, char *why, size_t wsz) {
  const char *b = strstr(pem, "-----BEGIN PUBLIC KEY-----"), *e;
  if (!b || (e = strstr(b, "-----END PUBLIC KEY-----")) == NULL) { snprintf(why, wsz, "no PEM PUBLIC KEY block"); return -1; }
  b += strlen("-----BEGIN PUBLIC KEY-----");
  for (const char *x = e + strlen("-----END PUBLIC KEY-----"); *x; x++) if (!isspace((unsigned char)*x)) { snprintf(why, wsz, "bytes after the PEM block"); return -1; }
  unsigned char d[1024]; long dl = b64dec(b, (size_t)(e - b), d, sizeof d);
  if (dl < 0) { snprintf(why, wsz, "bad base64 or key longer than %zu bytes", sizeof d); return -1; }
  const unsigned char *spki, *alg, *oid, *nul, *bits, *rsa, *n, *ex; size_t sl, al, ol, nl2, bl, rl, nl, el, u;
  if ((u = der(d, (size_t)dl, 0x30, &spki, &sl)) == 0 || u != (size_t)dl) { snprintf(why, wsz, "not one DER SEQUENCE"); return -1; }
  size_t u1 = der(spki, sl, 0x30, &alg, &al); if (!u1) { snprintf(why, wsz, "no AlgorithmIdentifier"); return -1; }
  size_t u2 = der(alg, al, 0x06, &oid, &ol);
  if (!u2 || ol != sizeof OID_RSA || memcmp(oid, OID_RSA, ol)) { snprintf(why, wsz, "not an RSA key (OID)"); return -1; }
  if (der(alg + u2, al - u2, 0x05, &nul, &nl2) != al - u2 || nl2) { snprintf(why, wsz, "RSA parameters not NULL"); return -1; }
  if (der(spki + u1, sl - u1, 0x03, &bits, &bl) != sl - u1 || bl < 1 || bits[0]) { snprintf(why, wsz, "bad BIT STRING"); return -1; }
  if (der(bits + 1, bl - 1, 0x30, &rsa, &rl) != bl - 1) { snprintf(why, wsz, "bad RSAPublicKey"); return -1; }
  size_t u3 = der(rsa, rl, 0x02, &n, &nl); if (!u3) { snprintf(why, wsz, "no modulus"); return -1; }
  if (der(rsa + u3, rl - u3, 0x02, &ex, &el) != rl - u3) { snprintf(why, wsz, "no exponent or bytes after it"); return -1; }
  if (nl && n[0] == 0) { n++; nl--; }
  if (nl < 256 || nl > sizeof k->n || !(n[0] & 0x80)) { snprintf(why, wsz, "RSA modulus of %zu bytes (2048-4096 bit only)", nl); return -1; }
  if (el < 1 || el > 4 || (ex[0] & 0x80) || (el > 1 && ex[0] == 0)) { snprintf(why, wsz, "bad RSA exponent"); return -1; }
  k->e = 0; for (size_t i = 0; i < el; i++) k->e = k->e << 8 | ex[i];
  memcpy(k->n, n, nl); k->nlen = nl;
  sha256(bits + 1, bl - 1, k->fp);   /* systemd's pkfp: SHA-256 of the RSAPublicKey DER */
  return 0;
}
static void key_public(const struct rsakey *k, TPM2B_PUBLIC *p) {
  memset(p, 0, sizeof *p);
  p->publicArea.type = TPM2_ALG_RSA; p->publicArea.nameAlg = TPM2_ALG_SHA256;
  p->publicArea.objectAttributes = TPMA_OBJECT_DECRYPT | TPMA_OBJECT_SIGN_ENCRYPT | TPMA_OBJECT_USERWITHAUTH;
  p->publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_NULL;
  p->publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_NULL;
  p->publicArea.parameters.rsaDetail.keyBits = (UINT16)(k->nlen * 8);
  p->publicArea.parameters.rsaDetail.exponent = k->e;
  p->publicArea.unique.rsa.size = (UINT16)k->nlen; memcpy(p->publicArea.unique.rsa.buffer, k->n, k->nlen);
}
/* name = nameAlg || H(marshalled TPMT_PUBLIC) */
static int key_name(const TPM2B_PUBLIC *p, TPM2B_NAME *nm) {
  uint8_t b[sizeof(TPMT_PUBLIC)]; size_t off = 0;
  if (Tss2_MU_TPMT_PUBLIC_Marshal(&p->publicArea, b, sizeof b, &off) != TSS2_RC_SUCCESS) return -1;
  nm->size = 34; nm->name[0] = 0; nm->name[1] = TPM2_ALG_SHA256; sha256(b, off, nm->name + 2); return 0;
}
/* load <k> into the owner hierarchy; its name from the TPM must be ours. 0, -1 call failed, -4 name differs */
static int key_load(struct tpm *t, const struct rsakey *k, ESYS_TR *h, TPM2B_NAME *nm) {
  TPM2B_PUBLIC p; key_public(k, &p); TPM2B_NAME mine; TPM2B_NAME *tn = NULL;
  if (key_name(&p, &mine)) return -4;
  if (!TPM(t, Esys_LoadExternal, t->ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, &p, ESYS_TR_RH_OWNER, h)) return -1;
  if (tpm_track(t, *h)) return -1;
  if (!TPM(t, Esys_TR_GetName, t->ctx, *h, &tn)) return -1;
  int rc = (tn->size == mine.size && !memcmp(tn->name, mine.name, mine.size)) ? 0 : -4;
  Esys_Free(tn); *nm = mine; return rc;
}

/* --- the signature of this phase's PCR 11 policy: the "sha256" entry for [11] whose "pol" is <pol11> and whose "pkfp" is
   the key's. 0, -1 with *why */
static int pcr_sig(const char *json, const struct rsakey *k, const unsigned char pol11[32], TPMT_SIGNATURE *sig, char *why, size_t wsz) {
  static char arr[65536]; json_raw(json, "sha256", arr, sizeof arr);
  if (arr[0] != '[') { snprintf(why, wsz, FOIL_PCR_SIG_JSON " has no sha256 list"); return -1; }
  char want[65], fp[65]; hex(pol11, 32, want); hex(k->fp, 32, fp);
  int d = 0, in = 0; const char *st = NULL;
  for (const char *p = arr + 1; *p; p++) {
    if (in) { if (*p == '\\' && p[1]) p++; else if (*p == '"') in = 0; continue; }
    if (*p == '"') { in = 1; continue; }
    if (*p == '{') { if (d++ == 0) st = p; continue; }
    if (*p == '}' && --d == 0 && st) {
      char obj[4096]; size_t ol = (size_t)(p - st + 1); if (ol >= sizeof obj) { st = NULL; continue; }
      memcpy(obj, st, ol); obj[ol] = 0; st = NULL;
      char pcrs[64], pol[160], pk[160], sg[2048];
      json_raw(obj, "pcrs", pcrs, sizeof pcrs); json_raw(obj, "pol", pol, sizeof pol); json_raw(obj, "pkfp", pk, sizeof pk);
      json_raw(obj, "sig", sg, sizeof sg); unquote(pol); unquote(pk); unquote(sg);
      /* json_raw drops the blanks outside strings: systemd writes "pcrs": [11] (seen in .pcrsig of s6 pa2b) -> "[11]" */
      if (strcmp(pcrs, "[11]") || strcasecmp(pol, want) || strcasecmp(pk, fp)) continue;
      memset(sig, 0, sizeof *sig); sig->sigAlg = TPM2_ALG_RSASSA; sig->signature.rsassa.hash = TPM2_ALG_SHA256;
      long n = b64dec(sg, strlen(sg), sig->signature.rsassa.sig.buffer, sizeof sig->signature.rsassa.sig.buffer);
      if (n != (long)k->nlen) { snprintf(why, wsz, "signature of PCR 11 policy %.16s is not %zu bytes", want, k->nlen); return -1; }
      sig->signature.rsassa.sig.size = (UINT16)n; return 0;
    }
  }
  snprintf(why, wsz, "no signature for PCR 11 policy %.16s by key %.16s in " FOIL_PCR_SIG_JSON " (this boot phase is not signed)", want, fp);
  return -1;
}

/* --- VerifySignature of this phase's PCR 11 policy signature by key <kh> (aHash = H(approvedPolicy || policyRef ""), what the
   key signed). 0 verified (*tk set); -1 not verified. The TPM refusing the signature itself (TPM_RC_SIGNATURE: the TPM layer,
   format one, any parameter number: (rc & TSS2_RC_LAYER_MASK) == TSS2_TPM_RC_LAYER, bit 0x080, low 6 bits 0x01B, e.g. 0x2DB)
   is reason pcr-sig, not a failed call; any other rc, also of another TSS2 layer (ESYS, MU, TCTI) with the same low bits, is
   a failed call (tpm_ok: reason tpm-nv, the call named). The product talks to /dev/tpmrm0 (TCTI device: TPM codes come in
   layer 0); a TPM code relayed by tabrmd (TSS2_RESMGR_TPM_RC_LAYER) is tpm-nv here */
static int sig_verify(struct tpm *t, ESYS_TR kh, const unsigned char pol11[32], const TPMT_SIGNATURE *sig, TPMT_TK_VERIFIED **tk,
                      const char **reason, char *why, size_t wsz) {
  TPM2B_DIGEST ah = {.size = 32}; sha256(pol11, 32, ah.buffer);
  TSS2_RC rc = Esys_VerifySignature(t->ctx, kh, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &ah, sig, tk);
  if (rc == TSS2_RC_SUCCESS) return 0;
  if ((rc & TSS2_RC_LAYER_MASK) == TSS2_TPM_RC_LAYER && (rc & 0x080u) && (rc & 0x03Fu) == 0x01Bu) {
    char ph[65]; hex(pol11, 32, ph); *reason = "pcr-sig";
    snprintf(why, wsz, "the signature of PCR 11 policy %.16s does not verify (0x%x)", ph, (unsigned)rc); return -1; }
  tpm_ok(t, "Esys_VerifySignature", rc); return -1;
}

/* --- the index */
static void nv_public(TPM2B_NV_PUBLIC *p, const unsigned char pol[32]) {
  memset(p, 0, sizeof *p); p->nvPublic.nvIndex = FOIL_VAR_NV_INDEX; p->nvPublic.nameAlg = TPM2_ALG_SHA256;
  p->nvPublic.attributes = FOIL_VAR_NV_ATTRS_DEFINE; p->nvPublic.authPolicy.size = 32; memcpy(p->nvPublic.authPolicy.buffer, pol, 32);
  p->nvPublic.dataSize = FOIL_VAR_NV_SIZE;
}
/* 1 our handle is defined, 0 not, -1 call failed */
static int nv_defined(struct tpm *t) {
  TPMI_YES_NO more; TPMS_CAPABILITY_DATA *cd = NULL;
  if (!TPM(t, Esys_GetCapability, t->ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, TPM2_CAP_HANDLES, FOIL_VAR_NV_INDEX, 1, &more, &cd)) return -1;
  int r = cd && cd->capability == TPM2_CAP_HANDLES && cd->data.handles.count >= 1 && cd->data.handles.handle[0] == FOIL_VAR_NV_INDEX;
  Esys_Free(cd); return r;
}
/* a policy session satisfying the branch of <code>: PolicyPCR(11) + PolicyAuthorize(ticket) + PolicyPCR(7, 12 = empty) +
   PolicyCommandCode + PolicyOR */
static int nv_session(struct tpm *t, ESYS_TR *s, const unsigned char p11[32], const unsigned char pol11[32], const TPM2B_NAME *key,
                      const TPMT_TK_VERIFIED *tk, const unsigned char p7[32], const unsigned char w[32], const unsigned char l[32], uint32_t code) {
  TPMT_SYM_DEF sym = {.algorithm = TPM2_ALG_NULL};
  if (!TPM(t, Esys_StartAuthSession, t->ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, TPM2_SE_POLICY, &sym,
           TPM2_ALG_SHA256, s)) return -1;
  if (tpm_track(t, *s)) return -1;
  TPML_PCR_SELECTION s11, s712; pcr_sel(&s11, 1u << 11); pcr_sel(&s712, VAR_PCRS);
  TPM2B_DIGEST d11 = {.size = 32}, a = {.size = 32}, d712 = {.size = 32}; TPM2B_NONCE ref = {.size = 0};
  sha256(p11, 32, d11.buffer); memcpy(a.buffer, pol11, 32);
  unsigned char v[64]; memcpy(v, p7, 32); memcpy(v + 32, ZERO32, 32); sha256(v, 64, d712.buffer);
  TPML_DIGEST or = {.count = 2}; or.digests[0].size = or.digests[1].size = 32; memcpy(or.digests[0].buffer, w, 32); memcpy(or.digests[1].buffer, l, 32);
  if (!TPM(t, Esys_PolicyPCR, t->ctx, *s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &d11, &s11)) return -1;
  if (!TPM(t, Esys_PolicyAuthorize, t->ctx, *s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &a, &ref, key, tk)) return -1;
  if (!TPM(t, Esys_PolicyPCR, t->ctx, *s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &d712, &s712)) return -1;
  if (!TPM(t, Esys_PolicyCommandCode, t->ctx, *s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, code)) return -1;
  if (!TPM(t, Esys_PolicyOR, t->ctx, *s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &or)) return -1;
  return 0;
}

/* --- Secure Boot of this boot, from the PCR 7 event log (create and unlock refuse when it is off: the
   index policy holds the PCR 7 measured now, so only a write under Secure Boot on puts the SB-on PCR 7 into it). Not from
   the SecureBoot efivar: with Secure Boot off anyone with root writes it, the value is not measured. The log is the
   kernel's copy of the firmware's TCG crypto-agile log (Spec ID Event03); securityfs is mounted by PID 1 before any unit */
#ifndef FOIL_EVENTLOG
#define FOIL_EVENTLOG "/sys/kernel/security/tpm0/binary_bios_measurements"
#endif
#define EVENTLOG_MAX (8u << 20)
/* EFI_GLOBAL_VARIABLE 8be4df61-93ca-11d2-aa0d-00e098032b8c as EFI_GUID bytes (first three fields little endian) */
static const unsigned char EFI_GLOBAL_GUID[16] = {0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c};
/* "SecureBoot" in UTF-16LE */
static const unsigned char SB_NAME16[20] = {'S', 0, 'e', 0, 'c', 0, 'u', 0, 'r', 0, 'e', 0, 'B', 0, 'o', 0, 'o', 0, 't', 0};
/* the whole file into memory, read to EOF (securityfs and sysfs files report st_size 0); NULL when unreadable or over max */
static unsigned char *read_all(const char *path, size_t *len, size_t max) {
  int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return NULL;
  size_t n = 0, cap = 65536; unsigned char *b = malloc(cap); ssize_t r = 0;
  while (b && (r = read(fd, b + n, cap - n)) > 0) {
    n += (size_t)r;
    if (n == cap) {
      if (cap >= max) { free(b); b = NULL; break; }
      unsigned char *nb = realloc(b, cap * 2); if (!nb) { free(b); b = NULL; break; } b = nb; cap *= 2;
    }
  }
  close(fd); if (r < 0) { free(b); return NULL; }
  if (b) *len = n;
  return b;
}
/* 0: Secure Boot on. -1 refused with *reason and why:
     sb-off      a SecureBoot event of the log has a one-byte value other than 0x01 ("SecureBoot=0", "SecureBoot
                 unexpected value 0xNN"), or no data at all ("SecureBoot variable absent": edk2 measures the variable with
                 length 0 when it does not exist);
     sb-unknown  the log is sound and replays to PCR 7, but holds no SecureBoot event at all;
     sb-log      anything else (fail-closed): no file, not crypto-agile, no SHA-256, a cut or malformed event, an event
                 without a SHA-256 digest, the SHA-256 replay of PCR 7 differs from <pcr7> (the PCR 7 of the same PCR_Read
                 the index policy is computed from), a SecureBoot event whose digest is not SHA-256 of its event data, or
                 whose data is longer than one byte.
   A SecureBoot event: PCR 7, EV_EFI_VARIABLE_DRIVER_CONFIG, UEFI_VARIABLE_DATA with VariableName EFI_GLOBAL_VARIABLE AND
   UnicodeName "SecureBoot" (another name of that GUID, or that name under another GUID, is ignored). The digest of such
   an event is SHA-256 of the whole UEFI_VARIABLE_DATA (TCG PC Client PFP 10.4.4; so are the real logs of the test).
   There must be at least one and all must say 0x01: firmware may measure the configuration again, each event is in the
   replay, so none can be added or changed without changing PCR 7. EV_NO_ACTION is not extended. */
struct sb_count { unsigned on, off, absent, odd, oddv; };
/* each event of the log, in order, right after the parser's own checks of it (as one walk): a SecureBoot event */
static int sb_event(const struct tcglog_ev *e, void *ctx, char *why, size_t wsz) {
  struct sb_count *c = ctx; const unsigned char *v; uint64_t dl;
  if (!tcglog_var(e, EFI_GLOBAL_GUID, SB_NAME16, 10, &v, &dl)) return 0;
  unsigned char h[32]; sha256(e->data, e->len, h);
  if (memcmp(h, e->d256, 32)) { snprintf(why, wsz, "PCR 7 event log: event %u: digest of the SecureBoot event is not SHA-256 of its data", e->k); return -1; }
  if (dl > 1) { snprintf(why, wsz, "PCR 7 event log: event %u: SecureBoot data of %llu bytes", e->k, (unsigned long long)dl); return -1; }
  if (dl == 0) c->absent++; else if (v[0] == 1) c->on++; else if (v[0] == 0) c->off++; else { c->odd++; c->oddv = v[0]; }
  return 0;
}
static int sb_state(const unsigned char pcr7[32], const char **reason, char *why, size_t wsz) {
  size_t n = 0; unsigned char *b = read_all(FOIL_EVENTLOG, &n, EVENTLOG_MAX);
  *reason = "sb-log";
  if (!b) { snprintf(why, wsz, "cannot read the PCR 7 event log " FOIL_EVENTLOG); return -1; }
  int rc = -1; struct sb_count c = {0}; unsigned char p7[32];
  struct tcglog_ev *ev = NULL; size_t nev = 0; enum tcglog_err err;
  /* the log as a whole: structure, SHA-256 on every extended PCR 7 event, UEFI_VARIABLE_DATA lengths (foil-tcglog.h),
     and each SecureBoot event at its place in the walk */
  if (tcglog_parse(b, n, &ev, &nev, &err, why, wsz, sb_event, &c)) goto out;
  if (tcglog_replay7(ev, nev, NULL, 0, p7, &err, why, wsz)) goto out;
  if (memcmp(p7, pcr7, 32)) {
    char a[65], h[65]; hex(p7, 32, a); hex(pcr7, 32, h);
    snprintf(why, wsz, "PCR 7 event log replays to %.16s, PCR 7 is %.16s", a, h); goto out; }
  if (c.off) { *reason = "sb-off"; snprintf(why, wsz, "Secure Boot is off (PCR 7 event log: SecureBoot=0)"); goto out; }
  if (c.odd) { *reason = "sb-off"; snprintf(why, wsz, "Secure Boot is off (PCR 7 event log: SecureBoot unexpected value 0x%02x)", c.oddv); goto out; }
  if (c.absent) { *reason = "sb-off"; snprintf(why, wsz, "Secure Boot is off (PCR 7 event log: SecureBoot variable absent)"); goto out; }
  if (!c.on) { *reason = "sb-unknown"; snprintf(why, wsz, "no SecureBoot event in the PCR 7 log"); goto out; }
  rc = 0;
out:
  free(ev); free(b); return rc;
}

enum nvstate { NV_ERROR = -1, NV_ABSENT = 0, NV_PRESENT = 1 };
/* create, before systemd-repart: is our handle taken; also refuses early what would make the write fail after /var exists
   (no TPM, no SHA-256 bank, Secure Boot not on, PCR 12 not empty): a refusal here leaves the disk without a var
   partition (var=absent), systemd-repart is not run. Secure Boot before PCR 12. NV_ERROR with *reason
   and *why */
static int tpm_nv_state(const char **reason, char *why, size_t wsz) {
  struct tpm t; int o = tpm_open(&t, why, wsz);
  if (o) { *reason = o == -1 ? "no-tpm" : "tpm-nv"; return NV_ERROR; }
  unsigned char pv[2][32]; int st = NV_ERROR; *reason = "tpm-nv"; why[0] = 0;
  int r = pcr_read(&t, VAR_PCRS, pv);   /* ascending: 7, 12 */
  if (r == 0) hex(pv[1], 32, g_pcr12);
  if (r == -3) { *reason = "no-sha256-bank"; snprintf(why, wsz, "no SHA-256 PCR bank"); }
  else if (r == 0 && sb_state(pv[0], reason, why, wsz)) {}   /* *reason sb-off, sb-unknown or sb-log */
  else if (r == 0 && memcmp(pv[1], ZERO32, 32)) { *reason = "pcr12"; snprintf(why, wsz, "PCR 12 is not empty (something was measured from outside the UKI)"); }
  else if (r == 0) { int d = nv_defined(&t); if (d >= 0) st = d ? NV_PRESENT : NV_ABSENT; }
  if (tpm_end(&t, st != NV_ERROR, reason, why, wsz, "TPM state unknown")) return NV_ERROR;
  return st;
}
/* create, after a failure past NV_DefineSpace of this run (session, write, lock, read back): remove that index again
   with the owner auth (empty, as for the define), so the next boot does not find an index without the binding
   (unlock: not-written / not-locked; create: index-without-var) and the node can retry the install. Allowed by the
   attributes: FOIL_VAR_NV_ATTRS_DEFINE has no TPMA_NV_POLICY_DELETE and no PLATFORMCREATE, write-lock does not block
   it. Only the index this run defined: an index found in place is handle-in-use and never reaches here. The first
   failure of the step stays the one reported (t->fail); *msg gets the outcome of the removal for the detail.
   1 removed, 0 left defined */
static int nv_undo(struct tpm *t, char *msg, size_t msz) {
  const char *f = t->fail; TSS2_RC rc = t->rc; t->fail = NULL;
  int r = TPM(t, Esys_NV_UndefineSpace, t->ctx, ESYS_TR_RH_OWNER, t->nv, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE);
  if (r) { t->nv = ESYS_TR_NONE; snprintf(msg, msz, "; NV index " FOIL_VAR_NV_INDEX_STR " of this run removed again"); }   /* esys dropped the ESYS_TR */
  else snprintf(msg, msz, "; Esys_NV_UndefineSpace failed: 0x%x %s: NV index " FOIL_VAR_NV_INDEX_STR " left defined without "
                "the binding, clear the TPM or remove the index (owner auth) before the next install", (unsigned)t->rc, Tss2_RC_Decode(t->rc));
  t->fail = f; t->rc = rc;
  return r;
}
/* create, after systemd-repart: define, write <value>, write-lock, read back; on a failure after the define the index
   is removed again (nv_undo). 0 or -1 with *reason, *why */
static int tpm_nv_bind(const unsigned char value[32], const char **reason, char *why, size_t wsz) {
  struct tpm t; int o = tpm_open(&t, why, wsz); *reason = "tpm-nv";
  if (o) { if (o == -1) *reason = "no-tpm"; return -1; }
  int ok = 0, defined = 0; why[0] = 0;   /* defined: NV_DefineSpace of this run succeeded (never an index found in place) */
  unsigned char pv[3][32], w[32], l[32], pol[32], pol11[32];
  struct rsakey k; TPM2B_NAME kn; ESYS_TR kh, s; TPMT_SIGNATURE sig; TPMT_TK_VERIFIED *tk = NULL;
  char *pem = NULL, *js = NULL;
  int r = pcr_read(&t, VAR_PCRS | (1u << 11), pv);   /* ascending: 7, 11, 12 */
  if (r == 0) hex(pv[2], 32, g_pcr12);
  if (r == -3) { *reason = "no-sha256-bank"; snprintf(why, wsz, "no SHA-256 PCR bank"); goto out; }
  if (r) goto out;
  /* again here, before the define: the state call ran before systemd-repart in another TPM connection */
  if (sb_state(pv[0], reason, why, wsz)) goto out;
  if (memcmp(pv[2], ZERO32, 32)) { *reason = "pcr12"; snprintf(why, wsz, "PCR 12 is not empty"); goto out; }
  if (!(pem = read_file(FOIL_PCR_KEY_FILE, NULL))) { *reason = "pcr-key"; snprintf(why, wsz, "cannot read " FOIL_PCR_KEY_FILE); goto out; }
  if (pem_rsa(pem, &k, why, wsz)) { *reason = "pcr-key"; goto out; }
  r = key_load(&t, &k, &kh, &kn);
  if (r == -4) { *reason = "pcr-key"; snprintf(why, wsz, "the TPM's name of the PCR key differs from the computed one"); goto out; }
  if (r) goto out;
  var_policy(&kn, pv[0], w, l, pol);
  memset(pol11, 0, 32); pol_pcr(pol11, 1u << 11, pv[1], 32);
  if (!(js = read_file(FOIL_PCR_SIG_JSON, NULL))) { *reason = "pcr-sig"; snprintf(why, wsz, "cannot read " FOIL_PCR_SIG_JSON); goto out; }
  if (pcr_sig(js, &k, pol11, &sig, why, wsz)) { *reason = "pcr-sig"; goto out; }
  if (sig_verify(&t, kh, pol11, &sig, &tk, reason, why, wsz)) goto out;
  int d = nv_defined(&t); if (d < 0) goto out;
  if (d) { *reason = "handle-in-use"; snprintf(why, wsz, "NV handle " FOIL_VAR_NV_INDEX_STR " in use"); goto out; }
  TPM2B_AUTH none = {.size = 0}; TPM2B_NV_PUBLIC np; nv_public(&np, pol);
  if (!TPM(&t, Esys_NV_DefineSpace, t.ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &none, &np, &t.nv)) { t.nv = ESYS_TR_NONE; goto out; }
  defined = 1;
  if (nv_session(&t, &s, pv[1], pol11, &kn, tk, pv[0], w, l, TPM2_CC_NV_Write)) goto out;
  TPM2B_MAX_NV_BUFFER data = {.size = 32}; memcpy(data.buffer, value, 32);
  if (!TPM(&t, Esys_NV_Write, t.ctx, t.nv, t.nv, s, ESYS_TR_NONE, ESYS_TR_NONE, &data, 0)) goto out;
  if (!tpm_flush(&t, s)) goto out;
  if (nv_session(&t, &s, pv[1], pol11, &kn, tk, pv[0], w, l, TPM2_CC_NV_WriteLock)) goto out;
  if (!TPM(&t, Esys_NV_WriteLock, t.ctx, t.nv, t.nv, s, ESYS_TR_NONE, ESYS_TR_NONE)) goto out;
  if (!tpm_flush(&t, s)) goto out;
  /* read back what the TPM holds now */
  TPM2B_NV_PUBLIC *pub = NULL; TPM2B_NAME *nn = NULL; TPM2B_MAX_NV_BUFFER *rd = NULL;
  if (!TPM(&t, Esys_NV_ReadPublic, t.ctx, t.nv, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, &nn)) goto out;
  int good = pub->nvPublic.attributes == FOIL_VAR_NV_ATTRS_BOUND && pub->nvPublic.authPolicy.size == 32 && !memcmp(pub->nvPublic.authPolicy.buffer, pol, 32);
  Esys_Free(pub); Esys_Free(nn);
  if (!good) { snprintf(why, wsz, "index " FOIL_VAR_NV_INDEX_STR " after write and lock: attributes or policy not ours"); goto out; }
  if (!TPM(&t, Esys_NV_Read, t.ctx, t.nv, t.nv, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, 32, 0, &rd)) goto out;
  good = rd->size == 32 && !memcmp(rd->buffer, value, 32); Esys_Free(rd);
  if (!good) { snprintf(why, wsz, "index " FOIL_VAR_NV_INDEX_STR " does not read back the binding"); goto out; }
  ok = 1;
out:
  Esys_Free(tk); free(pem); free(js);
  char undo[256] = "";
  if (!ok && defined) nv_undo(&t, undo, sizeof undo);
  int e = tpm_end(&t, ok, reason, why, wsz, "binding not written");
  if (undo[0]) { size_t n = strlen(why); if (n + 1 < wsz) snprintf(why + n, wsz - n, "%s", undo); }
  return e;
}
/* unlock: 0 bound; -1 not bound, *reason one of: no-tpm no-sha256-bank tpm-nv sb-off sb-unknown sb-log pcr12 no-index
   attributes not-written not-locked pcr-key auth-policy pcr-sig content. Checked in this order: the SHA-256 bank, Secure
   Boot on (the PCR 7 event log, sb_state), PCR 12 empty, then the index: defined (no-index), its attributes, its policy against the
   PCR keys of every epoch of the deployment (where the index comes from), the signature of this phase's PCR 11 policy by the
   PCR key of the booted release (FOIL_PCR_KEY_FILE, as in create), then the index content; cryptsetup open runs only after 0.
   The signature is not demanded from the key the index policy names: the index is read with AUTHREAD and its policy is only
   compared, never satisfied here, so after a change of epoch (a release signed by the new key only) the binding written in
   an older epoch still checks; the LUKS2 token stays the boundary of the open. PCR 11 is read at the same phase as in create: foil-repart.service (create) and foil-var-unlock.service
   (unlock) are both Before=systemd-pcrphase-sysinit.service, so in both PCR 11 holds the UKI and the phases up to
   leave-initrd, the value whose policy the .pcrsig signs for this phase (/run/systemd/tpm2-pcr-signature.json).
   The PCR 7 of the policy: the current one first, then those of the dbx history (foil-dbxhist.h: this boot's log with the
   dbx data cut back by lists of the image's history, replayed against the same PCR_Read): after a planned dbx APPEND the
   index still holds the policy of the PCR 7 before it (the index is never rewritten). Which one matched, the candidate
   count and the bound go to why and to g_check_matched; a history that cannot be read narrows to the current one */
static int tpm_nv_check(const unsigned char value[32], const char **reason, char *why, size_t wsz) {
  struct tpm t; int o = tpm_open(&t, why, wsz); *reason = "tpm-nv";
  if (o) { if (o == -1) *reason = "no-tpm"; return -1; }
  int ok = 0; why[0] = 0; unsigned char pv[3][32], pol11[32];
  TPM2B_NV_PUBLIC *pub = NULL; TPM2B_NAME *nn = NULL; TPM2B_MAX_NV_BUFFER *rd = NULL; TPMT_TK_VERIFIED *tk = NULL;
  DIR *dir = NULL; char *pem = NULL, *js = NULL; struct rsakey rk; TPMT_SIGNATURE sig;
  unsigned char *lb = NULL; struct tcglog_ev *lev = NULL; struct dbxhist_cand *cand = NULL; size_t ncand = 0, nl7 = 0, bound = 1;
  struct dbxhist *hist = calloc(1, sizeof *hist); char note[DBXHIST_NOTE_MAX + 1] = "";
  g_check_matched[0] = 0;
  if (!hist) { snprintf(why, wsz, "out of memory"); goto out; }
  int r = pcr_read(&t, VAR_PCRS | (1u << 11), pv);   /* ascending: 7, 11, 12 */
  if (r == 0) hex(pv[2], 32, g_pcr12);
  if (r == -3) { *reason = "no-sha256-bank"; snprintf(why, wsz, "no SHA-256 PCR bank"); goto out; }
  if (r) goto out;
  /* Secure Boot on and PCR 12 empty before anything of the index, its existence included (the order of tpm_nv_state):
     a node booted with Secure Boot off is refused sb-off whether its index is there or not (r10: "var present, index
     absent" was no-index before, and the API refusal then had the efivar alone); a node created under Secure Boot off
     (before r9) gets a refusal here, not a quiet open */
  if (sb_state(pv[0], reason, why, wsz)) goto out;
  if (memcmp(pv[2], ZERO32, 32)) { *reason = "pcr12"; snprintf(why, wsz, "PCR 12 is not empty"); goto out; }
  int d = nv_defined(&t); if (d < 0) goto out;
  if (!d) { *reason = "no-index"; snprintf(why, wsz, "no NV index " FOIL_VAR_NV_INDEX_STR); goto out; }
  if (!TPM(&t, Esys_TR_FromTPMPublic, t.ctx, FOIL_VAR_NV_INDEX, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &t.nv)) { t.nv = ESYS_TR_NONE; goto out; }
  if (!TPM(&t, Esys_NV_ReadPublic, t.ctx, t.nv, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, &nn)) goto out;
  uint32_t a = pub->nvPublic.attributes;
  if ((a & ~(uint32_t)(0x00000800u | 0x20000000u)) != FOIL_VAR_NV_ATTRS_DEFINE || pub->nvPublic.nameAlg != TPM2_ALG_SHA256 ||
      pub->nvPublic.dataSize != FOIL_VAR_NV_SIZE || pub->nvPublic.authPolicy.size != 32) {
    *reason = "attributes"; snprintf(why, wsz, "index " FOIL_VAR_NV_INDEX_STR " attributes 0x%08x, not ours", a); goto out; }
  if (!(a & 0x20000000u)) { *reason = "not-written"; snprintf(why, wsz, "index " FOIL_VAR_NV_INDEX_STR " was never written"); goto out; }
  if (!(a & 0x00000800u)) { *reason = "not-locked"; snprintf(why, wsz, "index " FOIL_VAR_NV_INDEX_STR " is not write-locked"); goto out; }
  /* the PCR 7 values of the policy: [0] pv[0] (now), then the dbx history; the log once more, against the same pv[0] */
  dbxhist_load(hist, FOIL_SB_DIR "/dbx");
  { size_t ln = 0, nev = 0; enum tcglog_err le; char lw[160];
    if (hist->nlists && (!(lb = read_all(FOIL_EVENTLOG, &ln, EVENTLOG_MAX)) || tcglog_parse(lb, ln, &lev, &nev, &le, lw, sizeof lw, NULL, NULL))) {
      hist->replay_bad = 1; nev = 0; }
    if (hist->replay_bad) { dbxhist_free(hist); }
    if (dbxhist_candidates(lev, nev, pv[0], hist, &cand, &ncand, &nl7, &bound)) { snprintf(why, wsz, "out of memory"); goto out; }
    dbxhist_note(hist, note, sizeof note); }
  /* the policy: PCR 7 as measured now, PCR 12 empty, the PCR key of one of the deployment's epochs (its name is reported) */
  if (!(dir = opendir(FOIL_PCR_KEYS_DIR))) { *reason = "pcr-key"; snprintf(why, wsz, "cannot open " FOIL_PCR_KEYS_DIR); goto out; }
  int nk = 0, match = 0; struct dirent *e; char mname[256] = ""; unsigned mcut = 0;
  while (!match && (e = readdir(dir))) {
    size_t nl = strlen(e->d_name); if (nl < 5 || strcmp(e->d_name + nl - 4, ".pem")) continue;
    if (++nk > MAXKEYS) { *reason = "pcr-key"; snprintf(why, wsz, "more than %d keys in " FOIL_PCR_KEYS_DIR, MAXKEYS); goto out; }
    char f[PATH_MAX]; snprintf(f, sizeof f, "%s/%s", FOIL_PCR_KEYS_DIR, e->d_name);
    struct rsakey k; TPM2B_NAME kn; ESYS_TR kh; char kw[160];
    free(pem); if (!(pem = read_file(f, NULL))) { *reason = "pcr-key"; snprintf(why, wsz, "cannot read " FOIL_PCR_KEYS_DIR "/%s", e->d_name); goto out; }
    if (pem_rsa(pem, &k, kw, sizeof kw)) { *reason = "pcr-key"; snprintf(why, wsz, FOIL_PCR_KEYS_DIR "/%s: %s", e->d_name, kw); goto out; }
    r = key_load(&t, &k, &kh, &kn);
    if (r == -4) { *reason = "pcr-key"; snprintf(why, wsz, FOIL_PCR_KEYS_DIR "/%s: the TPM's name differs from the computed one", e->d_name); goto out; }
    if (r) goto out;
    if (!tpm_flush(&t, kh)) goto out;
    for (size_t c = 0; c < ncand && !match; c++) {
      unsigned char w[32], l[32], pol[32]; var_policy(&kn, cand[c].p7, w, l, pol);
      if (!memcmp(pol, pub->nvPublic.authPolicy.buffer, 32)) { match = 1; mcut = cand[c].cut; snprintf(mname, sizeof mname, "%s", e->d_name); }
    }
  }
  if (!match) {
    *reason = "auth-policy";
    snprintf(why, wsz, "index policy matches none of %d PCR key(s) with the current PCR 7 and %zu history candidate(s) (bound %zu, history-lists %zu%s%s)",
             nk, ncand - 1, bound, hist->nlists, note[0] ? ", " : "", note);
    goto out; }
  if (mcut) snprintf(g_check_matched, sizeof g_check_matched, "history:%u", mcut); else snprintf(g_check_matched, sizeof g_check_matched, "current");
  /* the signature of this phase's PCR 11 policy by the PCR key of the booted release, verified by the TPM (as in create) */
  free(pem); if (!(pem = read_file(FOIL_PCR_KEY_FILE, NULL))) { *reason = "pcr-key"; snprintf(why, wsz, "cannot read " FOIL_PCR_KEY_FILE); goto out; }
  if (pem_rsa(pem, &rk, why, wsz)) { *reason = "pcr-key"; goto out; }
  memset(pol11, 0, 32); pol_pcr(pol11, 1u << 11, pv[1], 32);
  if (!(js = read_file(FOIL_PCR_SIG_JSON, NULL))) { *reason = "pcr-sig"; snprintf(why, wsz, "cannot read " FOIL_PCR_SIG_JSON); goto out; }
  if (pcr_sig(js, &rk, pol11, &sig, why, wsz)) { *reason = "pcr-sig"; goto out; }
  { ESYS_TR kh; TPM2B_NAME kn;
    r = key_load(&t, &rk, &kh, &kn);
    if (r == -4) { *reason = "pcr-key"; snprintf(why, wsz, "the TPM's name of the PCR key differs from the computed one"); goto out; }
    if (r) goto out;
    if (sig_verify(&t, kh, pol11, &sig, &tk, reason, why, wsz)) goto out;
    Esys_Free(tk); tk = NULL;
    if (!tpm_flush(&t, kh)) goto out; }
  if (!TPM(&t, Esys_NV_Read, t.ctx, t.nv, t.nv, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, 32, 0, &rd)) goto out;
  if (rd->size != 32 || memcmp(rd->buffer, value, 32)) { *reason = "content"; snprintf(why, wsz, "index " FOIL_VAR_NV_INDEX_STR " holds the binding of another volume"); goto out; }
  ok = 1; snprintf(why, wsz, "policy of PCR key %s, PCR 11 policy signed by the release's PCR key; matched=%s candidates %zu bound %zu history-lists %zu%s%s",
                   mname, g_check_matched, ncand, bound, hist->nlists, note[0] ? " " : "", note);
out:
  if (!ok) g_check_matched[0] = 0;
  if (hist) { dbxhist_free(hist); free(hist); }
  free(cand); free(lev); free(lb);
  Esys_Free(pub); Esys_Free(nn); Esys_Free(rd); Esys_Free(tk); free(pem); free(js); if (dir) closedir(dir);
  return tpm_end(&t, ok, reason, why, wsz, "binding not checked");
}

/* ---- create ---- */
/* the TPM state and systemd-repart of create; the unit tests replace these two calls (the GPT test: create up to and
   after repart on a fake disk), the rest of create is the same code */
#ifdef FOIL_VAR_BIND_TEST
static int (*t_nv_state)(const char **, char *, size_t) = tpm_nv_state;
static int (*t_repart)(char *const argv[]) = NULL;   /* NULL: run() */
#define NV_STATE(r, w, n) t_nv_state(r, w, n)
#define RUN_REPART(a) (t_repart ? t_repart(a) : run(a, NULL))
#else
#define NV_STATE(r, w, n) tpm_nv_state(r, w, n)
#define RUN_REPART(a) run(a, NULL)
#endif
static void set_var(int n) { snprintf(g_var, sizeof g_var, "%s", n < 0 ? "unknown" : n ? "present" : "absent"); }
static int do_create(void) {
  struct part ps[4]; char why[512]; const char *vr = NULL;
  int n = var_partitions(ps, 4, &vr, why, sizeof why);
  set_var(n);
  if (n < 0) { report("unbound", vr, NULL, "%s", why); return 1; }
  /* one var in the GPT: it must also be a partition the kernel knows, at the same place (else unlock could not open it
     either; a repart over that state is not run) */
  if (n == 1 && part_resolve(&ps[0], why, sizeof why)) { report("unbound", "device", NULL, "%s", why); return 1; }
  if (n > 0) { say("create: var=present: a partition labelled var exists (%s partition %d%s%s), nothing to create", ps[0].disk, ps[0].partno,
                   n == 1 ? ", " : "", n == 1 ? ps[0].name : ""); return 0; }
  const char *rs = NULL;
  int st = NV_STATE(&rs, why, sizeof why);
  if (st == NV_ERROR) { report("unbound", rs, NULL, "/var not created: %s", why); return 1; }
  if (st == NV_PRESENT) {
    report("unbound", "index-without-var", NULL, "/var not created: NV index %s exists but there is no var partition (this node "
           "was installed before, or the handle is taken); a reinstall clears the TPM or removes the index (owner auth) first",
           FOIL_VAR_NV_INDEX_STR);
    return 1;
  }
  char *rp[] = {"/usr/bin/systemd-repart", "--dry-run=no", "--seed=random", "--definitions=/usr/lib/foilbird/repart.d",
                "--tpm2-device=auto", "--tpm2-pcrs=" FOIL_TPM2_PCRS_ARG, "--tpm2-public-key=/usr/lib/foilbird/pcr-key.pem",
                "--tpm2-public-key-pcrs=" FOIL_TPM2_PUBKEY_PCRS_ARG, NULL};
  /* 76: systemd-repart found no root block device, 77: the disk has no GPT (repart.c 257.13); both mean it did nothing.
     foil-repart.service accepted them as success before; here they fall through to the count below, which then finds
     no var partition and refuses */
  int rc = RUN_REPART(rp);
  /* a failed repart may still have written the GPT: var= from a count after it, the reason stays repart */
  if (rc && rc != 76 && rc != 77) {
    set_var(var_partitions(ps, 4, &vr, why, sizeof why));
    report("unbound", "repart", NULL, "systemd-repart rc=%d, /var not created", rc); return 1;
  }
  n = var_partitions(ps, 4, &vr, why, sizeof why);
  set_var(n);
  if (n < 0) { report("unbound", vr, NULL, "after systemd-repart: %s", why); return 1; }
  if (n != 1) { report("unbound", n ? "two-var-partitions" : "no-var-partition", NULL, "after systemd-repart: %d partitions labelled var", n); return 1; }
  snprintf(g_created, sizeof g_created, "this-boot");
  if (part_resolve(&ps[0], why, sizeof why)) { report("unbound", "device", NULL, "after systemd-repart: %s", why); return 1; }
  char node[96]; unsigned char v[32];
  if (part_node(&ps[0], node, sizeof node)) { report("unbound", "device", NULL, "%s is not the var partition %u:%u", node, ps[0].maj, ps[0].min); return 1; }
  if (binding_of(node, v, why, sizeof why)) { report("unbound", "header", NULL, "%s", why); return 1; }
  if (tpm_nv_bind(v, &rs, why, sizeof why)) { report("unbound", rs, NULL, "/var created, binding not written: %s", why); return 1; }
  snprintf(g_create, sizeof g_create, "written,locked");
  char hx[65]; hex(v, 32, hx);
  report("written,locked", NULL, NULL, "/var created on %s (%s), NV index %s written and write-locked, binding %.16s", ps[0].name, node,
         FOIL_VAR_NV_INDEX_STR, hx);
  return 0;
}

/* ---- unlock ---- */
/* the dm device of MAPNAME sits on exactly <p> */
static int dm_on(const struct part *p, char *why, size_t wsz) {
  struct stat s; if (stat("/dev/mapper/" MAPNAME, &s) || !S_ISBLK(s.st_mode)) { snprintf(why, wsz, "/dev/mapper/" MAPNAME " missing"); return -1; }
  char dir[64]; snprintf(dir, sizeof dir, "/sys/dev/block/%u:%u/slaves", major(s.st_rdev), minor(s.st_rdev));   /* at most 43 bytes */
  DIR *d = opendir(dir); if (!d) { snprintf(why, wsz, "%s unreadable", dir); return -1; }
  int n = 0, ok = 0; struct dirent *e;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.') continue;
    n++; char f[PATH_MAX], dev[32]; unsigned ma, mi;
    snprintf(f, sizeof f, "%s/%s/dev", dir, e->d_name);
    if (!read_line(f, dev, sizeof dev) && sscanf(dev, "%u:%u", &ma, &mi) == 2 && ma == p->maj && mi == p->min) ok = 1;
  }
  closedir(d);
  if (n != 1 || !ok) { snprintf(why, wsz, "dm-crypt " MAPNAME " sits on %d device(s), not only on %u:%u", n, p->maj, p->min); return -1; }
  return 0;
}
/* after a verified open by token <id> on <node>: its JSON through the same node into g_opened_* */
static void opened_record(const char *node, int id) {
  char tid[8], *j = NULL; snprintf(tid, sizeof tid, "%d", id);
  snprintf(g_opened_token, sizeof g_opened_token, "%d", id);
  char *ex[] = {"/usr/sbin/cryptsetup", "token", "export", "--token-id", tid, (char *)node, NULL};
  if (run(ex, &j) == 0 && j) token_key(j, g_opened_key, g_opened_slots, sizeof g_opened_slots);
  free(j);
}
static int do_unlock(void) {
  struct part ps[4]; char why[512];
  load_create_lines();
  const char *vr = NULL;
  int n = var_partitions(ps, 4, &vr, why, sizeof why);
  if (n < 0) { report("unbound", vr, NULL, "%s", why); return 1; }
  if (n != 1) { report("unbound", n > 1 ? "two-var-partitions" : "no-var-partition", NULL, "%d partitions labelled var", n); return 1; }
  if (part_resolve(&ps[0], why, sizeof why)) { report("unbound", "device", NULL, "%s", why); return 1; }
  char node[96]; unsigned char v[32];
  if (part_node(&ps[0], node, sizeof node)) { report("unbound", "device", NULL, "%s is not the var partition %u:%u", node, ps[0].maj, ps[0].min); return 1; }
  /* the header and the open go through this one node (checked to be M:m). The fd held open makes the kernel refuse to
     delete or resize the partition through BLKPG (EBUSY) until the open; it does not stop the device being unplugged or
     written to: the dm-crypt check after the open names the device the volume really sits on */
  int hold = open(node, O_RDONLY | O_CLOEXEC);
  if (hold < 0) { report("unbound", "device", NULL, "cannot open %s: %s", node, strerror(errno)); return 1; }
  if (binding_of(node, v, why, sizeof why)) { close(hold); report("unbound", "header", NULL, "%s", why); return 1; }
  const char *reason = NULL;
  if (tpm_nv_check(v, &reason, why, sizeof why)) { close(hold); report("unbound", reason, NULL, "cryptsetup open not run: %s", why); return 1; }
  /* what the check matched (the epoch's PCR key, PCR 11 signed by the release's key), kept for the verdict: why is
     reused below (dm_on) */
  char pass[sizeof why]; memcpy(pass, why, sizeof pass);
  snprintf(g_matched, sizeof g_matched, "%s", g_check_matched);
  for (int id = 0; id < NTOKENS; id++) {
    char tid[8]; snprintf(tid, sizeof tid, "%d", id);
    char *op[] = {"/usr/sbin/cryptsetup", "open", "--token-only", "--token-id", tid, node, MAPNAME, NULL};
    if (run(op, NULL) == 0) {
      if (dm_on(&ps[0], why, sizeof why)) {
        char *cl[] = {"/usr/sbin/cryptsetup", "close", MAPNAME, NULL}; run(cl, NULL); close(hold);
        report("unbound", "dm-slave", NULL, "%s; closed", why); return 1;
      }
      opened_record(node, id);
      close(hold);
      report("bound", NULL, "opened", "/var opened from %s (%s) with token %d%s; %s", ps[0].name, node, id,
             g_opened_key[0] ? "" : " (its PCR key not readable from the token)", pass);
      return 0;
    }
  }
  close(hold);
  report("bound", NULL, "no-token", "binding matches (%s), but no TPM2 token (ids 0-%d) opened %s", pass, NTOKENS - 1, node);
  return 1;
}

#ifndef FOIL_VAR_BIND_TEST
int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 2 || (strcmp(argv[1], "create") && strcmp(argv[1], "unlock"))) {
    fprintf(stderr, "usage: foil-var-bind create|unlock\n"); return 2;
  }
  snprintf(g_op, sizeof g_op, "%s", argv[1]);
  umask(0077);
  return !strcmp(g_op, "create") ? do_create() : do_unlock();
}
#endif
