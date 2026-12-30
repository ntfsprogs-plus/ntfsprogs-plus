/* SPDX-License-Identifier : GPL-2.0 */
#ifndef _NTFS_FSCK_H
#define _NTFS_FSCK_H

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_STDIO_H
#include <stdio.h>
#endif
#ifdef HAVE_SYS_PARAM_H
#include <sys/param.h>
#endif
/* Do not #include <sys/mount.h> here : conflicts with <linux/fs.h> */
#ifdef HAVE_MNTENT_H
#include <mntent.h>
#endif

#include "volume.h"
#include "problem.h"

#define NTFS_BUF_SIZE_BITS		(13)
#define NTFSCK_BYTE_TO_BITS		(3)
#define NTFSCK_BM_BITS_SIZE	(NTFS_BUF_SIZE << 3)
#define FB_ROUND_UP(x)		(((x) + ((NTFS_BUF_SIZE << 3) - 1)) & ~((NTFS_BUF_SIZE << 3) - 1))
#define FB_ROUND_DOWN(x)	(((x) & ~(NTFS_BUF_SIZE - 1)) >> NTFS_BUF_SIZE_BITS)

enum {
	FSCK_BMP_INITIAL = 1,
	FSCK_BMP_FINAL = 0,
};

/* Checks of an MFT record whose finding is reported once per run with -n. */
enum {
	FSCK_REPORT_MFT_FLAGS,
	FSCK_REPORT_MFT_NEXT_INSTANCE,
	FSCK_REPORT_ATTR_CHAIN,
	FSCK_REPORT_ATTR_DUP,
	FSCK_REPORT_ATTR_ORDER,
	FSCK_REPORT_ATTR_NAME,
	FSCK_REPORT_MFT_NUMBER,
	FSCK_REPORT_KINDS,
};

BOOL ntfs_fsck_first_report(ntfs_volume *vol, u64 mft_no, int what);
int ntfs_fsck_set_mftbmp_value(ntfs_volume *vol, u64 mft_no, int value);
char ntfs_fsck_mftbmp_get(ntfs_volume *vol, const u64 bit);
int ntfs_fsck_mftbmp_clear(ntfs_volume *vol, u64 mft_no);
int ntfs_fsck_mftbmp_set(ntfs_volume *vol, u64 mft_no);
void ntfs_fsck_set_bitmap_range(u8 *bm, s64 pos, s64 length, u8 bit);
u8 *ntfs_fsck_find_lcnbmp_block(ntfs_volume *vol, s64 pos);
u8 *ntfs_fsck_find_mftbmp_block(ntfs_volume *vol, s64 pos);
int ntfs_fsck_set_lcnbmp_range(ntfs_volume *vol, s64 lcn, s64 length, u8 bit);
int ntfs_fsck_set_alloc_lcnbmp_range(ntfs_volume *vol, s64 lcn, s64 length);
void ntfs_fsck_or_alloc_lcnbmp(ntfs_volume *vol, s64 byte_pos, s64 nbytes, u8 *dst);
runlist *ntfs_fsck_check_and_set_lcnbmp(ntfs_volume *vol, ntfs_attr *na, int rl_idx,
		u8 set_bit, runlist *dup_rl);
runlist_element *ntfs_rl_append(runlist_element *dst, int dsize,
		runlist_element *src, int ssize, int loc);
int ntfs_fsck_repair_cluster_dup(ntfs_attr *na, runlist *dup_rl);
void ntfs_fsck_fill_unused_lcnbmp(ntfs_volume *vol, s64 last_idx, u8 *buf);

ntfs_volume *ntfs_fsck_mount(const char *path __attribute__((unused)),
		ntfs_mount_flags flags __attribute__((unused)));
int ntfs_fsck_umount(ntfs_volume *vol);

#endif /* _NTFS_FSCK_H */
