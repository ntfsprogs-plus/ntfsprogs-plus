/* SPDX-License-Identifier : GPL-2.0 */

/**
 * ntfsck - tools for linux-ntfs read/write filesystem.
 *
 * Copyright (c) 2023 LG Electronics Inc.
 * Author(s): Namjae Jeon, JaeHoon Sim
 *
 * This utility will check and fix errors on an NTFS volume.
 *
 */

#define _GNU_SOURCE
#include "config.h"

#ifdef HAVE_STDIO_H
#include <stdio.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include <layout.h>
#include <acls.h>
#include <bitmap.h>
#include <endians.h>
#include <bootsect.h>
#include <mft.h>
#include <misc.h>
#include <mst.h>
#include <unistr.h>
#include <getopt.h>

#include "cluster.h"
#include "utils.h"
#include "list.h"
#include "dir.h"
#include "lcnalloc.h"
#include "logfile.h"
#include "journal_replay.h"
#include "reparse.h"
#include "security.h"
#include "collate.h"
#include "fsck.h"
#include "attrlist.h"
#include "sd.h"

#define RETURN_FS_NO_ERRORS (0)
#define RETURN_FS_ERRORS_CORRECTED (1)
#define RETURN_SYSTEM_NEEDS_REBOOT (2)
#define RETURN_FS_ERRORS_LEFT_UNCORRECTED (4)
#define RETURN_OPERATIONAL_ERROR (8)
#define RETURN_USAGE_OR_SYNTAX_ERROR (16)
#define RETURN_CANCELLED_BY_USER (32)
#define RETURN_FS_NOT_SUPPORT (64)	/* Not defined in fsck man page */
#define RETURN_SHARED_LIBRARY_ERROR (128)

#define FILENAME_LOST_FOUND "lost+found"
#define FILENAME_PREFIX_LOST_FOUND "FSCK_#"
/* 'FSCK_#'(6) + u64 max string(20) + 1(for NULL) */
#define MAX_FILENAME_LEN_LOST_FOUND	(26)

/* A fixup decision must precede index removal and bitmap reconciliation. */
#define NTFSCK_RESTART_AFTER_FIXUP	2
#define NTFSCK_UNRESOLVED_FIXUP		3

/* todo: command line: (everything is optional)
 *  fsck-frontend options:
 *	-C [fd]	: display progress bar (send it to the file descriptor if specified)
 *	-T	: don't show the title on startup
 *  fsck-checker options:
 *	-a	: auto-repair. no questions. (optional: if marked clean and -f not specified, just check if mounable)
 *	-p	: auto-repair safe. no questions (optional: same)
 *	-n	: only check. no repair.
 *	-r	: interactively repair.
 *	-y	: always yes.
 *	-v	: verbose.
 *	-V	: version.
 *  taken from fsck.ext2
 *	-b sb	: use the superblock from sb. For corrupted volumes. (do we want separete boot/mft options?)
 *	-c	: use badblocks(8) to find bad blocks (R/O mode) and add the findings to $Bad.
 *	-C fd	: write competion info to fd. If 0, print a completion bar.
 *	-d	: debugging output.
 *	-D	: rebalance indices.
 *	-f	: force checking even if marked clean.
 *	-F	: flush buffers before beginning. (for time-benchmarking)
 *	-k	: When used with -c, don't erase previous $Bad items.
 *	-n	: Open fs as readonly. assume always no. (why is it needed if -r is not specified?)
 *	-t	: Print time statistics.
 *  taken from fsck.reiserfs
 *	--rebuild-sb	: try to find $MFT start and rebuild the boot sector.
 *	--rebuild-tree	: scan for items and rebuild the indices that point to them (0x30, $SDS, etc.)
 *	--clean-reserved: zero rezerved fields. (use with care!)
 *	--adjust-size -z: insert a sparse hole if the data_size is larger than the size marked in the runlist.
 *	--logfile file	: report corruptions (unlike other errors) to a file instead of stderr.
 *	--nolog		: don't report corruptions at all.
 *	--quiet -q	: no progress bar.
 *  taken from fsck.msdos
 *	-w	: flush after every write.
 *	- do n passes. (only 2 in fsck.msdos. second should not report errors. Bonus: stop when error list does not change)
 *  taken from fsck.jfs
 *	--omit-journal-reply: self-descriptive (why would someone do that?)
 *	--replay-journal-only: self-descriptive. don't check otherwise.
 *  taken from fsck.xfs
 *	-s	: only serious errors should be reported.
 *	-i ino	: verbose behaviour only for inode ino.
 *	-b bno	: verbose behaviour only for cluster bno.
 *	-L	: zero log.
 *  inspired by others
 *	- don't do cluster accounting.
 *	- don't do mft record accounting.
 *	- don't do file names accounting.
 *	- don't do security_id accounting.
 *	- don't check acl inheritance problems.
 *	- undelete unused mft records. (bonus: different options for 100% salvagable and less)
 *	- error-level-report n: only report errors above this error level
 *	- error-level-repair n: only repair errors below this error level
 *	- don't fail on ntfsclone metadata pruning.
 *  signals:
 *	SIGUSR1	: start displaying progress bar
 *	SIGUSR2	: stop displaying progress bar.
 */

static struct {
	int verbose;
	ntfs_mount_flags flags;
} option;

/*
 * Ceiling for a plausible index_block_size. The value is defined by the index
 * format (see NTFS_MAX_INDEX_BLOCK_SIZE); the tool keeps a local name because
 * it says what the checks below use it for.
 */
#define NTFSCK_MAX_INDEX_BLOCK_SIZE	NTFS_MAX_INDEX_BLOCK_SIZE

/*
 * Salvage-aggressive mode. When set, ntfsck is allowed to take destructive
 * recovery actions that trade unrecoverable data for a mountable volume - for
 * example replacing a compression unit that will not decompress with a sparse
 * hole.
 */
static BOOL opt_salvage;

/*
 * Force mode. When set, a repair mode may proceed even though Windows is
 * hibernated on the volume; the hibernation image is invalidated first so
 * that Windows cannot resume from a memory image that no longer matches the
 * repaired volume.
 */
static BOOL opt_force;
static BOOL opt_reset_log;
static BOOL opt_scan_bad;

struct dir {
	struct ntfs_list_head list;
	u64 mft_no;
	/*
	 * The directory was reached through the lenient (system metadata)
	 * path, so its children are system files too. utils_is_system_
	 * metadata() only recognizes one parent hop past the reserved
	 * inodes, which reaches $Extend's direct children but not, e.g.,
	 * the $TxfLog files two levels below $RmMetadata; carrying the
	 * verdict down the walk keeps the whole subtree lenient.
	 */
	BOOL system;
};

/* Whether the directory parse #4 is currently walking is a system one. */
static BOOL walking_system_dir;

/*
 * Set when pass 3 cannot walk a directory completely. An MFT record not
 * reached by an incomplete walk is not proof of an orphan, so pass 4 must not
 * release records on that evidence.
 */
static BOOL namespace_walk_failed;
/* Unresolved owners must retain every allocation already recorded on disk. */
static BOOL preserve_existing_allocations;
/* One response controls every salvageable MFT fixup in this fsck run. */
static BOOL fixup_repair_decided;
static BOOL fixup_repair_approved;
static BOOL fixup_repair_retry;
static u8 *fixup_candidate_bitmap;
static u8 *fn_index_seen;
static s64 fn_index_seen_size;
static size_t fixup_candidate_bitmap_size;
static u64 fixup_salvage_candidates;
static u64 fixup_salvaged_records;
/* One response controls all $FILE_NAME size repairs in this fsck run. */
static BOOL fn_size_repair_decided;
static BOOL fn_size_repair_approved;
static BOOL fn_size_repair_apply_pass;
static u64 fn_allocated_size_mismatches;
static u64 fn_data_size_mismatches;
/* One response controls all $FILE_NAME parent sequence repairs. */
static BOOL fn_parent_seqno_repair_decided;
static BOOL fn_parent_seqno_repair_approved;
static BOOL fn_parent_seqno_repair_apply_pass;
static u64 fn_parent_seqno_mismatches;
static u64 fn_parent_seqno_repairs_applied;
/* One response controls removal of every corrupted directory index entry. */
static BOOL corrupt_index_repair_decided;
static BOOL corrupt_index_repair_approved;
static u64 corrupt_index_entries;
static u64 stale_index_sequence_entries;
static u64 corrupt_index_unopenable_inodes;
static u64 corrupt_index_reference_failures;
static u64 corrupt_index_inode_validation_failures;
static u64 corrupt_index_sync_failures;
/* One response controls all directory index bitmap content repairs. */
static BOOL index_bitmap_repair_decided;
static BOOL index_bitmap_repair_approved;
static u64 index_bitmap_mismatches;
/* One response controls clearing all non-zero index-entry reserved fields. */
static BOOL index_reserved_repair_decided;
static BOOL index_reserved_repair_approved;
static BOOL index_reserved_repair_apply_pass;
static u64 index_reserved_entries;
static u64 index_reserved_repairs_applied;
/* One response controls restoration of missing $Extend/$Reparse entries. */
static BOOL reparse_index_repair_decided;
static BOOL reparse_index_repair_approved;
static u64 missing_reparse_index_entries;
/* One response controls removal of stale $Extend/$Reparse entries. */
static BOOL stale_reparse_repair_decided;
static BOOL stale_reparse_repair_approved;
/* Outcomes from the approved orphan relink operation. */
static u64 orphan_missing_parent_references;
static u64 orphan_parent_add_failures;
static u64 orphan_parent_index_conflicts;
static u64 orphan_lost_found_relinks;
static u64 orphan_filename_removals;
/* Set only when pass 5 changes namespace reachability. */
static BOOL orphan_recovery_changed;
/* Non-resident attributes whose mapping pairs require truncation. */
static u64 corrupt_nonresident_runlists;

static struct {
	ntfs_inode *ni;
	runlist_element *ranges;
	size_t count;
	size_t capacity;
	BOOL damaged;
	BOOL unknown;
} badclus;

static ntfschar badclus_name[] = {
	const_cpu_to_le16('$'), const_cpu_to_le16('B'),
	const_cpu_to_le16('a'), const_cpu_to_le16('d'),
};

enum ntfsck_deferred_index_type {
	NTFSCK_DEFER_INDEX_BITMAP,
	NTFSCK_DEFER_CORRUPT_ENTRY,
	NTFSCK_DEFER_DUPLICATE_ENTRY,
};

struct ntfsck_deferred_index {
	struct ntfs_list_head list;
	enum ntfsck_deferred_index_type type;
	BOOL parent_seqno_mismatch;
	u64 parent_mft_no;
	le64 indexed_file;
	u64 allocated_size;
	u64 data_size;
	u32 data_len;
	BOOL all_copies;
	u8 data[];
};

struct ntfsck_deferred_reparse {
	struct ntfs_list_head list;
	u64 mft_no;
	le32 reparse_tag;
};

NTFS_LIST_HEAD(ntfsck_deferred_index_repairs);
NTFS_LIST_HEAD(ntfsck_deferred_reparse_repairs);
NTFS_LIST_HEAD(ntfsck_unindexed_reparse);

struct ntfsls_dirent {
	ntfs_volume *vol;
};

/* runlist allocated size */
struct rl_size {
	s64 alloc_size;		/* allocated size (include hole length) */
	s64 real_size;		/* data size (real allocated size) */
};

NTFS_LIST_HEAD(ntfs_dirs_list);
NTFS_LIST_HEAD(oc_list_head); /* Orphaned mft records Candidate list */
NTFS_LIST_HEAD(unopenable_mft_list);

struct orphan_mft {
	u64 mft_no;
	struct ntfs_list_head oc_list;	/* Orphan Candidate list */
	struct ntfs_list_head ot_list;	/* Orphan Tree list */
	BOOL deferred;
	BOOL counted;
} orphan_mft_t;

struct ntfsck_cluster_dup_attr {
	struct ntfs_list_head list;
	u64 mft_no;
	ATTR_TYPES type;
	u32 name_len;
	ntfschar name[];
};

NTFS_LIST_HEAD(ntfsck_cluster_dup_attrs);

static void ntfsck_clear_orphan_list(void)
{
	struct orphan_mft *entry;

	while (!ntfs_list_empty(&oc_list_head)) {
		entry = ntfs_list_entry(oc_list_head.next,
				struct orphan_mft, oc_list);
		ntfs_list_del(&entry->oc_list);
		free(entry);
	}
}

static void ntfsck_clear_cluster_dup_attrs(void)
{
	while (!ntfs_list_empty(&ntfsck_cluster_dup_attrs)) {
		struct ntfsck_cluster_dup_attr *entry;

		entry = ntfs_list_entry(ntfsck_cluster_dup_attrs.next,
				struct ntfsck_cluster_dup_attr, list);
		ntfs_list_del(&entry->list);
		free(entry);
	}
}

static int ntfsck_note_cluster_dup_attr(ntfs_attr *na)
{
	struct ntfsck_cluster_dup_attr *entry;
	struct ntfs_list_head *pos;
	size_t name_size;

	if (!na || !na->ni)
		return STATUS_ERROR;

	ntfs_list_for_each(pos, &ntfsck_cluster_dup_attrs) {
		entry = ntfs_list_entry(pos, struct ntfsck_cluster_dup_attr, list);
		if (entry->mft_no == na->ni->mft_no &&
				entry->type == na->type &&
				entry->name_len == na->name_len &&
				(!na->name_len || !memcmp(entry->name, na->name,
						na->name_len * sizeof(ntfschar))))
			return STATUS_OK;
	}

	name_size = na->name_len * sizeof(ntfschar);
	entry = ntfs_malloc(sizeof(*entry) + name_size);
	if (!entry)
		return STATUS_ERROR;
	entry->mft_no = na->ni->mft_no;
	entry->type = na->type;
	entry->name_len = na->name_len;
	if (name_size)
		memcpy(entry->name, na->name, name_size);
	ntfs_list_add_tail(&entry->list, &ntfsck_cluster_dup_attrs);
	return STATUS_OK;
}

struct unopenable_mft {
	u64 mft_no;
	struct ntfs_list_head list;
};

int parse_count = 1;
s64 clear_mft_cnt;
static u64 orphan_mft_open_failures;
s64 total_valid_mft;
s64 total_inuse_mft;	/* MFT records the bitmap marks in-use */
s64 fsck_scan_eio;	/* MFT records that failed to read/open with EIO */

struct progress_bar prog;
int pb_flags;
u64 total_cnt;
u64 checked_cnt;
u64 orphan_cnt;

#define NTFS_PROGS	"ntfsck"
/**
 * usage
 */
	__attribute__((noreturn))
static void usage(int error)
{
	ntfs_log_info("%s v%s\n\n"
		"Usage: %s [options] device\n"
		"-a, --repair-auto	auto-repair. no questions\n"
		"-p,			auto-repair. no questions\n"
		"-C,			just check volume dirty\n"
		"-n, --repair-no		just check the consistency and no fix\n"
		"-q, --quiet		No progress bar\n"
		"-r, --repair		Repair interactively\n"
		"-y, --repair-yes		all yes about all question\n"
		"-S, --salvage		aggressive salvage (may discard unrecoverable data)\n"
		"-f, --force		repair even if Windows is hibernated on the volume\n"
		"			(the hibernation image is discarded)\n"
		"    --reset-log		reset a $LogFile that cannot be replayed\n"
		"			(its unreplayed changes are lost)\n"
		"    --scan-bad		read every cluster; add unreadable free clusters\n"
		"			to $BadClus and report unreadable files\n"
		"-D, --scratch-dir DIR	back the cluster bitmap with a scratch file under DIR\n"
		"			(use a filesystem other than the volume being checked)\n"
		"-v, --verbose		verbose\n"
		"-V, --version		version\n\n"
		"NOTE: -a/-p, -C, -n, -r, -y options are mutually exclusive with each other options\n\n"
		"For example: %s /dev/sda1\n"
		"For example: %s -C /dev/sda1\n"
		"For example: %s -a /dev/sda1\n\n",
		NTFS_PROGS, VERSION, NTFS_PROGS, NTFS_PROGS, NTFS_PROGS, NTFS_PROGS);
	exit(error ? RETURN_USAGE_OR_SYNTAX_ERROR : 0);
}

/**
 * version
 */
__attribute__((noreturn))
static void version(void)
{
	ntfs_log_info("%s v%s\n\n", NTFS_PROGS, VERSION);
	exit(0);
}

static const struct option opts[] = {
	{"repair-auto",		no_argument,		NULL,	'a' },
	{"repair-no",		no_argument,		NULL,	'n' },
	{"repair",		no_argument,		NULL,	'r' },
	{"repair-yes",		no_argument,		NULL,	'y' },
	{"quiet",		no_argument,		NULL,	'q' },
	{"salvage",		no_argument,		NULL,	'S' },
	{"force",		no_argument,		NULL,	'f' },
	{"reset-log",		no_argument,		NULL,	'L' },
	{"scan-bad",		no_argument,		NULL,	'B' },
	{"scratch-dir",		required_argument,	NULL,	'D' },
	{"verbose",		no_argument,		NULL,	'v' },
	{"version",		no_argument,		NULL,	'V' },
	{NULL,			0,			NULL,	 0  }
};

static FILE_NAME_ATTR *ntfsck_find_file_name_attr(ntfs_inode *ni,
		FILE_NAME_ATTR *ie_fn, ntfs_attr_search_ctx *actx);
static int ntfsck_cmp_parent_mft_sequence(ntfs_inode *parent_ni,
		FILE_NAME_ATTR *fn);
static int ntfsck_check_directory(ntfs_inode *ni);
static int ntfsck_check_file(ntfs_inode *ni);
static int ntfsck_check_runlist(ntfs_attr *na, u8 set_bit,
		struct rl_size *rls, BOOL *need_fix, BOOL *dup_repaired);
/* One response controls every duplicated-cluster runlist repair. */
static BOOL cluster_dup_repair_decided;
static BOOL cluster_dup_repair_approved;
static BOOL cluster_dup_repair_retry;
static u64 cluster_dup_affected_attrs;
static u64 cluster_dup_clusters;
static BOOL cluster_dup_attr_list_incomplete;
static int ntfsck_repair_cluster_dup_attrs(ntfs_volume *vol);
static int ntfsck_check_inode(ntfs_inode *ni, INDEX_ENTRY *ie,
		ntfs_index_context *ictx);
static int ntfsck_check_orphan_inode(ntfs_inode *parent_ni, ntfs_inode *ni);
static int ntfsck_check_file_name_attr(ntfs_inode *ni, FILE_NAME_ATTR *ie_fn,
		ntfs_index_context *ictx);
static int32_t ntfsck_check_file_type(ntfs_inode *ni, ntfs_index_context *ictx,
		FILE_NAME_ATTR *ie_fn);
static int ntfsck_check_orphan_file_type(ntfs_inode *ni, ntfs_index_context *ictx,
		FILE_NAME_ATTR *ie_fn);
static int ntfsck_check_extend_inode(ntfs_inode *ni);
static int ntfsck_check_view_index(ntfs_inode *ni);
static int ntfsck_check_system_inode_detail(ntfs_inode *ni);
static int ntfsck_validate_named_index(ntfs_inode *ni,
		ntfschar *name, u32 name_len);
static int ntfsck_initialize_named_index_attr(ntfs_inode *ni,
		ntfschar *name, u32 name_len);
static int ntfsck_initialize_index_attr(ntfs_inode *ni);
static int ntfsck_set_mft_record_bitmap(ntfs_inode *ni, BOOL ondisk_mft_bmp_set);
static int ntfsck_check_attr_list(ntfs_inode *ni);
static inline BOOL ntfsck_opened_ni_vol(s64 mft_num);
static ntfs_inode *ntfsck_get_opened_ni_vol(ntfs_volume *vol, s64 mft_num);
static int ntfsck_validate_system_file(ntfs_inode *ni);
static int ntfsck_check_inode_non_resident(ntfs_inode *ni, int set_bit);
static void ntfsck_check_mft_records(ntfs_volume *vol);
static int ntfsck_check_mft_record_unused(ntfs_volume *vol, s64 mft_num);
static void ntfsck_clear_freed_record_flags(ntfs_volume *vol);
static void ntfsck_clear_mft_bitmap_padding(ntfs_volume *vol);
static void ntfsck_delete_orphaned_mft(ntfs_volume *vol, u64 mft_no);
static int ntfsck_update_runlist(ntfs_attr *na, s64 new_size, ntfs_attr_search_ctx *actx);
static int ntfsck_check_attr_runlist(ntfs_attr *na, struct rl_size *rls,
		BOOL *need_fix, int set_bit, BOOL *dup_repaired);
static int __ntfsck_check_non_resident_attr(ntfs_attr *na,
		ntfs_attr_search_ctx *actx, struct rl_size *rls, int set_bit);
static ntfs_inode *ntfsck_open_inode_after_raw_mft_check(ntfs_volume *vol,
		u64 mft_no, BOOL expect_in_use);
static BOOL ntfsck_rebuild_standard_information(ntfs_volume *vol, u64 mft_no);
static BOOL ntfsck_remove_corrupt_file_name(ntfs_volume *vol, u64 mft_no);

#define ntfsck_delete_mft	ntfsck_delete_orphaned_mft

static BOOL ntfsck_repair_raw_attr_list_refs(ntfs_volume *vol, u64 mft_no);
enum { NTFSCK_AL_RESIDENT, NTFSCK_AL_SEED, NTFSCK_AL_NONRESIDENT };
static BOOL ntfsck_rebuild_raw_attr_list(ntfs_volume *vol, u64 mft_no,
		int mode);
static int ntfsck_rebuild_attr_list(ntfs_inode *ni);

static ntfs_inode *ntfsck_open_inode(ntfs_volume *vol, u64 mft_no)
{
	ntfs_inode *ni;

	ni = ntfsck_get_opened_ni_vol(vol, mft_no);
	if (!ni) {
		ni = ntfs_inode_open(vol, mft_no);
		if (!ni && ntfsck_rebuild_standard_information(vol, mft_no))
			ni = ntfs_inode_open(vol, mft_no);
		if (!ni && ntfsck_remove_corrupt_file_name(vol, mft_no))
			ni = ntfs_inode_open(vol, mft_no);
		if (!ni && ntfsck_repair_raw_attr_list_refs(vol, mft_no))
			ni = ntfs_inode_open(vol, mft_no);
		if (!ni && ntfsck_rebuild_raw_attr_list(vol, mft_no,
					NTFSCK_AL_RESIDENT))
			ni = ntfs_inode_open(vol, mft_no);
	}
	return ni;
}

static s8 ntfsck_expected_clusters_per_index_block(const ntfs_volume *vol,
		u32 block_size)
{
	if (vol->cluster_size <= block_size)
		return block_size >> vol->cluster_size_bits;
	return block_size >> NTFS_BLOCK_SIZE_BITS;
}

static BOOL ntfsck_get_named_index_defaults(u64 mft_no,
		const ntfschar *name, u32 name_len, ATTR_TYPES *type,
		COLLATION_RULES *collation_rule)
{
	if (!name || !name_len || !type || !collation_rule)
		return FALSE;

	if (name_len == 4 &&
			!memcmp(name, NTFS_INDEX_I30, 4 * sizeof(ntfschar))) {
		*type = AT_FILE_NAME;
		*collation_rule = COLLATION_FILE_NAME;
		return TRUE;
	}
	if (name_len == 4 &&
			!memcmp(name, NTFS_INDEX_SII, 4 * sizeof(ntfschar))) {
		*type = AT_UNUSED;
		*collation_rule = COLLATION_NTOFS_ULONG;
		return TRUE;
	}
	if (name_len == 4 &&
			!memcmp(name, NTFS_INDEX_SDH, 4 * sizeof(ntfschar))) {
		*type = AT_UNUSED;
		*collation_rule = COLLATION_NTOFS_SECURITY_HASH;
		return TRUE;
	}
	if (name_len == 2 &&
			!memcmp(name, NTFS_INDEX_Q, 2 * sizeof(ntfschar))) {
		*type = AT_UNUSED;
		*collation_rule = COLLATION_NTOFS_ULONG;
		return TRUE;
	}
	if (name_len == 2 &&
			!memcmp(name, NTFS_INDEX_R, 2 * sizeof(ntfschar))) {
		*type = AT_UNUSED;
		*collation_rule = COLLATION_NTOFS_ULONGS;
		return TRUE;
	}
	if (name_len == 2 &&
			!memcmp(name, NTFS_INDEX_O, 2 * sizeof(ntfschar))) {
		*type = AT_UNUSED;
		if (mft_no == 24) {
			*collation_rule = COLLATION_NTOFS_SID;
			return TRUE;
		}
		if (mft_no == 25) {
			*collation_rule = COLLATION_NTOFS_ULONGS;
			return TRUE;
		}
	}

	return FALSE;
}

static u32 ntfsck_index_used_length(INDEX_HEADER *ih, const u8 *index_end,
		BOOL *has_subnodes)
{
	u8 *entry;
	BOOL found_subnode = FALSE;

	if (!ih || !index_end)
		return 0;

	entry = (u8 *)ih + le32_to_cpu(ih->entries_offset);
	if (le32_to_cpu(ih->entries_offset) < sizeof(INDEX_HEADER) ||
			(le32_to_cpu(ih->entries_offset) & 7) || entry >= index_end)
		return 0;

	for (;;) {
		INDEX_ENTRY *ie = (INDEX_ENTRY *)entry;
		u16 length;

		if (entry + sizeof(INDEX_ENTRY_HEADER) > index_end)
			return 0;
		length = le16_to_cpu(ie->length);
		if (length < sizeof(INDEX_ENTRY_HEADER) || (length & 7) ||
				entry + length > index_end)
			return 0;
		if (ie->ie_flags & INDEX_ENTRY_NODE)
			found_subnode = TRUE;
		entry += length;
		if (ie->ie_flags & INDEX_ENTRY_END)
			break;
	}

	if (has_subnodes)
		*has_subnodes = found_subnode;
	return entry - (u8 *)ih;
}

static BOOL ntfsck_repair_index_root_fields(ntfs_volume *vol, u64 mft_no,
		ATTR_RECORD *attr)
{
	INDEX_ROOT *ir;
	ATTR_TYPES expected_type = AT_UNUSED;
	COLLATION_RULES expected_collation = COLLATION_BINARY;
	u32 expected_block_size;
	u32 payload_size;
	u32 used_length;
	s8 expected_clusters_per_index_block;
	INDEX_HEADER_FLAGS expected_flags;
	BOOL has_subnodes = FALSE;
	BOOL changed = FALSE;
	BOOL know_defaults;
	const ntfschar *name = NULL;

	if (!vol || !attr || attr->type != AT_INDEX_ROOT || attr->non_resident)
		return FALSE;
	if (le32_to_cpu(attr->value_length) < sizeof(INDEX_ROOT) +
			sizeof(INDEX_ENTRY_HEADER))
		return FALSE;

	ir = (INDEX_ROOT *)((u8 *)attr + le16_to_cpu(attr->value_offset));
	payload_size = le32_to_cpu(attr->value_length) - offsetof(INDEX_ROOT, index);
	payload_size &= ~7U;
	if (payload_size < sizeof(INDEX_HEADER) + sizeof(INDEX_ENTRY_HEADER))
		return FALSE;

	if (attr->name_length)
		name = (const ntfschar *)((const u8 *)attr +
				le16_to_cpu(attr->name_offset));
	know_defaults = ntfsck_get_named_index_defaults(mft_no, name,
			attr->name_length, &expected_type, &expected_collation);
	if (know_defaults && ir->type != expected_type) {
		ir->type = expected_type;
		changed = TRUE;
	}
	if (know_defaults && ir->collation_rule != expected_collation) {
		ir->collation_rule = expected_collation;
		changed = TRUE;
	}

	expected_block_size = vol->indx_record_size;
	if (le32_to_cpu(ir->index_block_size) != expected_block_size) {
		ir->index_block_size = cpu_to_le32(expected_block_size);
		changed = TRUE;
	}
	expected_clusters_per_index_block =
		ntfsck_expected_clusters_per_index_block(vol, expected_block_size);
	if (ir->clusters_per_index_block != expected_clusters_per_index_block) {
		ir->clusters_per_index_block = expected_clusters_per_index_block;
		changed = TRUE;
	}
	if (ir->reserved[0] || ir->reserved[1] || ir->reserved[2]) {
		memset(ir->reserved, 0, sizeof(ir->reserved));
		changed = TRUE;
	}
	/*
	 * An INDEX_ROOT has no update sequence array, so unlike an index block there
	 * is nothing to leave slack for: every writer starts the entries right after
	 * the INDEX_HEADER, and the driver-side check (ntfs_attr_inconsistent())
	 * accepts nothing else. Restore exactly that layout.
	 */
	if (le32_to_cpu(ir->index.entries_offset) != sizeof(INDEX_HEADER)) {
		ir->index.entries_offset = const_cpu_to_le32(sizeof(INDEX_HEADER));
		changed = TRUE;
	}

	used_length = ntfsck_index_used_length(&ir->index,
			(u8 *)&ir->index + payload_size, &has_subnodes);
	if (!used_length)
		used_length = payload_size;
	if (le32_to_cpu(ir->index.index_length) != used_length) {
		ir->index.index_length = cpu_to_le32(used_length);
		changed = TRUE;
	}
	if (le32_to_cpu(ir->index.allocated_size) != payload_size) {
		ir->index.allocated_size = cpu_to_le32(payload_size);
		changed = TRUE;
	}
	/*
	 * LARGE_INDEX describes the entries of this very header -- whether they
	 * carry sub-node pointers -- not the attributes of the inode holding it.
	 * The two are not equivalent: ntfs_ir_leafify() clears the flag when the
	 * root's last sub-node pointer goes away, yet leaves the now empty
	 * $INDEX_ALLOCATION in place, and that is how $Extend/$Deleted ships.
	 *
	 * Deriving the flag from the presence of an $INDEX_ALLOCATION therefore
	 * calls every such directory corrupt, and the rewrite is not even benign:
	 * ntfs_ir_reparent() skips ntfs_ia_add() on a root that is not
	 * SMALL_INDEX, so a leaf root left claiming LARGE_INDEX reaches
	 * ntfs_ib_write() with icx->ia_na still NULL -- the lookup only opens it
	 * when it descends through a sub-node.
	 */
	expected_flags = has_subnodes ? LARGE_INDEX : SMALL_INDEX;
	if (ir->index.ih_flags != expected_flags) {
		ir->index.ih_flags = expected_flags;
		changed = TRUE;
	}
	if (ir->index.reserved[0] || ir->index.reserved[1] ||
			ir->index.reserved[2]) {
		memset(ir->index.reserved, 0, sizeof(ir->index.reserved));
		changed = TRUE;
	}

	return changed;
}

/*
 * Whether ntfsck_repair_index_root_fields() would change @attr. When @apply
 * is false it must not: -n has to report the corruption without touching the
 * record, and mutating the in-memory copy would also hide the fields from
 * every later check that reads the same record.
 */
static BOOL ntfsck_index_root_fields_changed(ntfs_volume *vol, u64 mft_no,
		ATTR_RECORD *attr, BOOL apply)
{
	ATTR_RECORD *copy;
	u32 len;
	BOOL changed;

	if (apply)
		return ntfsck_repair_index_root_fields(vol, mft_no, attr);

	if (!attr || attr->type != AT_INDEX_ROOT || attr->non_resident)
		return FALSE;
	len = le32_to_cpu(attr->length);
	copy = ntfs_malloc(len);
	if (!copy)
		return FALSE;
	memcpy(copy, attr, len);
	changed = ntfsck_repair_index_root_fields(vol, mft_no, copy);
	free(copy);
	return changed;
}

static BOOL ntfsck_repair_raw_index_root_fields(ntfs_volume *vol, u64 mft_no,
		MFT_RECORD *mrec)
{
	ATTR_RECORD *attr;
	u8 *record_end;
	BOOL apply;
	BOOL dirty = FALSE;

	if (!vol || !mrec || !NVolFsck(vol))
		return FALSE;
	apply = !NVolFsNoRepair(vol);

	/*
	 * An extent record only carries overflow attributes of its base inode, so
	 * @mft_no names the extent rather than the inode the INDEX_ROOT belongs to.
	 * The per-inode defaults below would then be looked up under the wrong
	 * number.
	 */
	if (MREF_LE(mrec->base_mft_record) != 0)
		return FALSE;

	record_end = (u8 *)mrec + le32_to_cpu(mrec->bytes_in_use);
	attr = (ATTR_RECORD *)((u8 *)mrec + le16_to_cpu(mrec->attrs_offset));
	while ((u8 *)attr + sizeof(ATTR_RECORD) <= record_end &&
			attr->type != AT_END) {
		u32 attr_len = le32_to_cpu(attr->length);

		if (!attr_len || (u8 *)attr + attr_len > record_end)
			break;
		if (attr->type != AT_INDEX_ROOT || attr->non_resident)
			goto next;
		if (ntfsck_index_root_fields_changed(vol, mft_no, attr, apply)) {
			ntfs_log_error("Inode(%llu): INDEX_ROOT header fields are corrupted.%s\n",
					(unsigned long long)mft_no,
					apply ? " Fixed." : "");
			if (apply)
				dirty = TRUE;
			else
				fsck_err_found();
		}
next:
		attr = (ATTR_RECORD *)((u8 *)attr + attr_len);
	}

	return dirty;
}

static int ntfsck_repair_named_index_root(ntfs_inode *ni,
		ntfs_attr_search_ctx *ctx)
{
	ntfs_volume *vol;
	ntfs_inode *hosting;
	BOOL apply;

	if (!ni || !ctx || !ctx->attr)
		return STATUS_ERROR;

	vol = ni->vol;
	if (!NVolFsck(vol))
		return STATUS_OK;
	apply = !NVolFsNoRepair(vol);

	if (!ntfsck_index_root_fields_changed(vol, ni->mft_no, ctx->attr, apply))
		return STATUS_OK;

	fsck_err_found();
	if (!apply) {
		ntfs_log_error("Inode(%llu): INDEX_ROOT header fields are corrupted.\n",
				(unsigned long long)ni->mft_no);
		return STATUS_OK;
	}
	ntfs_log_error("Inode(%llu): INDEX_ROOT header fields are corrupted. Fixed.\n",
			(unsigned long long)ni->mft_no);
	/*
	 * INDEX_ROOT can be relocated into an extent MFT record via the attribute
	 * list, in which case ctx->mrec is that extent record, not the base one.
	 * Persist the record that actually holds the attribute (ctx->ntfs_ino);
	 * writing ctx->mrec back to the base slot would stamp the base record with
	 * the extent's contents and record number.
	 */
	hosting = ctx->ntfs_ino ? ctx->ntfs_ino : ni;
	if (ntfs_mft_record_write(vol, hosting->mft_no, ctx->mrec))
		return STATUS_ERROR;
	fsck_err_fixed();

	return STATUS_OK;
}

static int ntfsck_read_index_block(ntfs_index_context *ictx, VCN vcn,
		INDEX_BLOCK *ib, BOOL *mst_salvaged)
{
	s64 bytes;
	u16 expected_usa_count;

	if (mst_salvaged)
		*mst_salvaged = FALSE;

	if (ntfs_attr_mst_pread(ictx->ia_na, ntfs_ib_vcn_to_pos(ictx, vcn), 1,
				ictx->block_size, (u8 *)ib) == 1)
		return STATUS_OK;
	/*
	 * The salvage only rebuilds the in-memory copy; whether it is written
	 * back is decided by ntfsck_repair_index_block(), so a no-repair run
	 * may take it too and thereby see - and count - the same state a
	 * repair run works on.
	 */
	if (!NVolFsck(ictx->ni->vol))
		return STATUS_ERROR;

	bytes = ntfs_attr_pread(ictx->ia_na, ntfs_ib_vcn_to_pos(ictx, vcn),
			ictx->block_size, ib);
	if (bytes != ictx->block_size)
		return STATUS_ERROR;

	expected_usa_count = (ictx->block_size >= NTFS_BLOCK_SIZE) ?
		ictx->block_size / NTFS_BLOCK_SIZE + 1 : 1;
	if (le16_to_cpu(ib->usa_ofs) != sizeof(INDEX_BLOCK))
		ib->usa_ofs = const_cpu_to_le16(sizeof(INDEX_BLOCK));
	if (le16_to_cpu(ib->usa_count) != expected_usa_count)
		ib->usa_count = cpu_to_le16(expected_usa_count);
	if (ntfs_mst_post_read_fixup((NTFS_RECORD *)ib, ictx->block_size))
		return STATUS_ERROR;

	if (mst_salvaged)
		*mst_salvaged = TRUE;
	return STATUS_OK;
}

static int ntfsck_repair_index_block(ntfs_index_context *ictx, VCN vcn,
		INDEX_BLOCK *ib, BOOL mst_salvaged)
{
	u16 expected_usa_count;
	u32 min_entries_offset;
	u32 entries_offset;
	u32 expected_allocated_size;
	u32 used_length;
	BOOL has_subnodes = FALSE;
	BOOL changed = mst_salvaged;
	INDEX_HEADER_FLAGS expected_flags;

	if (!ictx || !ib)
		return STATUS_ERROR;
	if (!NVolFsck(ictx->ni->vol))
		return STATUS_OK;

	expected_usa_count = (ictx->block_size >= NTFS_BLOCK_SIZE) ?
		ictx->block_size / NTFS_BLOCK_SIZE + 1 : 1;
	min_entries_offset = (sizeof(INDEX_HEADER) +
			expected_usa_count * 2 + 7) & ~7;
	expected_allocated_size = ictx->block_size -
		(sizeof(INDEX_BLOCK) - sizeof(INDEX_HEADER));

	if (!ntfs_is_indx_record(ib->magic)) {
		ib->magic = magic_INDX;
		changed = TRUE;
	}
	if (le16_to_cpu(ib->usa_ofs) != sizeof(INDEX_BLOCK)) {
		ib->usa_ofs = const_cpu_to_le16(sizeof(INDEX_BLOCK));
		changed = TRUE;
	}
	if (le16_to_cpu(ib->usa_count) != expected_usa_count) {
		ib->usa_count = cpu_to_le16(expected_usa_count);
		changed = TRUE;
	}
	if (sle64_to_cpu(ib->index_block_vcn) != vcn) {
		ib->index_block_vcn = cpu_to_sle64(vcn);
		changed = TRUE;
	}
	/*
	 * entries_offset is measured from the start of the INDEX_HEADER, and the
	 * update sequence array sits between that header and the first entry. All
	 * the format requires is that the entries begin past the USA, stay 8-byte
	 * aligned and fit inside the block; a writer may leave more slack than the
	 * minimum, and they do -- mkntfs starts the entries right after the USA
	 * where the in-kernel driver pads further out.
	 */
	entries_offset = le32_to_cpu(ib->index.entries_offset);
	if (entries_offset < min_entries_offset || (entries_offset & 7) ||
			entries_offset >= expected_allocated_size) {
		ib->index.entries_offset = cpu_to_le32(min_entries_offset);
		changed = TRUE;
	}
	if (le32_to_cpu(ib->index.allocated_size) != expected_allocated_size) {
		ib->index.allocated_size = cpu_to_le32(expected_allocated_size);
		changed = TRUE;
	}
	if (ib->index.reserved[0] || ib->index.reserved[1] ||
			ib->index.reserved[2]) {
		memset(ib->index.reserved, 0, sizeof(ib->index.reserved));
		changed = TRUE;
	}

	used_length = ntfsck_index_used_length(&ib->index,
			(u8 *)&ib->index + expected_allocated_size, &has_subnodes);
	/*
	 * The entry chain does not tile the block, so nothing here can be repaired
	 * in place. Report the failure instead of returning a header we may have
	 * already rewritten: the caller then rebuilds the index, whereas walking
	 * this block would just rediscover the damage on every repair round without
	 * ever writing a correction back.
	 */
	if (!used_length)
		return STATUS_ERROR;
	if (le32_to_cpu(ib->index.index_length) != used_length) {
		ib->index.index_length = cpu_to_le32(used_length);
		changed = TRUE;
	}
	expected_flags = has_subnodes ? INDEX_NODE : LEAF_NODE;
	if (ib->index.ih_flags != expected_flags) {
		ib->index.ih_flags = expected_flags;
		changed = TRUE;
	}

	if (!changed)
		return STATUS_OK;

	/*
	 * In no-repair mode the block was normalized in memory just the same,
	 * so the checks that follow behave exactly as in a repair run and the
	 * corruption is reported at its cause; only the write-back is skipped.
	 */
	fsck_err_found();
	ntfs_log_error("Inode(%llu): INDEX_ALLOCATION block VCN(%lld) header fields are corrupted.%s\n",
			(unsigned long long)ictx->ni->mft_no, (long long)vcn,
			NVolFsNoRepair(ictx->ni->vol) ? "" : " Fixed.");
	if (NVolFsNoRepair(ictx->ni->vol))
		return STATUS_OK;
	if (ntfs_ib_write(ictx, ib))
		return STATUS_ERROR;
	fsck_err_fixed();

	return STATUS_OK;
}

/*
 * Last-chance read of an MFT record whose multi sector transfer fixup
 * failed (the reader stamps such a record with the BAAD magic). Two
 * on-disk states are recoverable:
 *
 * A FILE record whose fixup header (usa_ofs/usa_count) is corrupted even
 * though every protected sector survived; ntfsck_read_index_block()
 * already salvages index blocks the same way. Reread the record without
 * deprotection, restore the canonical fixup header from the volume
 * geometry (the values ntfs_mft_record_layout() writes) and retry the
 * fixup: it still verifies every sector tail against the update sequence
 * number, so a genuinely torn write keeps failing, silently, and the
 * record is left to the discard path.
 *
 * A record carrying the BAAD magic on disk, which a Windows driver
 * stamps once it detects a torn multi sector write. The update sequence
 * array in the first sector still holds the bytes every sector tail is
 * supposed to carry, so the intended content can be reassembled by
 * deprotecting without tail verification; sectors the torn write never
 * reached simply keep their older content. Whether the reassembled
 * record is coherent cannot be decided here: it is handed to
 * ntfs_mft_record_check() and the regular inode checks like any other
 * record, and what they cannot repair still ends up discarded. chkdsk
 * deletes such a record outright, so this can only recover more.
 *
 * The problem is only reported once the record is known to be
 * salvageable, which keeps the -n error count equal to what a repair run
 * fixes. A salvaged record is written straight back, which re-protects
 * it with the restored header.
 */
static int ntfsck_note_fixup_candidate(u64 mft_no)
{
	size_t byte = mft_no >> 3;
	u8 *bitmap;

	if ((u64)byte != mft_no >> 3)
		return STATUS_ERROR;
	if (byte >= fixup_candidate_bitmap_size) {
		bitmap = ntfs_realloc(fixup_candidate_bitmap, byte + 1);
		if (!bitmap)
			return STATUS_ERROR;
		memset(bitmap + fixup_candidate_bitmap_size, 0,
				byte + 1 - fixup_candidate_bitmap_size);
		fixup_candidate_bitmap = bitmap;
		fixup_candidate_bitmap_size = byte + 1;
	}
	if (fixup_candidate_bitmap[byte] & (1U << (mft_no & 7)))
		return STATUS_OK;
	fixup_candidate_bitmap[byte] |= 1U << (mft_no & 7);
	fixup_salvage_candidates++;
	fsck_err_found();
	return STATUS_OK;
}

static int ntfsck_salvage_mft_record(ntfs_volume *vol, u64 mft_no,
		MFT_RECORD *mrec)
{
	u16 expected_usa_ofs;
	u16 expected_usa_count;

	if (!NVolFsck(vol) || !vol->mft_na)
		return STATUS_ERROR;
	/* Refuse non-allocated records, as ntfs_mft_records_read() does. */
	if ((s64)mft_no + 1 > vol->mft_na->initialized_size >>
			vol->mft_record_size_bits)
		return STATUS_ERROR;

	if (ntfs_attr_pread(vol->mft_na,
				(s64)mft_no << vol->mft_record_size_bits,
				vol->mft_record_size, mrec) !=
			vol->mft_record_size)
		return STATUS_ERROR;

	if (vol->major_ver < 3 || (vol->major_ver == 3 && !vol->minor_ver))
		expected_usa_ofs = (sizeof(MFT_RECORD_OLD) + 1) & ~1;
	else
		expected_usa_ofs = (sizeof(MFT_RECORD) + 1) & ~1;
	expected_usa_count = (vol->mft_record_size >= NTFS_BLOCK_SIZE) ?
		vol->mft_record_size / NTFS_BLOCK_SIZE + 1 : 1;

	if (ntfs_is_file_record(mrec->magic)) {
		/* A canonical header means the sectors themselves are torn. */
		if (le16_to_cpu(mrec->usa_ofs) == expected_usa_ofs &&
				le16_to_cpu(mrec->usa_count) ==
				expected_usa_count)
			return STATUS_ERROR;

		mrec->usa_ofs = cpu_to_le16(expected_usa_ofs);
		mrec->usa_count = cpu_to_le16(expected_usa_count);

		if (ntfs_mst_post_read_fixup_warn((NTFS_RECORD *)mrec,
					vol->mft_record_size, FALSE))
			return STATUS_ERROR;

	} else if (mrec->magic == magic_BAAD) {
		u16 *usa, *tail;
		int i;

		/* With the fixup header gone too there is nothing to trust. */
		if (le16_to_cpu(mrec->usa_ofs) != expected_usa_ofs ||
				le16_to_cpu(mrec->usa_count) !=
				expected_usa_count)
			return STATUS_ERROR;

		/* Deprotect without tail verification. */
		usa = (u16 *)((u8 *)mrec + expected_usa_ofs);
		tail = (u16 *)((u8 *)mrec + NTFS_BLOCK_SIZE) - 1;
		for (i = 1; i < expected_usa_count; i++) {
			*tail = usa[i];
			tail += NTFS_BLOCK_SIZE / sizeof(u16);
		}
		mrec->magic = magic_FILE;

	} else
		return STATUS_ERROR;

	/*
	 * Count each salvageable MFT record once, rather than counting every failed
	 * MST-protected read. The latter includes repeated reads and records for
	 * which no safe recovery exists, so it cannot drive a meaningful repair
	 * question.
	 */
	if (ntfsck_note_fixup_candidate(mft_no))
		return STATUS_ERROR;
	if (!fixup_repair_decided || !fixup_repair_approved)
		return STATUS_ERROR;

	if (ntfs_mft_record_write(vol, mft_no, mrec))
		return STATUS_ERROR;

	fsck_err_fixed();
	fixup_salvaged_records++;
	return STATUS_OK;
}

static ntfs_inode *ntfsck_open_inode_after_raw_mft_check(ntfs_volume *vol,
		u64 mft_no, BOOL expect_in_use)
{
	MFT_RECORD *mrec;
	ntfs_inode *ni = NULL;
	BOOL dirty = FALSE;
	BOOL readable;

	mrec = ntfs_malloc(vol->mft_record_size);
	if (!mrec)
		return NULL;

	/* A failed fixup does not fail the read: it leaves BAAD magic. */
	readable = !ntfs_mft_record_read(vol, mft_no, mrec);
	if (!readable || mrec->magic == magic_BAAD)
		readable = !ntfsck_salvage_mft_record(vol, mft_no, mrec);

	if (readable && !ntfs_mft_record_check(vol, mft_no, mrec)) {
		dirty = ntfsck_repair_raw_index_root_fields(vol, mft_no, mrec);
		if (expect_in_use && NVolFsck(vol) && !NVolFsNoRepair(vol) &&
				!(mrec->flags & MFT_RECORD_IN_USE)) {
			vol->fsck_mft_in_use_flag_fix_count++;
			mrec->flags |= MFT_RECORD_IN_USE;
			dirty = TRUE;
		}
		if (dirty) {
			fsck_err_found();
			if (ntfs_mft_record_write(vol, mft_no, mrec))
				goto out;
			fsck_err_fixed();
		}
		ni = ntfsck_open_inode(vol, mft_no);
	}

	out:
	ntfs_free(mrec);
	return ni;
}

/*
 * ntfs_inode_open() refuses a base record whose $STANDARD_INFORMATION is
 * missing or shorter than the NTFS 1.2 layout, and the caller of a failed
 * open removes the index entry, after which the orphan pass fails the same
 * open and discards the record, so one lost attribute used to cost the whole
 * file. Rebuild the attribute instead: prefer the value of a copy a corrupted
 * attribute list left in an extent record (Windows only ever reads the
 * attribute from the base record, so such a copy is unreachable yet keeps the
 * genuine times, security_id and usn), and fall back to $FILE_NAME, which
 * duplicates the times and flags and is what chkdsk recreates the attribute
 * from.
 */
static ATTR_RECORD *ntfsck_walk_raw_record(ntfs_volume *vol, MFT_RECORD *m,
		BOOL (*cb)(ATTR_RECORD *a, u32 offset, void *priv), void *priv)
{
	ATTR_RECORD *a = NULL;
	u32 offset, biu, alen;

	if (le32_to_cpu(m->bytes_allocated) != vol->mft_record_size)
		return NULL;

	biu = le32_to_cpu(m->bytes_in_use);
	offset = le16_to_cpu(m->attrs_offset);
	if ((biu & 7) || biu > vol->mft_record_size || (offset & 7) ||
			offset < (u32)((le16_to_cpu(m->usa_ofs) +
					le16_to_cpu(m->usa_count) * 2 + 7) & ~7))
		return NULL;

	while (offset + 8 <= biu) {
		a = (ATTR_RECORD *)((u8 *)m + offset);
		if (a->type == AT_END)
			return a;	/* reached the attribute terminator */
		if (offset + offsetof(ATTR_RECORD, resident_end) > biu)
			return NULL;
		alen = le32_to_cpu(a->length);
		if (!alen || (alen & 7) || alen > biu - offset)
			return NULL;
		if (cb && !cb(a, offset, priv))
			return NULL;
		offset += alen;
	}
	return NULL;
}

static int ntfsck_extent_ref_state(ntfs_volume *vol, u64 base_no,
		u64 mft_no, u16 *seq_no)
{
	MFT_RECORD mrec;
	s64 pos;

	if (!vol->mft_na || (s64)mft_no + 1 > vol->mft_na->initialized_size >>
			vol->mft_record_size_bits)
		return -1;
	pos = (s64)mft_no << vol->mft_record_size_bits;
	if (ntfs_attr_pread(vol->mft_na, pos, sizeof(mrec), &mrec) !=
			sizeof(mrec))
		return 0;
	if (!ntfs_is_file_record(mrec.magic) ||
			MREF_LE(mrec.base_mft_record) != base_no)
		return -1;
	*seq_no = le16_to_cpu(mrec.sequence_number);
	return 1;
}

static int ntfsck_fix_attr_list_refs(ntfs_volume *vol, ntfs_inode *ni,
		u64 base_no, u8 *al, u32 *al_len, int *nfixed)
{
	u8 *al_end = al + *al_len;
	u8 *cur = al, *out = al;
	BOOL changed = FALSE;

	*nfixed = 0;

	while (cur < al_end) {
		ATTR_LIST_ENTRY *ale = (ATTR_LIST_ENTRY *)cur;
		u16 ale_len, rec_seq = 0;
		u64 mft_no;
		int state;
		problem_context_t pctx = {0, };

		if (cur + sizeof(ATTR_LIST_ENTRY) > al_end)
			return -1;
		ale_len = le16_to_cpu(ale->length);
		if (ale_len < sizeof(ATTR_LIST_ENTRY) || cur + ale_len > al_end)
			return -1;

		mft_no = MREF_LE(ale->mft_reference);
		state = mft_no == base_no ? 2 :
			ntfsck_extent_ref_state(vol, base_no, mft_no, &rec_seq);
		if (state == 0)
			return -1;

		pctx.ni = ni;
		pctx.inum = base_no;
		if (state == -1) {
			fsck_err_found();
			if (!ntfs_fix_problem(vol, PR_ATTRLIST_ENTRY_EXTENT_INVALID,
						&pctx))
				return -1;
			(*nfixed)++;
			changed = TRUE;
			cur += ale_len;
			continue;
		}

		memmove(out, cur, ale_len);
		ale = (ATTR_LIST_ENTRY *)out;
		if (state == 1 && rec_seq &&
				rec_seq != MSEQNO_LE(ale->mft_reference)) {
			fsck_err_found();
			if (!ntfs_fix_problem(vol, PR_ATTRLIST_ENTRY_SEQNO_MISMATCH,
						&pctx))
				return -1;
			ale->mft_reference = MK_LE_MREF(mft_no, rec_seq);
			(*nfixed)++;
			changed = TRUE;
		}
		out += ale_len;
		cur += ale_len;
	}

	if (!changed || out == al)
		return changed ? -1 : 0;
	*al_len = out - al;
	return 1;
}

static int ntfsck_repair_attr_list_refs(ntfs_inode *ni)
{
	ntfs_attr *na;
	u8 *al;
	u32 al_len = ni->attr_list_size;
	int ret = STATUS_ERROR, nfixed;

	if (!NVolFsck(ni->vol) || !ni->attr_list)
		return STATUS_ERROR;

	al = ntfs_malloc(al_len);
	if (!al)
		return STATUS_ERROR;
	memcpy(al, ni->attr_list, al_len);
	if (ntfsck_fix_attr_list_refs(ni->vol, ni, ni->mft_no, al, &al_len,
				&nfixed) != 1)
		goto out;

	na = ntfs_attr_open(ni, AT_ATTRIBUTE_LIST, AT_UNNAMED, 0);
	if (!na)
		goto out;
	if (ntfs_attr_truncate(na, al_len) ||
			ntfs_attr_pwrite(na, 0, al_len, al) != al_len) {
		ntfs_attr_close(na);
		goto out;
	}
	ntfs_attr_close(na);

	free(ni->attr_list);
	ni->attr_list = al;
	ni->attr_list_size = al_len;
	al = NULL;
	NInoAttrListSetDirty(ni);
	ntfs_inode_mark_dirty(ni);
	while (nfixed--)
		fsck_err_fixed();
	ret = STATUS_OK;
out:
	free(al);
	return ret;
}

static BOOL ntfsck_find_raw_attr_list_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	if (a->type == AT_ATTRIBUTE_LIST && !*(u32 *)priv)
		*(u32 *)priv = offset;
	return TRUE;
}

static BOOL ntfsck_repair_raw_attr_list_refs(ntfs_volume *vol, u64 mft_no)
{
	MFT_RECORD *m;
	ATTR_RECORD *a;
	u32 al_off = 0, al_len, old_alen, new_alen, biu;
	BOOL repaired = FALSE;
	int nfixed;

	if (!NVolFsck(vol))
		return FALSE;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return FALSE;
	if (ntfs_mft_record_read(vol, mft_no, m) ||
			!ntfs_is_file_record(m->magic) ||
			!(m->flags & MFT_RECORD_IN_USE) || m->base_mft_record ||
			!ntfsck_walk_raw_record(vol, m,
				ntfsck_find_raw_attr_list_cb, &al_off) ||
			!al_off)
		goto out;

	a = (ATTR_RECORD *)((u8 *)m + al_off);
	if (a->non_resident)
		goto out;
	old_alen = le32_to_cpu(a->length);
	al_len = le32_to_cpu(a->value_length);
	if (le16_to_cpu(a->value_offset) + (u64)al_len > old_alen)
		goto out;

	if (ntfsck_fix_attr_list_refs(vol, NULL, mft_no,
				(u8 *)a + le16_to_cpu(a->value_offset),
				&al_len, &nfixed) != 1)
		goto out;

	biu = le32_to_cpu(m->bytes_in_use);
	new_alen = (le16_to_cpu(a->value_offset) + al_len + 7) & ~7;
	memmove((u8 *)a + new_alen, (u8 *)a + old_alen,
			biu - (al_off + old_alen));
	a->length = cpu_to_le32(new_alen);
	a->value_length = cpu_to_le32(al_len);
	m->bytes_in_use = cpu_to_le32(biu - (old_alen - new_alen));
	repaired = !ntfs_mft_record_write(vol, mft_no, m);
	while (repaired && nfixed--)
		fsck_err_fixed();
out:
	ntfs_free(m);
	return repaired;
}

struct ntfsck_instance_walk {
	u16 seen[256];
	int nr;
	MFT_RECORD *m;
	BOOL found;
	BOOL fix;
	BOOL overflow;
};

static BOOL ntfsck_instance_walk_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_instance_walk *w = priv;
	u16 inst = le16_to_cpu(a->instance);
	int i;

	for (i = 0; i < w->nr; i++) {
		if (w->seen[i] != inst)
			continue;
		w->found = TRUE;
		if (!w->fix)
			return TRUE;
		if (le16_to_cpu(w->m->next_attr_instance) == 0xffff) {
			w->overflow = TRUE;
			return FALSE;
		}
		inst = le16_to_cpu(w->m->next_attr_instance);
		a->instance = cpu_to_le16(inst);
		w->m->next_attr_instance = cpu_to_le16(inst + 1);
		break;
	}
	if (w->nr < (int)(sizeof(w->seen) / sizeof(w->seen[0])))
		w->seen[w->nr++] = inst;
	return TRUE;
}

static BOOL ntfsck_record_has_dup_instance(ntfs_inode *ni, BOOL fix)
{
	struct ntfsck_instance_walk w;

	memset(&w, 0, sizeof(w));
	w.m = ni->mrec;
	w.fix = fix;
	if (fix) {
		u16 next = le16_to_cpu(w.m->next_attr_instance);
		ATTR_RECORD *a;
		u32 off = le16_to_cpu(w.m->attrs_offset);

		while (off + 8 <= le32_to_cpu(w.m->bytes_in_use)) {
			a = (ATTR_RECORD *)((u8 *)w.m + off);
			if (a->type == AT_END || !a->length)
				break;
			if (le16_to_cpu(a->instance) >= next)
				next = le16_to_cpu(a->instance) + 1;
			off += le32_to_cpu(a->length);
		}
		w.m->next_attr_instance = cpu_to_le16(next);
	}
	ntfsck_walk_raw_record(ni->vol, w.m, ntfsck_instance_walk_cb, &w);
	if (fix && w.found && !w.overflow)
		ntfs_inode_mark_dirty(ni);
	return fix ? (w.found && !w.overflow) : w.found;
}

static void ntfsck_check_instance_tags(ntfs_inode *ni)
{
	problem_context_t pctx = {0, };
	BOOL changed = FALSE;
	s32 i;

	if (ni->nr_extents < 0)
		return;
	for (i = -1; i < ni->nr_extents; i++) {
		ntfs_inode *rni = i < 0 ? ni : ni->extent_nis[i];

		if (!ntfsck_record_has_dup_instance(rni, FALSE))
			continue;
		ntfs_init_problem_ctx(&pctx, rni, NULL, NULL, NULL, rni->mrec,
				NULL, NULL);
		fsck_err_found();
		if (!ntfs_fix_problem(ni->vol, PR_MFT_INSTANCE_DUPLICATE, &pctx))
			continue;
		if (ntfsck_record_has_dup_instance(rni, TRUE)) {
			changed = TRUE;
			fsck_err_fixed();
		}
	}
	if (changed && ni->attr_list && ntfsck_rebuild_attr_list(ni))
		ntfs_log_error("Failed to rebuild the attribute list of "
				"inode(%"PRIu64")\n", ni->mft_no);
}

struct ntfsck_al_item {
	ATTR_TYPES type;
	u8 name_length;
	ntfschar name[255];
	sle64 lowest_vcn;
	leMFT_REF mref;
	le16 instance;
};

struct ntfsck_al_walk {
	struct ntfsck_al_item *items;
	int n;
	int max;
	leMFT_REF mref;
	ntfs_volume *vol;
	BOOL seed;
	BOOL failed;
};

static BOOL ntfsck_al_collect_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_al_walk *w = priv;
	struct ntfsck_al_item *it;

	if (a->type == AT_ATTRIBUTE_LIST)
		return TRUE;
	if (le16_to_cpu(a->name_offset) +
			a->name_length * sizeof(ntfschar) > le32_to_cpu(a->length))
		return FALSE;
	if (w->n == w->max) {
		struct ntfsck_al_item *tmp = ntfs_realloc(w->items,
				2 * w->max * sizeof(*tmp));

		if (!tmp) {
			w->failed = TRUE;
			return FALSE;
		}
		w->items = tmp;
		w->max *= 2;
	}
	if (w->seed && a->non_resident) {
		runlist *part_rl;
		runlist *rl = ntfs_decompress_cluster_run(w->vol, a, NULL, &part_rl);
		int i;

		for (i = 0; rl && rl[i].length; i++)
			if (rl[i].lcn > (LCN)LCN_HOLE &&
					rl[i].lcn + rl[i].length <= w->vol->nr_clusters)
				ntfs_fsck_set_alloc_lcnbmp_range(w->vol,
						rl[i].lcn, rl[i].length);
		free(rl);
	}
	it = &w->items[w->n++];
	it->type = a->type;
	it->name_length = a->name_length;
	memcpy(it->name, (u8 *)a + le16_to_cpu(a->name_offset),
			a->name_length * sizeof(ntfschar));
	it->lowest_vcn = a->non_resident ? a->lowest_vcn : const_cpu_to_sle64(0);
	it->mref = w->mref;
	it->instance = a->instance;
	return TRUE;
}

static ntfs_volume *ntfsck_al_sort_vol;

static int ntfsck_al_item_cmp(const void *x, const void *y)
{
	const struct ntfsck_al_item *a = x, *b = y;
	ntfs_volume *vol = ntfsck_al_sort_vol;
	u32 ta = le32_to_cpu(a->type), tb = le32_to_cpu(b->type);
	s64 va = sle64_to_cpu(a->lowest_vcn), vb = sle64_to_cpu(b->lowest_vcn);
	int n;

	if (ta != tb)
		return ta < tb ? -1 : 1;
	n = ntfs_names_full_collate(a->name, a->name_length, b->name,
			b->name_length, CASE_SENSITIVE, vol->upcase,
			vol->upcase_len);
	if (n)
		return n;
	return va < vb ? -1 : va > vb;
}

static BOOL ntfsck_write_nonresident_attr_list(ntfs_volume *vol, u64 mft_no,
		MFT_RECORD *m, ATTR_RECORD *a, u8 *list, u32 list_len)
{
	problem_context_t pctx = {0, };
	runlist *rl = NULL;
	u8 *buf = NULL;
	s64 n = (list_len + vol->cluster_size - 1) >> vol->cluster_size_bits;
	u32 alen = le32_to_cpu(a->length), mpo = le16_to_cpu(a->mapping_pairs_offset);
	int mp_size, i;
	s64 vcn = 0;
	BOOL ok = FALSE;

	if (!n || mpo >= alen)
		return FALSE;
	pctx.inum = mft_no;
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_ATTRLIST_REBUILD, &pctx))
		return FALSE;
	rl = ntfs_cluster_alloc(vol, 0, n, -1, DATA_ZONE);
	if (!rl)
		return FALSE;
	mp_size = ntfs_get_size_for_mapping_pairs(vol, rl, 0, INT_MAX);
	buf = ntfs_calloc(n << vol->cluster_size_bits);
	if (mp_size <= 0 || mpo + (u32)mp_size > alen || !buf)
		goto out;
	memcpy(buf, list, list_len);
	for (i = 0; rl[i].length; i++) {
		if (ntfs_cluster_write(vol, rl[i].lcn, rl[i].length,
					buf + (vcn << vol->cluster_size_bits)) !=
				rl[i].length)
			goto out;
		vcn += rl[i].length;
	}
	memset((u8 *)a + mpo, 0, alen - mpo);
	if (ntfs_mapping_pairs_build(vol, (u8 *)a + mpo, alen - mpo, rl, 0, NULL))
		goto out;
	a->lowest_vcn = const_cpu_to_sle64(0);
	a->highest_vcn = cpu_to_sle64(n - 1);
	a->allocated_size = cpu_to_sle64(n << vol->cluster_size_bits);
	a->data_size = cpu_to_sle64(list_len);
	a->initialized_size = cpu_to_sle64(list_len);
	ok = !ntfs_mft_record_write(vol, mft_no, m);
	if (ok) {
		for (i = 0; rl[i].length; i++)
			ntfs_fsck_set_lcnbmp_range(vol, rl[i].lcn, rl[i].length, 0);
		fsck_err_fixed();
	}
out:
	if (!ok)
		ntfs_cluster_free_from_rl(vol, rl);
	free(rl);
	free(buf);
	return ok;
}

static BOOL ntfsck_rebuild_raw_attr_list(ntfs_volume *vol, u64 mft_no,
		int mode)
{
	struct ntfsck_al_walk w = { NULL, 0, 512, 0, vol,
		mode != NTFSCK_AL_RESIDENT };
	problem_context_t pctx = {0, };
	MFT_RECORD *m = NULL, *e = NULL;
	ATTR_RECORD *a;
	u8 *list = NULL, *p;
	u32 al_off = 0, list_len = 0, old_alen, new_alen, biu;
	le16 instance;
	s64 nr, rec;
	int i;
	BOOL ok = FALSE;

	if (!NVolFsck(vol) || !vol->mft_na)
		return FALSE;
	m = ntfs_malloc(vol->mft_record_size);
	e = ntfs_malloc(vol->mft_record_size);
	if (!m || !e)
		goto out;
	if (ntfs_mft_record_read(vol, mft_no, m) ||
			!ntfs_is_file_record(m->magic) ||
			!(m->flags & MFT_RECORD_IN_USE) || m->base_mft_record ||
			!ntfsck_walk_raw_record(vol, m,
				ntfsck_find_raw_attr_list_cb, &al_off) || !al_off)
		goto out;
	w.items = ntfs_calloc(w.max * sizeof(*w.items));
	if (!w.items)
		goto out;

	w.mref = MK_LE_MREF(mft_no, le16_to_cpu(m->sequence_number));
	if (!ntfsck_walk_raw_record(vol, m, ntfsck_al_collect_cb, &w))
		goto out;

	nr = vol->mft_na->initialized_size >> vol->mft_record_size_bits;
	for (rec = FILE_first_user; rec < nr; rec++) {
		MFT_RECORD hdr;
		u16 base_seq;
		int before = w.n;

		if ((u64)rec == mft_no || ntfs_attr_pread(vol->mft_na,
					rec << vol->mft_record_size_bits,
					sizeof(hdr), &hdr) != sizeof(hdr))
			continue;
		base_seq = MSEQNO_LE(hdr.base_mft_record);
		if (!ntfs_is_file_record(hdr.magic) ||
				!(hdr.flags & MFT_RECORD_IN_USE) ||
				MREF_LE(hdr.base_mft_record) != mft_no ||
				(base_seq && base_seq !=
				 le16_to_cpu(m->sequence_number)) ||
				ntfs_mft_record_read(vol, rec, e))
			continue;
		w.mref = MK_LE_MREF(rec, le16_to_cpu(e->sequence_number));
		if (!ntfsck_walk_raw_record(vol, e, ntfsck_al_collect_cb, &w))
			w.n = before;
		if (w.failed)
			goto out;
	}

	if (mode == NTFSCK_AL_SEED)
		goto out;
	ntfsck_al_sort_vol = vol;
	qsort(w.items, w.n, sizeof(*w.items), ntfsck_al_item_cmp);
	for (i = 0; i < w.n; i++)
		list_len += (offsetof(ATTR_LIST_ENTRY, name) +
				w.items[i].name_length * sizeof(ntfschar) + 7) & ~7;
	list = ntfs_calloc(list_len ? list_len : 8);
	if (!list)
		goto out;
	for (i = 0, p = list; i < w.n; i++) {
		ATTR_LIST_ENTRY *ale = (ATTR_LIST_ENTRY *)p;
		u16 len = (offsetof(ATTR_LIST_ENTRY, name) +
				w.items[i].name_length * sizeof(ntfschar) + 7) & ~7;

		ale->type = w.items[i].type;
		ale->length = cpu_to_le16(len);
		ale->name_length = w.items[i].name_length;
		ale->name_offset = offsetof(ATTR_LIST_ENTRY, name);
		ale->lowest_vcn = w.items[i].lowest_vcn;
		ale->mft_reference = w.items[i].mref;
		ale->instance = w.items[i].instance;
		memcpy(ale->name, w.items[i].name,
				w.items[i].name_length * sizeof(ntfschar));
		p += len;
	}

	a = (ATTR_RECORD *)((u8 *)m + al_off);
	old_alen = le32_to_cpu(a->length);
	if (!a->non_resident && le32_to_cpu(a->value_length) == list_len &&
			!memcmp((u8 *)a + le16_to_cpu(a->value_offset), list,
				list_len))
		goto out;
	new_alen = (offsetof(ATTR_RECORD, resident_end) + list_len + 7) & ~7;
	biu = le32_to_cpu(m->bytes_in_use);
	if (biu - old_alen + new_alen > le32_to_cpu(m->bytes_allocated)) {
		if (mode == NTFSCK_AL_NONRESIDENT && a->non_resident)
			ok = ntfsck_write_nonresident_attr_list(vol, mft_no, m,
					a, list, list_len);
		goto out;
	}

	pctx.inum = mft_no;
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_ATTRLIST_REBUILD, &pctx))
		goto out;

	instance = a->instance;
	memmove((u8 *)a + new_alen, (u8 *)a + old_alen,
			biu - (al_off + old_alen));
	memset(a, 0, new_alen);
	a->type = AT_ATTRIBUTE_LIST;
	a->length = cpu_to_le32(new_alen);
	a->name_offset = cpu_to_le16(offsetof(ATTR_RECORD, resident_end));
	a->instance = instance;
	a->value_length = cpu_to_le32(list_len);
	a->value_offset = cpu_to_le16(offsetof(ATTR_RECORD, resident_end));
	memcpy((u8 *)a + offsetof(ATTR_RECORD, resident_end), list, list_len);
	m->bytes_in_use = cpu_to_le32(biu - old_alen + new_alen);
	ok = !ntfs_mft_record_write(vol, mft_no, m);
	if (ok)
		fsck_err_fixed();
out:
	free(list);
	free(w.items);
	ntfs_free(e);
	ntfs_free(m);
	return ok;
}

struct ntfsck_si_base_walk {
	u32 bad_si_off, bad_si_len;	/* broken $SI, if still present */
	u32 al_off;			/* resident $ATTRIBUTE_LIST */
	u32 fn_off;			/* first resident $FILE_NAME */
	BOOL healthy_si, bad_al;
};

static BOOL ntfsck_si_base_walk_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_si_base_walk *w = priv;
	u32 alen = le32_to_cpu(a->length);

	if (a->type == AT_STANDARD_INFORMATION) {
		if (!a->non_resident && le32_to_cpu(a->value_length) >=
				offsetof(STANDARD_INFORMATION, v1_end)) {
			w->healthy_si = TRUE;	/* open failed for another reason */
			return FALSE;
		}
		w->bad_si_off = offset;
		w->bad_si_len = alen;
	} else if (a->type == AT_ATTRIBUTE_LIST) {
		/* only a resident, well-formed list can be re-pointed */
		if (a->non_resident || w->al_off ||
				le16_to_cpu(a->value_offset) +
				le32_to_cpu(a->value_length) > alen) {
			w->bad_al = TRUE;
			return FALSE;
		}
		w->al_off = offset;
	} else if (a->type == AT_FILE_NAME && !w->fn_off &&
			!a->non_resident &&
			le16_to_cpu(a->value_offset) +
			le32_to_cpu(a->value_length) <= alen &&
			le32_to_cpu(a->value_length) >=
			offsetof(FILE_NAME_ATTR, file_name))
		w->fn_off = offset;
	return TRUE;
}

struct ntfsck_si_ext_walk {
	le16 instance;			/* wanted $SI instance */
	u32 si_off, si_len, si_vlen;	/* located $SI copy */
};

static BOOL ntfsck_si_ext_walk_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_si_ext_walk *w = priv;

	if (a->type != AT_STANDARD_INFORMATION || a->non_resident ||
			a->instance != w->instance)
		return TRUE;
	if (le16_to_cpu(a->value_offset) + le32_to_cpu(a->value_length) >
			le32_to_cpu(a->length) ||
			le32_to_cpu(a->value_length) <
			offsetof(STANDARD_INFORMATION, v1_end))
		return TRUE;
	w->si_off = offset;
	w->si_len = le32_to_cpu(a->length);
	w->si_vlen = le32_to_cpu(a->value_length);
	return TRUE;
}

static BOOL ntfsck_rebuild_standard_information(ntfs_volume *vol, u64 mft_no)
{
	MFT_RECORD *m;
	MFT_RECORD *ext_m = NULL;
	ATTR_RECORD *a;
	ATTR_LIST_ENTRY *e = NULL;
	FILE_NAME_ATTR *fn;
	STANDARD_INFORMATION *si;
	struct ntfsck_si_base_walk w = {0, };
	struct ntfsck_si_ext_walk xw = {0, };
	u8 src[offsetof(STANDARD_INFORMATION, v3_end)] = {0, };
	u32 attr_len = offsetof(ATTR_RECORD, resident_end) + sizeof(src);
	u32 al_entry_len = (offsetof(ATTR_LIST_ENTRY, name) + 7) & ~7;
	u32 biu, need, al_si_pos = 0;
	u64 ext_no = 0;
	le16 new_inst;
	u8 *p;
	BOOL have_src = FALSE, have_al_si = FALSE;
	problem_context_t pctx = {0, };
	BOOL rebuilt = FALSE;

	if (!NVolFsck(vol))
		return FALSE;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return FALSE;

	if (ntfs_mft_record_read(vol, mft_no, m))
		goto out;

	if (!ntfs_is_file_record(m->magic) ||
			!(m->flags & MFT_RECORD_IN_USE) ||
			m->base_mft_record)
		goto out;

	/* the walk must have ended on the attribute terminator */
	a = ntfsck_walk_raw_record(vol, m, ntfsck_si_base_walk_cb, &w);
	if (!a || w.healthy_si || w.bad_al || !w.fn_off)
		goto out;
	biu = le32_to_cpu(m->bytes_in_use);

	/* find the attribute list entry for $STANDARD_INFORMATION */
	if (w.al_off) {
		ATTR_RECORD *al = (ATTR_RECORD *)((u8 *)m + w.al_off);
		u32 alvl = le32_to_cpu(al->value_length);

		p = (u8 *)al + le16_to_cpu(al->value_offset);
		while (al_si_pos + offsetof(ATTR_LIST_ENTRY, name) <= alvl) {
			u16 el;

			e = (ATTR_LIST_ENTRY *)(p + al_si_pos);
			el = le16_to_cpu(e->length);
			if (el < offsetof(ATTR_LIST_ENTRY, name) || (el & 7) ||
					al_si_pos + el > alvl)
				goto out;	/* leave a broken list alone */
			if (e->type == AT_STANDARD_INFORMATION) {
				have_al_si = TRUE;
				break;
			}
			al_si_pos += el;
		}

		/*
		 * The reachable copy the list points at may live in an extent
		 * record; salvage its value, it is the genuine attribute.
		 */
		if (have_al_si &&
				MREF(le64_to_cpu(e->mft_reference)) != mft_no) {
			ext_no = MREF(le64_to_cpu(e->mft_reference));
			ext_m = ntfs_malloc(vol->mft_record_size);
			if (!ext_m)
				goto out;
			xw.instance = e->instance;
			if (!ntfs_mft_record_read(vol, ext_no, ext_m) &&
					ntfs_is_file_record(ext_m->magic) &&
					(ext_m->flags & MFT_RECORD_IN_USE) &&
					le64_to_cpu(ext_m->base_mft_record) &&
					MREF_LE(ext_m->base_mft_record) ==
					mft_no &&
					ntfsck_walk_raw_record(vol, ext_m,
						ntfsck_si_ext_walk_cb, &xw) &&
					xw.si_len) {
				a = (ATTR_RECORD *)((u8 *)ext_m + xw.si_off);
				memcpy(src, (u8 *)a +
						le16_to_cpu(a->value_offset),
						xw.si_vlen > sizeof(src) ?
						sizeof(src) : xw.si_vlen);
				have_src = TRUE;
			} else
				xw.si_len = 0;	/* unusable: fall back to $FN */
		}
	}

	need = attr_len + (w.al_off && !have_al_si ? al_entry_len : 0);
	if (biu - w.bad_si_len + need > le32_to_cpu(m->bytes_allocated))
		goto out;

	pctx.inum = mft_no;
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_MFT_SI_MISSING, &pctx))
		goto out;

	if (!have_src) {
		fn = (FILE_NAME_ATTR *)((u8 *)m + w.fn_off +
				le16_to_cpu(((ATTR_RECORD *)((u8 *)m +
						w.fn_off))->value_offset));
		si = (STANDARD_INFORMATION *)src;
		si->creation_time = fn->creation_time;
		si->last_data_change_time = fn->last_data_change_time;
		si->last_mft_change_time = fn->last_mft_change_time;
		si->last_access_time = fn->last_access_time;
		si->file_attributes = fn->file_attributes &
			FILE_ATTR_VALID_FLAGS;
	}

	/* drop the stale extent copy first; the base is untouched on failure */
	if (ext_m && xw.si_len) {
		u32 ext_biu = le32_to_cpu(ext_m->bytes_in_use);

		memmove((u8 *)ext_m + xw.si_off,
				(u8 *)ext_m + xw.si_off + xw.si_len,
				ext_biu - xw.si_off - xw.si_len);
		ext_m->bytes_in_use = cpu_to_le32(ext_biu - xw.si_len);
		if (ntfs_mft_record_write(vol, ext_no, ext_m))
			goto out;
	}

	if (w.bad_si_len) {
		memmove((u8 *)m + w.bad_si_off,
				(u8 *)m + w.bad_si_off + w.bad_si_len,
				biu - w.bad_si_off - w.bad_si_len);
		biu -= w.bad_si_len;
		if (w.al_off > w.bad_si_off)
			w.al_off -= w.bad_si_len;
	}

	p = (u8 *)m + le16_to_cpu(m->attrs_offset);
	memmove(p + attr_len, p, biu - le16_to_cpu(m->attrs_offset));
	biu += attr_len;
	if (w.al_off)
		w.al_off += attr_len;
	a = (ATTR_RECORD *)p;
	memset(a, 0, attr_len);
	a->type = AT_STANDARD_INFORMATION;
	a->length = cpu_to_le32(attr_len);
	a->name_offset = cpu_to_le16(offsetof(ATTR_RECORD, resident_end));
	new_inst = m->next_attr_instance;
	a->instance = new_inst;
	m->next_attr_instance = cpu_to_le16(
			le16_to_cpu(m->next_attr_instance) + 1);
	a->value_length = cpu_to_le32(sizeof(src));
	a->value_offset = cpu_to_le16(offsetof(ATTR_RECORD, resident_end));
	memcpy((u8 *)a + offsetof(ATTR_RECORD, resident_end), src, sizeof(src));

	/* keep the attribute list pointing at the base record */
	if (w.al_off) {
		ATTR_RECORD *al = (ATTR_RECORD *)((u8 *)m + w.al_off);

		p = (u8 *)al + le16_to_cpu(al->value_offset);
		if (!have_al_si) {
			u32 alv_off = p - (u8 *)m;

			memmove(p + al_entry_len, p, biu - alv_off);
			biu += al_entry_len;
			al->length = cpu_to_le32(le32_to_cpu(al->length) +
					al_entry_len);
			al->value_length = cpu_to_le32(
					le32_to_cpu(al->value_length) +
					al_entry_len);
			memset(p, 0, al_entry_len);
			al_si_pos = 0;
			e = (ATTR_LIST_ENTRY *)p;
			e->type = AT_STANDARD_INFORMATION;
			e->length = cpu_to_le16(al_entry_len);
			e->name_offset = offsetof(ATTR_LIST_ENTRY, name);
		} else
			e = (ATTR_LIST_ENTRY *)(p + al_si_pos);
		e->lowest_vcn = const_cpu_to_sle64(0);
		e->mft_reference = MK_LE_MREF(mft_no,
				le16_to_cpu(m->sequence_number));
		e->instance = new_inst;
	}

	m->bytes_in_use = cpu_to_le32(biu);

	if (ntfs_mft_record_write(vol, mft_no, m))
		goto out;

	fsck_err_fixed();
	rebuilt = TRUE;
out:
	free(ext_m);
	free(m);
	return rebuilt;
}

struct ntfsck_fn_walk {
	u32 bad_fn_off, bad_fn_len;	/* first structurally corrupt $FN */
};

static BOOL ntfsck_fn_walk_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_fn_walk *w = priv;
	u32 vlen = le32_to_cpu(a->value_length);
	FILE_NAME_ATTR *fn;

	if (a->type != AT_FILE_NAME || w->bad_fn_off)
		return TRUE;

	/* mirror the structural checks ntfs_attr_inconsistent() rejects on */
	if (!a->non_resident &&
			vlen >= offsetof(FILE_NAME_ATTR, file_name) &&
			(u32)le16_to_cpu(a->value_offset) + vlen <=
			le32_to_cpu(a->length)) {
		fn = (FILE_NAME_ATTR *)((u8 *)a + le16_to_cpu(a->value_offset));
		if (fn->file_name_length &&
				fn->file_name_length * sizeof(ntfschar) +
				offsetof(FILE_NAME_ATTR, file_name) <= vlen &&
				ntfs_ucsnlen(fn->file_name, fn->file_name_length) ==
					fn->file_name_length)
			return TRUE;	/* well-formed name */
	}
	w->bad_fn_off = offset;
	w->bad_fn_len = le32_to_cpu(a->length);
	return TRUE;
}

/*
 * ntfs_attr_inconsistent() rejects a $FILE_NAME whose value is truncated,
 * non-resident or whose name overflows, which fails ntfs_mft_record_check()
 * and so the whole inode open, after which the caller removes the index entry
 * and the orphan pass discards the record -- one corrupt name used to cost
 * the file and every intact hard-link or DOS name with it. chkdsk instead
 * drops only the bad name, so remove just the corrupt $FILE_NAME (adjusting
 * the hard-link count) and let the open be retried; the directory walk then
 * prunes the matching index entry.
 */
static BOOL ntfsck_remove_corrupt_file_name(ntfs_volume *vol, u64 mft_no)
{
	MFT_RECORD *m;
	ATTR_RECORD *a;
	struct ntfsck_fn_walk w = {0, };
	problem_context_t pctx = {0, };
	u32 biu;
	u16 link_count;
	BOOL removed = FALSE;

	if (!NVolFsck(vol))
		return FALSE;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return FALSE;

	if (ntfs_mft_record_read(vol, mft_no, m))
		goto out;

	if (!ntfs_is_file_record(m->magic) ||
			!(m->flags & MFT_RECORD_IN_USE) ||
			m->base_mft_record)
		goto out;

	a = ntfsck_walk_raw_record(vol, m, ntfsck_fn_walk_cb, &w);
	if (!a || !w.bad_fn_off)
		goto out;

	pctx.inum = mft_no;
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_ATTR_FN_CORRUPTED_REMOVE, &pctx))
		goto out;

	biu = le32_to_cpu(m->bytes_in_use);
	do {
		memmove((u8 *)m + w.bad_fn_off,
				(u8 *)m + w.bad_fn_off + w.bad_fn_len,
				biu - w.bad_fn_off - w.bad_fn_len);
		biu -= w.bad_fn_len;
		m->bytes_in_use = cpu_to_le32(biu);
		link_count = le16_to_cpu(m->link_count);
		if (link_count)
			m->link_count = cpu_to_le16(link_count - 1);

		memset(&w, 0, sizeof(w));
		a = ntfsck_walk_raw_record(vol, m, ntfsck_fn_walk_cb, &w);
	} while (a && w.bad_fn_off);

	if (ntfs_mft_record_write(vol, mft_no, m))
		goto out;

	fsck_err_fixed();
	removed = TRUE;
out:
	free(m);
	return removed;
}

static int ntfsck_close_inode(ntfs_inode *ni)
{
	u64 mft_no;

	/* Cleanup paths pass the inode of a failed open: nothing to close. */
	if (!ni)
		return STATUS_OK;

	mft_no = ni->mft_no;

	if (ntfsck_opened_ni_vol(mft_no) == TRUE)
		return STATUS_OK;

	if (ntfs_inode_close(ni)) {
		ntfs_log_perror("Failed to close inode(%"PRIu64")\n", mft_no);
		return STATUS_ERROR;
	}

	return STATUS_OK;
}

static int ntfsck_close_inode_in_dir(ntfs_inode *ni, ntfs_inode *dir_ni)
{
	int res = 0;

	res = ntfs_inode_sync_in_dir(ni, dir_ni);
	if (res) {
		ntfs_log_perror("%s failed\n", __func__);
		if (errno != EIO)
			errno = EBUSY;
	} else
		res = ntfsck_close_inode(ni);
	return res;
}

static VCN ntfsck_runlist_end_vcn(const runlist *rl)
{
	int index = 0;

	if (!rl)
		return 0;

	while (rl[index].length)
		index++;

	return rl[index].vcn;
}

struct ntfsck_attrlist_item {
	ntfs_inode *record_ni;
	ATTR_RECORD *attr;
};

static int ntfsck_compare_attrlist_items(ntfs_volume *vol,
		const struct ntfsck_attrlist_item *left,
		const struct ntfsck_attrlist_item *right)
{
	VCN left_lowest_vcn;
	VCN right_lowest_vcn;
	u16 left_instance;
	u16 right_instance;
	int rc;

	rc = (int)le32_to_cpu(left->attr->type) -
		(int)le32_to_cpu(right->attr->type);
	if (rc)
		return rc;

	if (!left->attr->name_length && right->attr->name_length)
		return -1;
	if (left->attr->name_length && !right->attr->name_length)
		return 1;
	if (left->attr->name_length && right->attr->name_length) {
		rc = ntfs_names_full_collate(
				(ntfschar *)((u8 *)left->attr +
				le16_to_cpu(left->attr->name_offset)),
				left->attr->name_length,
				(ntfschar *)((u8 *)right->attr +
				le16_to_cpu(right->attr->name_offset)),
				right->attr->name_length,
				CASE_SENSITIVE,
				vol->upcase,
				vol->upcase_len);
		if (rc)
			return rc;
	}

	left_lowest_vcn = left->attr->non_resident ?
		sle64_to_cpu(left->attr->lowest_vcn) : 0;
	right_lowest_vcn = right->attr->non_resident ?
		sle64_to_cpu(right->attr->lowest_vcn) : 0;
	if (left_lowest_vcn < right_lowest_vcn)
		return -1;
	if (left_lowest_vcn > right_lowest_vcn)
		return 1;

	left_instance = left_lowest_vcn ? 0 : le16_to_cpu(left->attr->instance);
	right_instance = right_lowest_vcn ? 0 : le16_to_cpu(right->attr->instance);
	if (left_instance < right_instance)
		return -1;
	if (left_instance > right_instance)
		return 1;

	if (left->record_ni->mft_no < right->record_ni->mft_no)
		return -1;
	if (left->record_ni->mft_no > right->record_ni->mft_no)
		return 1;

	return 0;
}

static void ntfsck_sort_attrlist_items(ntfs_volume *vol,
		struct ntfsck_attrlist_item *items, size_t count)
{
	size_t index;

	for (index = 1; index < count; index++) {
		struct ntfsck_attrlist_item item = items[index];
		size_t sort_index = index;

		while (sort_index > 0 &&
				ntfsck_compare_attrlist_items(vol,
					&items[sort_index - 1], &item) > 0) {
			items[sort_index] = items[sort_index - 1];
			sort_index--;
		}
		items[sort_index] = item;
	}
}

static int ntfsck_collect_attrlist_items(ntfs_inode *base_ni,
		struct ntfsck_attrlist_item **items, size_t *item_count)
{
	struct ntfsck_attrlist_item *collected = NULL;
	size_t capacity = 0;
	size_t count = 0;
	int extent_index;

	if (!base_ni || !items || !item_count)
		return STATUS_ERROR;

	for (extent_index = -1; extent_index < base_ni->nr_extents;
			extent_index++) {
		ntfs_attr_search_ctx *ctx;
		ntfs_inode *record_ni;
		int ret;

		record_ni = extent_index < 0 ? base_ni :
			base_ni->extent_nis[extent_index];
		/*
		 * Walk each record physically by anchoring the context on the raw mft
		 * record. A context opened on the base inode would go through
		 * ntfs_external_attr_find(), enumerate the whole logical attribute set, and
		 * then the extent iterations below would collect the extent attributes a
		 * second time, producing a duplicated (and therefore corrupt) rebuilt list.
		 */
		ctx = ntfs_attr_get_search_ctx(NULL, record_ni->mrec);
		if (!ctx)
			goto err_out;

		while (!(ret = ntfs_attrs_walk(ctx))) {
			struct ntfsck_attrlist_item *new_items;

			if (ctx->attr->type == AT_ATTRIBUTE_LIST)
				continue;

			if (count == capacity) {
				size_t new_capacity = capacity ? capacity * 2 : 16;

				new_items = ntfs_realloc(collected,
						new_capacity * sizeof(*collected));
				if (!new_items) {
					ntfs_attr_put_search_ctx(ctx);
					goto err_out;
				}
				collected = new_items;
				capacity = new_capacity;
			}

			collected[count].record_ni = record_ni;
			collected[count].attr = ctx->attr;
			count++;
		}

		ntfs_attr_put_search_ctx(ctx);
		if (ret && errno != ENOENT)
			goto err_out;
	}

	*items = collected;
	*item_count = count;
	return STATUS_OK;

err_out:
	free(collected);
	return STATUS_ERROR;
}

static int ntfsck_rebuild_attr_list(ntfs_inode *ni)
{
	struct ntfsck_attrlist_item *items = NULL;
	ntfs_inode *base_ni;
	ntfs_attr *na = NULL;
	u8 *new_al = NULL;
	u32 new_al_len = 0;
	size_t item_count = 0;
	size_t index;
	size_t offset = 0;
	int ret = STATUS_ERROR;

	if (!ni)
		return STATUS_ERROR;

	base_ni = ni->nr_extents == -1 ? ni->base_ni : ni;
	if (!base_ni || !NInoAttrList(base_ni) || !base_ni->attr_list)
		return STATUS_ERROR;

	if (base_ni->nr_extents > 0 && !base_ni->extent_nis)
		return STATUS_ERROR;

	if (ntfsck_collect_attrlist_items(base_ni, &items, &item_count))
		goto out;

	if (!item_count) {
		ntfs_log_error("No attributes available to rebuild attrlist of "
				"inode(%"PRIu64")\n", base_ni->mft_no);
		goto out;
	}

	ntfsck_sort_attrlist_items(base_ni->vol, items, item_count);

	for (index = 0; index < item_count; index++) {
		u32 entry_len;

		entry_len = (offsetof(ATTR_LIST_ENTRY, name) +
				items[index].attr->name_length * sizeof(ntfschar) + 7) & ~7;
		if (new_al_len > 0x40000U - entry_len) {
			ntfs_log_error("Rebuilt attrlist of inode(%"PRIu64") is too large\n",
					base_ni->mft_no);
			goto out;
		}
		new_al_len += entry_len;
	}

	new_al = ntfs_calloc(new_al_len);
	if (!new_al)
		goto out;

	for (index = 0; index < item_count; index++) {
		ATTR_LIST_ENTRY *entry = (ATTR_LIST_ENTRY *)(new_al + offset);
		ATTR_RECORD *attr = items[index].attr;
		u32 entry_len = (offsetof(ATTR_LIST_ENTRY, name) +
				attr->name_length * sizeof(ntfschar) + 7) & ~7;

		entry->type = attr->type;
		entry->length = cpu_to_le16(entry_len);
		entry->name_length = attr->name_length;
		entry->name_offset = offsetof(ATTR_LIST_ENTRY, name);
		entry->lowest_vcn = attr->non_resident ?
			attr->lowest_vcn : const_cpu_to_sle64(0);
		entry->mft_reference = MK_LE_MREF(items[index].record_ni->mft_no,
				le16_to_cpu(items[index].record_ni->mrec->sequence_number));
		entry->instance = attr->non_resident && sle64_to_cpu(attr->lowest_vcn) ?
			const_cpu_to_le16(0) : attr->instance;
		if (attr->name_length)
			memcpy(entry->name,
					(u8 *)attr + le16_to_cpu(attr->name_offset),
					attr->name_length * sizeof(ntfschar));
		offset += entry_len;
	}

	na = ntfs_attr_open(base_ni, AT_ATTRIBUTE_LIST, AT_UNNAMED, 0);
	if (!na)
		goto out;

	if (ntfs_attr_truncate(na, new_al_len)) {
		ntfs_log_perror("Failed to resize attrlist of inode(%"PRIu64")",
				base_ni->mft_no);
		goto out;
	}

	if (ntfs_attr_pwrite(na, 0, new_al_len, new_al) != new_al_len) {
		ntfs_log_perror("Failed to rewrite attrlist of inode(%"PRIu64")",
				base_ni->mft_no);
		goto out;
	}

	free(base_ni->attr_list);
	base_ni->attr_list = new_al;
	base_ni->attr_list_size = new_al_len;
	NInoSetAttrList(base_ni);
	NInoAttrListSetDirty(base_ni);
	ntfs_inode_mark_dirty(base_ni);
	new_al = NULL;
	ret = STATUS_OK;

out:
	if (na)
		ntfs_attr_close(na);
	free(new_al);
	free(items);
	return ret;
}

/*
 * Seed the fsck occupancy oracle from every non-resident runlist of @ni. Run
 * by the pass-1 MFT scan before any repair can allocate, so the allocator
 * barrier (ntfs_cluster_alloc -> ntfs_fsck_or_alloc_lcnbmp) sees full
 * occupancy and never hands out an in-use cluster.
 */
static int ntfsck_update_lcn_bitmap(ntfs_inode *ni)
{
	ntfs_volume *vol;
	ntfs_attr_search_ctx *actx;

	if (!ni)
		return -EINVAL;

	vol = ni->vol;

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return -ENOMEM;

	while (!ntfs_attrs_walk(actx)) {
		runlist *rl;
		runlist *part_rl;
		int i = 0;

		if (!actx->attr->non_resident)
			continue;
		/* $Bad is decoded and reserved by the dedicated preflight. */
		if (ni->mft_no == FILE_BadClus && actx->attr->type == AT_DATA)
			continue;

		rl = ntfs_decompress_cluster_run(ni->vol, actx->attr, NULL, &part_rl);
		if (!rl) {
			ntfs_log_error("Failed to decompress runlist(mft_no:%"PRIu64
					", type:0x%x). "
					"Leaving inconsistent metadata.\n",
					ni->mft_no, actx->attr->type);
			continue;
		}

		while (rl[i].length) {
			/*
			 * Record occupancy in the oracle before any repair can
			 * allocate, so the allocator barrier never reuses these
			 * clusters (cluster duplication avoidance in ntfsck).
			 */
			/* lcn corrupted */
			if (rl[i].lcn >= vol->nr_clusters) {
				/* truncate runlist */
				rl[i].lcn = LCN_ENOENT;
				rl[i].length = 0;
				break;
			}

			/* length corrupted */
			if (rl[i].lcn + rl[i].length >= vol->nr_clusters) {
				/* adjust length */
				rl[i].length = vol->nr_clusters - rl[i].lcn;
			}

			if (rl[i].lcn > (LCN)LCN_HOLE)
				ntfs_fsck_set_alloc_lcnbmp_range(ni->vol,
						rl[i].lcn, rl[i].length);
			++i;
		}

		free(rl);
	}

	ntfs_attr_put_search_ctx(actx);

	return STATUS_OK;
}

static int __ntfsck_check_non_resident_attr(ntfs_attr *na,
		ntfs_attr_search_ctx *actx, struct rl_size *rls, int set_bit)
{
	BOOL need_fix = FALSE;
	BOOL dup_repaired = FALSE;
	problem_context_t pctx = {0, };

	ntfs_volume *vol;
	ntfs_inode *ni;
	ATTR_RECORD *a;

	ni = na->ni;
	vol = na->ni->vol;
	a =  actx->attr;

	ntfs_init_problem_ctx(&pctx, ni, na, actx, NULL, NULL, a, NULL);

	/* check whole cluster runlist and set cluster bitmap of fsck */
	if (ntfsck_check_attr_runlist(na, rls, &need_fix, set_bit,
			&dup_repaired)) {
		ntfs_log_error("Failed to get non-resident attribute(%d) "
				"in directory(%"PRId64")", na->type, ni->mft_no);
		return STATUS_ERROR;
	}

	/* if need_fix is set to TRUE, apply modified runlist to cluster runs */
	if (need_fix == TRUE) {
		if (!dup_repaired)
			fsck_err_found();
		if (dup_repaired ||
				ntfs_fix_problem(vol, PR_LOG_APPLY_RUNLIST_TO_DISK,
					&pctx)) {
			/*
			 * keep a valid runlist as long as possible.
			 * if truncate zero, call with second parameter to 0
			 */
			if (ntfsck_update_runlist(na, rls->alloc_size, actx)) {
				/* The caller stops the current repair and leaves it unfixed. */
				return STATUS_ERROR;
			}
			fsck_err_fixed();
		}
	}
	return STATUS_OK;
}

static void ntfsck_set_attr_lcnbmp(ntfs_attr *na)
{
	ntfs_attr_search_ctx *actx;
	struct rl_size rls = {0, };

	actx = ntfs_attr_get_search_ctx(na->ni, NULL);
	if (!actx)
		return;

	if (ntfs_attr_lookup(na->type, na->name, na->name_len, 0,
				0, NULL, 0, actx)) {
		ntfs_attr_put_search_ctx(actx);
		return;
	}

	if (!actx->attr || !actx->attr->non_resident) {
		ntfs_attr_put_search_ctx(actx);
		return;
	}

	__ntfsck_check_non_resident_attr(na, actx, &rls, 1);
	ntfs_attr_put_search_ctx(actx);
}

static int ntfsck_repair_cluster_dup_attrs(ntfs_volume *vol)
{
	struct ntfs_list_head *pos;
	int ret = STATUS_OK;

	if (cluster_dup_attr_list_incomplete)
		return STATUS_ERROR;

	ntfs_list_for_each(pos, &ntfsck_cluster_dup_attrs) {
		struct ntfsck_cluster_dup_attr *entry;
		ntfs_attr_search_ctx *actx;
		ntfs_inode *ni;
		ntfs_attr *na;
		struct rl_size rls = {0, };

		entry = ntfs_list_entry(pos, struct ntfsck_cluster_dup_attr, list);
		ni = ntfsck_open_inode(vol, entry->mft_no);
		if (!ni) {
			ret = STATUS_ERROR;
			continue;
		}
		if (ni->attr_list && ntfs_inode_attach_all_extents(ni)) {
			ntfsck_close_inode(ni);
			ret = STATUS_ERROR;
			continue;
		}
		na = ntfs_attr_open(ni, entry->type, entry->name,
				entry->name_len);
		if (!na) {
			ntfsck_close_inode(ni);
			ret = STATUS_ERROR;
			continue;
		}
		actx = ntfs_attr_get_search_ctx(ni, NULL);
		if (!actx || ntfs_attr_lookup(entry->type, entry->name,
				entry->name_len, 0, 0, NULL, 0, actx) ||
				!actx->attr || !actx->attr->non_resident ||
				__ntfsck_check_non_resident_attr(na, actx, &rls, 1))
			ret = STATUS_ERROR;
		if (actx)
			ntfs_attr_put_search_ctx(actx);
		ntfs_attr_close(na);
		if (ntfsck_close_inode(ni))
			ret = STATUS_ERROR;
	}

	return ret;
}

static void ntfsck_clear_attr_lcnbmp(ntfs_attr *na)
{
	ntfs_attr_search_ctx *actx;
	struct rl_size rls = {0, };

	actx = ntfs_attr_get_search_ctx(na->ni, NULL);
	if (!actx)
		return;

	if (ntfs_attr_lookup(na->type, na->name, na->name_len, 0,
				0, NULL, 0, actx)) {
		ntfs_attr_put_search_ctx(actx);
		return;
	}

	if (!actx->attr || !actx->attr->non_resident) {
		ntfs_attr_put_search_ctx(actx);
		return;
	}

	__ntfsck_check_non_resident_attr(na, actx, &rls, 0);
	ntfs_attr_put_search_ctx(actx);
}

/*
 * check runlist size and set/clear bitmap of runlist.
 * Set or clear bit until encountering lcn whose value is less than LCN_HOLE,
 * Clear bit for invalid lcn.
 *
 * @ni : MFT entry inode
 * @rl : runlist to check
 * @set_bit : bit value for set/clear
 * @rls : structure for runlist length, it contains allocated size and
 *	  real allocated size. it may be NULL, don't return calculated size.
 */
static int ntfsck_check_runlist(ntfs_attr *na, u8 set_bit,
		struct rl_size *rls, BOOL *need_fix, BOOL *dup_repaired)
{
	ntfs_volume *vol;
	ntfs_inode *ni;
	runlist *rl;
	runlist *dup_rl = NULL;
	s64 rl_alloc_size = 0;	/* rl allocated size (including HOLE length) */
	s64 rl_data_size = 0;	/* rl data size (real allocated size) */
	s64 rsize;		/* a cluster run size */
	int i = 0;
	BOOL truncated = FALSE;

	if (!na || !na->ni || !na->rl)
		return STATUS_ERROR;

	ni = na->ni;
	rl = na->rl;

	vol = ni->vol;

	while (rl && rl[i].length) {
		if (rl[i].lcn > LCN_HOLE) {
			ntfs_log_trace("%s cluster run of mft entry(%"PRIu64") in memory : "
					"vcn(%"PRId64"), lcn(%"PRId64"), length(%"PRId64")\n",
					set_bit ? "Set" : "Clear",
					ni->mft_no, rl[i].vcn, rl[i].lcn,
					rl[i].length);

			/* Drop an out-of-volume run and persist the shortened mapping. */
			if (rl[i].lcn >= vol->nr_clusters) {
				rl[i].lcn = LCN_ENOENT;
				rl[i].length = 0;
				truncated = TRUE;
				break;
			}

			if (rl[i].length > vol->nr_clusters - rl[i].lcn) {
				rl[i].length = vol->nr_clusters - rl[i].lcn;
				/* The terminator also determines highest_vcn on writeback. */
				rl[i + 1].vcn = rl[i].vcn + rl[i].length;
				rl[i + 1].lcn = LCN_ENOENT;
				rl[i + 1].length = 0;
				truncated = TRUE;
			}

			dup_rl = ntfs_fsck_check_and_set_lcnbmp(vol, na, i, set_bit, dup_rl);

			/* Do not clear bitmap on disk, it may trigger cluster duplication */

			rsize = rl[i].length << vol->cluster_size_bits;
			rl_data_size += rsize;
			rl_alloc_size += rsize;
		} else if (rl[i].lcn == LCN_HOLE) {
			rsize = rl[i].length << vol->cluster_size_bits;
			rl_alloc_size += rsize;
		} else {
			rl[i].lcn = LCN_ENOENT;
			rl[i].length = 0;
			truncated = TRUE;
			break;
		}

		i++;
	}

	if (rls) {
		rls->alloc_size = rl_alloc_size;
		rls->real_size = rl_data_size;
	}

	if (truncated) {
		if (!need_fix) {
			/* This caller cannot write back a corrected mapping. */
			fsck_err_found();
			ntfs_free(dup_rl);
			errno = EIO;
			return STATUS_ERROR;
		}
		*need_fix = TRUE;
	}

	if (dup_rl) {
		u64 duplicated = 0;

		for (i = 0; dup_rl[i].length; i++)
			duplicated += dup_rl[i].length;
		if (ntfsck_note_cluster_dup_attr(na))
			cluster_dup_attr_list_incomplete = TRUE;
		fsck_err_found();
		cluster_dup_affected_attrs++;
		cluster_dup_clusters += duplicated;
		/* Found cluster duplication */
		if (cluster_dup_repair_decided &&
				cluster_dup_repair_approved) {
			/*
			 * fix cluster duplication in ntfs_fsck_repair_cluster_dup(),
			 * but it is applied to disk in caller side.
			 */
			ntfs_log_debug("dup_rl: duplicated runlists\n");
			ntfs_debug_runlist_dump(dup_rl);
			if (ntfs_fsck_repair_cluster_dup(na, dup_rl)) {
				ntfs_free(dup_rl);
				return STATUS_ERROR;
			}
			if (need_fix)
				*need_fix = TRUE;
			if (dup_repaired)
				*dup_repaired = TRUE;

#ifdef DEBUG
			ntfs_log_info("Resolve cluster duplication of inode(%"
					PRIu64":%d)\n",
					ni->mft_no, na->type);
			ntfs_log_info("   cluster no : length \n");
			for (i = 0; dup_rl[i].length; i++) {
				ntfs_log_info("   (%"PRIu64": %"PRIu64")\n",
						dup_rl[i].lcn, dup_rl[i].length);
			}
#endif
		}

		ntfs_free(dup_rl);
	}

	return STATUS_OK;
}

enum {
	FIND_INDEX_LINKED = 2,
	FIND_INDEX_CONFLICT = 3,
};

/* only called from repairing orphaned file in auto fsck mode */
static int ntfsck_find_and_check_index(ntfs_inode *parent_ni, ntfs_inode *ni,
		FILE_NAME_ATTR *fn, BOOL check_flag)
{
	ntfs_volume *vol;
	ntfs_index_context *ictx;

	if (!parent_ni || !ni || !fn)
		return STATUS_ERROR;

	ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
	if (!ictx) {
		ntfs_log_perror("Failed to get index ctx, inode(%"PRIu64") "
				"for repairing orphan inode", parent_ni->mft_no);
		return STATUS_ERROR;
	}

	/*
	 * ntfs_index_lookup() just compare file name,
	 * not whole $FILE_NAME_ATTR
	 */
	if (!ntfs_index_lookup(fn, sizeof(FILE_NAME_ATTR), ictx)) {
		u64 mft_no = 0;

		mft_no = le64_to_cpu(ictx->entry->indexed_file);
		if (MREF(mft_no) == ni->mft_no &&
				!MSEQNO_LE(ictx->entry->indexed_file) &&
				ni->mrec->sequence_number) {
			/*
			 * The entry was minted while the record had sequence
			 * number zero: rebind it instead of failing the add
			 * and leaving a stale duplicate behind.
			 */
			ictx->entry->indexed_file = MK_LE_MREF(ni->mft_no,
					le16_to_cpu(ni->mrec->sequence_number));
			ntfsck_update_index_entry(ictx);
		} else if ((MSEQNO_LE(ictx->entry->indexed_file) !=
					le16_to_cpu(ni->mrec->sequence_number)) ||
				(MREF(mft_no) != ni->mft_no)) {
			/* found index and orphaned inode is different */
			orphan_parent_index_conflicts++;
			ntfs_index_ctx_put(ictx);
			return FIND_INDEX_CONFLICT;
		}

		/* If check_flag set FALSE, when found $FN in parent index, return error */
		if (check_flag == FALSE) {
			ntfs_log_error("Index already exist in parent(%"PRIu64"), "
					"inode(%"PRIu64")\n",
					parent_ni->mft_no, ni->mft_no);
			ntfs_index_ctx_put(ictx);
			return FIND_INDEX_LINKED;
		}

		/* If check_flags set TRUE, check inode of founded index */
		vol = ni->vol;
		if (ntfs_fsck_mftbmp_get(vol, ni->mft_no)) {
			/* Check file type */
			if (ntfsck_check_file_type(ni, ictx, fn) < 0) {
				ntfs_log_debug("failed to check file type(%"PRIu64")\n",
						ni->mft_no);
				ntfs_index_ctx_put(ictx);
				return STATUS_ERROR;
			}

			/* check $FILE_NAME */
			if (ntfsck_check_file_name_attr(ni, fn, ictx) < 0) {
				ntfs_log_debug("failed to check file name attribute(%"PRIu64")\n",
						ni->mft_no);
				ntfs_index_ctx_put(ictx);
				return STATUS_ERROR;
			}
		} else {
			INDEX_ENTRY *ie = ictx->entry;
			FILE_NAME_ATTR *ie_fn = (FILE_NAME_ATTR *)&ie->key.file_name;

			if (ntfsck_check_orphan_inode(parent_ni, ni) ||
					ntfsck_check_orphan_file_type(ni, ictx, ie_fn)) {
				/* Inode check failed, remove index and inode */
				ntfs_log_error("Failed to check inode(%"PRId64") "
						"for repairing orphan inode\n", ni->mft_no);

				if (ntfs_index_rm(ictx)) {
					ntfs_log_error("Failed to remove index entry of inode(%"PRId64")\n",
							ni->mft_no);
					ntfs_index_ctx_put(ictx);
					return STATUS_ERROR;
				}
				ntfs_inode_mark_dirty(ictx->ni);
				ntfs_index_ctx_put(ictx);
				return STATUS_ERROR;
			}
		}
	} else {
		if (check_flag == TRUE) {
			if (ntfsck_check_orphan_inode(parent_ni, ni)) {
				ntfs_log_error("Failed to check inode(%"PRIu64") "
						"for repairing orphan inode\n", ni->mft_no);
				ntfs_index_ctx_put(ictx);
				return STATUS_ERROR;
			}
		}
		ntfs_index_ctx_put(ictx);
		return STATUS_NOT_FOUND;
	}

	ntfs_index_ctx_put(ictx);
	return STATUS_OK;
}

static int ntfsck_index_has_entry(ntfs_inode *parent_ni, ntfs_inode *ni,
		FILE_NAME_ATTR *fn)
{
	ntfs_index_context *ictx;
	int found;

	ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		return -1;
	if (ntfs_index_lookup(fn, sizeof(FILE_NAME_ATTR), ictx))
		found = errno == ENOENT ? 0 : -1;
	else
		found = MREF_LE(ictx->entry->indexed_file) == ni->mft_no;
	ntfs_index_ctx_put(ictx);
	return found;
}

static BOOL ntfsck_undo_index_add(ntfs_inode *parent_ni, ntfs_inode *ni,
		FILE_NAME_ATTR *fn, int fn_len)
{
	int found = ntfsck_index_has_entry(parent_ni, ni, fn);

	return !found || (found > 0 && !ntfs_index_remove(parent_ni, ni, fn, fn_len));
}

static int ntfsck_add_inode_to_parent(ntfs_volume *vol, ntfs_inode *parent_ni,
		ntfs_inode *ni, FILE_NAME_ATTR *fn, ntfs_attr_search_ctx *ctx)
{
	int err = STATUS_OK;
	int ret = STATUS_ERROR;
	FILE_NAME_ATTR *tfn;
	int tfn_len;

	ret = ntfsck_find_and_check_index(parent_ni, ni, fn, FALSE);
	if (ret == STATUS_OK) {
		return STATUS_OK;
	} else if (ret == FIND_INDEX_LINKED) {
		/*
		 * An entry for this same inode already exists in the parent: the
		 * inode is already correctly linked, so there is nothing to add. Treat it
		 * as success -- reporting failure here sends the caller down the lost+found
		 * path, which drops the $FILE_NAME when that add also fails.
		 */
		fn->parent_directory = MK_LE_MREF(parent_ni->mft_no,
				le16_to_cpu(parent_ni->mrec->sequence_number));
		NInoFileNameSetDirty(ctx->ntfs_ino);
		ntfs_inode_mark_dirty(ctx->ntfs_ino);
		ntfs_inode_mark_dirty(ni);
		ntfsck_set_mft_record_bitmap(ni, TRUE);
		return STATUS_OK;
	} else if (ret != STATUS_NOT_FOUND) {
		err = -EIO;
		return STATUS_ERROR;
	}

	tfn_len = sizeof(FILE_NAME_ATTR) + fn->file_name_length * sizeof(ntfschar);
	tfn = ntfs_calloc(tfn_len);
	if (!tfn) {
		err = errno;
		return STATUS_ERROR;
	}

	/* Not found index for $FN */

	memcpy(tfn, fn, tfn_len);
	if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
		ntfs_attr *ia_na = NULL;

		/* check runlist for cluster duplication */
		ia_na = ntfs_attr_open(ni, AT_INDEX_ALLOCATION, NTFS_INDEX_I30, 4);
		if (ia_na)
			ntfsck_set_attr_lcnbmp(ia_na);
		ntfs_attr_close(ia_na);

		ntfsck_initialize_index_attr(ni);
		ntfs_attr_reinit_search_ctx(ctx);
		fn = ntfsck_find_file_name_attr(ni, tfn, ctx);
		if (!fn) {
			free(tfn);
			return STATUS_ERROR;
		}

		tfn->allocated_size = 0;
		tfn->data_size = 0;
		ni->allocated_size = 0;
		ni->data_size = 0;
	}

	tfn->parent_directory = MK_LE_MREF(parent_ni->mft_no,
			le16_to_cpu(parent_ni->mrec->sequence_number));

	/* Add index for orphaned inode */
	err = ntfs_index_add_filename(parent_ni, tfn, MK_MREF(ni->mft_no,
				le16_to_cpu(ni->mrec->sequence_number)));
	if (err) {
		err = -EIO;
		free(tfn);
		/* if parent_ni != lost+found, then add inode to lostfound */
		return STATUS_ERROR;
	}

	/*
	 * ntfs_index_add_filename() may allocate mft record internally.
	 * So, check all mft record related with parent inode,
	 * and set mft bitmap of ntfsck.
	 */
	if (parent_ni->attr_list) {
		if (ntfsck_check_attr_list(parent_ni) ||
				ntfs_inode_attach_all_extents(parent_ni))
			goto undo_add;
	}

	if (!ntfs_fsck_mftbmp_get(vol, parent_ni->mft_no)) {
		ntfs_log_debug("parent(%"PRIu64") of orphaned inode(%"PRIu64") mft bitmap not set\n",
				parent_ni->mft_no, ni->mft_no);
	}

	ntfsck_set_mft_record_bitmap(parent_ni, TRUE);
	ntfs_inode_mark_dirty(parent_ni);

	/* check again after adding $FN to index */
	ret = ntfsck_find_and_check_index(parent_ni, ni, tfn, TRUE);
	if (ret != STATUS_OK)
		goto undo_add;
linked:
	/*
	 * The index entry above is built from tfn, but the orphan's resident
	 * FILE_NAME is fn. Keep both parent references identical.
	 */
	fn->parent_directory = tfn->parent_directory;
	free(tfn);

	NInoFileNameSetDirty(ctx->ntfs_ino);
	ntfs_inode_mark_dirty(ctx->ntfs_ino);
	ntfs_inode_mark_dirty(ni);

	ntfsck_set_mft_record_bitmap(ni, TRUE);

	return STATUS_OK;

undo_add:
	if (!ntfsck_undo_index_add(parent_ni, ni, tfn, tfn_len))
		goto linked;
	free(tfn);
	return STATUS_ERROR;
}

static int ntfsck_add_filename_to_parent(ntfs_volume *vol,
		ntfs_inode *parent_ni, ntfs_inode *ni, FILE_NAME_ATTR *fn)
{
	FILE_NAME_ATTR *tfn;
	int tfn_len;
	int ret;

	if (!vol || !parent_ni || !ni || !fn)
		return STATUS_ERROR;

	tfn_len = sizeof(FILE_NAME_ATTR) +
		fn->file_name_length * sizeof(ntfschar);
	tfn = ntfs_calloc(tfn_len);
	if (!tfn)
		return STATUS_ERROR;

	memcpy(tfn, fn, tfn_len);
	tfn->parent_directory = MK_LE_MREF(parent_ni->mft_no,
			le16_to_cpu(parent_ni->mrec->sequence_number));

	ret = ntfs_index_add_filename(parent_ni, tfn,
			MK_MREF(ni->mft_no,
			le16_to_cpu(ni->mrec->sequence_number)));
	if (ret) {
		ntfs_log_error("Failed to add index(%"PRIu64") to parent(%"PRIu64") "
				"err(%d)\n", ni->mft_no, parent_ni->mft_no, ret);
		free(tfn);
		return STATUS_ERROR;
	}

	if (parent_ni->attr_list &&
			(ntfsck_check_attr_list(parent_ni) ||
			 ntfs_inode_attach_all_extents(parent_ni)))
		ret = STATUS_ERROR;
	else
		ret = ntfsck_find_and_check_index(parent_ni, ni, tfn, TRUE);

	if (ret != STATUS_OK && ntfsck_undo_index_add(parent_ni, ni, tfn, tfn_len)) {
		free(tfn);
		return STATUS_ERROR;
	}
	free(tfn);

	ntfsck_set_mft_record_bitmap(parent_ni, TRUE);
	ntfs_inode_mark_dirty(parent_ni);
	return STATUS_OK;
}

static int ntfsck_add_inode_to_lostfound(ntfs_inode *ni, FILE_NAME_ATTR *fn,
		ntfs_attr_search_ctx *ctx)
{
	FILE_NAME_ATTR *new_fn = NULL;
	ntfs_volume *vol;
	ntfs_inode *lost_found = NULL;
	ntfschar *ucs_name = (ntfschar *)NULL;
	int ucs_namelen;
	int fn_len;
	int ret = STATUS_ERROR;
	char filename[MAX_FILENAME_LEN_LOST_FOUND] = {0, };

	if (!ni) {
		ntfs_log_error("inode point is NULL\n");
		return ret;
	}

	vol = ni->vol;
	lost_found = ntfsck_open_inode(vol, vol->lost_found);
	if (!lost_found) {
		ntfs_log_error("Can't open lost+found directory\n");
		return ret;
	}

	/* check before rename orphaned file */
	ret = ntfsck_find_and_check_index(lost_found, ni, fn, FALSE);
	if (ret == FIND_INDEX_CONFLICT) {
		if (fn->file_name_type == FILE_NAME_DOS) {
			ret = STATUS_ERROR;
			goto err_out;
		}
		goto rename_fn;
	} else if (ret == STATUS_ERROR) {
		ntfs_log_error("Failed to check inode(%"PRIu64") to add to lost+found\n",
				ni->mft_no);
		goto err_out;
	} else if (ret != STATUS_NOT_FOUND && ret != FIND_INDEX_LINKED) {
		ntfs_log_error("error find_and_check_inode():%"PRIu64"\n", ni->mft_no);
		goto err_out;
	}

	fn->parent_directory = MK_LE_MREF(lost_found->mft_no,
			le16_to_cpu(lost_found->mrec->sequence_number));
add_to_parent:
	ret = ntfsck_add_inode_to_parent(vol, lost_found, ni, fn, ctx);

err_out:
	if (ucs_name)
		free(ucs_name);
	if (new_fn)
		ntfs_free(new_fn);
	if (lost_found)
		ntfsck_close_inode(lost_found);
	return ret;

rename_fn:
	ret = STATUS_ERROR;
	/* rename 'FSCK_#' + 'mft_no' */
	snprintf(filename, MAX_FILENAME_LEN_LOST_FOUND, "%s%"PRIu64"",
			FILENAME_PREFIX_LOST_FOUND, ni->mft_no);
	ucs_namelen = ntfs_mbstoucs(filename, &ucs_name);
	if (ucs_namelen <= 0) {
		ntfs_log_error("ntfs_mbstoucs failed, ucs_namelen : %d\n",
				ucs_namelen);
		goto err_out;
	}

	fn_len = sizeof(FILE_NAME_ATTR) + ucs_namelen * sizeof(ntfschar);
	new_fn = ntfs_calloc(fn_len);
	if (!new_fn)
		goto err_out;

	/* parent_directory over-write in ntfsck_add_inode_to_parent() */
	memcpy(new_fn, fn, sizeof(FILE_NAME_ATTR));
	memcpy(new_fn->file_name, ucs_name, ucs_namelen * sizeof(ntfschar));
	new_fn->file_name_length = ucs_namelen;
	new_fn->file_name_type = FILE_NAME_WIN32;
	new_fn->parent_directory = MK_LE_MREF(lost_found->mft_no,
			le16_to_cpu(lost_found->mrec->sequence_number));

	if (ntfsck_index_has_entry(lost_found, ni, new_fn) > 0)
		goto err_out;

	ntfs_attr_reinit_search_ctx(ctx);
	fn = ntfsck_find_file_name_attr(ni, fn, ctx);

	if (ntfs_attr_record_rm(ctx)) {
		ntfs_log_error("Failed to remove $FN(%"PRIu64")\n", ni->mft_no);
		goto err_out;
	}

	ntfs_attr_reinit_search_ctx(ctx);

	/* Add FILE_NAME attribute to inode. */
	if (ntfs_attr_add(ni, AT_FILE_NAME, AT_UNNAMED, 0, (u8 *)new_fn, fn_len)) {
		ntfs_log_error("Failed to add $FN(%"PRIu64")\n", ni->mft_no);
		goto err_out;
	}

	ntfs_attr_reinit_search_ctx(ctx);
	fn = ntfsck_find_file_name_attr(ni, new_fn, ctx);
	if (!fn) {
		/* $FILE_NAME lookup failed */
		ntfs_log_error("Failed to lookup $FILE_NAME, Remove $FN of inode(%"PRIu64")\n",
				ni->mft_no);
		goto err_out;
	}

	goto add_to_parent;
}

/*
 * An orphaned record that has lost every $FILE_NAME cannot be relinked by the
 * loop above -- it never iterates -- so the record used to be marked unused
 * and its data discarded. chkdsk instead invents a name and files the record
 * under lost+found; do the same by synthesizing a $FILE_NAME
 * ("FSCK_<mft_no>") from the cached $STANDARD_INFORMATION and indexing it
 * there. Returns STATUS_OK once the inode carries an indexed name again.
 */
static int ntfsck_add_nameless_inode_to_lostfound(ntfs_inode *ni,
		ntfs_attr_search_ctx *ctx)
{
	FILE_NAME_ATTR *new_fn = NULL;
	FILE_NAME_ATTR *fn;
	ntfs_volume *vol = ni->vol;
	ntfs_inode *lost_found = NULL;
	ntfschar *ucs_name = (ntfschar *)NULL;
	int ucs_namelen;
	int fn_len;
	int ret = STATUS_ERROR;
	char filename[MAX_FILENAME_LEN_LOST_FOUND] = {0, };

	lost_found = ntfsck_open_inode(vol, vol->lost_found);
	if (!lost_found) {
		ntfs_log_error("Can't open lost+found directory\n");
		return ret;
	}

	snprintf(filename, MAX_FILENAME_LEN_LOST_FOUND, "%s%"PRIu64"",
			FILENAME_PREFIX_LOST_FOUND, ni->mft_no);
	ucs_namelen = ntfs_mbstoucs(filename, &ucs_name);
	if (ucs_namelen <= 0) {
		ntfs_log_error("ntfs_mbstoucs failed, ucs_namelen : %d\n",
				ucs_namelen);
		goto err_out;
	}

	fn_len = sizeof(FILE_NAME_ATTR) + ucs_namelen * sizeof(ntfschar);
	new_fn = ntfs_calloc(fn_len);
	if (!new_fn)
		goto err_out;

	new_fn->parent_directory = MK_LE_MREF(lost_found->mft_no,
			le16_to_cpu(lost_found->mrec->sequence_number));
	new_fn->creation_time = ni->creation_time;
	new_fn->last_data_change_time = ni->last_data_change_time;
	new_fn->last_mft_change_time = ni->last_mft_change_time;
	new_fn->last_access_time = ni->last_access_time;
	new_fn->allocated_size = cpu_to_sle64(ni->allocated_size);
	new_fn->data_size = cpu_to_sle64(ni->data_size);
	new_fn->file_attributes = ni->flags & FILE_ATTR_VALID_FLAGS;
	if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY)
		new_fn->file_attributes |= FILE_ATTR_I30_INDEX_PRESENT;
	new_fn->file_name_length = ucs_namelen;
	new_fn->file_name_type = FILE_NAME_POSIX;
	memcpy(new_fn->file_name, ucs_name, ucs_namelen * sizeof(ntfschar));

	ntfs_attr_reinit_search_ctx(ctx);
	if (ntfs_attr_add(ni, AT_FILE_NAME, AT_UNNAMED, 0, (u8 *)new_fn, fn_len)) {
		ntfs_log_error("Failed to add $FN(%"PRIu64")\n", ni->mft_no);
		goto err_out;
	}

	/*
	 * The single synthesized name is the record's only link; set the
	 * count now so the consistency check ntfsck_add_inode_to_parent()
	 * runs internally does not reject it as a zero-link record.
	 */
	ni->mrec->link_count = const_cpu_to_le16(1);
	ntfs_inode_mark_dirty(ni);

	ntfs_attr_reinit_search_ctx(ctx);
	fn = ntfsck_find_file_name_attr(ni, new_fn, ctx);
	if (!fn) {
		ntfs_log_error("Failed to lookup synthesized $FILE_NAME of inode(%"PRIu64")\n",
				ni->mft_no);
		goto err_out;
	}

	ret = ntfsck_add_inode_to_parent(vol, lost_found, ni, fn, ctx);
err_out:
	if (ucs_name)
		free(ucs_name);
	if (new_fn)
		ntfs_free(new_fn);
	if (lost_found)
		ntfsck_close_inode(lost_found);
	return ret;
}

MFT_RECORD *mrec_temp_buf;
/* delete orphaned mft, call this when inode open failed. */
static void ntfsck_delete_orphaned_mft(ntfs_volume *vol, u64 mft_no)
{
	/* Do not delete system file */
	if (mft_no < FILE_first_user)
		return;

	/*
	 * should be called this function only in
	 * ntfsck_check_mft_record_unused().
	 * So, if mrec_temp_buf memory is NULL, return.
	 */
	if (!mrec_temp_buf)
		return;

	ntfsck_check_mft_record_unused(vol, mft_no);
	ntfs_bitmap_clear_bit(vol->mftbmp_na, mft_no);
	ntfs_fsck_mftbmp_clear(vol, mft_no);
	check_mftrec_in_use(vol, mft_no, 1);
}

/*
 * compare parent mft sequence number and sequence number of inode's $FN
 */
static int ntfsck_cmp_parent_mft_sequence(ntfs_inode *parent_ni, FILE_NAME_ATTR *fn)
{
	u16 mft_pdir_seq;	/* MFT/$FN's parent MFT sequence no */
	u16 pdir_seq;		/* parent's MFT sequence no */

	mft_pdir_seq = MSEQNO_LE(fn->parent_directory);
	pdir_seq = le16_to_cpu(parent_ni->mrec->sequence_number);
	if (mft_pdir_seq > pdir_seq)
		return 1;
	else if (mft_pdir_seq < pdir_seq)
		return -1;

	return 0;
}

static int ntfsck_cmp_parent_mft_number(ntfs_inode *parent_ni, FILE_NAME_ATTR *fn)
{
	u64 parent_mftno;	/* IDX/$FN's parent MFT no */
	u64 mft_pdir;		/* MFT/$FN's parent MFT no */

	parent_mftno = parent_ni->mft_no;
	mft_pdir = MREF_LE(fn->parent_directory);

	if (mft_pdir != parent_mftno)
		return STATUS_ERROR;

	return STATUS_OK;
}

static int ntfsck_check_parent_mft_record(ntfs_inode *parent_ni,
		ntfs_inode *ni, INDEX_ENTRY *ie, ntfs_index_context *ictx)
{
	FILE_NAME_ATTR *fn;
	FILE_NAME_ATTR *ie_fn;
	ntfs_attr_search_ctx *ctx;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	ie_fn = (FILE_NAME_ATTR *)&ie->key;

	fn = ntfsck_find_file_name_attr(ni, ie_fn, ctx);
	if (!fn) {
		ntfs_attr_put_search_ctx(ctx);
		return STATUS_ERROR;
	}

	if (ntfsck_cmp_parent_mft_number(parent_ni, fn)) {
		ntfs_log_error("MFT number of parent(%"PRIu64")"
				"and $FN of inode(%"PRIu64") is not same\n",
				parent_ni->mft_no, MREF_LE(fn->parent_directory));
		ntfs_attr_put_search_ctx(ctx);
		return STATUS_ERROR;
	}

	/*
	 * The directory MFT number and name have both been verified above. A changed
	 * sequence number therefore identifies a stale reference to the same
	 * directory, not a different file.
	 */
	if (ntfsck_cmp_parent_mft_sequence(parent_ni, fn) ||
			ntfsck_cmp_parent_mft_sequence(parent_ni, ie_fn)) {
		if (!fn_parent_seqno_repair_apply_pass) {
			fn_parent_seqno_mismatches++;
			fsck_err_found();
		}
		if (fn_parent_seqno_repair_apply_pass &&
				fn_parent_seqno_repair_approved) {
			u16 pdir_seq = le16_to_cpu(parent_ni->mrec->sequence_number);

			if (!pdir_seq)
				goto out;
			fn->parent_directory =
				MK_LE_MREF(parent_ni->mft_no, pdir_seq);
			ie_fn->parent_directory = fn->parent_directory;
			ntfs_inode_mark_dirty(ctx->ntfs_ino);
			/*
			 * The index walk reloads ictx->ib without flushing
			 * a dirty block, so write the entry out right away.
			 */
			if (!ntfsck_update_index_entry(ictx)) {
				fsck_err_fixed();
				fn_parent_seqno_repairs_applied++;
			}
		}
	}

out:
	ntfs_attr_put_search_ctx(ctx);
	return STATUS_OK;
}

/*
 * check indexed_file of index entry and mft number and sequence of inode
 * and also check parent mft number and sequence in $FN
 */
static int ntfsck_check_inode_fields(ntfs_inode *parent_ni,
		ntfs_inode *ni, INDEX_ENTRY *ie, ntfs_index_context *ictx)
{
	u16 ni_seq;		/* ni's MFT sequence no */
	u16 idx_seq;		/* index entry's MFT sequence no */

	if (!ni || !parent_ni || !ie)
		return STATUS_ERROR;

	if (le16_to_cpu(ni->mrec->link_count) == 0) {
		ntfs_log_error("Link count of inode(%"PRIu64") is zero\n",
				ni->mft_no);
		return STATUS_ERROR;
	}

	if (MREF_LE(ni->mrec->base_mft_record) != 0) {
		ntfs_log_error("Inode(%"PRIu64") is not base inode\n",
				ni->mft_no);
		return STATUS_ERROR;
	}

	/* check indexed_file of index entry and inode mft record and sequence */
	idx_seq = MSEQNO_LE(ie->indexed_file);
	ni_seq = le16_to_cpu(ni->mrec->sequence_number);
	if (idx_seq && ni_seq != idx_seq) {
		stale_index_sequence_entries++;
		return STATUS_ERROR;
	}

	/* check parent mft record of $FN and parent mft record and sequence */
	if (ntfsck_check_parent_mft_record(parent_ni, ni, ie, ictx))
		return STATUS_ERROR;

	/*
	 * A zero sequence number in the reference disables every stale reference
	 * check, and the name and parent binding verified just above prove the entry
	 * belongs to this record: rebind it to the record's real sequence number.
	 */
	if (!idx_seq) {
		problem_context_t pctx = {0, };

		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, ictx, ni->mrec,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_IDX_SEQNO_ZERO, &pctx) &&
				ni_seq) {
			ie->indexed_file = MK_LE_MREF(ni->mft_no, ni_seq);
			/*
			 * The index walk reloads ictx->ib without flushing
			 * a dirty block, so write the entry out right away.
			 */
			if (!ntfsck_update_index_entry(ictx))
				fsck_err_fixed();
		}
	}

	return STATUS_OK;
}

static int ntfsck_check_orphan_inode_fields(ntfs_inode *parent_ni, ntfs_inode *ni)
{
	if (!parent_ni || !ni)
		return STATUS_ERROR;

	if (le16_to_cpu(ni->mrec->link_count) == 0) {
		ntfs_log_error("Link count of inode(%"PRIu64") is zero\n",
				ni->mft_no);
		return STATUS_ERROR;
	}

	if (MREF_LE(ni->mrec->base_mft_record) != 0) {
		ntfs_log_error("Inode(%"PRIu64") is not base inode\n",
				ni->mft_no);
		return STATUS_ERROR;
	}

	return STATUS_OK;
}

static int ntfsck_remove_filename(ntfs_inode *ni, ntfs_attr_search_ctx *ctx)
{
	int ret = STATUS_OK;
	int nlink = 0;

	ret = ntfs_attr_record_rm(ctx);
	if (ret)
		return STATUS_ERROR;
	ntfs_attr_reinit_search_ctx(ctx);

	nlink = le16_to_cpu(ni->mrec->link_count);

	--nlink;
	ni->mrec->link_count = cpu_to_le16(nlink);
	ntfs_inode_mark_dirty(ni);

	return STATUS_OK;
}

/* get entry of orphan mft candidate list */
static struct orphan_mft *ntfsck_get_oc_list_entry(struct ntfs_list_head *head, u64 mft_no)
{
	struct orphan_mft *entry = NULL;
	struct ntfs_list_head *pos;

	ntfs_list_for_each(pos, head) {
		entry = ntfs_list_entry(pos, struct orphan_mft, oc_list);
		if (entry->mft_no == mft_no)
			return entry;
	}
	return NULL;
}

static int ntfsck_add_index_entry_orphaned_file(ntfs_volume *vol, struct orphan_mft *e)
{
	ntfs_attr_search_ctx *ctx = NULL;
	FILE_NAME_ATTR *fn;
	ntfs_inode *parent_ni = NULL;
	ntfs_inode *ni = NULL;
	u64 parent_no;
	int ret = STATUS_OK;
	int nlink = 0;
	struct orphan_mft *entry;
	BOOL deferred = FALSE;
	BOOL abandon = FALSE;

	NTFS_LIST_HEAD(ot_list_head);

	if (!e)
		return -EINVAL;

	entry = e;
stack_of:
	ntfs_list_del(&entry->oc_list);
	ntfs_list_add(&entry->ot_list, &ot_list_head);

	while (!ntfs_list_empty(&ot_list_head)) {
		entry = ntfs_list_entry(ot_list_head.next, struct orphan_mft, ot_list);

		ni = ntfsck_open_inode(vol, entry->mft_no);
		if (!ni) {
			ntfs_log_error("Failed to open orphaned inode(%"PRIu64"), check next\n",
					entry->mft_no);
			ntfsck_delete_orphaned_mft(vol, entry->mft_no);
			ret = STATUS_OK;
			goto next_inode;
		}
		nlink = 0;
		abandon = FALSE;

		ctx = ntfs_attr_get_search_ctx(ni, NULL);
		if (!ctx) {
			ntfs_log_error("Failed to allocate attribute context\n");
			ret = STATUS_OK;
			goto next_inode;
		}

		while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
					CASE_SENSITIVE, 0, NULL, 0, ctx)) {
			fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
					le16_to_cpu(ctx->attr->value_offset));

			parent_no = le64_to_cpu(fn->parent_directory);

			/*
			 * Consider that the parent could be orphaned.
			 */

			if (!ntfs_fsck_mftbmp_get(vol, MREF(parent_no))) {
				struct orphan_mft *p_entry;

				p_entry = ntfsck_get_oc_list_entry(&oc_list_head, MREF(parent_no));
				if (p_entry) {
					/*
					 * Parent is also orphaned file!
					 */

					/* Do not delete ni on orphan list and check parent */
					ntfs_attr_put_search_ctx(ctx);
					ctx = NULL;
					ntfsck_close_inode(ni);
					entry = p_entry;
					goto stack_of;
				}

				orphan_missing_parent_references++;
				goto add_to_lostfound;
			}

			/*
			 * Add orphan inode to parent
			 */
			if (!parent_ni && parent_no != (u64)-1) {
				parent_ni = ntfsck_open_inode(vol, MREF(parent_no));
				if (!parent_ni) {
					ntfs_log_error("Failed to open parent inode(%"PRIu64")\n",
							parent_no);
					/* TODO: make parent inode unused ?? */
					goto add_to_lostfound;
				}

				if (ntfsck_cmp_parent_mft_sequence(parent_ni, fn) &&
						!entry->deferred && !NInoDirty(ni)) {
					entry->deferred = TRUE;
					deferred = TRUE;
					break;
				}

				if (ntfsck_cmp_parent_mft_sequence(parent_ni, fn)) {
					/* Refresh stale parent references before relinking. */
					fn->parent_directory =
						MK_LE_MREF(parent_ni->mft_no,
						le16_to_cpu(parent_ni->mrec->sequence_number));
					ntfs_inode_mark_dirty(ctx->ntfs_ino);
				}
			}

			if (parent_ni) {
				ret = ntfsck_add_inode_to_parent(vol, parent_ni, ni, fn, ctx);
				if (!ret) {
					nlink++;
					ntfsck_close_inode(parent_ni);
					parent_ni = NULL;
					continue; /* success adding to parent, go to next $FN */
				}

				orphan_parent_add_failures++;
				NInoClearDirty(parent_ni);
				NInoFileNameClearDirty(parent_ni);
				NInoAttrListClearDirty(parent_ni);
				ntfsck_close_inode(parent_ni);
				parent_ni = NULL;
				if (ctx->attr->type != AT_FILE_NAME) {
					abandon = TRUE;
					break;
				}
				fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
						le16_to_cpu(ctx->attr->value_offset));
			}
			/* failed to add inode to parent */
add_to_lostfound:
			/*
			 * Try to add orphaned inode to lostfound,
			 * if failed, delete $FILE_NAME and
			 * zero if nlink is zero.
			 */
			ntfs_log_debug("Try to add inode(%"PRIu64") to %s\n",
					ni->mft_no, FILENAME_LOST_FOUND);
			ret = ntfsck_add_inode_to_lostfound(ni, fn, ctx);
			if (ret) {
				orphan_filename_removals++;
				ntfsck_remove_filename(ni, ctx);
				ret = STATUS_OK;
			} else {
				ret = STATUS_OK;
				nlink++;
				orphan_lost_found_relinks++;
			}
		} /* while (!ntfs_attr_lookup(AT_FILE_NAME, ... */

		if (abandon)
			goto next_inode;

		if (deferred) {
			ntfs_attr_put_search_ctx(ctx);
			ctx = NULL;
			ntfsck_close_inode(parent_ni);
			parent_ni = NULL;
			ntfsck_close_inode(ni);
			ni = NULL;
			while (!ntfs_list_empty(&ot_list_head)) {
				entry = ntfs_list_entry(ot_list_head.next,
						struct orphan_mft, ot_list);
				ntfs_list_del(&entry->ot_list);
				ntfs_list_add_tail(&entry->oc_list, &oc_list_head);
			}
			break;
		}

		if (nlink == 0 && ni) {
			problem_context_t pctx = {0, };

			/*
			 * The record kept no name the loop could relink; rather
			 * than discard it and its data, invent one under
			 * lost+found.
			 */
			pctx.inum = entry->mft_no;
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_ORPHANED_MFT_NO_NAME, &pctx) &&
					ntfsck_add_nameless_inode_to_lostfound(ni, ctx) ==
					STATUS_OK) {
				nlink = 1;
				fsck_err_fixed();
			}
		}

		if (nlink == 0) {
			if (ni) {
				ntfsck_close_inode(ni);
				ni = NULL;
			}
			ntfsck_check_mft_record_unused(vol, entry->mft_no);
			ntfs_fsck_mftbmp_clear(vol, entry->mft_no);
			check_mftrec_in_use(vol, entry->mft_no, 1);
		} else {
			ntfsck_set_mft_record_bitmap(ni, TRUE);  // FALSE is also ok?
			check_mftrec_in_use(vol, ni->mft_no, 1);

			if (nlink != le16_to_cpu(ni->mrec->link_count)) {
				ni->mrec->link_count = cpu_to_le16(nlink);
				ntfs_inode_mark_dirty(ni);
			}
		}

next_inode:
		if (ctx) {
			ntfs_attr_put_search_ctx(ctx);
			ctx = NULL;
		}

		if (ni)
			ntfs_inode_sync_in_dir(ni, parent_ni);

		if (parent_ni) {
			ntfsck_close_inode(parent_ni);
			parent_ni = NULL;
		}

		if (ni) {
			ntfsck_close_inode(ni);
			ni = NULL;
		}
		ntfs_list_del(&entry->ot_list);
		free(entry);
	} /* while (!ntfs_list_empty(&ot_list_head)) */

	return deferred ? STATUS_KEEP_SEARCHING : ret;
}

/* return STATUS_OK, mft is extend mft record, else return STATUS_ERROR */
static int ntfsck_check_if_extent_mft_record(ntfs_volume *vol, s64 mft_num)
{
	s64 pos = mft_num * vol->mft_record_size;
	s64 count = vol->sector_size;
	u64 base_mft;

	if (ntfs_attr_pread(vol->mft_na, pos, count, mrec_temp_buf) != count) {
		ntfs_log_perror("Couldn't read $MFT record %lld",
				(long long)mft_num);
		return STATUS_ERROR;
	}

	base_mft = MREF_LE(mrec_temp_buf->base_mft_record);
	if (base_mft == 0)
		return STATUS_ERROR;	/* base mft */

	return STATUS_OK;	/* extent mft */
}

static int ntfsck_check_mft_record_unused(ntfs_volume *vol, s64 mft_num)
{
	u16 seq_no;
	s64 pos = mft_num * vol->mft_record_size;
	s64 count = vol->sector_size;
	MFT_RECORD *m = mrec_temp_buf;
	int ret = STATUS_ERROR;

	if (!m) {
		m = ntfs_malloc(count);
		if (!m)
			return STATUS_ERROR;
	}

	if (ntfs_attr_pread(vol->mft_na, pos, count, m) != count) {
		ntfs_log_perror("Couldn't read $MFT record %lld",
				(long long)mft_num);
		goto out;
	}

	if (!ntfs_is_file_record(m->magic) ||
			!(m->flags & MFT_RECORD_IN_USE)) {
		ntfs_log_verbose("Record(%"PRId64") unused. Skipping.\n",
				mft_num);
		ret = STATUS_OK;
		goto out;
	}

	m->flags &= ~MFT_RECORD_IN_USE;
	seq_no = le16_to_cpu(m->sequence_number);
	if (seq_no == 0xffff)
		seq_no = 1;
	else if (seq_no)
		seq_no++;
	m->sequence_number = cpu_to_le16(seq_no);
	if (ntfs_attr_pwrite(vol->mft_na, pos, count, m) != count) {
		ntfs_log_error("Failed to write mft record(%"PRId64")\n",
				mft_num);
		goto out;
	}
	vol->fsck_mft_not_in_use_flag_fix_count++;
	ret = STATUS_OK;
out:
	if (m != mrec_temp_buf)
		free(m);
	return ret;
}

static void ntfsck_clear_unopenable_mft_list(void)
{
	struct unopenable_mft *entry;

	while (!ntfs_list_empty(&unopenable_mft_list)) {
		entry = ntfs_list_entry(unopenable_mft_list.next,
				struct unopenable_mft, list);
		ntfs_list_del(&entry->list);
		free(entry);
	}
}

static void ntfsck_add_unopenable_mft(s64 mft_no)
{
	struct unopenable_mft *entry;

	entry = ntfs_malloc(sizeof(*entry));
	if (!entry) {
		ntfs_log_error("Could not remember unreadable MFT record %"PRId64
				" for aggregate repair\n", mft_no);
		return;
	}
	entry->mft_no = mft_no;
	ntfs_list_add_tail(&entry->list, &unopenable_mft_list);
}

static void ntfsck_verify_mft_record(ntfs_volume *vol, s64 mft_num)
{
	ntfs_inode *ni = NULL;
	struct orphan_mft *of;
	int is_used;
	ntfs_attr_search_ctx *ctx = NULL;
	BOOL raw_retry_done = FALSE;
	problem_context_t pctx = {0, };

	pctx.inum = mft_num;

	is_used = check_mftrec_in_use(vol, mft_num, 0);
	if (is_used < 0) {
		ntfs_log_error("Error getting bit value for record %"PRId64".\n",
				mft_num);
		return;
	} else if (!is_used) {
		if (mft_num < FILE_Extend) {
			ntfs_log_error("Record(%"PRId64") unused. Fixing or fail about system files.\n",
					mft_num);
			return;
		}
		return;
	}

	ni = ntfsck_open_inode(vol, mft_num);
	if (!ni) {
		raw_retry_done = TRUE;
		ni = ntfsck_open_inode_after_raw_mft_check(vol, mft_num,
				is_used > 0);
	}
	if (!ni) {
		/* check this mft is extend mft or not */
		if (!ntfsck_check_if_extent_mft_record(vol, mft_num)) {
			/* extent mft */
			return;
		}

		fsck_err_found();
		orphan_mft_open_failures++;
		ntfsck_add_unopenable_mft(mft_num);
		return;
	}

	retry_validate:
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx) {
		ntfs_log_error("Failed to allocate attribute context\n");
		ntfsck_close_inode(ni);
		return;
	}

	if (ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		/*
		 * A record that opens cleanly but carries no $FILE_NAME is still a
		 * candidate: the relink pass invents a name for it under lost+found rather
		 * than discarding the record. Only a genuine lookup failure (not "no such
		 * attribute") is fatal.
		 */
		if (errno != ENOENT) {
			ntfs_log_error("Failed to find filename of inode(%"PRIu64")\n",
					ni->mft_no);
			goto err_check_inode;
		}
	}

	if (ni->attr_list) {
		if (ntfsck_check_attr_list(ni))
			goto err_check_inode;

		if (ntfs_inode_attach_all_extents(ni))
			goto err_check_inode;
	}

	if (ctx) {
		ntfs_attr_put_search_ctx(ctx);
		ctx = NULL;
	}

	/* orphaned inode */
	if (utils_is_metadata(ni) == 1) {
		ntfs_log_info("Metadata %"PRIu64" is found as orphaned file\n",
				ni->mft_no);
		/* system files can be orphaned inode,
		 * because root inode can be initialized in
		 * ntfsck_validate_index_blocks(vol, ictx).
		 * so, also check system files.
		 */
	}

	of = (struct orphan_mft *)ntfs_calloc(sizeof(struct orphan_mft));
	if (!of) {
		ntfs_log_error("orphan_mft malloc failed");
		return;
	}

	of->mft_no = mft_num;
	ntfs_list_add_tail(&of->oc_list, &oc_list_head);
	orphan_cnt++;

	ntfs_log_debug("close inode (%"PRIu64")\n", ni->mft_no);
	ntfsck_close_inode(ni);
	return;

err_check_inode:
	ntfs_attr_put_search_ctx(ctx);
	ctx = NULL;
	ntfsck_close_inode(ni);
	ni = NULL;

	if (!raw_retry_done) {
		raw_retry_done = TRUE;
		ni = ntfsck_open_inode_after_raw_mft_check(vol, mft_num,
				is_used > 0);
		if (ni)
			goto retry_validate;
	}

	fsck_err_found();
	if (ntfs_fix_problem(vol, PR_ORPHANED_MFT_CHECK_FAILURE, &pctx)) {
		if (ntfsck_check_mft_record_unused(vol, mft_num))
			return;
		if (ntfs_bitmap_clear_bit(vol->mftbmp_na, mft_num)) {
			ntfs_log_error("ntfs_bitmap_clear_bit failed, errno : %d\n",
					errno);
			return;
		}
		ntfs_fsck_mftbmp_clear(vol, mft_num);
		check_mftrec_in_use(vol, mft_num, 1);
		clear_mft_cnt++;
		fsck_err_fixed();
	}
	return;
}

#if DEBUG
void ntfsck_debug_print_fn_attr(ntfs_attr_search_ctx *actx,
		FILE_NAME_ATTR *idx_fn, FILE_NAME_ATTR *mft_fn)
{
	STANDARD_INFORMATION *std_info;
	ntfs_time si_ctime;
	ntfs_time si_mtime;
	ntfs_time si_mtime_mft;
	ntfs_time si_atime;
	ntfs_inode *ni;
	BOOL diff = FALSE;

	if (!actx)
		return;

	if (ntfs_attr_lookup(AT_STANDARD_INFORMATION, AT_UNNAMED,
				0, CASE_SENSITIVE, 0, NULL, 0, actx)) {
		/* it's not possible here, because $STD_INFO's already checked
		 * in ntfs_inode_open() */
		return;
	}

	ni = actx->ntfs_ino;

	std_info = (STANDARD_INFORMATION *)((u8 *)actx->attr +
			le16_to_cpu(actx->attr->value_offset));
	si_ctime = std_info->creation_time;
	si_mtime = std_info->last_data_change_time;
	si_mtime_mft = std_info->last_mft_change_time;
	si_atime = std_info->last_access_time;

	if (si_mtime != mft_fn->last_data_change_time ||
			si_mtime_mft != mft_fn->last_mft_change_time) {
		ntfs_log_info("STD TIME != MFT/$FN\n");
		diff = TRUE;
	}

	if (si_mtime != ni->last_data_change_time ||
			si_mtime_mft != ni->last_mft_change_time) {
		ntfs_log_info("STD TIME != INODE\n");
		diff = TRUE;
	}

	if (si_mtime != idx_fn->last_data_change_time ||
			si_mtime_mft != idx_fn->last_mft_change_time) {
		ntfs_log_info("STD TIME != IDX/$FN\n");
		diff = TRUE;
	}

	if (idx_fn->parent_directory != mft_fn->parent_directory) {
		ntfs_log_info("different parent_directory IDX/$FN, MFT/$FN\n");
		diff = TRUE;
	}
	if (idx_fn->allocated_size != mft_fn->allocated_size) {
		ntfs_log_info("different allocated_size IDX/$FN, MFT/$FN\n");
		diff = TRUE;
	}
	if (idx_fn->allocated_size != mft_fn->allocated_size) {
		ntfs_log_info("different allocated_size IDX/$FN, MFT/$FN\n");
		diff = TRUE;
	}
	if (idx_fn->data_size != mft_fn->data_size) {
		ntfs_log_info("different data_size IDX/$FN, MFT/$FN\n");
		diff = TRUE;
	}

	if (idx_fn->reparse_point_tag != mft_fn->reparse_point_tag) {
		ntfs_log_info("different reparse_point IDX/$FN:%x, MFT/$FN:%x\n",
				idx_fn->reparse_point_tag,
				mft_fn->reparse_point_tag);
		diff = TRUE;
	}

	if (diff == FALSE)
		return;

	ntfs_log_info("======== START %"PRIu64"================\n", ni->mft_no);
	ntfs_log_info("inode ctime:%"PRIx64", mtime:%"PRIx64", "
			"mftime:%"PRIx64", atime:%"PRIx64"\n",
			ni->creation_time, ni->last_data_change_time,
			ni->last_mft_change_time, ni->last_access_time);
	ntfs_log_info("std_info ctime:%"PRIx64", mtime:%"PRIx64", "
			"mftime:%"PRIx64", atime:%"PRIx64"\n",
			si_ctime, si_mtime, si_mtime_mft, si_atime);
	ntfs_log_info("mft_fn ctime:%"PRIx64", mtime:%"PRIx64", "
			"mftime:%"PRIx64", atime:%"PRIx64"\n",
			mft_fn->creation_time, mft_fn->last_data_change_time,
			mft_fn->last_mft_change_time, mft_fn->last_access_time);
	ntfs_log_info("idx_fn ctime:%"PRIx64", mtime:%"PRIx64", "
			"mftime:%"PRIx64", atime:%"PRIx64"\n",
			idx_fn->creation_time, idx_fn->last_data_change_time,
			idx_fn->last_mft_change_time, idx_fn->last_access_time);
	ntfs_log_info("======== END =======================\n");

	return;
}
#endif

/*
 * check $FILE_NAME attribute in directory index and same one in MFT entry
 * @ni : MFT entry inode
 * @ie : index entry of file (parent's index)
 * @ictx : index context for lookup, not for ni. It's context of ni's parent
 */
static struct ntfsck_deferred_index *ntfsck_new_index_repair(
		enum ntfsck_deferred_index_type type, u64 parent_mft_no,
		le64 indexed_file, const void *data, u32 data_len,
		u64 allocated_size, u64 data_size, BOOL parent_seqno_mismatch)
{
	struct ntfsck_deferred_index *repair;

	repair = ntfs_malloc(sizeof(*repair) + data_len);
	if (!repair)
		return NULL;
	repair->type = type;
	repair->parent_seqno_mismatch = parent_seqno_mismatch;
	repair->parent_mft_no = parent_mft_no;
	repair->indexed_file = indexed_file;
	repair->allocated_size = allocated_size;
	repair->data_size = data_size;
	repair->data_len = data_len;
	repair->all_copies = FALSE;
	if (data_len)
		memcpy(repair->data, data, data_len);
	return repair;
}

static int ntfsck_defer_index_repair(enum ntfsck_deferred_index_type type,
		u64 parent_mft_no, le64 indexed_file, const void *data,
		u32 data_len, u64 allocated_size, u64 data_size,
		BOOL parent_seqno_mismatch)
{
	struct ntfsck_deferred_index *repair;

	repair = ntfsck_new_index_repair(type, parent_mft_no, indexed_file,
			data, data_len, allocated_size, data_size,
			parent_seqno_mismatch);
	if (!repair)
		return STATUS_ERROR;
	ntfs_list_add_tail(&repair->list, &ntfsck_deferred_index_repairs);
	return STATUS_OK;
}

static BOOL ntfsck_mark_duplicate_corrupt(u64 parent_mft_no,
		le64 indexed_file, const void *data, u32 data_len)
{
	struct ntfs_list_head *pos;

	ntfs_list_for_each(pos, &ntfsck_deferred_index_repairs) {
		struct ntfsck_deferred_index *repair;

		repair = ntfs_list_entry(pos, struct ntfsck_deferred_index, list);
		if (repair->type == NTFSCK_DEFER_DUPLICATE_ENTRY &&
				repair->parent_mft_no == parent_mft_no &&
				repair->indexed_file == indexed_file &&
				repair->data_len == data_len &&
				!memcmp(repair->data, data, data_len)) {
			repair->all_copies = TRUE;
			return TRUE;
		}
	}
	return FALSE;
}

static int ntfsck_defer_reparse_repair(ntfs_inode *ni, le32 reparse_tag,
		struct ntfs_list_head *head)
{
	struct ntfsck_deferred_reparse *repair;

	repair = ntfs_malloc(sizeof(*repair));
	if (!repair)
		return STATUS_ERROR;
	repair->mft_no = ni->mft_no;
	repair->reparse_tag = reparse_tag;
	ntfs_list_add_tail(&repair->list, head);
	return STATUS_OK;
}

static void ntfsck_clear_deferred_repairs(void)
{
	while (!ntfs_list_empty(&ntfsck_deferred_index_repairs)) {
		struct ntfsck_deferred_index *repair;

		repair = ntfs_list_entry(ntfsck_deferred_index_repairs.next,
				struct ntfsck_deferred_index, list);
		ntfs_list_del(&repair->list);
		free(repair);
	}
	while (!ntfs_list_empty(&ntfsck_deferred_reparse_repairs)) {
		struct ntfsck_deferred_reparse *repair;

		repair = ntfs_list_entry(ntfsck_deferred_reparse_repairs.next,
				struct ntfsck_deferred_reparse, list);
		ntfs_list_del(&repair->list);
		free(repair);
	}
	while (!ntfs_list_empty(&ntfsck_unindexed_reparse)) {
		struct ntfsck_deferred_reparse *repair;

		repair = ntfs_list_entry(ntfsck_unindexed_reparse.next,
				struct ntfsck_deferred_reparse, list);
		ntfs_list_del(&repair->list);
		free(repair);
	}
}

static int ntfsck_check_file_name_attr(ntfs_inode *ni, FILE_NAME_ATTR *ie_fn,
		ntfs_index_context *ictx)
{
	ntfs_volume *vol = ni->vol;
	char *filename = NULL;
	int ret = STATUS_OK;
	BOOL need_fix = FALSE;
	BOOL aggregate_size_fix = FALSE;
	FILE_NAME_ATTR *fn;
	ntfs_attr_search_ctx *actx;
	problem_context_t pctx = {0, };

	u64 idx_pdir;		/* IDX/$FN's parent MFT no */
	u64 mft_pdir;		/* MFT/$FN's parent MFT no */
	u16 idx_pdir_seq;	/* IDX/$FN's parent MFT sequence no */
	u16 mft_pdir_seq;	/* MFT/$FN's parent MFT sequence no */

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return STATUS_ERROR;

	fn = ntfsck_find_file_name_attr(ni, ie_fn, actx);
	if (!fn) {
		/* NOT FOUND MFT/$FN */
		filename = ntfs_attr_name_get(ie_fn->file_name,
				ie_fn->file_name_length);
		ntfs_log_error("Filename(%s) in index entry of parent(%"PRIu64") "
				"was not found in inode(%"PRIu64")\n",
				filename, ictx->ni->mft_no, ni->mft_no);
		ret = STATUS_ERROR;
		goto out;
	}

	ntfs_init_problem_ctx(&pctx, ni, NULL, actx, NULL, NULL, NULL, ie_fn);

	idx_pdir = MREF_LE(ie_fn->parent_directory);
	mft_pdir = MREF_LE(fn->parent_directory);
	idx_pdir_seq = MSEQNO_LE(ie_fn->parent_directory);
	mft_pdir_seq = MSEQNO_LE(fn->parent_directory);

#if DEBUG
	ntfsck_debug_print_fn_attr(actx, ie_fn, fn);
#endif

	/* check parent MFT reference */
	if (idx_pdir != mft_pdir ||
			idx_pdir_seq != mft_pdir_seq ||
			mft_pdir != ictx->ni->mft_no) {
		filename = ntfs_attr_name_get(ie_fn->file_name,
				ie_fn->file_name_length);
		ntfs_log_error("Parent MFT reference is different "
				"(IDX/$FN:%"PRIu64"-%u MFT/$FN:%"PRIu64"-%u) "
				"on inode(%"PRIu64", %s), parent(%"PRIu64")\n",
				idx_pdir, idx_pdir_seq, mft_pdir, mft_pdir_seq,
				ni->mft_no, filename, ictx->ni->mft_no);
		ret = STATUS_ERROR;
		goto out;
	}

	/*
	 * file_name_type only has four defined namespaces (POSIX, WIN32, DOS and
	 * WIN32_AND_DOS); a larger value is corruption that confuses name matching
	 * and DOS-name pairing. The original namespace cannot be recovered, so
	 * normalize both copies to WIN32, the case-insensitive default.
	 */
	if (ie_fn->file_name_type > FILE_NAME_WIN32_AND_DOS ||
			fn->file_name_type > FILE_NAME_WIN32_AND_DOS) {
		if (!filename)
			filename = ntfs_attr_name_get(ie_fn->file_name,
					ie_fn->file_name_length);
		pctx.filename = filename;
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_ATTR_FN_NAMESPACE_INVALID, &pctx)) {
			ie_fn->file_name_type = FILE_NAME_WIN32;
			fn->file_name_type = FILE_NAME_WIN32;
			ntfs_inode_mark_dirty(ni);
			NInoFileNameSetDirty(ni);
			if (!ntfsck_update_index_entry(ictx))
				fsck_err_fixed();
		}
	}

	/*
	 * Windows chkdsk seems to fix reparse tag of index entry silently.
	 * And don't touch reparse tags of MFT/$FN and $Reparse attribute.
	 */
#ifdef UNUSED
	/* check reparse point */
	if (ni->flags & FILE_ATTR_REPARSE_POINT) {
		ntfs_attr_search_ctx *_ctx = NULL;
		REPARSE_POINT *rpp = NULL;

		_ctx = ntfs_attr_get_search_ctx(ni, NULL);

		if (ntfs_attr_lookup(AT_REPARSE_POINT, AT_UNNAMED, 0,
					CASE_SENSITIVE, 0, NULL, 0, _ctx)) {
			filename = ntfs_attr_name_get(ie_fn->file_name,
					ie_fn->file_name_length);
			ntfs_log_error("MFT flag set as reparse file, but there's no "
					"MFT/$REPARSE_POINT attribute on inode(%"PRIu64":%s)",
					ni->mft_no, filename);
			ntfs_attr_put_search_ctx(_ctx);
			ret = STATUS_ERROR;
			goto out;
		}

		rpp = (REPARSE_POINT *)((u8 *)_ctx->attr +
				le16_to_cpu(_ctx->attr->value_offset));

		/* Is it worth to modify fn field? */
		if (!(fn->file_attributes & FILE_ATTR_REPARSE_POINT))
			fn->file_attributes |= FILE_ATTR_REPARSE_POINT;

		if (ie_fn->reparse_point_tag != rpp->reparse_tag) {
			filename = ntfs_attr_name_get(ie_fn->file_name,
					ie_fn->file_name_length);
			pctx->filename = filename;
			fsck_err_found();
			ntfs_print_problem(vol, PR_MFT_REPARSE_TAG_MISMATCH, &pctx);

			ie_fn->reparse_point_tag = rpp->reparse_tag;
			need_fix = TRUE;
			ntfs_attr_put_search_ctx(_ctx);
			goto fix_index;
		}
		ntfs_attr_put_search_ctx(_ctx);
	}
#endif

	/* Does it need to check? */

	/*
	 * mft record flags for directory is already checked
	 * in ntfsck_check_file_type()
	 */
	if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
		if (!(ie_fn->file_attributes & FILE_ATTR_I30_INDEX_PRESENT)) {
			filename = ntfs_attr_name_get(ie_fn->file_name,
					ie_fn->file_name_length);
			pctx.filename = filename;
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_MFT_FLAG_MISMATCH, &pctx)) {
				ie_fn->file_attributes |= FILE_ATTR_I30_INDEX_PRESENT;
				fn->file_attributes = ie_fn->file_attributes;
				ntfs_inode_mark_dirty(ni);
				NInoFileNameSetDirty(ni);
				/*
				 * The index walk reloads ictx->ib without
				 * flushing a dirty block, so write the entry
				 * out right away.
				 */
				if (!ntfsck_update_index_entry(ictx))
					fsck_err_fixed();
			}
		}

		if (ie_fn->allocated_size != 0 || ie_fn->data_size != 0 ||
				ni->allocated_size != 0 || ni->data_size != 0) {
			if (!filename)
				filename = ntfs_attr_name_get(ie_fn->file_name,
						ie_fn->file_name_length);
			pctx.filename = filename;
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_DIR_NONZERO_SIZE, &pctx)) {
				ni->allocated_size = 0;
				ni->data_size = 0;
				ie_fn->allocated_size = cpu_to_sle64(0);
				fn->allocated_size = ie_fn->allocated_size;
				ie_fn->data_size = cpu_to_sle64(0);
				fn->data_size = ie_fn->data_size;
				ntfs_inode_mark_dirty(ni);
				NInoFileNameSetDirty(ni);
				if (!ntfsck_update_index_entry(ictx))
					fsck_err_fixed();
			}
		}

		/* if inode is directory, then skip size fields check */
		goto out;
	}

	if (utils_is_metadata(ni) == 1)
		goto out;

	/*
	 * Already applied proepr value to inode field.
	 * ni->allocated_size : $DATA->allocated_size or $DATA->compressed_size
	 */

	/* check $FN size fields */
	if (ni->allocated_size != sle64_to_cpu(ie_fn->allocated_size)) {
		if (!fn_size_repair_apply_pass)
			fn_allocated_size_mismatches++;
		aggregate_size_fix = TRUE;
		need_fix = TRUE;
		goto fix_index;
	}
	/*
	 * Is it need to check MFT/$FN's data size?
	 * It looks like that Windows does not check MFT/$FN's data size.
	 */
	if (ni->data_size != sle64_to_cpu(ie_fn->data_size)) {
		if (!fn_size_repair_apply_pass)
			fn_data_size_mismatches++;
		aggregate_size_fix = TRUE;
		need_fix = TRUE;
		goto fix_index;
	}

	/* set NI_FileNameDirty in ni->state to sync
	 * $FILE_NAME attrib when ntfs_inode_close() is called */
fix_index:
	if (need_fix) {
		BOOL repair = aggregate_size_fix ?
			(fn_size_repair_apply_pass && fn_size_repair_approved) :
			ntfs_ask_repair(vol);

		if (repair) {
			ntfs_inode_mark_dirty(ni);
			NInoFileNameSetDirty(ni);

			ie_fn->allocated_size = cpu_to_sle64(ni->allocated_size);
			fn->allocated_size = ie_fn->allocated_size;
			ie_fn->data_size = cpu_to_sle64(ni->data_size);
			fn->data_size = ie_fn->data_size;

			if (!ntfsck_update_index_entry(ictx) &&
					!aggregate_size_fix)
				fsck_err_fixed();
		}
	}

#if DEBUG
	ntfsck_debug_print_fn_attr(actx, ie_fn, fn);
#endif

out:
	if (filename)
		ntfs_attr_name_free(&filename);
	ntfs_attr_put_search_ctx(actx);
	return ret;

}

/*
 * Find MFT/$FILE_NAME attribute that matches index entry's key.
 * Return 'fn' if found, else return NULL.
 *
 * 'fn' points somewhere in 'actx->attr', so 'fn' is only valid
 * during 'actx' variable is valid. (ie. before calling
 * ntfs_attr_put_search_ctx() * or ntfs_attr_reinit_search_ctx()
 * outside of this function)
 */
static FILE_NAME_ATTR *ntfsck_find_file_name_attr(ntfs_inode *ni,
		FILE_NAME_ATTR *ie_fn, ntfs_attr_search_ctx *actx)
{
	FILE_NAME_ATTR *fn = NULL;
	ATTR_RECORD *attr;
	ntfs_volume *vol = ni->vol;
	int ret;

#ifdef DEBUG
	char *filename;
	char *idx_filename;

	idx_filename = ntfs_attr_name_get(ie_fn->file_name, ie_fn->file_name_length);
	ntfs_log_trace("Find '%s' matched $FILE_NAME attribute\n", idx_filename);
	ntfs_attr_name_free(&idx_filename);
#endif

	while ((ret = ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
					0, NULL, 0, actx)) == 0) {
		IGNORE_CASE_BOOL case_sensitive = IGNORE_CASE;

		attr = actx->attr;
		fn = (FILE_NAME_ATTR *)((u8 *)attr +
				le16_to_cpu(attr->value_offset));
#ifdef DEBUG
		filename = ntfs_attr_name_get(fn->file_name, fn->file_name_length);
		ntfs_log_trace("  name:'%s' type:%d\n", filename, fn->file_name_type);
		ntfs_attr_name_free(&filename);
#endif

		/* Ignore hard links from other directories. */
		if (MREF_LE(fn->parent_directory) !=
				MREF_LE(ie_fn->parent_directory)) {
			ntfs_log_debug("MFT record numbers don't match "
					"(%llu != %llu)\n",
					(unsigned long long)MREF_LE(ie_fn->parent_directory),
					(unsigned long long)MREF_LE(fn->parent_directory));
			continue;
		}

		if (fn->file_name_type == FILE_NAME_POSIX)
			case_sensitive = CASE_SENSITIVE;

		if (!ntfs_names_are_equal(fn->file_name, fn->file_name_length,
					ie_fn->file_name, ie_fn->file_name_length,
					case_sensitive, vol->upcase,
					vol->upcase_len)) {
			continue;
		}

		/* Found $FILE_NAME */
		return fn;
	}

	return NULL;
}

/*
 * check file is normal file or directory.
 * and check flags related it.
 *
 * return index entry's flag if checked normally.
 * else return STATUS_ERROR.
 *
 */
static int32_t ntfsck_check_file_type(ntfs_inode *ni, ntfs_index_context *ictx,
		FILE_NAME_ATTR *ie_fn)
{
	FILE_ATTR_FLAGS ie_flags; /* index key $FILE_NAME flags */
	ntfs_volume *vol = ni->vol;
	BOOL check_ir = FALSE;	/* flag about checking index root */
	problem_context_t pctx = {0, };

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, ictx, NULL, NULL, ie_fn);
	ie_flags = ie_fn->file_attributes;

	if (ie_flags & FILE_ATTR_VIEW_INDEX_PRESENT)
		return ie_flags;

	/* Is checking MFT_RECORD_IS_4 need? */

	if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
		/* mft record flags is set to directory */
		if (ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_I30, 4)) {
			if (!(ie_flags & FILE_ATTR_I30_INDEX_PRESENT)) {
				ntfs_attr_search_ctx *actx;
				FILE_NAME_ATTR *fn;

				ie_flags |= FILE_ATTR_I30_INDEX_PRESENT;
				ie_fn->file_attributes |= FILE_ATTR_I30_INDEX_PRESENT;
				/*
				 * An index entry is only a copy of the MFT $FILE_NAME. Update both
				 * copies, otherwise a recovered directory passes this check but chkdsk
				 * subsequently removes the mismatched index entry and re-links it.
				 */
				actx = ntfs_attr_get_search_ctx(ni, NULL);
				if (actx) {
					fn = ntfsck_find_file_name_attr(ni, ie_fn, actx);
					if (fn) {
						fn->file_attributes |= FILE_ATTR_I30_INDEX_PRESENT;
						ntfs_inode_mark_dirty(ni);
						NInoFileNameSetDirty(ni);
					}
					ntfs_attr_put_search_ctx(actx);
				}

				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_DIR_FLAG_MISMATCH_IDX_FN, &pctx)) {
					/*
					 * The index walk reloads ictx->ib
					 * without flushing a dirty block, so
					 * write the entry out right away.
					 */
					if (!ntfsck_update_index_entry(ictx))
						fsck_err_fixed();
				}
			}
		} else {
#ifndef UNUSED
			/* return if flags set directory, but not exist $IR */
			return STATUS_ERROR;
#else
			if (errno != ENOENT)
				return STATUS_ERROR;

			/* not found $INDEX_ROOT, check failed */
			ie_flags &= ~FILE_ATTR_I30_INDEX_PRESENT;
			ni->mrec->flags &= ~MFT_RECORD_IS_DIRECTORY;

			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_DIR_FLAG_MISMATCH_MFT_FN, &pctx)) {
				ntfs_inode_mark_dirty(ni);
				fsck_err_fixed();
			}

			if (ie_flags & FILE_ATTR_I30_INDEX_PRESENT) {
				ie_flags &= ~FILE_ATTR_I30_INDEX_PRESENT;
				ie_fn->file_attributes &= ~FILE_ATTR_I30_INDEX_PRESENT;

				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_DIR_IR_NOT_EXIST, &pctx)) {
					if (!ntfsck_update_index_entry(ictx))
						fsck_err_fixed();
				}
			}
#endif
		}
		check_ir = TRUE;
	}

	if (!(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY)) {
		/* mft record flags is not set to directory */
		if (ntfs_attr_exist(ni, AT_DATA, AT_UNNAMED, 0)) {
			if (ie_flags & FILE_ATTR_I30_INDEX_PRESENT) {
				ie_flags &= ~FILE_ATTR_I30_INDEX_PRESENT;
				ie_fn->file_attributes &= ~FILE_ATTR_I30_INDEX_PRESENT;

				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_MFT_FLAG_MISMATCH_IDX_FN, &pctx)) {
					if (!ntfsck_update_index_entry(ictx))
						fsck_err_fixed();
				}
			}
		} else {
			if (check_ir == TRUE) {
				/*
				 * Already checked index root attr.
				 * It means there are no $INDEX_ROOT and
				 * $DATA in inode.
				 */
				return STATUS_ERROR;
			}
			if (!ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_I30, 4)) {
				/*
				 * Neither an unnamed $DATA nor an $INDEX_ROOT. The record is otherwise
				 * healthy, and deleting it over the one missing attribute would also
				 * discard any named streams it still carries, so restore a zero-length
				 * unnamed $DATA the way chkdsk does and keep the file.
				 */
				fsck_err_found();
				if (!ntfs_fix_problem(vol,
						PR_MFT_UNNAMED_DATA_MISSING,
						&pctx))
					return STATUS_ERROR;

				if (ntfs_attr_add(ni, AT_DATA, AT_UNNAMED, 0,
							NULL, 0)) {
					ntfs_log_error("Failed to add unnamed "
							"$DATA to inode(%"PRIu64")\n",
							ni->mft_no);
					return STATUS_ERROR;
				}
				ntfs_inode_mark_dirty(ni);
				fsck_err_fixed();
				return (int32_t)ie_flags;
			}

			/* found $INDEX_ROOT */
			ie_flags |= FILE_ATTR_I30_INDEX_PRESENT;
			ie_fn->file_attributes |= FILE_ATTR_I30_INDEX_PRESENT;

			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_FILE_HAVE_IR, &pctx)) {
				if (!ntfsck_update_index_entry(ictx))
					fsck_err_fixed();
			}
		}
	}
	return (int32_t)ie_flags;
}

static int ntfsck_check_orphan_file_type(ntfs_inode *ni, ntfs_index_context *ictx,
		FILE_NAME_ATTR *ie_fn)
{
	int32_t flags;
	int ret;

	flags = ntfsck_check_file_type(ni, ictx, ie_fn);
	if (flags < 0)
		return STATUS_ERROR;

	/* check $FILE_NAME */
	ret = ntfsck_check_file_name_attr(ni, ie_fn, ictx);
	if (ret < 0)
		return STATUS_ERROR;

	return STATUS_OK;
}
/*
 * Decompose non-resident cluster runlist and make into runlist structure.
 *
 * If cluster run should be repaired, need_fix will be set to TRUE.
 * Even if cluster runs is corrupted, runlist array will preserve
 * healthy state data before encounter corruption.
 *
 * If error occur during decompose cluster run, next attributes
 * will be deleted.(In case there are multiple identical attribute exist)
 * Before deleting attribute, rl will have deleleted attribute's cluster run
 * information.(lcn field of rl which error occurred, may be LCN_ENOENT
 * or LCN_RL_NOT_MAPPED)
 *
 * If attribute is resident, it will be deleted. So caller should check
 * that only non-resident attribute will be passed to this function.
 *
 * rl may have normal cluster run information or deleted cluster run information.
 * Return runlist array(rl) if success.
 * If caller need to apply modified runlist at here, then *need_fix is set to TRUE
 * to notify it to caller.
 *
 * Return NULL if it failed to make runlist noramlly.
 * need_fix value is valid only when return success.
 *
 * this function refer to ntfs_attr_map_whole_runlist()
 */
static runlist *ntfsck_decompose_runlist(ntfs_attr *na, BOOL *need_fix)
{
	ntfs_volume *vol;
	ntfs_inode *ni;
	ntfs_attr_search_ctx *actx;
	VCN next_vcn, last_vcn, highest_vcn;
	ATTR_RECORD *attr = NULL;
	runlist *rl = NULL;
	BOOL rebuilt_attr_list = FALSE;
	int not_mapped;
	/*
	 * Conservative default: only the normal end-of-extents exit sets this to
	 * ENOENT (which marks the runlist fully mapped). Any other exit leaves it
	 * EIO so a half-built runlist is never treated as complete.
	 */
	int err = EIO;
	problem_context_t pctx = {0, };

	if (!na || !na->ni)
		return NULL;

	ni = na->ni;
	vol = ni->vol;

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return NULL;

	ntfs_init_problem_ctx(&pctx, ni, na, NULL, NULL, NULL, NULL, NULL);

	next_vcn = last_vcn = highest_vcn = 0;
	/* There can be multiple attributes in a inode */
	while (1) {
		runlist *temp_rl = NULL;
		if (ntfs_attr_lookup(na->type, na->name, na->name_len, CASE_SENSITIVE,
					next_vcn, NULL, 0, actx)) {
			err = ENOENT;
			if (errno == EIO) {
				if (rl) {
					free(rl);
					rl = NULL;
				}
				na->rl = NULL;
				*need_fix = TRUE;
				goto out;
			}
			break;
		}

		attr = actx->attr;

		if (!attr->non_resident) {
			ntfs_log_error("attribute should be non-resident.\n");
			continue;
		}

		/*
		 * Only treat the mapping pairs as stale when every size says the
		 * stream is empty. A zero allocated_size alone can be a damaged
		 * size field: decode the runs and recover it without losing data.
		 */
		if (!utils_is_metadata(ni) &&
				na->type == AT_DATA &&
				sle64_to_cpu(attr->lowest_vcn) == 0 &&
				sle64_to_cpu(attr->allocated_size) == 0 &&
				sle64_to_cpu(attr->data_size) == 0 &&
				sle64_to_cpu(attr->initialized_size) == 0) {

			rl = ntfs_malloc(sizeof(runlist_element));
			if (!rl) {
				ntfs_attr_put_search_ctx(actx);
				return NULL;
			}
			rl[0].vcn = 0;
			rl[0].lcn = LCN_ENOENT;
			rl[0].length = 0;
			na->rl = rl;
			if (NInoAttrList(ni) && !ntfs_attr_lookup(na->type,
						na->name, na->name_len,
						CASE_SENSITIVE, 0, NULL, 0, actx))
				*need_fix = TRUE;

			goto out;
		}

		not_mapped = 0;
		if (ntfs_rl_vcn_to_lcn(na->rl, next_vcn) == LCN_RL_NOT_MAPPED)
			not_mapped = 1;

		temp_rl = rl;

		if (not_mapped) {
			runlist *part_rl = NULL;

			rl = ntfs_decompress_cluster_run(vol, attr, temp_rl, &part_rl);
			if (!rl) {
				ntfs_attr_put_search_ctx(actx);
				return NULL;
			}

			if (rl == part_rl) {
				*need_fix = TRUE;
				/*
				 * In case of decompress mp failure, fsck will
				 * truncate it to zero size.
				 * That is same as Windows repairing tool.
				 */
			}
			na->rl = rl;
		}

		if (!next_vcn) {
			if (attr->lowest_vcn) {
				err = EIO;
				/* should fix attribute's lowest_vcn */

				pctx.ctx = actx;
				pctx.vcn = attr->lowest_vcn;
				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_ATTR_LOWEST_VCN_IS_NOT_ZERO, &pctx)) {
					attr->lowest_vcn = 0;
					NInoSetDirty(ni);
					fsck_err_fixed();
				}
				break;
			}

			/*
			 * Compare highest_vcn against the decoded runlist instead of
			 * trusting the first extent's allocated_size field.
			 */
			last_vcn = ntfsck_runlist_end_vcn(rl);
		}

		highest_vcn = sle64_to_cpu(attr->highest_vcn);
		next_vcn = highest_vcn + 1;

		if (next_vcn <= 0) {
			err = ENOENT;
			break;
		}

		/* Avoid endless loops due to corruption */
		if (next_vcn < sle64_to_cpu(attr->lowest_vcn)) {
			ntfs_log_error("Inode %"PRIu64"has corrupt attribute list\n",
					ni->mft_no);
			if (!rebuilt_attr_list) {
				pctx.ctx = actx;
				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_ATTRLIST_REBUILD, &pctx) &&
						!ntfsck_rebuild_attr_list(ni)) {
					fsck_err_fixed();
					rebuilt_attr_list = TRUE;
					free(rl);
					rl = NULL;
					na->rl = NULL;
					ntfs_attr_put_search_ctx(actx);
					actx = ntfs_attr_get_search_ctx(ni, NULL);
					if (!actx)
						return NULL;
					next_vcn = last_vcn = highest_vcn = 0;
					continue;
				}
			}
			err = EIO;
			break;
		}
	}

	if (err == ENOENT)
		NAttrSetFullyMapped(na);

	if (rl)
		last_vcn = ntfsck_runlist_end_vcn(rl);

	if (highest_vcn != last_vcn - 1) {
		*need_fix = TRUE;
	}

	na->rl = rl;

out:
	ntfs_attr_put_search_ctx(actx);
	return rl;
}

static int ntfsck_init_root(ntfs_volume *vol, ntfs_inode *ni, ntfs_index_context *ictx)
{
	ntfs_attr_search_ctx *ctx = NULL;
	ntfs_attr *bm_na = NULL;
	ntfs_attr *ia_na = NULL;
	INDEX_ROOT *ir = NULL;
	INDEX_ENTRY *ie = NULL;
	INDEX_BLOCK *ib = NULL;
	int ret = STATUS_ERROR;
	int index_len;
	int ir_init_size;
	u32 block_size;
	s64 r_size;
	u8 *bm = NULL;

	block_size = ictx->block_size;

	ia_na = ictx->ia_na;
	if (!ia_na)
		goto out;

	/* remain one index block not to allocate when add index for meta files in fsck */
	if (ntfs_attr_truncate(ia_na, block_size))
		goto out;

	/* initialized $INDEX_ROOT of root */
	ir = ntfs_ir_lookup(ni, NTFS_INDEX_I30, 4, &ctx);
	if (!ir)
		return STATUS_ERROR;

	index_len = sizeof(INDEX_HEADER) + sizeof(INDEX_ENTRY_HEADER) + sizeof(VCN);

	ir->index.allocated_size = cpu_to_le32(index_len);
	ir->index.index_length = cpu_to_le32(index_len);
	ir->index.entries_offset = const_cpu_to_le32(sizeof(INDEX_HEADER));
	ir->index.ih_flags = LARGE_INDEX;
	ie = (INDEX_ENTRY *)((u8 *)ir + sizeof(INDEX_ROOT));

	ie->length = cpu_to_le16(sizeof(INDEX_ENTRY_HEADER) + sizeof(VCN));
	ie->key_length = 0;
	ie->ie_flags = INDEX_ENTRY_END | INDEX_ENTRY_NODE;

	ir_init_size = sizeof(INDEX_ROOT) - sizeof(INDEX_HEADER) +
		le32_to_cpu(ir->index.allocated_size);
	ntfs_resident_attr_value_resize(ctx->mrec, ctx->attr, ir_init_size);

	/* ntfs_ie_set_vcn(ie, 0) */
	*(leVCN *)((u8 *)ie + le16_to_cpu(ie->length) - sizeof(leVCN)) = cpu_to_sle64(0);

	block_size = le32_to_cpu(ir->index_block_size);

	ib = ntfs_malloc(block_size);
	if (!ib)
		goto out;

	if (ntfs_ib_read(ictx, 0, ib)) {
		ntfs_log_perror("Failed to read $INDEX_ALLOCATION of root\n");
		goto out;
	}
	index_len = le32_to_cpu(ib->index.entries_offset) + sizeof(INDEX_ENTRY_HEADER);
	ib->index_block_vcn = cpu_to_sle64(0);
	ib->index.index_length = cpu_to_le32(index_len);
	ib->index.allocated_size = cpu_to_le32(block_size - offsetof(INDEX_BLOCK, index));
	ib->index.ih_flags = LEAF_NODE;
	ie = (INDEX_ENTRY *)((u8 *)&ib->index + le32_to_cpu(ib->index.entries_offset));
	ie->length = cpu_to_le16(sizeof(INDEX_ENTRY_HEADER));
	ie->key_length = 0;
	ie->ie_flags = INDEX_ENTRY_END;

	ntfs_ib_write(ictx, ib);

	bm_na = ntfs_attr_open(ni, AT_BITMAP, NTFS_INDEX_I30, 4);
	if (!bm_na)
		goto out;

	bm = ntfs_malloc(bm_na->data_size);
	if (!bm)
		goto out;

	r_size = ntfs_attr_pread(bm_na, 0, bm_na->data_size, bm);
	if (r_size != bm_na->data_size || r_size < 0) {
		ntfs_log_perror("Failed to read $BITMAP of root\n");
		goto out;
	}

	memset(bm, 0, r_size);
	memset(ni->fsck_ibm, 0, ni->fsck_ibm_size);
	ntfs_inode_sync(ni);
	ntfs_attr_pwrite(bm_na, 0, bm_na->data_size, bm);
	ntfs_ibm_modify(ictx, 0, 1);

	ret = STATUS_OK;

out:
	if (ir)
		ntfs_attr_put_search_ctx(ctx);
	/* The index block buffer is ours on every path; it was never freed. */
	ntfs_free(ib);
	if (bm)
		ntfs_free(bm);
	if (bm_na)
		ntfs_attr_close(bm_na);

	return ret;
}

static int ntfsck_add_index_fn(ntfs_inode *parent_ni, ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx = NULL;
	FILE_NAME_ATTR *fn = NULL;
	int ret = STATUS_ERROR;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		goto out;

	if (ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		ntfs_log_perror("No $FILE_NAME in %"PRIu64" inode\n",
				ni->mft_no);
		goto out;
	}
	fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->value_offset));

	ret = ntfs_index_add_filename(parent_ni, fn, MK_MREF(ni->mft_no,
				le16_to_cpu(ni->mrec->sequence_number)));
	if (ret) {
		goto out;
	}
	ret = STATUS_OK;
out:
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);

	return ret;
}

static int ntfsck_initiaiize_root_index(ntfs_inode *ni, ntfs_index_context *ictx)
{
	ntfs_volume *vol;
	ntfs_inode *meta_ni;
	u64 mft_no = FILE_MFT;
	int ret = STATUS_ERROR;

	if (!ni)
		return STATUS_ERROR;

	vol = ni->vol;

	if (ni->mft_no != FILE_root)
		return STATUS_ERROR;

	ntfsck_init_root(vol, ni, ictx);

	for (mft_no = FILE_MFT; mft_no <= FILE_Extend; mft_no++) {
		meta_ni = ntfsck_open_inode(vol, mft_no);
		if (!meta_ni) {
			goto out;
		}
		ntfsck_add_index_fn(ni, meta_ni);
		ntfsck_close_inode(meta_ni);
	}

	if (vol->lost_found) {
		meta_ni = ntfsck_open_inode(vol, vol->lost_found);
		if (!meta_ni) {
			goto out;
		}
		ntfsck_add_index_fn(ni, meta_ni);
		ntfsck_close_inode(meta_ni);
	}
	ret = STATUS_OK;

out:
	return ret;
}

/*
 * Remove $IA/$BITMAP, and initialize $IR attribute for repairing. This
 * function should be called when index attributes are corrupted.
 */
static int ntfsck_initialize_named_index_attr(ntfs_inode *ni,
		ntfschar *name, u32 name_len)
{
	ntfs_attr *bm_na = NULL;
	ntfs_attr *ia_na = NULL;
	ntfs_attr *ir_na = NULL;
	int ret = STATUS_ERROR;

	/*
	 * Remove both ia attr and bitmap attr and recreate them.
	 */
	ia_na = ntfs_attr_open(ni, AT_INDEX_ALLOCATION, name, name_len);
	if (ia_na) {
		/* clear fsck cluster(lcn) bitmap */
		ntfsck_clear_attr_lcnbmp(ia_na);

		if (ntfs_attr_rm(ia_na)) {
			ntfs_log_error("Failed to remove $IA attr. of inode(%"PRId64")\n",
					ni->mft_no);
			goto out;
		}
		ntfs_attr_close(ia_na);
		ia_na = NULL;
	}

	bm_na = ntfs_attr_open(ni, AT_BITMAP, name, name_len);
	if (bm_na) {
		if (ntfs_attr_rm(bm_na)) {
			ntfs_log_error("Failed to remove $BITMAP attr. of "
					" inode(%"PRIu64")\n", ni->mft_no);
			goto out;
		}
		ntfs_attr_close(bm_na);
		bm_na = NULL;
	}

	ir_na = ntfs_attr_open(ni, AT_INDEX_ROOT, name, name_len);
	if (!ir_na) {
		ntfs_log_verbose("Can't open index root attribute from mft(%"PRIu64") "
				"entry\n",
				ni->mft_no);
		goto out;
	}

	ret = ntfs_attr_truncate(ir_na,
			sizeof(INDEX_ROOT) + sizeof(INDEX_ENTRY_HEADER));
	if (ret == STATUS_OK) {
		INDEX_ROOT *ir;
		INDEX_ENTRY *ie;
		int index_len =
			sizeof(INDEX_HEADER) + sizeof(INDEX_ENTRY_HEADER);

		ir = ntfs_ir_lookup2(ni, name, name_len);
		if (!ir)
			goto out;

		ir->index.allocated_size = cpu_to_le32(index_len);
		ir->index.index_length = cpu_to_le32(index_len);
		ir->index.entries_offset = const_cpu_to_le32(sizeof(INDEX_HEADER));
		ir->index.ih_flags = SMALL_INDEX;
		ie = (INDEX_ENTRY *)((u8 *)ir + sizeof(INDEX_ROOT));
		ie->length = cpu_to_le16(sizeof(INDEX_ENTRY_HEADER));
		ie->key_length = 0;
		ie->ie_flags = INDEX_ENTRY_END;
	} else if (ret == STATUS_ERROR) {
		ntfs_log_perror("Failed to truncate INDEX_ROOT");
		goto out;
	}

	ntfs_attr_close(ir_na);
	ir_na = NULL;

	ntfs_inode_mark_dirty(ni);

	ret = STATUS_OK;
out:
	if (ir_na)
		ntfs_attr_close(ir_na);
	if (ia_na)
		ntfs_attr_close(ia_na);
	if (bm_na)
		ntfs_attr_close(bm_na);
	return ret;
}

static int ntfsck_initialize_index_attr(ntfs_inode *ni)
{
	return ntfsck_initialize_named_index_attr(ni, NTFS_INDEX_I30, 4);
}

/*
 * Read non-resident attribute's cluster run from disk,
 * and make rl structure. Even if error occurred during decomposing
 * runlist, rl will include only valid cluster run of attribute.
 *
 * And rl also has another valid cluster run of next attribute.
 * (multiple same name attribute may exist)
 *
 * If error occurred during decomposing runlist, lcn field of rl may
 * have LCN_RL_NOT_MAPPED or not.
 *
 * (TODO) more documentation.
 *
 */
static int ntfsck_check_attr_runlist(ntfs_attr *na, struct rl_size *rls,
		BOOL *need_fix, int set_bit, BOOL *dup_repaired)
{
	runlist *rl = NULL;
	int ret = STATUS_OK;

	if (!na || !na->ni)
		return STATUS_ERROR;

	rl = ntfsck_decompose_runlist(na, need_fix);
	if (!rl) {
		ntfs_log_error("Failed to get cluster run in directory(%"PRId64")\n",
				na->ni->mft_no);
		return STATUS_ERROR;
	}

	if (*need_fix == TRUE) {
		corrupt_nonresident_runlists++;
	}

#if UNUSED
	ntfs_log_debug("Before (%"PRId64") =========================\n",
			na->ni->mft_no);
	ntfs_debug_runlist_dump(rl);
#endif

	ret = ntfsck_check_runlist(na, set_bit, rls, need_fix, dup_repaired);
	if (ret)
		return STATUS_ERROR;

#if UNUSED
	ntfs_log_debug("After (%"PRId64") =========================\n",
			na->ni->mft_no);
	ntfs_debug_runlist_dump(na->rl);
#endif

	return 0;
}

static int ntfsck_update_runlist(ntfs_attr *na, s64 new_size, ntfs_attr_search_ctx *actx)
{
	ntfs_inode *ni;
	u32 backup_attr_list_size = 0;
	s64 backup_allocated_size;

	if (!na->ni)
		return STATUS_ERROR;

	ni = na->ni;
	backup_allocated_size = na->allocated_size;
	if (NInoAttrList(ni))
		backup_attr_list_size = ni->attr_list_size;

	/* apply rl to disk */
	na->allocated_size = new_size;
	if (ntfs_attr_update_mapping_pairs(na, 0)) {
		na->allocated_size = backup_allocated_size;
		ntfs_log_error("Failed to update mapping pairs of "
				"inode(%"PRIu64")\n", ni->mft_no);
		return STATUS_ERROR;
	}

	/*
	 * new allocated attr_list of inode in ntfs_attr_update_mapping_pairs()
	 * so, SHOULD change field related with attr_list
	 */
	if (actx && ni->attr_list_size != backup_attr_list_size) {
		ntfs_attr_reinit_search_ctx(actx);
		if (ntfs_attr_lookup(na->type, na->name, na->name_len, 0, 0, NULL, 0, actx)) {
			ntfs_log_error("Failed to lookup type(%d) of inode(%"PRIu64")\n",
					na->type, ni->mft_no);
			return STATUS_ERROR;
		}
	}

	/* Update data size in the index. */
	if (na->ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
		if (na->type == AT_INDEX_ROOT && na->name == NTFS_INDEX_I30) {
			na->ni->data_size = na->data_size;
			na->ni->allocated_size = na->allocated_size;
			set_nino_flag(na->ni, KnownSize);
		}
	} else {
		if (na->type == AT_DATA && na->name == AT_UNNAMED) {
			na->ni->data_size = na->data_size;
			NInoFileNameSetDirty(na->ni);
		}
	}

	return STATUS_OK;
}

static int ntfsck_check_non_resident_attr(ntfs_attr *na,
		ntfs_attr_search_ctx *actx, struct rl_size *out_rls, int set_bit)
{
	ntfs_volume *vol;
	ntfs_inode *ni;
	ATTR_RECORD *a;

	s64 data_size;
	s64 alloc_size;
	s64 init_size;
	s64 aligned_data_size;
	s64 lowest_vcn;
	struct rl_size rls = {0, };
	problem_context_t pctx = {0, };

	if (!na || !na->ni || !na->ni->vol)
		return STATUS_ERROR;

	if (!actx || !actx->attr || !actx->attr->non_resident)
		return STATUS_ERROR;

	ni = na->ni;
	vol = na->ni->vol;
	a =  actx->attr;

	ntfs_init_problem_ctx(&pctx, ni, na, actx, NULL, NULL, a, NULL);

	if (__ntfsck_check_non_resident_attr(na, actx, &rls, set_bit))
		goto out;

	/*
	 * Check size only atrr->lowest_vcn is zero.
	 */
	lowest_vcn = sle64_to_cpu(a->lowest_vcn);
	if (lowest_vcn)
		goto out;

	data_size = le64_to_cpu(a->data_size);
	alloc_size = le64_to_cpu(a->allocated_size);
	aligned_data_size = (data_size + vol->cluster_size - 1) & ~(vol->cluster_size - 1);

	/*
	 * initialized_size records how many bytes of data_size have actually been
	 * written; everything from there up to data_size reads back as zero. It must
	 * therefore stay within [0, data_size] -- a value past data_size would
	 * expose uninitialized cluster contents as file data.
	 */
	init_size = sle64_to_cpu(a->initialized_size);
	if (init_size < 0 || init_size > data_size) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_ATTR_INITIALIZED_SIZE_MISMATCH, &pctx)) {
			init_size = (init_size < 0) ? 0 : data_size;
			a->initialized_size = cpu_to_sle64(init_size);
			na->initialized_size = init_size;
			ntfs_inode_mark_dirty(actx->ntfs_ino);
			fsck_err_fixed();
		}
	}

	/*
	 * Everything below rewrites the attribute's structure -- rebuilding an
	 * index, shrinking the runlist or forcing the attribute resident. That is
	 * unsafe for system files: their correct size follows from the volume
	 * geometry (e.g.
	 */
	if (utils_is_metadata(ni))
		goto out;

	/*
	 * $INDEX_ALLOCATION is never sparse and never has an uninitialized
	 * tail: every allocated index block is written, so initialized_size
	 * always equals data_size, and data_size is a whole number of index
	 * blocks. (data_size need not equal allocated_size, which is only
	 * cluster-aligned.)  A violation means the size fields are corrupt, so
	 * rebuild the index from scratch -- the same safe path used below for
	 * a runlist/allocation mismatch.
	 */
	if (na->type == AT_INDEX_ALLOCATION &&
			(init_size != data_size ||
			 (vol->indx_record_size &&
			  (data_size & (vol->indx_record_size - 1))))) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_ATTR_NON_RESIDENT_SIZES_MISMATCH,
					&pctx)) {
			if (!ntfsck_initialize_index_attr(ni))
				fsck_err_fixed();
		}
		goto out;
	}

	/*
	 * An empty non-resident $DATA (every size field zero, no cluster runs) is
	 * not corruption -- truncation to zero can legitimately leave the attribute
	 * non-resident and the layout is harmless -- so leave it alone. But when the
	 * mapping pairs still encode cluster runs although every size field says the
	 * attribute is empty, the runs are stale leftovers whose clusters will be
	 * reclaimed as free and can end up cross-linked: discard them by rewriting
	 * the attribute resident, the way Windows keeps an empty $DATA.
	 */
	if (na->type == AT_DATA && alloc_size == 0 && data_size == 0 &&
			init_size == 0 && rls.alloc_size == 0 &&
			!(na->data_flags & ATTR_IS_ENCRYPTED)) {
		u16 mp_ofs = le16_to_cpu(a->mapping_pairs_offset);

		/*
		 * The runlist is empty when the mapping pairs begin with the
		 * terminator. mapping_pairs_offset itself was validated
		 * against the record length in ntfs_attr_inconsistent().
		 */
		if (mp_ofs < le32_to_cpu(a->length) &&
				((const u8 *)a)[mp_ofs] != 0) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_ATTR_EMPTY_DATA_STALE_RUNS,
						&pctx)) {
				if (!ntfs_non_resident_attr_shrink(na, 0) &&
						!NAttrNonResident(na))
					fsck_err_fixed();
			}
		}
		goto out;
	}

	/*
	 * For sparse/compressed attributes compressed_size counts the bytes actually
	 * backed by clusters, i.e. the hole-free part of the runlist. The inode
	 * caches it as its allocated size and the $FILE_NAME checks propagate that
	 * into every index entry, so a corrupt value must be repaired from the
	 * runlist before it spreads.
	 */
	if ((a->flags & (ATTR_IS_COMPRESSED | ATTR_IS_SPARSE)) &&
			sle64_to_cpu(a->compressed_size) != rls.real_size) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_ATTR_COMPRESSED_SIZE_MISMATCH,
					&pctx)) {
			a->compressed_size = cpu_to_sle64(rls.real_size);
			na->compressed_size = rls.real_size;
			if (na->type == AT_DATA && na->name == AT_UNNAMED) {
				ni->allocated_size = rls.real_size;
				NInoFileNameSetDirty(ni);
			}
			ntfs_inode_mark_dirty(actx->ntfs_ino);
			fsck_err_fixed();
		}
	}

	/*
	 * The runlist survived every check above (decode, lcn bounds,
	 * highest_vcn, duplication), so it is the trusted description of the
	 * attribute: repair corrupt size fields from it instead of throwing
	 * the stream away. allocated_size must equal the hole-inclusive
	 * runlist size and data_size must fit inside it; a single flipped
	 * size field must not cost the file its clusters.
	 */
	if (alloc_size == rls.alloc_size && data_size <= alloc_size &&
			aligned_data_size <= alloc_size)
		goto out;

	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_ATTR_NON_RESIDENT_SIZES_MISMATCH, &pctx))
		goto out;

	if (na->type == AT_INDEX_ALLOCATION) {
		/* index blocks are rebuilt, not resized */
		if (!ntfsck_initialize_index_attr(ni))
			fsck_err_fixed();
		goto out;
	}

	alloc_size = rls.alloc_size;
	if (data_size > alloc_size)
		data_size = alloc_size;
	if (init_size > data_size)
		init_size = data_size;

	a->allocated_size = cpu_to_sle64(alloc_size);
	a->data_size = cpu_to_sle64(data_size);
	a->initialized_size = cpu_to_sle64(init_size);
	na->allocated_size = alloc_size;
	na->data_size = data_size;
	na->initialized_size = init_size;

	/*
	 * Refresh the cached inode sizes so the $FILE_NAME checks later on compare
	 * against the repaired values, not the corrupt ones read at open time. For
	 * compressed/sparse attributes the inode caches compressed_size, which is
	 * not touched here.
	 */
	if (na->type == AT_DATA && na->name == AT_UNNAMED) {
		ni->data_size = data_size;
		if (!(a->flags & (ATTR_IS_COMPRESSED | ATTR_IS_SPARSE)))
			ni->allocated_size = alloc_size;
		NInoFileNameSetDirty(ni);
	}

	ntfs_inode_mark_dirty(actx->ntfs_ino);
	fsck_err_fixed();

out:
	if (out_rls)
		memcpy(out_rls, &rls, sizeof(struct rl_size));

	return STATUS_OK;
}

/*
 * Add a fresh, empty $INDEX_ROOT (a single END entry, small index, no
 * $INDEX_ALLOCATION) for the $I30 directory index -- the same layout
 * ntfs_create() lays down for a new directory. Used to rebuild a
 * directory's index root when it is missing; the orphan pass repopulates the
 * entries afterwards.
 */
static int ntfsck_create_empty_index_root(ntfs_inode *ni, ntfschar *name,
		u32 name_len, ATTR_TYPES type, COLLATION_RULES collation_rule)
{
	ntfs_volume *vol = ni->vol;
	INDEX_ROOT *ir;
	INDEX_ENTRY *ie;
	int ir_len, index_len, ret;

	index_len = sizeof(INDEX_HEADER) + sizeof(INDEX_ENTRY_HEADER);
	ir_len = offsetof(INDEX_ROOT, index) + index_len;
	ir = ntfs_calloc(ir_len);
	if (!ir)
		return STATUS_ERROR;

	ir->type = type;
	ir->collation_rule = collation_rule;
	ir->index_block_size = cpu_to_le32(vol->indx_record_size);
	ir->clusters_per_index_block =
		ntfsck_expected_clusters_per_index_block(vol,
				vol->indx_record_size);
	ir->index.entries_offset = const_cpu_to_le32(sizeof(INDEX_HEADER));
	ir->index.index_length = cpu_to_le32(index_len);
	ir->index.allocated_size = cpu_to_le32(index_len);
	ie = (INDEX_ENTRY *)((u8 *)ir + sizeof(INDEX_ROOT));
	ie->length = const_cpu_to_le16(sizeof(INDEX_ENTRY_HEADER));
	ie->key_length = const_cpu_to_le16(0);
	ie->ie_flags = INDEX_ENTRY_END;

	ret = ntfs_attr_add(ni, AT_INDEX_ROOT, name, name_len,
			(u8 *)ir, ir_len);
	free(ir);
	return ret ? STATUS_ERROR : STATUS_OK;
}

static int ntfsck_check_directory(ntfs_inode *ni)
{
	ntfs_attr *ia_na = NULL;
	ntfs_attr *bm_na = NULL;
	int ret = STATUS_OK;
	problem_context_t pctx = {0, };

	if (!ni)
		return -EINVAL;

	/*
	 * header size and overflow is already checked in opening inode
	 * (ntfs_attr_inconsistent()). just check existence of $INDEX_ROOT.
	 */
	if (!ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_I30, 4)) {
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL,
				ni->mrec, NULL, NULL);
		fsck_err_found();
		if (!ntfs_fix_problem(ni->vol, PR_DIR_IDX_INITIALIZE, &pctx) ||
				ntfsck_create_empty_index_root(ni,
					NTFS_INDEX_I30, 4, AT_FILE_NAME,
					COLLATION_FILE_NAME) ||
				ntfsck_initialize_index_attr(ni)) {
			ret = STATUS_ERROR;
			goto out;
		}
		fsck_err_fixed();
		/* $IR now exists; keep checking the rest below */
	}

	/* a directory must not carry an unnamed $DATA stream */
	if (ntfs_attr_exist(ni, AT_DATA, AT_UNNAMED, 0)) {
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_DIR_HAVE_UNNAMED_DATA, &pctx)) {
			ntfs_attr *d_na;

			d_na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
			if (d_na) {
				if (!ntfs_attr_rm(d_na))
					fsck_err_fixed();
				else
					ntfs_log_error("Failed to remove unnamed "
							"$DATA of inode(%"PRId64")\n",
							ni->mft_no);
				ntfs_attr_close(d_na);
			}
		}
	}

	ia_na = ntfs_attr_open(ni, AT_INDEX_ALLOCATION, NTFS_INDEX_I30, 4);
	if (!ia_na) {
		/* directory can have only $INDEX_ROOT. not error */

		/* check $BITMAP if exist */
		bm_na = ntfs_attr_open(ni, AT_BITMAP, NTFS_INDEX_I30, 4);
		if (!bm_na) {
			/* both $IA and $BITMAP do not exist. it's OK. */
			ret = STATUS_OK;
			goto check_next;
		}

		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL,
				NULL, NULL);
		fsck_err_found();
		if (!ntfs_fix_problem(ni->vol, PR_IDX_BITMAP_WITHOUT_IA, &pctx))
			goto out;
		if (ntfs_attr_rm(bm_na)) {
			ntfs_log_error("Failed to remove $BITMAP attr. of "
					" inode(%"PRId64")\n", ni->mft_no);
			ret = STATUS_ERROR;
			goto out;
		}
		fsck_err_fixed();
		ntfs_attr_close(bm_na);
		bm_na = NULL;
		goto check_next;
	}

	/* $INDEX_ALLOCATION is always non-resident */
	if (!NAttrNonResident(ia_na)) {
		/* Reinitialize both $IA and $BITMAP when $IA is resident. */
		ret = STATUS_ERROR;
		goto init_all;
	}

	/*
	 * check $BITMAP's cluster run
	 * TODO: is it possible multiple $BITMAP attrib in inode?
	 */
	bm_na = ntfs_attr_open(ni, AT_BITMAP, NTFS_INDEX_I30, 4);
	if (!bm_na && ia_na->allocated_size) {
		u32 block_size = ni->vol->indx_record_size;
		s64 blocks, bmp_size;
		u8 *bmp;

		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL,
				NULL, NULL);
		fsck_err_found();
		if (!ntfs_fix_problem(ni->vol, PR_IDX_BITMAP_MISSING, &pctx))
			goto out;

		blocks = ia_na->allocated_size / block_size;
		bmp_size = ((blocks + 7) / 8 + 7) & ~7;
		if (!bmp_size)
			bmp_size = 8;
		bmp = ntfs_calloc(bmp_size);
		if (!bmp) {
			ret = STATUS_ERROR;
			goto out;
		}
		memset(bmp, 0xff, blocks / 8);
		if (blocks % 8)
			bmp[blocks / 8] = (1 << (blocks % 8)) - 1;
		if (ntfs_attr_add(ni, AT_BITMAP, NTFS_INDEX_I30, 4, bmp,
					bmp_size)) {
			ntfs_log_perror("Failed to add AT_BITMAP");
			free(bmp);
			ret = STATUS_ERROR;
			goto out;
		}
		free(bmp);
		fsck_err_fixed();
	}

check_next:
	if (ia_na && ia_na->allocated_size == 0) {
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_IDX_IA_EMPTY, &pctx) &&
				!ntfs_attr_rm(ia_na) &&
				(!bm_na || !ntfs_attr_rm(bm_na)))
			fsck_err_fixed();
	}

out:
	if (bm_na)
		ntfs_attr_close(bm_na);
	if (ia_na)
		ntfs_attr_close(ia_na);

	return ret;

init_all:
	if (bm_na)
		ntfs_attr_close(bm_na);
	if (ia_na)
		ntfs_attr_close(ia_na);

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL, NULL, NULL);
	fsck_err_found();
	if (ntfs_fix_problem(ni->vol, PR_DIR_HAVE_RESIDENT_IA, &pctx)) {
		if (!ntfsck_initialize_index_attr(ni)) {
			ret = STATUS_OK;
			fsck_err_fixed();
		}
	}

	return ret;
}

static int ntfsck_check_file(ntfs_inode *ni)
{
	static ntfschar efs_name[] = { const_cpu_to_le16('$'),
		const_cpu_to_le16('E'), const_cpu_to_le16('F'),
		const_cpu_to_le16('S') };
	ntfs_attr_search_ctx *ctx;
	ntfs_volume *vol;
	ATTR_RECORD *a;
	le16 mask;
	le32 si_flags;
	problem_context_t pctx = {0, };

	if (!ni)
		return STATUS_ERROR;

	vol = ni->vol;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	if (ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, CASE_SENSITIVE, 0, NULL, 0,
				ctx)) {
		ntfs_log_error("$DATA attribute of Inode(%"PRIu64") is missing\n",
				ni->mft_no);
		goto err_out;
	}

	a = ctx->attr;
	ntfs_init_problem_ctx(&pctx, ni, NULL, ctx, NULL, ni->mrec, a, NULL);

	/*
	 * A compression mask that cannot be real is normalized instead of failing
	 * the whole file (the failure path removes the index entry and the orphan
	 * pass then deletes the record - way out of scale for a flag fault). The
	 * mask is impossible on a resident or encrypted attribute, on a volume whose
	 * clusters are too big to compress, and in a header too short to carry
	 * compressed_size; otherwise a non-standard method is normalized to the only
	 * one Windows ever writes.
	 */
	mask = a->flags & ATTR_COMPRESSION_MASK;
	if (mask) {
		BOOL keep = TRUE;

		if (!a->non_resident ||
				vol->cluster_size > MAX_COMPRESSION_CLUSTER_SIZE ||
				(a->flags & ATTR_IS_ENCRYPTED) ||
				le16_to_cpu(a->mapping_pairs_offset) <
				offsetof(ATTR_RECORD, compressed_end))
			keep = FALSE;

		if (!keep || mask != ATTR_IS_COMPRESSED) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_ATTR_DATA_FLAGS_CORRUPTED,
						&pctx)) {
				a->flags &= ~ATTR_COMPRESSION_MASK;
				if (keep)
					a->flags |= ATTR_IS_COMPRESSED;
				else if (a->non_resident &&
						!(a->flags & ATTR_IS_SPARSE))
					a->compression_unit = 0;
				ntfs_inode_mark_dirty(ctx->ntfs_ino);
				fsck_err_fixed();
			}
		}
	}

	/*
	 * A compressed stream must be visible as such in the inode flags, or the
	 * file is served without decompression. Only the set direction is enforced,
	 * and only for a stream that holds data: FILE_ATTR_COMPRESSED without a
	 * compressed attribute is the legal "compress new data" state, and empty
	 * streams re-derive their compression state from the inode flags on every
	 * open.
	 */
	if ((a->flags & ATTR_IS_ENCRYPTED) &&
			!ntfs_attr_exist(ni, AT_LOGGED_UTILITY_STREAM,
				efs_name, 4)) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_ATTR_DATA_FLAGS_CORRUPTED,
					&pctx)) {
			a->flags &= ~ATTR_IS_ENCRYPTED;
			ntfs_inode_mark_dirty(ctx->ntfs_ino);
			fsck_err_fixed();
		}
	}

	si_flags = a->flags & ATTR_IS_SPARSE ? FILE_ATTR_SPARSE_FILE : 0;
	if ((a->flags & ATTR_IS_COMPRESSED) &&
			(a->non_resident ? a->initialized_size != 0 :
					   a->value_length != 0))
		si_flags |= FILE_ATTR_COMPRESSED;
	if (si_flags) {
		STANDARD_INFORMATION *si;

		ntfs_attr_reinit_search_ctx(ctx);
		a = NULL;	/* invalidated by the reinit */
		if (ntfs_attr_lookup(AT_STANDARD_INFORMATION, AT_UNNAMED, 0,
					CASE_SENSITIVE, 0, NULL, 0, ctx))
			goto err_out;

		si = ctx->attr->non_resident ? NULL :
			(STANDARD_INFORMATION *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));
		if (si && (si->file_attributes & si_flags) != si_flags) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_ATTR_SI_FLAG_MISMATCH,
						&pctx)) {
				si->file_attributes |= si_flags;
				ni->flags |= si_flags;
				ntfs_inode_mark_dirty(ctx->ntfs_ino);
				NInoFileNameSetDirty(ni);
				fsck_err_fixed();
			}
		}
	}

	ntfs_attr_put_search_ctx(ctx);
	return STATUS_OK;

err_out:
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);

	return STATUS_ERROR;
}

/* called after ntfs_inode_attatch_all_extents() is called */
static int ntfsck_set_mft_record_bitmap(ntfs_inode *ni, BOOL ondisk_mft_bmp_set)
{
	int ext_idx = 0;
	ntfs_volume *vol;

	if (!ni || !ni->vol)
		return STATUS_ERROR;

	vol = ni->vol;

	if (ntfs_fsck_mftbmp_set(vol, ni->mft_no)) {
		ntfs_log_error("Failed to set MFT bitmap for (%"PRIu64")\n",
				ni->mft_no);
		/* do not return error */
	}

	if (ondisk_mft_bmp_set == TRUE)
		ntfs_bitmap_set_bit(vol->mftbmp_na, ni->mft_no);

	/* set mft record bitmap */
	while (ext_idx < ni->nr_extents) {
		if (ntfs_fsck_mftbmp_set(vol, ni->extent_nis[ext_idx]->mft_no)) {
			/* do not return error */
			break;
		}
		if (ondisk_mft_bmp_set == TRUE)
			ntfs_bitmap_set_bit(vol->mftbmp_na, ni->extent_nis[ext_idx]->mft_no);
		ext_idx++;
	}

	return STATUS_OK;
}

/*
 * Number of MFT records the scans visit. A record is reachable only below both
 * initialized_size and data_size of $MFT/$DATA, and only inside its allocation
 * (see ntfsck_check_mft_size()). Those sizes come from $MFT itself; when their
 * repair is declined (as with -n), a damaged initialized_size would make every
 * loop over the records walk billions of records that are not there, so the
 * scans stop at the smallest of the three.
 */
static s64 ntfsck_mft_reachable_records(ntfs_volume *vol)
{
	s64 reach = vol->mft_na->initialized_size;

	if (vol->mft_na->data_size < reach)
		reach = vol->mft_na->data_size;
	if (vol->mft_na->allocated_size < reach)
		reach = vol->mft_na->allocated_size;
	return reach >> vol->mft_record_size_bits;
}

/*
 * Size of the volume in bytes: the largest size a file on it can have. The
 * attribute sizes read from the disk are used to size buffers, bitmaps and
 * repairs, and a value above this describes a file that does not fit the
 * volume, so those places bound themselves with it before allocating. The
 * mount refuses a cluster count above what an NTFS volume can have, so the
 * product below is bounded.
 */
static u64 ntfsck_volume_size(ntfs_volume *vol)
{
	return (u64)vol->nr_clusters << vol->cluster_size_bits;
}

/*
 * check all cluster runlist of non-resident attributes of a inode
 */
static int ntfsck_check_inode_non_resident(ntfs_inode *ni, int set_bit)
{
	ntfs_attr_search_ctx *ctx;
	ntfs_attr *na;
	ATTR_RECORD *a;
	int ret = STATUS_OK;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	while (!(ret = ntfs_attrs_walk(ctx))) {
		a = ctx->attr;
		if (!a->non_resident)
			continue;
		if (ni->mft_no == FILE_BadClus && a->type == AT_DATA)
			continue;

		/*
		 * skip already checked same attribute type,
		 * because ntfsck_check_non_resident_attr()
		 * check all same attribute type at once
		 */
		if (a->type >= AT_FIRST_USER_DEFINED_ATTRIBUTE) {
			ntfs_log_trace("SKIP: inode %"PRIu64", type(%04x) for user defined\n",
					ni->mft_no, a->type);
			continue;
		}

		/*
		 * To distinguish named attribute like as $DATA:UNNAMED, $DATA:NAMED,
		 * check lowest_vcn. if lowest_vcn of attribute is not zero and attribute
		 * bitmap is already set, then we can skip that attribute
		 * because it has already checked in previous attributes walk.
		 */
		if (le64_to_cpu(a->lowest_vcn) != 0) {
			ntfs_log_trace("SKIP: inode %"PRIu64", type %02x\n",
					ni->mft_no, a->type);
			continue;
		}

		na = ntfs_attr_open(ni, a->type,
				(ntfschar *)((u8 *)a + le16_to_cpu(a->name_offset)),
				a->name_length);
		if (!na) {
			ntfs_log_perror("Can't open attribute(%d) of inode(%"PRIu64")\n",
					a->type, ni->mft_no);
			ntfs_attr_put_search_ctx(ctx);
			return STATUS_ERROR;
		}

		ret = ntfsck_check_non_resident_attr(na, ctx, NULL, set_bit);

		ntfs_attr_close(na);
		if (ret) {
			ntfs_attr_put_search_ctx(ctx);
			return STATUS_ERROR;
		}
	}

	if (ret == -1 && errno == ENOENT)
		ret = STATUS_OK;

	ntfs_attr_put_search_ctx(ctx);
	return ret;
}

static int _ntfsck_check_attr_list_type(ntfs_attr_search_ctx *ctx)
{
	ntfs_inode *ni;

	ATTR_TYPES type;
	ATTR_LIST_ENTRY *al_entry;
	ATTR_LIST_ENTRY *next_al_entry;
	u32 al_length = 0;
	u32 al_real_length = 0;
	u32 remaining;
	u8 *al_start;
	u8 *al_end;
	u8 *next_al_end = 0;
	u64 nr_mft_records;
	int ret = STATUS_OK;
	problem_context_t pctx = {0, };

	ni = ctx->ntfs_ino;
	if (ctx->base_ntfs_ino && ni != ctx->base_ntfs_ino)
		return STATUS_ERROR;

	nr_mft_records = (u64)ntfsck_mft_reachable_records(ni->vol);

	ntfs_init_problem_ctx(&pctx, ni, NULL, ctx, NULL, ctx->mrec, ctx->attr, NULL);
	al_start = ni->attr_list;
	al_end = al_start + ni->attr_list_size;
	al_entry = (ATTR_LIST_ENTRY *)ni->attr_list;

	do {
		remaining = al_end - (u8 *)al_entry;
		if (remaining < sizeof(ATTR_LIST_ENTRY))
			break;

		type = al_entry->type;

		if (type != AT_STANDARD_INFORMATION &&
			type != AT_FILE_NAME &&
			type != AT_OBJECT_ID &&
			type != AT_SECURITY_DESCRIPTOR &&
			type != AT_VOLUME_NAME &&
			type != AT_VOLUME_INFORMATION &&
			type != AT_DATA &&
			type != AT_INDEX_ROOT &&
			type != AT_INDEX_ALLOCATION &&
			type != AT_BITMAP &&
			type != AT_REPARSE_POINT &&
			type != AT_EA_INFORMATION &&
			type != AT_EA &&
			type != AT_PROPERTY_SET &&
			type != AT_LOGGED_UTILITY_STREAM) {

			/* attrlist is corrupted */
			ret = STATUS_ERROR;
			goto out;
		}

		al_length = le16_to_cpu(al_entry->length);
		if (al_length < sizeof(ATTR_LIST_ENTRY) || al_length & 7) {
			ret = STATUS_ERROR;
			goto out;
		}

		if (remaining < al_length)
			break;

		/*
		 * The attribute name must lie inside the entry. A bogus
		 * name_offset/name_length would make ntfs_attr_lookup() read
		 * past the entry when it compares external attribute names.
		 */
		if (al_entry->name_length &&
				(al_entry->name_offset <
					offsetof(ATTR_LIST_ENTRY, name) ||
				 (u32)al_entry->name_offset +
					(u32)al_entry->name_length *
					sizeof(ntfschar) > al_length)) {
			ret = STATUS_ERROR;
			goto out;
		}

		/*
		 * The referenced base/extent record must exist. Attach walks
		 * these references, so an out-of-range value would drive it to
		 * a non-existent record.
		 */
		if (MREF_LE(al_entry->mft_reference) >= nr_mft_records) {
			ret = STATUS_ERROR;
			goto out;
		}

		/* lowest_vcn is a signed value and can never be negative. */
		if (sle64_to_cpu(al_entry->lowest_vcn) < 0) {
			ret = STATUS_ERROR;
			goto out;
		}

		al_real_length += al_length;
		next_al_entry =
			(ATTR_LIST_ENTRY *)((u8 *)al_entry + al_length);

		if ((u8 *)next_al_entry >= al_end)
			break;

		remaining = al_end - (u8 *)next_al_entry;
		if (remaining < sizeof(ATTR_LIST_ENTRY))
			break;

		next_al_end = (u8 *)next_al_entry + le16_to_cpu(next_al_entry->length);
		if (next_al_end > al_end)
			break;

		al_entry = next_al_entry;
	} while (1);

out:
	/*
	 * Only trim a trailing-garbage tail off a list whose entries are otherwise
	 * sound (ret == STATUS_OK). When an entry is corrupt the caller regenerates
	 * the whole list from the real attributes, so truncating here would drop the
	 * extents past the corrupt entry before the rebuild can collect them.
	 */
	if (ret == STATUS_OK && ni->attr_list_size != al_real_length) {
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_ATTRLIST_LENGTH_CORRUPTED, &pctx)) {
			ntfs_attr *al_na;

			/*
			 * Resize through ntfs_attr_truncate() so a non-resident
			 * $ATTRIBUTE_LIST keeps a cluster-aligned allocated_size
			 * and a matching runlist; ntfs_set_attribute_value_length()
			 * would leave allocated_size desynced from the runlist.
			 */
			al_na = ntfs_attr_open(ni, AT_ATTRIBUTE_LIST, AT_UNNAMED, 0);
			if (al_na) {
				if (!ntfs_attr_truncate(al_na, al_real_length) &&
						ntfs_attr_pwrite(al_na, 0, al_real_length,
							ni->attr_list) == al_real_length) {
					ni->attr_list_size = al_real_length;
					NInoAttrListSetDirty(ni);
					ntfs_inode_mark_dirty(ni);
					fsck_err_fixed();
				}
				ntfs_attr_close(al_na);
			}
		}
	}

	return ret;
}

static void ntfsck_reload_data_size(ntfs_inode *ni)
{
	ntfs_attr *na;

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na)
		return;
	ni->data_size = na->data_size;
	if (na->data_flags & (ATTR_IS_COMPRESSED | ATTR_IS_SPARSE))
		ni->allocated_size = na->compressed_size;
	else
		ni->allocated_size = na->allocated_size;
	ntfs_attr_close(na);
}

struct ntfsck_al_find {
	ATTR_LIST_ENTRY *ale;
	BOOL found;
};

static BOOL ntfsck_al_find_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_al_find *f = priv;
	ATTR_LIST_ENTRY *ale = f->ale;
	s64 vcn = a->non_resident ? sle64_to_cpu(a->lowest_vcn) : 0;

	(void)offset;
	if (a->type != ale->type || a->instance != ale->instance ||
			vcn != sle64_to_cpu(ale->lowest_vcn) ||
			a->name_length != ale->name_length ||
			(u32)le16_to_cpu(a->name_offset) +
			a->name_length * sizeof(ntfschar) > le32_to_cpu(a->length) ||
			memcmp((u8 *)a + le16_to_cpu(a->name_offset),
				(u8 *)ale + ale->name_offset,
				a->name_length * sizeof(ntfschar)))
		return TRUE;
	f->found = TRUE;
	return FALSE;
}

static int ntfsck_check_attr_list_targets(ntfs_inode *ni)
{
	ntfs_volume *vol = ni->vol;
	ATTR_LIST_ENTRY *ale = (ATTR_LIST_ENTRY *)ni->attr_list;
	u8 *al_end = ni->attr_list + ni->attr_list_size;
	MFT_RECORD *buf = NULL, *m;
	u64 buf_no = 0, mft_no;
	struct ntfsck_al_find f;
	int ret = STATUS_OK;
	int i;

	while ((u8 *)ale + sizeof(ATTR_LIST_ENTRY) <= al_end &&
			le16_to_cpu(ale->length) &&
			(u8 *)ale + le16_to_cpu(ale->length) <= al_end) {
		mft_no = MREF_LE(ale->mft_reference);
		m = NULL;
		if (mft_no == ni->mft_no)
			m = ni->mrec;
		for (i = 0; !m && i < ni->nr_extents; i++)
			if (ni->extent_nis[i]->mft_no == mft_no)
				m = ni->extent_nis[i]->mrec;
		if (!m && buf && buf_no == mft_no)
			m = buf;
		if (!m) {
			if (ntfs_file_record_read(vol, mft_no, &buf, NULL)) {
				ret = STATUS_ERROR;
				break;
			}
			buf_no = mft_no;
			m = buf;
		}
		f.ale = ale;
		f.found = FALSE;
		ntfsck_walk_raw_record(vol, m, ntfsck_al_find_cb, &f);
		if (!f.found) {
			ret = STATUS_ERROR;
			break;
		}
		ale = (ATTR_LIST_ENTRY *)((u8 *)ale + le16_to_cpu(ale->length));
	}
	free(buf);
	return ret;
}

static int ntfsck_check_attr_list(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	problem_context_t pctx = {0, };
	int ret = STATUS_OK;

	if (!ni->attr_list)
		return STATUS_ERROR;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	if (ntfs_attr_lookup(AT_ATTRIBUTE_LIST, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		ntfs_attr_put_search_ctx(ctx);
		return STATUS_ERROR;
	}

	ret = _ntfsck_check_attr_list_type(ctx);
	/* Drop the search context before the rebuild rewrites the list. */
	ntfs_attr_put_search_ctx(ctx);
	if (ret == STATUS_OK)
		ret = ntfsck_check_attr_list_targets(ni);

	if (ret != STATUS_OK) {
		/*
		 * The attribute-list entries are corrupt. Rather than discard the whole
		 * inode, regenerate $ATTRIBUTE_LIST from the attribute records that
		 * actually live in the base and extent records. ntfsck_rebuild_attr_list()
		 * needs the extents attached, so attach them first; a list too broken to
		 * attach (a bad length or an unreachable mft_reference) leaves 'ret' set so
		 * the caller still drops the inode.
		 */
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_ATTRLIST_REBUILD, &pctx) &&
				!ntfs_inode_attach_all_extents(ni) &&
				!ntfsck_rebuild_attr_list(ni)) {
			fsck_err_fixed();
			ntfsck_reload_data_size(ni);
			ret = STATUS_OK;
		}
	}

	return ret;
}

/*
 * RFC Phase 6: validate the $EA (extended attribute) chain.
 *
 * Walk the EA_ATTR linked list applying the structural rules used by
 * ntfs_set_ntfs_ea() (chain integrity, name/value bounds, null terminator)
 * and cross-check the packed size / NEED_EA count against $EA_INFORMATION.
 * Following the RFC's "deletion over dubious repair" principle, a corrupt
 * chain causes both $EA and $EA_INFORMATION to be removed together; the
 * primary $DATA is never touched. Name characters are intentionally not
 * validated, matching chkdsk (and ntfs_set_ntfs_ea()), to avoid destroying
 * otherwise valid extended attributes.
 */
#define NTFSCK_EA_MAX_SIZE	(256 * 1024)
static void ntfsck_check_si_sparse(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	problem_context_t pctx = {0, };
	BOOL sparse = FALSE;

	if (!(ni->flags & FILE_ATTR_SPARSE_FILE) ||
			(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY))
		return;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return;
	while (!sparse && !ntfs_attr_lookup(AT_DATA, NULL, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx))
		sparse = (ctx->attr->flags & ATTR_IS_SPARSE) ? TRUE : FALSE;
	if (!sparse && errno != ENOENT)
		sparse = TRUE;
	ntfs_attr_put_search_ctx(ctx);
	if (sparse)
		return;
	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL,
			NULL);
	fsck_err_found();
	if (ntfs_fix_problem(ni->vol, PR_SI_SPARSE_FLAG_UNUSED, &pctx)) {
		ni->flags &= ~FILE_ATTR_SPARSE_FILE;
		ntfs_inode_mark_dirty(ni);
		NInoFileNameSetDirty(ni);
		fsck_err_fixed();
	}
}

static int ntfsck_write_ea_info(ntfs_inode *ni, EA_INFORMATION *eainfo,
		BOOL exists)
{
	ntfs_attr *na;
	int ret = STATUS_ERROR;

	if (!exists)
		return ntfs_attr_add(ni, AT_EA_INFORMATION, AT_UNNAMED, 0,
				(u8 *)eainfo, sizeof(*eainfo)) ?
			STATUS_ERROR : STATUS_OK;
	na = ntfs_attr_open(ni, AT_EA_INFORMATION, AT_UNNAMED, 0);
	if (!na)
		return STATUS_ERROR;
	if ((na->data_size == sizeof(*eainfo) ||
			!ntfs_attr_truncate(na, sizeof(*eainfo))) &&
			ntfs_attr_pwrite(na, 0, sizeof(*eainfo), eainfo) ==
			sizeof(*eainfo))
		ret = STATUS_OK;
	ntfs_attr_close(na);
	return ret;
}

static int ntfsck_check_ea(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	ntfs_attr *ea_na = NULL;
	ntfs_attr *eainfo_na = NULL;
	EA_INFORMATION eainfo;
	u8 *buf = NULL;
	s64 ea_size;
	size_t offs, nextoffs = 0;
	u32 ea_packed = 0;
	int ea_count = 0;
	BOOL have_eainfo = FALSE;
	BOOL eainfo_short = FALSE;
	BOOL corrupt = FALSE;
	problem_context_t pctx = {0, };

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	if (!ntfs_attr_lookup(AT_EA_INFORMATION, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		have_eainfo = TRUE;
		if (le32_to_cpu(ctx->attr->value_length) < sizeof(EA_INFORMATION))
			eainfo_short = TRUE;
		else
			memcpy(&eainfo, (u8 *)ctx->attr +
					le16_to_cpu(ctx->attr->value_offset),
					sizeof(EA_INFORMATION));
	}
	ntfs_attr_put_search_ctx(ctx);

	ea_na = ntfs_attr_open(ni, AT_EA, AT_UNNAMED, 0);

	/* Neither present: nothing to validate. */
	if (!ea_na && !have_eainfo)
		return STATUS_OK;

	if (!ea_na) {
		corrupt = TRUE;
		goto verdict;
	}

	ea_size = ea_na->data_size;
	if (ea_size <= 0 || ea_size > NTFSCK_EA_MAX_SIZE) {
		corrupt = TRUE;
		goto verdict;
	}

	buf = ntfs_malloc(ea_size);
	if (!buf) {
		ntfs_attr_close(ea_na);
		return STATUS_ERROR;
	}
	if (ntfs_attr_pread(ea_na, 0, ea_size, buf) != ea_size) {
		corrupt = TRUE;
		goto verdict;
	}

	/* Walk the chain (mirrors ntfs_set_ntfs_ea()'s consistency check). */
	offs = 0;
	while (offs < (size_t)ea_size) {
		const EA_ATTR *p_ea = (const EA_ATTR *)&buf[offs];
		u32 entry_end;

		if (offs + offsetof(EA_ATTR, name) > (size_t)ea_size) {
			corrupt = TRUE;
			break;
		}

		nextoffs = offs + le32_to_cpu(p_ea->next_entry_offset);
		entry_end = offs + offsetof(EA_ATTR, name) + p_ea->name_length +
				1 + le16_to_cpu(p_ea->value_length);

		if (!(nextoffs > offs &&
				nextoffs <= (size_t)ea_size &&
				!(nextoffs & 3) &&
				p_ea->name_length &&
				entry_end <= nextoffs &&
				entry_end >= (nextoffs - 3) &&
				!p_ea->name[p_ea->name_length])) {
			corrupt = TRUE;
			break;
		}

		if (p_ea->flags & NEED_EA)
			ea_count++;
		/* header(4) + name + 1 + value, excluding next_entry_offset */
		ea_packed += 5 + p_ea->name_length +
				le16_to_cpu(p_ea->value_length);
		offs = nextoffs;
	}

	/*
	 * Cross-validate against $EA_INFORMATION. Only the well-defined packed size
	 * and NEED_EA count are compared; ea_query_length (the unpacked
	 * ZwQueryEaFile buffer size) uses a different layout across Windows
	 * versions, so comparing it would risk false positives.
	 */
	if (!corrupt && (!have_eainfo || eainfo_short ||
			le16_to_cpu(eainfo.ea_length) != ea_packed ||
			le16_to_cpu(eainfo.need_ea_count) != ea_count)) {
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_EA_INFO_MISMATCH, &pctx)) {
			eainfo.ea_length = cpu_to_le16(ea_packed);
			eainfo.need_ea_count = cpu_to_le16(ea_count);
			eainfo.ea_query_length = cpu_to_le32(nextoffs);
			if (!ntfsck_write_ea_info(ni, &eainfo, have_eainfo))
				fsck_err_fixed();
		}
	}

verdict:
	free(buf);

	if (corrupt) {
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_EA_CHAIN_CORRUPTED, &pctx)) {
			int rm_ok = 1;

			if (ea_na && ntfs_attr_rm(ea_na))
				rm_ok = 0;
			eainfo_na = ntfs_attr_open(ni, AT_EA_INFORMATION,
					AT_UNNAMED, 0);
			if (eainfo_na) {
				if (ntfs_attr_rm(eainfo_na))
					rm_ok = 0;
				ntfs_attr_close(eainfo_na);
			}
			if (rm_ok) {
				ntfs_inode_mark_dirty(ni);
				fsck_err_fixed();
			}
		}
	}

	if (ea_na)
		ntfs_attr_close(ea_na);
	return STATUS_OK;
}
/*
 * RFC reparse-point validation.
 *
 * Checks performed:
 *   - consistency between the $STANDARD_INFORMATION reparse flag and the
 *     presence of a $REPARSE_POINT attribute (the attribute is ground truth);
 *   - structural validity of the reparse data (tag not reserved-zero,
 *     reparse_data_length <= 16 KiB, header/length consistency and payload
 *     bounds), reusing ntfs_reparse_data_is_valid();
 * On corruption the reparse data and its $Extend/$Reparse index entry are
 * removed together via ntfs_remove_ntfs_reparse_data(), which also clears the
 * reparse flag.
 *
 * NOTE: full multi-hop circular-reference detection (RFC "Floyd" cycle check)
 * is not implemented here: it requires offline resolution of NT target paths
 * (\??\C:\...) to MFT records, infrastructure ntfsck does not yet have.
 * Doing it hastily risks deleting valid links, so it is deliberately left out.
 */
#define NTFSCK_REPARSE_MAX_DATA		(16 * 1024)
/*
 * ntfsck_reparse_recall_flag_recoverable - is this only a missing recall flag?
 *
 * WSL special files (socket, fifo, character or block device) are stored as
 * data-less reparse points and are valid only when $STANDARD_INFORMATION carries
 * FILE_ATTRIBUTE_RECALL_ON_OPEN. A creator that fails to persist that flag
 * leaves an otherwise well-formed stub that ntfs_reparse_data_is_valid() then
 * rejects. Recognise exactly that case so it can be repaired by restoring the
 * flag instead of destroying the special file.
 */
static BOOL ntfsck_reparse_recall_flag_recoverable(ntfs_inode *ni,
		const REPARSE_POINT *rp, s64 attr_size)
{
	if (attr_size != (s64)sizeof(REPARSE_POINT) ||
			le16_to_cpu(rp->reparse_data_length) != 0 ||
			(ni->flags & FILE_ATTRIBUTE_RECALL_ON_OPEN))
		return FALSE;

	switch (rp->reparse_tag) {
	case IO_REPARSE_TAG_AF_UNIX:
	case IO_REPARSE_TAG_LX_FIFO:
	case IO_REPARSE_TAG_LX_CHR:
	case IO_REPARSE_TAG_LX_BLK:
		return TRUE;
	default:
		return FALSE;
	}
}

static int ntfsck_check_reparse(ntfs_inode *ni)
{
	REPARSE_POINT *rp = NULL;
	s64 attr_size = 0;
	le32 reparse_tag = const_cpu_to_le32(0);
	BOOL has_attr, has_flag;
	BOOL corrupt = FALSE;
	BOOL recall_missing = FALSE;
	problem_context_t pctx = {0, };

	has_flag = (ni->flags & FILE_ATTR_REPARSE_POINT) ? TRUE : FALSE;

	/*
	 * Probe for the attribute quietly: this runs on every checked inode and
	 * ntfs_attr_readall() logs a perror for each inode that lacks the attribute
	 * -- which is the overwhelming majority. ntfs_attr_exist() only reports
	 * presence, and we read the data (which then cannot fail with ENOENT) only
	 * when it is actually there.
	 */
	has_attr = ntfs_attr_exist(ni, AT_REPARSE_POINT, AT_UNNAMED, 0) ?
			TRUE : FALSE;

	if (!has_attr && !has_flag)
		return STATUS_OK;

	/* Attribute present: read and validate its structure. */
	if (has_attr) {
		rp = (REPARSE_POINT *)ntfs_attr_readall(ni, AT_REPARSE_POINT,
				(ntfschar *)NULL, 0, &attr_size);
		if (!rp ||
				attr_size < (s64)sizeof(REPARSE_POINT) ||
				attr_size > NTFSCK_REPARSE_MAX_DATA +
					(s64)(sizeof(REPARSE_POINT) + sizeof(GUID)) ||
				le16_to_cpu(rp->reparse_data_length) >
					NTFSCK_REPARSE_MAX_DATA ||
				!ntfs_reparse_data_is_valid(ni, rp,
					(size_t)attr_size)) {
			corrupt = TRUE;
			if (rp && ntfsck_reparse_recall_flag_recoverable(ni, rp,
						attr_size))
				recall_missing = TRUE;
		}
		if (rp)
			reparse_tag = rp->reparse_tag;
		free(rp);
	}

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);

	/*
	 * A WSL special file that only lost FILE_ATTRIBUTE_RECALL_ON_OPEN is
	 * repaired by restoring the flag, keeping the device node / fifo /
	 * socket intact instead of deleting its reparse data.
	 */
	if (recall_missing) {
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_REPARSE_RECALL_FLAG_MISSING,
					&pctx)) {
			/*
			 * The flag belongs in $STANDARD_INFORMATION only; $FILE_NAME
			 * intentionally does not carry it, so update ni->flags (which
			 * is written back to $STANDARD_INFORMATION) without marking
			 * the file name dirty.
			 */
			ni->flags |= FILE_ATTRIBUTE_RECALL_ON_OPEN;
			ntfs_inode_mark_dirty(ni);
			fsck_err_fixed();
		}
		return STATUS_OK;
	}

	if (corrupt) {
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_REPARSE_ATTR_CORRUPTED, &pctx)) {
			BOOL removed = FALSE;

			if (!ntfs_remove_ntfs_reparse_data(ni)) {
				removed = TRUE;
			} else {
				ntfs_attr *rna;

				/*
				 * ntfs_remove_ntfs_reparse_data() removes the $Extend/$Reparse index
				 * entry first and gives up on the whole operation if that fails -- e.g.
				 * the reparse data is too corrupt to yield a tag, or the $Reparse index
				 * itself is damaged -- leaving the bad $REPARSE_POINT attribute in place
				 * to be re-detected on every run. Force the attribute out so the
				 * corruption cannot persist; any stale $Reparse index entry is reconciled
				 * when that index is structurally revalidated.
				 */
				rna = ntfs_attr_open(ni, AT_REPARSE_POINT,
						AT_UNNAMED, 0);
				if (rna) {
					if (!ntfs_attr_rm(rna)) {
						ni->flags &=
							~FILE_ATTR_REPARSE_POINT;
						NInoFileNameSetDirty(ni);
						removed = TRUE;
					}
					ntfs_attr_close(rna);
				}
			}
			if (removed) {
				ntfs_inode_mark_dirty(ni);
				fsck_err_fixed();
			}
		}
		return STATUS_OK;
	}

	/* Structure is fine (or absent): reconcile the reparse flag. */
	if (has_attr != has_flag) {
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_REPARSE_FLAG_MISMATCH, &pctx)) {
			if (has_attr)
				ni->flags |= FILE_ATTR_REPARSE_POINT;
			else
				ni->flags &= ~FILE_ATTR_REPARSE_POINT;
			NInoFileNameSetDirty(ni);
			ntfs_inode_mark_dirty(ni);
			fsck_err_fixed();
		}
	}

	/*
	 * A structurally valid reparse point must also be indexed in
	 * $Extend/$Reparse. Re-initializing a corrupt $R index empties it, and
	 * unlike $SDH (rebuilt from $SDS) nothing else re-inserts the entries of the
	 * intact reparse points, so restore this inode's one.
	 */
	if (has_attr) {
		int indexed = ntfs_reparse_index_check(ni, reparse_tag, FALSE);

		if (indexed == 1) {
			fsck_err_found();
			missing_reparse_index_entries++;
			ntfsck_defer_reparse_repair(ni, reparse_tag,
					&ntfsck_deferred_reparse_repairs);
		} else if (indexed < 0) {
			ntfsck_defer_reparse_repair(ni, reparse_tag,
					&ntfsck_unindexed_reparse);
		}
	}

	return STATUS_OK;
}

/*
 * Is the $Extend/$Reparse entry keyed {@reparse_tag, @mref} backed by a real
 * reparse point? That is the case only when the referenced record is a base
 * record in use under the same sequence number and its $REPARSE_POINT
 * attribute still carries the indexed tag.
 */
static BOOL ntfsck_reparse_entry_backed(ntfs_volume *vol, le32 reparse_tag,
		u64 mref)
{
	ntfs_inode *ni;
	ntfs_attr *na;
	le32 tag;
	BOOL backed = FALSE;

	if (!MSEQNO(mref) || MREF(mref) >=
			(u64)(vol->mft_na->initialized_size >>
				vol->mft_record_size_bits))
		return FALSE;

	/* ntfs_inode_open() verifies in-use, base and sequence number. */
	ni = ntfs_inode_open(vol, mref);
	if (!ni)
		return FALSE;

	if (ntfs_attr_exist(ni, AT_REPARSE_POINT, AT_UNNAMED, 0)) {
		na = ntfs_attr_open(ni, AT_REPARSE_POINT, AT_UNNAMED, 0);
		if (na) {
			if (ntfs_attr_pread(na, 0, 4, &tag) == 4 &&
					tag == reparse_tag)
				backed = TRUE;
			ntfs_attr_close(na);
		}
	}
	ntfs_inode_close(ni);
	return backed;
}

/*
 * $STANDARD_INFORMATION's security_id is only meaningful while $Secure's $SII
 * index lists it: the id is the lookup key for the descriptor in $SDS, and a
 * dangling id leaves the file without a resolvable security descriptor.
 * Clearing it to zero is the neutral "no descriptor assigned" state that
 * pre-NTFS-3.0 records use.
 */
static ntfs_index_context *ntfsck_sii_ctx;
static BOOL ntfsck_sii_ctx_tried;

static ntfs_index_context *ntfsck_get_sii_ctx(ntfs_volume *vol)
{
	if (!ntfsck_sii_ctx && !ntfsck_sii_ctx_tried) {
		ntfsck_sii_ctx_tried = TRUE;
		if (vol->secure_ni && ntfs_attr_exist(vol->secure_ni,
					AT_INDEX_ROOT, NTFS_INDEX_SII, 4))
			ntfsck_sii_ctx = ntfs_index_ctx_get(vol->secure_ni,
					NTFS_INDEX_SII, 4);
	}
	return ntfsck_sii_ctx;
}

static void ntfsck_put_sii_ctx(void)
{
	if (ntfsck_sii_ctx) {
		ntfs_index_ctx_put(ntfsck_sii_ctx);
		ntfsck_sii_ctx = NULL;
	}
	ntfsck_sii_ctx_tried = FALSE;
}

static BOOL ntfsck_security_id_defined(ntfs_index_context *sii, le32 id)
{
	SII_INDEX_KEY key;

	if (!id)
		return FALSE;
	ntfs_index_ctx_reinit(sii);
	key.security_id = id;
	return !ntfs_index_lookup(&key, sizeof(key), sii);
}

static le32 ntfsck_fallback_security_id(ntfs_inode *ni,
		ntfs_inode *parent_ni, ntfs_index_context *sii)
{
	ntfs_attr_search_ctx *ctx;
	ntfs_inode *parent;
	le32 id = const_cpu_to_le32(0);
	u64 parent_mref = 0;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (ctx) {
		if (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
					CASE_SENSITIVE, 0, NULL, 0, ctx) &&
				!ctx->attr->non_resident)
			parent_mref = le64_to_cpu(((FILE_NAME_ATTR *)
					((u8 *)ctx->attr +
					 le16_to_cpu(ctx->attr->value_offset)))->
					parent_directory);
		ntfs_attr_put_search_ctx(ctx);
	}
	if (parent_ni && parent_ni->mft_no == MREF(parent_mref)) {
		id = parent_ni->security_id;
	} else if (parent_mref && MREF(parent_mref) != ni->mft_no) {
		parent = ntfs_inode_open(ni->vol, MREF(parent_mref));
		if (parent) {
			id = parent->security_id;
			ntfs_inode_close(parent);
		}
	}
	if (ntfsck_security_id_defined(sii, id))
		return id;
	id = const_cpu_to_le32(0x100);
	if (ntfsck_security_id_defined(sii, id))
		return id;
	return const_cpu_to_le32(0);
}

static void ntfsck_check_security_id(ntfs_inode *ni, ntfs_inode *parent_ni)
{
	ntfs_volume *vol = ni->vol;
	ntfs_index_context *sii;
	SII_INDEX_KEY key;
	problem_context_t pctx = {0, };

	if (!ni->security_id)
		return;

	sii = ntfsck_get_sii_ctx(vol);
	if (!sii)
		return;

	ntfs_index_ctx_reinit(sii);
	key.security_id = ni->security_id;
	if (!ntfs_index_lookup(&key, sizeof(key), sii))
		return;
	if (errno != ENOENT)
		return;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL, NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_MFT_SECURITY_ID_DANGLING, &pctx))
		return;

	ni->security_id = ntfsck_fallback_security_id(ni, parent_ni, sii);
	ntfs_inode_mark_dirty(ni);
	fsck_err_fixed();
}

/*
 * si->usn is a byte offset into $Extend/$UsnJrnl's $J stream. An offset past
 * the journal's end -- or any non-zero offset when the journal has been
 * deleted -- can never resolve to a change record, so clear it; Windows
 * stamps a fresh usn on the next change it journals.
 */
#define NTFSCK_USNJRNL_UNKNOWN	(-2)
#define NTFSCK_USNJRNL_BROKEN	(-3)
static s64 ntfsck_usnjrnl_size = NTFSCK_USNJRNL_UNKNOWN;

static s64 ntfsck_get_usnjrnl_size(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na;
	ntfschar J[2] = { const_cpu_to_le16('$'), const_cpu_to_le16('J') };

	if (ntfsck_usnjrnl_size != NTFSCK_USNJRNL_UNKNOWN)
		return ntfsck_usnjrnl_size;

	ni = ntfs_pathname_to_inode(vol, NULL, "$Extend/$UsnJrnl");
	if (!ni) {
		ntfsck_usnjrnl_size = (errno == ENOENT) ?
			-1 : NTFSCK_USNJRNL_BROKEN;
		return ntfsck_usnjrnl_size;
	}

	ntfsck_usnjrnl_size = NTFSCK_USNJRNL_BROKEN;
	na = ntfs_attr_open(ni, AT_DATA, J, 2);
	if (na) {
		ntfsck_usnjrnl_size = na->data_size;
		ntfs_attr_close(na);
	}
	ntfs_inode_close(ni);
	return ntfsck_usnjrnl_size;
}

static void ntfsck_check_usn(ntfs_inode *ni)
{
	s64 jsize, usn;
	problem_context_t pctx = {0, };

	if (!test_nino_flag(ni, v3_Extensions) || !ni->usn)
		return;

	jsize = ntfsck_get_usnjrnl_size(ni->vol);
	if (jsize == NTFSCK_USNJRNL_BROKEN)
		return;

	usn = sle64_to_cpu(ni->usn);
	if (jsize >= 0 && usn >= 0 && usn <= jsize)
		return;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, NULL, NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(ni->vol, PR_MFT_USN_INVALID, &pctx))
		return;

	ni->usn = const_cpu_to_le64(0);
	ntfs_inode_mark_dirty(ni);
	fsck_err_fixed();
}

#define NTFSCK_USN_PAGE		4096
#define NTFSCK_USN_CHUNK	(256 * NTFSCK_USN_PAGE)

static s32 ntfsck_usn_page_bad_offset(const u8 *page, u32 len, s64 pos)
{
	u32 off = 0, rlen, min, name_off, name_len;
	u16 major;
	s64 usn;

	while (off + 8 <= len) {
		const u8 *rec = page + off;

		rlen = le32_to_cpup((const le32 *)rec);
		if (!rlen) {
			for (; off < len; off++)
				if (page[off])
					return off;
			return -1;
		}
		if ((rlen & 7) || rlen > len - off)
			return off;
		major = le16_to_cpup((const le16 *)(rec + 4));
		switch (major) {
		case 2:
			min = 0x3c;
			break;
		case 3:
			min = 0x4c;
			break;
		case 4:
			min = 0x40;
			break;
		default:
			return off;
		}
		if (rlen < min)
			return off;
		usn = sle64_to_cpup((const sle64 *)(rec +
					(major == 2 ? 0x18 : 0x28)));
		if (usn != pos + off)
			return off;
		if (major != 4) {
			name_len = le16_to_cpup((const le16 *)(rec + min - 4));
			name_off = le16_to_cpup((const le16 *)(rec + min - 2));
			if ((name_len & 1) || name_off < min ||
					name_off + name_len > rlen)
				return off;
		}
		off += rlen;
	}
	for (; off < len; off++)
		if (page[off])
			return off;
	return -1;
}

static runlist_element *ntfsck_usn_find_run(runlist_element *rl, VCN vcn)
{
	for (; rl && rl->length; rl++)
		if (vcn >= rl->vcn && vcn < rl->vcn + rl->length)
			return rl;
	return NULL;
}

static void ntfsck_check_usnjrnl(ntfs_volume *vol)
{
	ntfschar J[2] = { const_cpu_to_le16('$'), const_cpu_to_le16('J') };
	problem_context_t pctx = {0, };
	runlist_element *rl, *cur;
	ntfs_inode *ni;
	ntfs_attr *na = NULL;
	u8 *buf = NULL;
	BOOL decided = FALSE, approved = FALSE;
	s64 pos, end;

	if (vol->major_ver < 3)
		return;
	ni = ntfs_pathname_to_inode(vol, NULL, "$Extend/$UsnJrnl");
	if (!ni)
		return;
	na = ntfs_attr_open(ni, AT_DATA, J, 2);
	if (!na || !NAttrNonResident(na) || ntfs_attr_map_whole_runlist(na))
		goto out;
	buf = ntfs_malloc(NTFSCK_USN_CHUNK);
	if (!buf)
		goto out;

	pctx.inum = ni->mft_no;
	end = na->initialized_size;
	cur = na->rl;
	for (pos = 0; pos < end; ) {
		s64 chunk, page;

		rl = ntfsck_usn_find_run(cur, pos >> vol->cluster_size_bits);
		if (rl)
			cur = rl;
		if (rl && rl->lcn == LCN_HOLE) {
			s64 next = ((rl->vcn + rl->length) <<
					vol->cluster_size_bits) &
				~(s64)(NTFSCK_USN_PAGE - 1);

			if (next > pos) {
				pos = next;
				continue;
			}
		}
		chunk = min(end - pos, (s64)NTFSCK_USN_CHUNK);
		if (ntfs_attr_pread(na, pos, chunk, buf) != chunk)
			break;
		for (page = 0; page < chunk; page += NTFSCK_USN_PAGE) {
			u32 len = min(chunk - page, (s64)NTFSCK_USN_PAGE);
			s32 bad;

			bad = ntfsck_usn_page_bad_offset(buf + page, len,
					pos + page);
			if (bad < 0)
				continue;
			pctx.dsize = pos + page + bad;
			fsck_err_found();
			if (!decided) {
				approved = ntfs_fix_problem(vol,
						PR_USNJRNL_RECORD_CORRUPTED, &pctx);
				decided = TRUE;
			}
			if (!approved)
				continue;
			memset(buf + page + bad, 0, len - bad);
			if (ntfs_attr_pwrite(na, pos + page + bad, len - bad,
						buf + page + bad) == len - bad)
				fsck_err_fixed();
		}
		pos += chunk;
	}
out:
	free(buf);
	if (na)
		ntfs_attr_close(na);
	ntfs_inode_close(ni);
}

/*
 * Reverse sweep of the $Extend/$Reparse index. ntfsck_check_reparse()
 * restores the entry of every valid reparse point, but nothing removed
 * entries whose backing is gone - a cleared or reused record, a dropped
 * $REPARSE_POINT attribute or a rewritten tag - so the volume kept
 * enumerating reparse points that do not exist. Walk the index after the
 * inode checks settled and remove every entry no reparse point vouches for.
 */
static void ntfsck_check_reparse_index(ntfs_volume *vol)
{
	ntfs_inode *ni, *dir_ni;
	ntfs_index_context *xr;
	INDEX_ENTRY *ie;
	REPARSE_INDEX_KEY key;
	REPARSE_INDEX_KEY *stale = NULL;
	int nr_stale = 0, alloc_stale = 0, i;
	problem_context_t pctx = {0, };
	u64 inum;

	dir_ni = ntfs_inode_open(vol, FILE_Extend);
	if (!dir_ni)
		return;
	inum = ntfs_inode_lookup_by_mbsname(dir_ni, "$Reparse");
	ntfs_inode_close(dir_ni);
	if (inum == (u64)-1)
		return;
	ni = ntfs_inode_open(vol, inum);
	if (!ni)
		return;
	xr = ntfs_index_ctx_get(ni, NTFS_INDEX_R, 2);
	if (!xr) {
		ntfs_inode_close(ni);
		return;
	}

	ntfs_init_problem_ctx(&pctx, NULL, NULL, NULL, NULL, NULL, NULL,
			NULL);

	/*
	 * No key collates below all-zero, so the failed lookup leaves the
	 * context on the smallest entry (an all-zero key itself would be
	 * found and is checked like any other).
	 */
	memset(&key, 0, sizeof(key));
	if (ntfs_index_lookup(&key, sizeof(key), xr) && errno != ENOENT)
		goto out;

	ie = xr->entry;
	if (!ie)
		goto out;
	if (ie->ie_flags & INDEX_ENTRY_END)
		ie = ntfs_index_next(ie, xr);

	/*
	 * Collect first, remove after: ntfs_index_rm() restructures the
	 * tree under the walk, whose block reloads then lose or replay
	 * buffered changes (the mid-walk dirty-buffer trap), so nothing
	 * may be removed while the iteration is in flight.
	 */
	while (ie) {
		/*
		 * A key of the wrong size is a structural entry problem
		 * owned by the index validation, not a stale reference;
		 * it cannot be looked up for removal below either.
		 */
		if (le16_to_cpu(ie->key_length) != sizeof(key)) {
			ie = ntfs_index_next(ie, xr);
			continue;
		}
		memcpy(&key, &ie->key, sizeof(key));

		if (!ntfsck_reparse_entry_backed(vol, key.reparse_tag,
					le64_to_cpu(key.file_id))) {
			if (nr_stale == alloc_stale) {
				REPARSE_INDEX_KEY *tmp;

				alloc_stale = alloc_stale ?
					alloc_stale * 2 : 16;
				tmp = ntfs_realloc(stale,
						alloc_stale * sizeof(*stale));
				if (!tmp)
					break;
				stale = tmp;
			}
			stale[nr_stale++] = key;
		}
		ie = ntfs_index_next(ie, xr);
	}

	if (nr_stale && !stale_reparse_repair_decided) {
		ntfs_log_error("  * $Extend/$Reparse index: %d stale entry(ies)\n",
				nr_stale);
		ntfs_log_error("    Remove stale entries. Fix it? ");
		stale_reparse_repair_approved = ntfs_ask_repair(vol);
		stale_reparse_repair_decided = TRUE;
	}

	for (i = 0; i < nr_stale; i++) {
		pctx.inum = MREF(le64_to_cpu(stale[i].file_id));
		fsck_err_found();
		if (!stale_reparse_repair_approved)
			continue;
		ntfs_index_ctx_reinit(xr);
		if (!ntfs_index_lookup(&stale[i], sizeof(stale[i]), xr) &&
				!ntfs_index_rm(xr))
			fsck_err_fixed();
		else
			ntfs_log_error("Failed to remove stale $Reparse entry "
					"of inode(%"PRIu64")\n", pctx.inum);
	}
out:
	free(stale);
	ntfs_index_ctx_put(xr);
	ntfs_inode_close(ni);
}

struct ntfsck_objid_note {
	u64 mft_no;
	GUID guid;
	u8 ext[48];
};

static struct ntfsck_objid_note *objid_notes;
static size_t nr_objid_notes, alloc_objid_notes;

static void ntfsck_clear_objid_notes(void)
{
	free(objid_notes);
	objid_notes = NULL;
	nr_objid_notes = alloc_objid_notes = 0;
}

static int ntfsck_remove_object_id_attr(ntfs_inode *ni)
{
	ntfs_attr *na;
	int ret = STATUS_ERROR;

	na = ntfs_attr_open(ni, AT_OBJECT_ID, AT_UNNAMED, 0);
	if (!na)
		return STATUS_ERROR;
	if (!ntfs_attr_rm(na)) {
		ntfs_inode_mark_dirty(ni);
		ret = STATUS_OK;
	}
	ntfs_attr_close(na);
	return ret;
}

static void ntfsck_check_object_id(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	struct ntfsck_objid_note *note = NULL;
	problem_context_t pctx = {0, };
	ATTR_RECORD *a;
	u32 len;

	if (ni->vol->major_ver < 3 || ni->mft_no < FILE_first_user ||
			!ntfs_attr_exist(ni, AT_OBJECT_ID, AT_UNNAMED, 0))
		return;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return;
	if (ntfs_attr_lookup(AT_OBJECT_ID, AT_UNNAMED, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx)) {
		ntfs_attr_put_search_ctx(ctx);
		return;
	}
	a = ctx->attr;
	len = a->non_resident ? 0 : le32_to_cpu(a->value_length);
	if (len != sizeof(GUID) && len != sizeof(OBJECT_ID_ATTR)) {
		ntfs_attr_put_search_ctx(ctx);
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
				NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_OBJID_ATTR_CORRUPTED, &pctx) &&
				!ntfsck_remove_object_id_attr(ni))
			fsck_err_fixed();
		return;
	}

	if (nr_objid_notes &&
			objid_notes[nr_objid_notes - 1].mft_no == ni->mft_no)
		note = &objid_notes[nr_objid_notes - 1];
	if (!note) {
		if (nr_objid_notes == alloc_objid_notes) {
			struct ntfsck_objid_note *tmp;
			size_t n = alloc_objid_notes ?
				alloc_objid_notes * 2 : 64;

			tmp = ntfs_realloc(objid_notes, n * sizeof(*tmp));
			if (!tmp) {
				ntfs_attr_put_search_ctx(ctx);
				return;
			}
			objid_notes = tmp;
			alloc_objid_notes = n;
		}
		note = &objid_notes[nr_objid_notes++];
	}
	memset(note, 0, sizeof(*note));
	note->mft_no = ni->mft_no;
	memcpy(&note->guid, (u8 *)a + le16_to_cpu(a->value_offset),
			sizeof(GUID));
	if (len == sizeof(OBJECT_ID_ATTR))
		memcpy(note->ext, (u8 *)a + le16_to_cpu(a->value_offset) +
				sizeof(GUID), sizeof(note->ext));
	ntfs_attr_put_search_ctx(ctx);
}

static int ntfsck_objid_note_cmp(const void *a, const void *b)
{
	const struct ntfsck_objid_note *x = a, *y = b;

	return x->mft_no < y->mft_no ? -1 : x->mft_no > y->mft_no;
}

static BOOL ntfsck_objid_entry_backed(ntfs_volume *vol, const GUID *guid,
		u64 mref)
{
	ntfs_inode *ni;
	ntfs_attr_search_ctx *ctx;
	BOOL backed = FALSE;

	if (!MSEQNO(mref) || MREF(mref) >=
			(u64)(vol->mft_na->initialized_size >>
				vol->mft_record_size_bits))
		return FALSE;

	ni = ntfs_inode_open(vol, mref);
	if (!ni)
		return FALSE;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (ctx && !ntfs_attr_lookup(AT_OBJECT_ID, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, ctx) &&
			!ctx->attr->non_resident &&
			le32_to_cpu(ctx->attr->value_length) >= sizeof(GUID) &&
			!memcmp((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset), guid,
				sizeof(GUID)))
		backed = TRUE;
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	ntfs_inode_close(ni);
	return backed;
}

static int ntfsck_add_objid_entry(ntfs_index_context *xo,
		const struct ntfsck_objid_note *note, u16 seq_no)
{
	struct {
		INDEX_ENTRY_HEADER header;
		GUID key;
		OBJ_ID_INDEX_DATA data;
	} __attribute__((__packed__)) ie;

	memset(&ie, 0, sizeof(ie));
	ie.header.data_offset = cpu_to_le16(sizeof(INDEX_ENTRY_HEADER) +
			sizeof(GUID));
	ie.header.data_length = cpu_to_le16(sizeof(OBJ_ID_INDEX_DATA));
	ie.header.length = cpu_to_le16(sizeof(ie));
	ie.header.key_length = cpu_to_le16(sizeof(GUID));
	ie.key = note->guid;
	ie.data.mft_reference = MK_LE_MREF(note->mft_no, seq_no);
	memcpy(ie.data.extended_info, note->ext, sizeof(note->ext));
	ntfs_index_ctx_reinit(xo);
	return ntfs_ie_add(xo, (INDEX_ENTRY *)&ie);
}

static void ntfsck_check_object_id_index(ntfs_volume *vol)
{
	ntfs_inode *ni, *dir_ni;
	ntfs_index_context *xo;
	INDEX_ENTRY *ie;
	GUID key;
	GUID *stale = NULL;
	size_t nr_stale = 0, alloc_stale = 0, i;
	problem_context_t pctx = {0, };
	u64 inum;

	if (vol->major_ver < 3)
		goto out_notes;
	dir_ni = ntfs_inode_open(vol, FILE_Extend);
	if (!dir_ni)
		goto out_notes;
	inum = ntfs_inode_lookup_by_mbsname(dir_ni, "$ObjId");
	ntfs_inode_close(dir_ni);
	if (inum == (u64)-1)
		goto out_notes;
	ni = ntfs_inode_open(vol, inum);
	if (!ni)
		goto out_notes;
	xo = ntfs_index_ctx_get(ni, NTFS_INDEX_O, 2);
	if (!xo) {
		ntfs_inode_close(ni);
		goto out_notes;
	}

	memset(&key, 0, sizeof(key));
	if (ntfs_index_lookup(&key, sizeof(key), xo) && errno != ENOENT)
		goto out;

	ie = xo->entry;
	if (ie && (ie->ie_flags & INDEX_ENTRY_END))
		ie = ntfs_index_next(ie, xo);

	while (ie) {
		u64 mref = 0;
		BOOL bad;

		if (le16_to_cpu(ie->key_length) != sizeof(GUID)) {
			ie = ntfs_index_next(ie, xo);
			continue;
		}
		bad = le16_to_cpu(ie->data_length) < sizeof(leMFT_REF) ||
			le16_to_cpu(ie->data_offset) +
			le16_to_cpu(ie->data_length) > le16_to_cpu(ie->length);
		memcpy(&key, &ie->key, sizeof(key));
		if (!bad)
			mref = le64_to_cpu(*(leMFT_REF *)((u8 *)ie +
					le16_to_cpu(ie->data_offset)));
		if (bad || !ntfsck_objid_entry_backed(vol, &key, mref)) {
			if (nr_stale == alloc_stale) {
				GUID *tmp;

				alloc_stale = alloc_stale ? alloc_stale * 2 : 16;
				tmp = ntfs_realloc(stale,
						alloc_stale * sizeof(*stale));
				if (!tmp)
					break;
				stale = tmp;
			}
			stale[nr_stale++] = key;
		}
		ie = ntfs_index_next(ie, xo);
	}

	for (i = 0; i < nr_stale; i++) {
		pctx.inum = inum;
		fsck_err_found();
		if (!ntfs_fix_problem(vol, PR_OBJID_ENTRY_STALE, &pctx))
			continue;
		ntfs_index_ctx_reinit(xo);
		if (!ntfs_index_lookup(&stale[i], sizeof(stale[i]), xo) &&
				!ntfs_index_rm(xo))
			fsck_err_fixed();
	}

	qsort(objid_notes, nr_objid_notes, sizeof(*objid_notes),
			ntfsck_objid_note_cmp);
	for (i = 0; i < nr_objid_notes; i++) {
		struct ntfsck_objid_note *note = &objid_notes[i];
		ntfs_inode *fni;

		if (i + 1 < nr_objid_notes &&
				objid_notes[i + 1].mft_no == note->mft_no)
			continue;
		u64 mref;
		u16 seq_no;

		fni = ntfs_inode_open(vol, note->mft_no);
		if (!fni)
			continue;
		seq_no = le16_to_cpu(fni->mrec->sequence_number);
		pctx.inum = note->mft_no;
		pctx.ni = fni;

		ntfs_index_ctx_reinit(xo);
		if (!ntfs_index_lookup(&note->guid, sizeof(GUID), xo)) {
			INDEX_ENTRY *e = xo->entry;

			if (le16_to_cpu(e->data_length) < sizeof(leMFT_REF) ||
					le16_to_cpu(e->data_offset) +
					le16_to_cpu(e->data_length) >
					le16_to_cpu(e->length)) {
				pctx.ni = NULL;
				ntfs_inode_close(fni);
				continue;
			}
			mref = le64_to_cpu(*(leMFT_REF *)((u8 *)e +
					le16_to_cpu(e->data_offset)));
			if (MREF(mref) != note->mft_no) {
				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_OBJID_DUPLICATE,
							&pctx) &&
						!ntfsck_remove_object_id_attr(fni))
					fsck_err_fixed();
			}
		} else if (errno == ENOENT) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_OBJID_ENTRY_MISSING,
						&pctx) &&
					!ntfsck_add_objid_entry(xo, note, seq_no))
				fsck_err_fixed();
		}
		pctx.ni = NULL;
		ntfs_inode_close(fni);
	}
out:
	free(stale);
	ntfs_index_ctx_put(xo);
	ntfs_inode_close(ni);
out_notes:
	ntfsck_clear_objid_notes();
}

struct ntfsck_extend_file {
	const char *name;
	ntfschar *index_name[2];
	COLLATION_RULES collation[2];
	int nr_indexes;
	BOOL create;
};

static const struct ntfsck_extend_file ntfsck_extend_files[] = {
	{ "$ObjId", { NTFS_INDEX_O }, { COLLATION_NTOFS_ULONGS }, 1, TRUE },
	{ "$Quota", { NTFS_INDEX_Q, NTFS_INDEX_O },
		{ COLLATION_NTOFS_ULONG, COLLATION_NTOFS_SID }, 2, TRUE },
	{ "$Reparse", { NTFS_INDEX_R }, { COLLATION_NTOFS_ULONGS }, 1, TRUE },
	{ "$UsnJrnl", { NULL }, { 0 }, 0, FALSE },
};

#define NTFSCK_EXTEND_QUOTA	1
#define NTFSCK_NR_EXTEND_FILES \
	(int)(sizeof(ntfsck_extend_files) / sizeof(ntfsck_extend_files[0]))

struct ntfsck_extend_entry {
	u64 mref;
	int file;
	BOOL exact;
	u16 key_len;
	FILE_NAME_ATTR *key;
};

static ntfs_inode *ntfsck_recreate_extend_dir(ntfs_volume *vol)
{
	const FILE_ATTR_FLAGS attrs = FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM;
	ntfs_inode *ni, *root_ni;
	ntfs_index_context *ictx;
	STANDARD_INFORMATION si;
	FILE_NAME_ATTR *fn = NULL;
	ntfschar *name = NULL;
	MFT_RECORD *m;
	int name_len, fn_len;
	BOOL indexed;

	root_ni = ntfsck_open_inode(vol, FILE_root);
	m = ntfs_calloc(vol->mft_record_size);
	ni = ntfs_inode_allocate(vol);
	name_len = ntfs_mbstoucs("$Extend", &name);
	if (!root_ni || !m || !ni || name_len < 0 ||
			ntfs_mft_record_layout(vol, FILE_Extend, m)) {
		free(m);
		free(ni);
		ni = NULL;
		goto out;
	}
	m->sequence_number = const_cpu_to_le16(FILE_Extend);
	m->flags = MFT_RECORD_IN_USE | MFT_RECORD_IS_DIRECTORY;
	m->link_count = const_cpu_to_le16(1);
	ni->mft_no = FILE_Extend;
	ni->mrec = m;
	ni->flags = attrs;
	ni->creation_time = ni->last_data_change_time =
		ni->last_mft_change_time = ni->last_access_time =
		ntfs_current_time();
	ntfs_inode_mark_dirty(ni);

	memset(&si, 0, sizeof(si));
	si.creation_time = ni->creation_time;
	si.last_data_change_time = ni->last_data_change_time;
	si.last_mft_change_time = ni->last_mft_change_time;
	si.last_access_time = ni->last_access_time;
	si.file_attributes = attrs;
	if (vol->secure_ni)
		si.security_id = vol->secure_ni->security_id;
	ni->security_id = si.security_id;
	set_nino_flag(ni, v3_Extensions);
	if (ntfs_attr_add(ni, AT_STANDARD_INFORMATION, AT_UNNAMED, 0,
				(u8 *)&si, sizeof(si)) ||
			(!si.security_id && ntfs_sd_add_everyone(ni)))
		goto err;
	fn_len = sizeof(FILE_NAME_ATTR) + name_len * sizeof(ntfschar);
	fn = ntfs_calloc(fn_len);
	if (!fn)
		goto err;
	fn->parent_directory = MK_LE_MREF(FILE_root,
			le16_to_cpu(root_ni->mrec->sequence_number));
	fn->creation_time = ni->creation_time;
	fn->last_data_change_time = ni->last_data_change_time;
	fn->last_mft_change_time = ni->last_mft_change_time;
	fn->last_access_time = ni->last_access_time;
	fn->file_attributes = attrs | FILE_ATTR_I30_INDEX_PRESENT;
	fn->file_name_length = name_len;
	fn->file_name_type = FILE_NAME_WIN32_AND_DOS;
	memcpy(fn->file_name, name, name_len * sizeof(ntfschar));
	if (ntfs_attr_add(ni, AT_FILE_NAME, AT_UNNAMED, 0, (u8 *)fn, fn_len) ||
			ntfsck_create_empty_index_root(ni, NTFS_INDEX_I30, 4,
				AT_FILE_NAME, COLLATION_FILE_NAME) ||
			ntfs_inode_sync(ni))
		goto err;

	ictx = ntfs_index_ctx_get(root_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		goto err;
	indexed = !ntfs_index_lookup(fn, fn_len, ictx);
	ntfs_index_ctx_put(ictx);
	if (!indexed && ntfs_index_add_filename(root_ni, fn,
				MK_MREF(FILE_Extend, FILE_Extend)))
		goto err;
	ntfsck_set_mft_record_bitmap(ni, TRUE);
	check_mftrec_in_use(vol, FILE_Extend, 1);
	goto out;
err:
	NInoClearDirty(ni);
	ntfs_inode_close(ni);
	ni = NULL;
out:
	ntfsck_close_inode(root_ni);
	free(fn);
	free(name);
	return ni;
}

static void ntfsck_check_extend_dir(ntfs_volume *vol)
{
	ntfs_inode *ni;
	problem_context_t pctx = {0, };
	MFT_RECORD *m;
	BOOL unused;

	if (vol->major_ver < 3)
		return;
	ni = ntfsck_open_inode(vol, FILE_Extend);
	if (!ni) {
		m = ntfs_malloc(vol->mft_record_size);
		unused = m && !ntfs_mft_record_read(vol, FILE_Extend, m) &&
			(!ntfs_is_file_record(m->magic) ||
			 !(m->flags & MFT_RECORD_IN_USE));
		free(m);
		if (!unused)
			return;
		fsck_err_found();
		if (!ntfs_fix_problem(vol, PR_EXTEND_MISSING, &pctx))
			return;
		ni = ntfsck_recreate_extend_dir(vol);
		if (!ni)
			return;
		fsck_err_fixed();
	}
	if (ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_I30, 4))
		goto out;
	pctx.ni = ni;
	fsck_err_found();
	if (ntfs_fix_problem(vol, PR_EXTEND_NOT_DIRECTORY, &pctx) &&
			!ntfsck_create_empty_index_root(ni, NTFS_INDEX_I30, 4,
				AT_FILE_NAME, COLLATION_FILE_NAME)) {
		ni->mrec->flags |= MFT_RECORD_IS_DIRECTORY;
		ntfs_inode_mark_dirty(ni);
		fsck_err_fixed();
	}
out:
	ntfsck_close_inode(ni);
}

static int ntfsck_collect_extend_entries(ntfs_inode *ext_ni,
		struct ntfsck_extend_entry **entries)
{
	ntfs_volume *vol = ext_ni->vol;
	ntfs_index_context *ictx;
	ntfschar *names[NTFSCK_NR_EXTEND_FILES];
	int name_lens[NTFSCK_NR_EXTEND_FILES];
	struct ntfsck_extend_entry *list = NULL, *tmp;
	FILE_NAME_ATTR start;
	INDEX_ENTRY *ie;
	int nr = 0, i;

	memset(names, 0, sizeof(names));
	for (i = 0; i < NTFSCK_NR_EXTEND_FILES; i++) {
		name_lens[i] = ntfs_mbstoucs(ntfsck_extend_files[i].name,
				&names[i]);
		if (name_lens[i] < 0)
			goto err;
	}
	ictx = ntfs_index_ctx_get(ext_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		goto err;
	memset(&start, 0, sizeof(start));
	if (ntfs_index_lookup(&start, sizeof(start), ictx) && errno != ENOENT) {
		ntfs_index_ctx_put(ictx);
		goto err;
	}
	ie = ictx->entry;
	if (ie && (ie->ie_flags & INDEX_ENTRY_END))
		ie = ntfs_index_next(ie, ictx);
	for (; ie; ie = ntfs_index_next(ie, ictx)) {
		FILE_NAME_ATTR *fn = &ie->key.file_name;
		u16 key_len = le16_to_cpu(ie->key_length);

		if (key_len < sizeof(FILE_NAME_ATTR) ||
				key_len < sizeof(FILE_NAME_ATTR) +
				fn->file_name_length * sizeof(ntfschar) ||
				fn->file_name_type == FILE_NAME_DOS)
			continue;
		for (i = 0; i < NTFSCK_NR_EXTEND_FILES; i++)
			if (ntfs_names_are_equal(fn->file_name,
					fn->file_name_length, names[i],
					name_lens[i], IGNORE_CASE, vol->upcase,
					vol->upcase_len))
				break;
		if (i == NTFSCK_NR_EXTEND_FILES)
			continue;
		tmp = ntfs_realloc(list, (nr + 1) * sizeof(*list));
		if (!tmp)
			break;
		list = tmp;
		list[nr].key = ntfs_malloc(key_len);
		if (!list[nr].key)
			break;
		memcpy(list[nr].key, fn, key_len);
		list[nr].key_len = key_len;
		list[nr].mref = le64_to_cpu(ie->indexed_file);
		list[nr].file = i;
		list[nr].exact = fn->file_name_length == name_lens[i] &&
			!memcmp(fn->file_name, names[i],
					name_lens[i] * sizeof(ntfschar));
		nr++;
	}
	ntfs_index_ctx_put(ictx);
	for (i = 0; i < NTFSCK_NR_EXTEND_FILES; i++)
		free(names[i]);
	*entries = list;
	return nr;
err:
	for (i = 0; i < NTFSCK_NR_EXTEND_FILES; i++)
		free(names[i]);
	return -1;
}

static int ntfsck_extend_file_score(ntfs_inode *ni,
		const struct ntfsck_extend_file *f)
{
	ntfschar J[2] = { const_cpu_to_le16('$'), const_cpu_to_le16('J') };
	int i, found = 0;

	if (ni->mrec->base_mft_record ||
			(ni->mrec->flags & MFT_RECORD_IS_DIRECTORY))
		return -1;
	if (!f->nr_indexes)
		return ntfs_attr_exist(ni, AT_DATA, J, 2) ? 2 : 0;
	for (i = 0; i < f->nr_indexes; i++)
		if (ntfs_attr_exist(ni, AT_INDEX_ROOT, f->index_name[i], 2))
			found++;
	return found == f->nr_indexes ? 2 : found ? 1 : 0;
}

static void ntfsck_check_extend_file_indexes(ntfs_inode *ni,
		const struct ntfsck_extend_file *f)
{
	problem_context_t pctx = {0, };
	int i;

	for (i = 0; i < f->nr_indexes; i++) {
		if (ntfs_attr_exist(ni, AT_INDEX_ROOT, f->index_name[i], 2))
			continue;
		pctx.ni = ni;
		pctx.filename = (char *)f->name;
		fsck_err_found();
		if (ntfs_fix_problem(ni->vol, PR_EXTEND_FILE_INDEX_MISSING,
					&pctx) &&
				!ntfsck_create_empty_index_root(ni,
					f->index_name[i], 2, AT_UNUSED,
					f->collation[i]))
			fsck_err_fixed();
	}
}

static void ntfsck_check_extend_file_flags(ntfs_inode *ni,
		const struct ntfsck_extend_file *f)
{
	const MFT_RECORD_FLAGS rec_flags = MFT_RECORD_IS_4 |
		MFT_RECORD_IS_VIEW_INDEX;
	const FILE_ATTR_FLAGS attrs = FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM;
	ntfs_attr_search_ctx *ctx;
	problem_context_t pctx = {0, };

	if (!f->nr_indexes)
		return;
	if ((ni->mrec->flags & rec_flags) == rec_flags &&
			(ni->flags & attrs) == attrs)
		return;
	pctx.ni = ni;
	pctx.filename = (char *)f->name;
	fsck_err_found();
	if (!ntfs_fix_problem(ni->vol, PR_EXTEND_FILE_FLAGS, &pctx))
		return;
	ni->mrec->flags |= rec_flags;
	ni->flags |= attrs;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	while (ctx && !ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, ctx))
		((FILE_NAME_ATTR *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->value_offset)))->file_attributes
			|= attrs;
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	NInoFileNameSetDirty(ni);
	ntfs_inode_mark_dirty(ni);
	fsck_err_fixed();
}

static void ntfsck_release_inode(ntfs_inode *ni)
{
	ntfs_volume *vol = ni->vol;
	ntfs_attr_search_ctx *ctx;
	u64 *extents = NULL;
	u64 mft_no = ni->mft_no;
	int nr_extents = 0, i;

	if (ni->nr_extents > 0) {
		extents = ntfs_malloc(ni->nr_extents * sizeof(*extents));
		if (extents) {
			nr_extents = ni->nr_extents;
			for (i = 0; i < nr_extents; i++)
				extents[i] = ni->extent_nis[i]->mft_no;
		}
	}
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	while (ctx && !ntfs_attrs_walk(ctx)) {
		runlist *rl;

		if (!ctx->attr->non_resident)
			continue;
		rl = ntfs_mapping_pairs_decompress(vol, ctx->attr, NULL);
		if (rl) {
			ntfs_cluster_free_from_rl(vol, rl);
			free(rl);
		}
	}
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	ntfsck_close_inode(ni);
	ntfsck_delete_orphaned_mft(vol, mft_no);
	for (i = 0; i < nr_extents; i++)
		ntfsck_delete_orphaned_mft(vol, extents[i]);
	free(extents);
}

static int ntfsck_unlink_extend_entry(ntfs_inode *ext_ni,
		struct ntfsck_extend_entry *e, ntfs_inode *ni, BOOL may_release)
{
	ntfs_index_context *ictx;
	ntfs_attr_search_ctx *ctx;
	BOOL found = FALSE;
	int ret = STATUS_ERROR;
	int links;

	ictx = ntfs_index_ctx_get(ext_ni, NTFS_INDEX_I30, 4);
	if (ictx) {
		if (!ntfs_index_lookup(e->key, e->key_len, ictx) &&
				le64_to_cpu(ictx->entry->indexed_file) ==
				e->mref && !ntfs_index_rm(ictx))
			ret = STATUS_OK;
		ntfs_index_ctx_put(ictx);
	}
	if (ret || !ni) {
		ntfsck_close_inode(ni);
		return ret;
	}

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx) {
		ntfsck_close_inode(ni);
		return STATUS_ERROR;
	}
	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		FILE_NAME_ATTR *fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));

		if (MREF_LE(fn->parent_directory) != FILE_Extend ||
				fn->file_name_length !=
				e->key->file_name_length ||
				memcmp(fn->file_name, e->key->file_name,
					fn->file_name_length *
					sizeof(ntfschar)))
			continue;
		found = TRUE;
		break;
	}
	links = le16_to_cpu(ni->mrec->link_count);
	if (found && links > 1)
		ret = ntfsck_remove_filename(ni, ctx);
	ntfs_attr_put_search_ctx(ctx);
	if (found && links <= 1 && may_release)
		ntfsck_release_inode(ni);
	else
		ntfsck_close_inode(ni);
	return ret;
}

static ntfs_inode *ntfsck_create_extend_file(ntfs_inode *ext_ni,
		const struct ntfsck_extend_file *f)
{
	ntfs_volume *vol = ext_ni->vol;
	const FILE_ATTR_FLAGS attrs = FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM |
		FILE_ATTR_ARCHIVE | FILE_ATTR_VIEW_INDEX_PRESENT;
	STANDARD_INFORMATION si;
	FILE_NAME_ATTR *fn = NULL;
	ntfschar *name = NULL;
	ntfs_inode *ni;
	u64 mft_no;
	int name_len, fn_len, i;

	name_len = ntfs_mbstoucs(f->name, &name);
	if (name_len < 0)
		return NULL;
	ni = ntfs_mft_record_alloc(vol, NULL);
	if (!ni)
		goto err;
	memset(&si, 0, sizeof(si));
	si.creation_time = ni->creation_time;
	si.last_data_change_time = ni->last_data_change_time;
	si.last_mft_change_time = ni->last_mft_change_time;
	si.last_access_time = ni->last_access_time;
	si.file_attributes = attrs;
	si.security_id = ext_ni->security_id;
	ni->flags = attrs;
	ni->security_id = si.security_id;
	set_nino_flag(ni, v3_Extensions);
	if (ntfs_attr_add(ni, AT_STANDARD_INFORMATION, AT_UNNAMED, 0,
				(u8 *)&si, sizeof(si)))
		goto err_free;
	if (!si.security_id && ntfs_sd_add_everyone(ni))
		goto err_free;
	fn_len = sizeof(FILE_NAME_ATTR) + name_len * sizeof(ntfschar);
	fn = ntfs_calloc(fn_len);
	if (!fn)
		goto err_free;
	fn->parent_directory = MK_LE_MREF(FILE_Extend,
			le16_to_cpu(ext_ni->mrec->sequence_number));
	fn->creation_time = ni->creation_time;
	fn->last_data_change_time = ni->last_data_change_time;
	fn->last_mft_change_time = ni->last_mft_change_time;
	fn->last_access_time = ni->last_access_time;
	fn->file_attributes = attrs;
	fn->file_name_length = name_len;
	fn->file_name_type = FILE_NAME_WIN32_AND_DOS;
	memcpy(fn->file_name, name, name_len * sizeof(ntfschar));
	if (ntfs_attr_add(ni, AT_FILE_NAME, AT_UNNAMED, 0, (u8 *)fn, fn_len))
		goto err_free;
	for (i = 0; i < f->nr_indexes; i++)
		if (ntfsck_create_empty_index_root(ni, f->index_name[i], 2,
					AT_UNUSED, f->collation[i]))
			goto err_free;
	ni->mrec->link_count = const_cpu_to_le16(1);
	ni->mrec->flags |= MFT_RECORD_IS_4 | MFT_RECORD_IS_VIEW_INDEX;
	ntfs_inode_mark_dirty(ni);
	if (ntfs_inode_sync(ni) ||
			ntfs_index_add_filename(ext_ni, fn, MK_MREF(ni->mft_no,
					le16_to_cpu(ni->mrec->sequence_number))))
		goto err_free;
	ntfs_dir_forget_missing_names(ext_ni);
	ntfsck_set_mft_record_bitmap(ni, TRUE);
	check_mftrec_in_use(vol, ni->mft_no, 1);
	free(fn);
	free(name);
	return ni;
err_free:
	ntfs_log_perror("Failed to create $Extend/%s", f->name);
	mft_no = ni->mft_no;
	ntfs_inode_close(ni);
	ntfsck_delete_orphaned_mft(vol, mft_no);
	free(fn);
err:
	free(name);
	return NULL;
}

struct ntfsck_quota_owner {
	u32 owner_id;
	int sid_len;
	SID *sid;
	BOOL gone;
};

static void ntfsck_free_quota_owners(struct ntfsck_quota_owner *list, int nr)
{
	int i;

	for (i = 0; i < nr; i++)
		free(list[i].sid);
	free(list);
}

static int ntfsck_add_quota_owner(struct ntfsck_quota_owner **list, int *nr,
		u32 owner_id, const SID *sid, int sid_len)
{
	struct ntfsck_quota_owner *tmp;

	tmp = ntfs_realloc(*list, (*nr + 1) * sizeof(**list));
	if (!tmp)
		return -1;
	*list = tmp;
	tmp[*nr].owner_id = owner_id;
	tmp[*nr].sid_len = sid_len;
	tmp[*nr].gone = FALSE;
	tmp[*nr].sid = ntfs_malloc(sid_len);
	if (!tmp[*nr].sid)
		return -1;
	memcpy(tmp[*nr].sid, sid, sid_len);
	(*nr)++;
	return 0;
}

static const SID *ntfsck_entry_sid(INDEX_ENTRY *ie, const u8 *p, int len,
		int *sid_len)
{
	const SID *sid = (const SID *)p;

	if (len < 8 || p + len > (u8 *)ie + le16_to_cpu(ie->length))
		return NULL;
	*sid_len = 8 + 4 * sid->sub_authority_count;
	if (*sid_len > len || !ntfs_valid_sid(sid))
		return NULL;
	return sid;
}

static int ntfsck_collect_quota(ntfs_inode *ni,
		struct ntfsck_quota_owner **q, int *nr_q,
		struct ntfsck_quota_owner **o, int *nr_o, BOOL *has_defaults)
{
	ntfs_index_context *ictx;
	INDEX_ENTRY *ie;
	u8 start[8];
	int ret = -1;

	memset(start, 0, sizeof(start));
	*has_defaults = FALSE;
	ictx = ntfs_index_ctx_get(ni, NTFS_INDEX_Q, 2);
	if (!ictx)
		return -1;
	if (ntfs_index_lookup(start, sizeof(le32), ictx) && errno != ENOENT)
		goto out;
	ie = ictx->entry;
	if (ie && (ie->ie_flags & INDEX_ENTRY_END))
		ie = ntfs_index_next(ie, ictx);
	for (; ie; ie = ntfs_index_next(ie, ictx)) {
		u16 off = le16_to_cpu(ie->data_offset);
		u16 len = le16_to_cpu(ie->data_length);
		u32 id;
		const SID *sid;
		int sid_len;

		if (le16_to_cpu(ie->key_length) != sizeof(le32))
			continue;
		id = le32_to_cpu(ie->key.owner_id);
		if (ie->key.owner_id == QUOTA_DEFAULTS_ID)
			*has_defaults = TRUE;
		if (id < le32_to_cpu(QUOTA_FIRST_USER_ID) ||
				len <= offsetof(QUOTA_CONTROL_ENTRY, sid))
			continue;
		sid = ntfsck_entry_sid(ie, (u8 *)ie + off +
				offsetof(QUOTA_CONTROL_ENTRY, sid),
				len - offsetof(QUOTA_CONTROL_ENTRY, sid),
				&sid_len);
		if (sid && ntfsck_add_quota_owner(q, nr_q, id, sid, sid_len))
			goto out;
		if (sid && (((QUOTA_CONTROL_ENTRY *)((u8 *)ie + off))->flags &
					QUOTA_FLAG_ID_DELETED))
			(*q)[*nr_q - 1].gone = TRUE;
	}
	ntfs_index_ctx_put(ictx);

	ictx = ntfs_index_ctx_get(ni, NTFS_INDEX_O, 2);
	if (!ictx)
		return -1;
	if (ntfs_index_lookup(start, sizeof(start), ictx) && errno != ENOENT)
		goto out;
	ie = ictx->entry;
	if (ie && (ie->ie_flags & INDEX_ENTRY_END))
		ie = ntfs_index_next(ie, ictx);
	for (; ie; ie = ntfs_index_next(ie, ictx)) {
		u16 key_len = le16_to_cpu(ie->key_length);
		u16 off = le16_to_cpu(ie->data_offset);
		const SID *sid;
		int sid_len;

		sid = ntfsck_entry_sid(ie, (u8 *)&ie->key, key_len, &sid_len);
		if (!sid || sid_len != key_len ||
				le16_to_cpu(ie->data_length) < sizeof(le32) ||
				off + sizeof(le32) > le16_to_cpu(ie->length))
			continue;
		if (ntfsck_add_quota_owner(o, nr_o,
				le32_to_cpup((le32 *)((u8 *)ie + off)),
				sid, sid_len))
			goto out;
	}
	ret = 0;
out:
	ntfs_index_ctx_put(ictx);
	return ret;
}

static int ntfsck_insert_quota_defaults(ntfs_inode *ni, QUOTA_FLAGS flags)
{
	ntfs_index_context *ictx;
	struct {
		INDEX_ENTRY_HEADER header;
		le32 owner_id;
		QUOTA_CONTROL_ENTRY data;
	} __attribute__((__packed__, aligned(8))) ie;
	int ret;

	memset(&ie, 0, sizeof(ie));
	ie.header.data_offset = cpu_to_le16(offsetof(typeof(ie), data));
	ie.header.data_length = cpu_to_le16(offsetof(QUOTA_CONTROL_ENTRY, sid));
	ie.header.length = cpu_to_le16((offsetof(typeof(ie), data) +
			offsetof(QUOTA_CONTROL_ENTRY, sid) + 7) & ~7);
	ie.header.key_length = cpu_to_le16(sizeof(le32));
	ie.owner_id = QUOTA_DEFAULTS_ID;
	ie.data.version = const_cpu_to_le32(2);
	ie.data.flags = QUOTA_FLAG_DEFAULT_LIMITS | flags;
	ie.data.change_time = ntfs_current_time();
	ie.data.threshold = const_cpu_to_sle64(-1);
	ie.data.limit = const_cpu_to_sle64(-1);
	ictx = ntfs_index_ctx_get(ni, NTFS_INDEX_Q, 2);
	if (!ictx)
		return -1;
	ret = ntfs_ie_add(ictx, (INDEX_ENTRY *)&ie);
	ntfs_index_ctx_put(ictx);
	return ret;
}

static int ntfsck_insert_quota_owner(ntfs_inode *ni,
		const struct ntfsck_quota_owner *q)
{
	ntfs_index_context *ictx;
	INDEX_ENTRY *ie;
	u16 off = sizeof(INDEX_ENTRY_HEADER) + q->sid_len;
	u16 len = (off + sizeof(QUOTA_O_INDEX_DATA) + 7) & ~7;
	QUOTA_O_INDEX_DATA *data;
	int ret;

	ie = ntfs_calloc(len);
	if (!ie)
		return -1;
	ie->data_offset = cpu_to_le16(off);
	ie->data_length = cpu_to_le16(sizeof(le32));
	ie->length = cpu_to_le16(len);
	ie->key_length = cpu_to_le16(q->sid_len);
	memcpy(&ie->key, q->sid, q->sid_len);
	data = (QUOTA_O_INDEX_DATA *)((u8 *)ie + off);
	data->owner_id = cpu_to_le32(q->owner_id);
	data->unknown = const_cpu_to_le32(32);
	ret = -1;
	ictx = ntfs_index_ctx_get(ni, NTFS_INDEX_O, 2);
	if (ictx) {
		ret = ntfs_ie_add(ictx, ie);
		ntfs_index_ctx_put(ictx);
	}
	free(ie);
	return ret;
}

static int ntfsck_remove_quota_owner(ntfs_inode *ni,
		const struct ntfsck_quota_owner *o)
{
	ntfs_index_context *ictx;
	int ret = -1;

	ictx = ntfs_index_ctx_get(ni, NTFS_INDEX_O, 2);
	if (!ictx)
		return -1;
	if (!ntfs_index_lookup(o->sid, o->sid_len, ictx))
		ret = ntfs_index_rm(ictx);
	ntfs_index_ctx_put(ictx);
	return ret;
}

static int ntfsck_set_quota_out_of_date(ntfs_inode *ni)
{
	ntfs_index_context *ictx;
	QUOTA_CONTROL_ENTRY *qce;
	le32 id = QUOTA_DEFAULTS_ID;
	int ret = -1;

	ictx = ntfs_index_ctx_get(ni, NTFS_INDEX_Q, 2);
	if (!ictx)
		return -1;
	if (!ntfs_index_lookup(&id, sizeof(id), ictx) &&
			le16_to_cpu(ictx->entry->data_length) >=
			offsetof(QUOTA_CONTROL_ENTRY, bytes_used)) {
		qce = (QUOTA_CONTROL_ENTRY *)((u8 *)ictx->entry +
				le16_to_cpu(ictx->entry->data_offset));
		if (!(qce->flags & QUOTA_FLAG_OUT_OF_DATE)) {
			qce->flags |= QUOTA_FLAG_OUT_OF_DATE;
			ntfs_index_entry_mark_dirty(ictx);
		}
		ret = 0;
	}
	ntfs_index_ctx_put(ictx);
	return ret;
}

static BOOL ntfsck_quota_sid_equal(const struct ntfsck_quota_owner *a,
		const struct ntfsck_quota_owner *b)
{
	return a->sid_len == b->sid_len && !memcmp(a->sid, b->sid, a->sid_len);
}

static void ntfsck_check_quota(ntfs_inode *ni, BOOL changed)
{
	ntfs_volume *vol = ni->vol;
	struct ntfsck_quota_owner *q = NULL, *o = NULL;
	int nr_q = 0, nr_o = 0, i, j;
	ntfs_attr_search_ctx *ctx;
	ntfschar *unknown[8];
	u8 unknown_len[8];
	int nr_unknown = 0;
	BOOL has_defaults;
	problem_context_t pctx = {0, };

	pctx.ni = ni;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	while (ctx && nr_unknown < 8 && !ntfs_attr_lookup(AT_INDEX_ROOT, NULL,
				0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		ATTR_RECORD *a = ctx->attr;
		ntfschar *name = (ntfschar *)((u8 *)a +
				le16_to_cpu(a->name_offset));

		if (a->name_length == 2 &&
				(!memcmp(name, NTFS_INDEX_Q, 4) ||
				 !memcmp(name, NTFS_INDEX_O, 4)))
			continue;
		unknown[nr_unknown] = ntfs_malloc(a->name_length *
				sizeof(ntfschar));
		if (!unknown[nr_unknown])
			break;
		memcpy(unknown[nr_unknown], name,
				a->name_length * sizeof(ntfschar));
		unknown_len[nr_unknown++] = a->name_length;
	}
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	for (i = 0; i < nr_unknown; i++) {
		static const ATTR_TYPES types[] = { AT_INDEX_ROOT,
			AT_INDEX_ALLOCATION, AT_BITMAP };
		char *name = NULL;
		BOOL removed = TRUE;

		if (ntfs_ucstombs(unknown[i], unknown_len[i], &name, 0) < 0)
			name = NULL;
		pctx.filename = name ? name : "?";
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_QUOTA_UNKNOWN_INDEX, &pctx)) {
			for (j = 0; j < 3; j++) {
				ntfs_attr *na = ntfs_attr_open(ni, types[j],
						unknown[i], unknown_len[i]);

				if (!na)
					continue;
				if (ntfs_attr_rm(na))
					removed = FALSE;
				ntfs_attr_close(na);
			}
			if (removed) {
				changed = TRUE;
				fsck_err_fixed();
			}
		}
		free(name);
		free(unknown[i]);
	}
	pctx.filename = NULL;

	if (ntfsck_collect_quota(ni, &q, &nr_q, &o, &nr_o, &has_defaults))
		goto out;

	if (!has_defaults) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_QUOTA_DEFAULTS_MISSING, &pctx) &&
				!ntfsck_insert_quota_defaults(ni, 0)) {
			changed = TRUE;
			fsck_err_fixed();
		}
	}

	for (i = 0; i < nr_o; i++) {
		for (j = 0; j < nr_q; j++)
			if (q[j].owner_id == o[i].owner_id)
				break;
		if (j < nr_q && ntfsck_quota_sid_equal(&q[j], &o[i]))
			continue;
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_QUOTA_OWNER_STALE, &pctx) &&
				!ntfsck_remove_quota_owner(ni, &o[i])) {
			o[i].gone = TRUE;
			changed = TRUE;
			fsck_err_fixed();
		}
	}

	for (i = 0; i < nr_q; i++) {
		if (q[i].gone)
			continue;
		for (j = 0; j < nr_o; j++)
			if (!o[j].gone && ntfsck_quota_sid_equal(&q[i], &o[j]))
				break;
		if (j < nr_o)
			continue;
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_QUOTA_OWNER_MISSING, &pctx) &&
				!ntfsck_insert_quota_owner(ni, &q[i])) {
			changed = TRUE;
			fsck_err_fixed();
		}
	}
out:
	if (changed && ntfsck_set_quota_out_of_date(ni)) {
		ntfs_log_error("Unable to set the quota out of date flag.\n");
		fsck_err_found();
	}
	ntfsck_free_quota_owners(q, nr_q);
	ntfsck_free_quota_owners(o, nr_o);
}

static void ntfsck_check_extend_files(ntfs_volume *vol)
{
	struct ntfsck_extend_entry *entries = NULL;
	ntfs_inode *ext_ni, *quota_ni = NULL;
	BOOL quota_created = FALSE;
	int nr, i, f;
	problem_context_t pctx = {0, };

	if (vol->major_ver < 3 || preserve_existing_allocations)
		return;
	ext_ni = ntfsck_open_inode(vol, FILE_Extend);
	if (!ext_ni)
		return;
	nr = ntfsck_collect_extend_entries(ext_ni, &entries);
	if (nr < 0)
		goto out;

	for (f = 0; f < NTFSCK_NR_EXTEND_FILES; f++) {
		const struct ntfsck_extend_file *file = &ntfsck_extend_files[f];
		int kept = -1, best = -1, count = 0;

		for (i = 0; i < nr; i++) {
			ntfs_inode *ni;
			int score;

			if (entries[i].file != f)
				continue;
			count++;
			ni = ntfsck_open_inode(vol, MREF(entries[i].mref));
			if (!ni)
				continue;
			score = ntfsck_extend_file_score(ni, file);
			if (score > best || (score == best && score >= 0 &&
						entries[i].exact &&
						!entries[kept].exact)) {
				kept = i;
				best = score;
			}
			ntfsck_close_inode(ni);
		}
		if (best == 0 && file->create && count > 1)
			kept = -1;

		for (i = 0; i < nr; i++) {
			ntfs_inode *ni;

			if (entries[i].file != f || i == kept)
				continue;
			ni = ntfsck_open_inode(vol, MREF(entries[i].mref));
			pctx.inum = MREF(entries[i].mref);
			pctx.filename = (char *)file->name;
			fsck_err_found();
			if (!ntfs_fix_problem(vol, PR_EXTEND_FILE_EXTRA,
						&pctx))
				ntfsck_close_inode(ni);
			else if (!ntfsck_unlink_extend_entry(ext_ni,
						&entries[i], ni, kept < 0 ||
						MREF(entries[i].mref) !=
						MREF(entries[kept].mref)))
				fsck_err_fixed();
		}

		if (kept >= 0) {
			ntfs_inode *ni;

			ni = ntfsck_open_inode(vol, MREF(entries[kept].mref));
			if (!ni)
				continue;
			ntfsck_check_extend_file_indexes(ni, file);
			ntfsck_check_extend_file_flags(ni, file);
			if (f == NTFSCK_EXTEND_QUOTA)
				quota_ni = ni;
			else
				ntfsck_close_inode_in_dir(ni, ext_ni);
			continue;
		}
		if (!file->create)
			continue;

		pctx.inum = 0;
		pctx.filename = (char *)file->name;
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_EXTEND_FILE_MISSING, &pctx)) {
			ntfs_inode *ni = ntfsck_create_extend_file(ext_ni, file);

			if (ni) {
				fsck_err_fixed();
				if (f == NTFSCK_EXTEND_QUOTA) {
					ntfsck_insert_quota_defaults(ni,
							QUOTA_FLAG_OUT_OF_DATE);
					quota_ni = ni;
					quota_created = TRUE;
				} else {
					ntfsck_close_inode(ni);
				}
			}
		}
	}

	if (quota_ni) {
		ntfsck_check_quota(quota_ni, quota_created);
		ntfsck_close_inode_in_dir(quota_ni, ext_ni);
	}
out:
	for (i = 0; i < nr; i++)
		free(entries[i].key);
	free(entries);
	ntfsck_close_inode(ext_ni);
}

static void ntfsck_recheck_unindexed_reparse(ntfs_volume *vol)
{
	while (!ntfs_list_empty(&ntfsck_unindexed_reparse)) {
		struct ntfsck_deferred_reparse *repair;
		ntfs_inode *ni;

		repair = ntfs_list_entry(ntfsck_unindexed_reparse.next,
				struct ntfsck_deferred_reparse, list);
		ntfs_list_del(&repair->list);
		ni = ntfsck_open_inode(vol, repair->mft_no);
		if (ni && ntfs_reparse_index_check(ni, repair->reparse_tag,
					FALSE) == 1) {
			fsck_err_found();
			missing_reparse_index_entries++;
			ntfs_list_add_tail(&repair->list,
					&ntfsck_deferred_reparse_repairs);
			repair = NULL;
		}
		ntfsck_close_inode(ni);
		free(repair);
	}
}

/*
 * One collected $Extend/$Deleted directory entry: enough to reopen the child
 * and hand its exact name to ntfs_delete().
 */
struct ntfsck_deleted_ent {
	u64 mft_no;
	ntfschar *name;
	int name_len;
	BOOL is_dir;
};

struct ntfsck_deleted_ctx {
	struct ntfsck_deleted_ent *ents;
	int count;
	int alloc;
	u64 dir_mft_no;		/* to recognise the "." self entry */
};

/* Bound the recursion into nested $Deleted subdirectories. */
#define NTFSCK_DELETED_MAX_DEPTH	32

static int ntfsck_purge_deleted_dir(ntfs_volume *vol, u64 dir_mft_no,
		int depth);

/*
 * ntfs_readdir() filldir callback: record every real child of a $Deleted
 * subtree. The synthesized "." / ".." entries and the DOS half of a Win32+DOS
 * pair are skipped -- ntfs_delete() removes the DOS name together with its
 * Win32 name.
 */
static int ntfsck_collect_deleted(void *dirent, const ntfschar *name,
		const int name_len, const int name_type,
		const s64 pos __attribute__((unused)), const MFT_REF mref,
		const unsigned dt_type)
{
	struct ntfsck_deleted_ctx *c = (struct ntfsck_deleted_ctx *)dirent;
	struct ntfsck_deleted_ent *e;

	if (name_type == FILE_NAME_DOS)
		return 0;
	if (MREF(mref) == c->dir_mft_no)
		return 0;
	if (name_len == 1 && le16_to_cpu(name[0]) == '.')
		return 0;
	if (name_len == 2 && le16_to_cpu(name[0]) == '.' &&
			le16_to_cpu(name[1]) == '.')
		return 0;

	if (c->count == c->alloc) {
		int na = c->alloc ? c->alloc * 2 : 16;
		struct ntfsck_deleted_ent *tmp;

		tmp = ntfs_realloc(c->ents, na * sizeof(*tmp));
		if (!tmp)
			return -1;
		c->ents = tmp;
		c->alloc = na;
	}
	e = &c->ents[c->count];
	e->name = ntfs_malloc(name_len * sizeof(ntfschar));
	if (!e->name)
		return -1;
	memcpy(e->name, name, name_len * sizeof(ntfschar));
	e->name_len = name_len;
	e->mft_no = MREF(mref);
	e->is_dir = (dt_type == NTFS_DT_DIR);
	c->count++;
	return 0;
}

/*
 * ntfsck_purge_deleted_dir - remove every child of the directory @dir_mft_no.
 *
 * Deletes each child (recursing into subdirectories first so ntfs_delete()
 * never trips over a non-empty directory), but leaves the directory itself in
 * place; the caller removes it. Enumerate fully before deleting: ntfs_delete()
 * restructures the parent's $I30 tree under the walk.
 */
static int ntfsck_purge_deleted_dir(ntfs_volume *vol, u64 dir_mft_no, int depth)
{
	ntfs_inode *dir_ni, *ni;
	struct ntfsck_deleted_ctx c = { NULL, 0, 0, dir_mft_no };
	problem_context_t pctx = {0, };
	s64 pos;
	int i;

	if (depth > NTFSCK_DELETED_MAX_DEPTH)
		return -1;

	dir_ni = ntfs_inode_open(vol, dir_mft_no);
	if (!dir_ni)
		return -1;
	pos = 0;
	if (ntfs_readdir(dir_ni, &pos, &c, ntfsck_collect_deleted))
		ntfs_log_perror("Failed to enumerate $Deleted inode(%"PRIu64")",
				dir_mft_no);
	ntfs_inode_close(dir_ni);

	ntfs_init_problem_ctx(&pctx, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
	for (i = 0; i < c.count; i++) {
		/* Empty a subdirectory before deleting it. */
		if (c.ents[i].is_dir)
			ntfsck_purge_deleted_dir(vol, c.ents[i].mft_no, depth + 1);

		pctx.inum = c.ents[i].mft_no;
		fsck_err_found();
		if (!ntfs_fix_problem(vol, PR_DELETED_ORPHAN_REMOVE, &pctx))
			continue;

		/* ntfs_delete() closes both inodes, so reopen the parent. */
		ni = ntfs_inode_open(vol, c.ents[i].mft_no);
		if (!ni) {
			ntfs_log_error("Failed to open $Deleted inode(%"PRIu64")\n",
					c.ents[i].mft_no);
			continue;
		}
		dir_ni = ntfs_inode_open(vol, dir_mft_no);
		if (!dir_ni) {
			ntfs_inode_close(ni);
			continue;
		}
		if (ntfs_delete(vol, NULL, ni, dir_ni, c.ents[i].name,
					c.ents[i].name_len))
			ntfs_log_error("Failed to remove $Deleted inode(%"PRIu64")\n",
					c.ents[i].mft_no);
		else
			fsck_err_fixed();
	}

	for (i = 0; i < c.count; i++)
		free(c.ents[i].name);
	free(c.ents);
	return 0;
}

/*
 * ntfsck_empty_deleted_dir - clear out $Extend/$Deleted.
 *
 * The Windows NTFS driver implements POSIX unlink (deleting a file that is
 * still open) by moving the file into the hidden \$Extend\$Deleted directory
 * and freeing it only once the last handle closes. A crash between the move
 * and that final close strands the file there forever: it is unreachable by
 * name yet still consumes its MFT record and clusters. Windows chkdsk empties
 * $Deleted at boot; do the same, so an interrupted POSIX delete does not leak
 * space on a volume the Linux driver (which never uses $Deleted) later mounts.
 *
 * Runs before pass 1 so the freed records and clusters are gone before the
 * bitmaps are rebuilt from them. $Deleted is optional (only newer Windows
 * creates it), so its absence is a no-op. The directory itself is kept.
 */
static void ntfsck_empty_deleted_dir(ntfs_volume *vol)
{
	ntfs_inode *ext_ni;
	u64 inum;

	/* $Extend exists only on NTFS 3.0+. */
	if (vol->major_ver < 3)
		return;

	ext_ni = ntfs_inode_open(vol, FILE_Extend);
	if (!ext_ni)
		return;
	inum = ntfs_inode_lookup_by_mbsname(ext_ni, "$Deleted");
	ntfs_inode_close(ext_ni);
	if (inum == (u64)-1)
		return;			/* no $Deleted -> nothing to clean */

	ntfsck_purge_deleted_dir(vol, inum, 0);
}

static int ntfsck_sparse_compression_unit(ntfs_attr *na, s64 cb_vcn_bytes);

/*
 * ntfsck_check_compressed - validate every compression unit of an inode.
 *
 * Each non-resident compressed $DATA attribute is read one compression unit at
 * a time, which drives the LZNT1 decompressor. A unit that fails to
 * decompress is reported. In salvage-aggressive mode (and when repairs are
 * allowed) the unrecoverable unit is replaced with a sparse hole so that the
 * rest of the file becomes readable instead of the whole file erroring out.
 */
static void ntfsck_check_compressed(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	u8 *buf = NULL;
	s64 buf_size = 0;
	problem_context_t pctx = {0, };

	/*
	 * Decompressing every compression unit of every compressed file is expensive
	 * (Windows volumes compress many files), so this deep pass is opt-in via
	 * salvage-aggressive mode, which is also the only mode that can act on what
	 * it finds.
	 */
	if (!opt_salvage)
		return;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return;

	while (!ntfs_attr_lookup(AT_DATA, NULL, 0, CASE_SENSITIVE, 0, NULL, 0,
				ctx)) {
		ATTR_RECORD *a = ctx->attr;
		ntfschar *name;
		ntfs_attr *na;
		s64 vcn, size, cb_size;

		/* Only non-resident compressed attributes contain CBs. */
		if (!a->non_resident ||
				!(a->flags & ATTR_COMPRESSION_MASK))
			continue;

		name = (ntfschar *)((u8 *)a + le16_to_cpu(a->name_offset));
		na = ntfs_attr_open(ni, AT_DATA,
				a->name_length ? name : AT_UNNAMED,
				a->name_length);
		if (!na)
			continue;

		if (!NAttrCompressed(na) || na->compression_block_size == 0) {
			ntfs_attr_close(na);
			continue;
		}

		cb_size = na->compression_block_size;
		size = na->data_size;

		if (cb_size > buf_size) {
			u8 *nbuf = ntfs_realloc(buf, cb_size);

			if (!nbuf) {
				ntfs_attr_close(na);
				break;
			}
			buf = nbuf;
			buf_size = cb_size;
		}

		for (vcn = 0; vcn < size; vcn += cb_size) {
			s64 want = size - vcn;
			s64 got;

			if (want > cb_size)
				want = cb_size;

			got = ntfs_attr_pread(na, vcn, want, buf);
			if (got == want)
				continue;

			/* This compression unit could not be decompressed. */
			ntfs_init_problem_ctx(&pctx, ni, na, NULL, NULL,
					ni->mrec, a, NULL);
			fsck_err_found();
			ntfs_log_error("Inode(%"PRIu64"): compression unit at "
					"offset %"PRId64" failed to decompress\n",
					ni->mft_no, vcn);
			ntfs_fix_problem(ni->vol, PR_COMPRESSED_UNIT_CORRUPTED,
					&pctx);

			/*
			 * Destructive salvage: turn the dead unit into a hole.
			 * Only under -S, and only if the operator agrees to the
			 * PR_COMPRESSED_UNIT_SPARSED prompt.
			 */
			if (opt_salvage &&
					ntfs_fix_problem(ni->vol,
						PR_COMPRESSED_UNIT_SPARSED, &pctx)) {
				if (!ntfsck_sparse_compression_unit(na, vcn))
					fsck_err_fixed();
			}
		}
		ntfs_attr_close(na);
	}

	free(buf);
	ntfs_attr_put_search_ctx(ctx);
}

/*
 * ntfsck_sparse_compression_unit - replace one compression unit with a hole.
 *
 * @na:		compressed attribute
 * @cb_vcn_bytes: byte offset (compression-unit aligned) of the dead unit
 *
 * The unit's real clusters are freed and its VCN range becomes a single sparse
 * hole, so the file reads back zeros there instead of failing to decompress.
 * The attribute's mapping pairs and compressed-size accounting are rewritten to
 * match. This is destructive (the unit's contents are gone) and is only
 * reached under salvage-aggressive mode.
 *
 * Returns 0 on success, -1 on failure.
 */
static int ntfsck_sparse_compression_unit(ntfs_attr *na, s64 cb_vcn_bytes)
{
	ntfs_volume *vol = na->ni->vol;
	runlist *new_rl, *punch_rl = NULL;
	VCN start_vcn;
	s64 len, alloc_clusters;
	int rl_size;

	if (!NAttrCompressed(na) || na->compression_block_clusters == 0)
		return -1;

	if (ntfs_attr_map_whole_runlist(na))
		return -1;

	start_vcn = cb_vcn_bytes >> vol->cluster_size_bits;
	len = na->compression_block_clusters;

	/* Keep the hole within the attribute's allocated cluster range. */
	alloc_clusters = na->allocated_size >> vol->cluster_size_bits;
	if (start_vcn >= alloc_clusters)
		return -1;
	if (start_vcn + len > alloc_clusters)
		len = alloc_clusters - start_vcn;
	if (len <= 0)
		return -1;

	for (rl_size = 0; na->rl[rl_size].length; rl_size++)
		;
	rl_size++;	/* count the terminator too */

	new_rl = ntfs_rl_punch_hole(na->rl, rl_size, start_vcn, len, &punch_rl);
	if (!new_rl)
		return -1;
	na->rl = new_rl;

	/* Release the clusters that used to back the (now dead) unit. */
	if (punch_rl) {
		ntfs_cluster_free_from_rl(vol, punch_rl);
		free(punch_rl);
	}

	/* Recompute the compressed size from the new (holier) runlist. */
	na->compressed_size = ntfs_rl_get_compressed_size(vol, na->rl);

	NAttrSetRunlistDirty(na);
	if (ntfs_attr_update_mapping_pairs(na, 0))
		return -1;

	ntfs_inode_mark_dirty(na->ni);
	return 0;
}
/*
 * The hard link count in the MFT record header must equal the number of
 * $FILE_NAME attributes of the record: every name, including a separate
 * DOS short name, is one $FILE_NAME plus one index entry in a directory.
 * The directory walk verifies the index-entry side of every name (and
 * the orphan pass rebuilds it), so counting the attributes completes the
 * link accounting. A wrong count is dangerous in both directions: too
 * low frees the record while names still point at it, too high keeps a
 * deleted record allocated forever.
 *
 * A record without any $FILE_NAME is left alone: the name checks that
 * follow remove the referencing index entry and hand the record to the
 * orphan pass, which does its own link accounting.
 */
static void ntfsck_check_link_count(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	u16 nlink = 0;
	int walk_err;
	problem_context_t pctx = {0, };

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return;

	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, ctx))
		nlink++;
	walk_err = errno;
	ntfs_attr_put_search_ctx(ctx);

	/* The walk itself failed: this count proves nothing. */
	if (walk_err != ENOENT)
		return;

	if (!nlink || nlink == le16_to_cpu(ni->mrec->link_count))
		return;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
			NULL, NULL);
	pctx.dsize = nlink;
	fsck_err_found();
	if (ntfs_fix_problem(ni->vol, PR_MFT_LINK_COUNT_MISMATCH, &pctx)) {
		ni->mrec->link_count = cpu_to_le16(nlink);
		ntfs_inode_mark_dirty(ni);
		fsck_err_fixed();
	}
}

static void ntfsck_drop_stray_index_roots(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	problem_context_t pctx = {0, };
	ATTR_RECORD *a;
	ntfschar *name;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return;
	while (!ntfs_attr_lookup(AT_INDEX_ROOT, NULL, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx)) {
		a = ctx->attr;
		name = (ntfschar *)((u8 *)a + le16_to_cpu(a->name_offset));
		if ((a->name_length == 4 && !memcmp(name, NTFS_INDEX_I30,
						4 * sizeof(ntfschar))) ||
				ntfs_attr_exist(ni, AT_INDEX_ALLOCATION, name,
					a->name_length) ||
				ntfs_attr_exist(ni, AT_BITMAP, name,
					a->name_length))
			continue;
		ntfs_init_problem_ctx(&pctx, ni, NULL, ctx, NULL, ni->mrec, a,
				NULL);
		fsck_err_found();
		if (!ntfs_fix_problem(ni->vol, PR_INDEX_ROOT_STRAY, &pctx))
			continue;
		if (ntfs_attr_record_rm(ctx))
			break;
		fsck_err_fixed();
		ntfs_attr_reinit_search_ctx(ctx);
	}
	ntfs_attr_put_search_ctx(ctx);
}

static int ntfsck_check_inode(ntfs_inode *ni, INDEX_ENTRY *ie,
		ntfs_index_context *ictx)
{
	FILE_NAME_ATTR *ie_fn = (FILE_NAME_ATTR *)&ie->key.file_name;
	int32_t flags;
	int ret;

	ret = ntfsck_check_inode_non_resident(ni, 1);
	if (ret)
		goto err_out;

	if (ni->attr_list) {
		if (ntfsck_check_attr_list(ni))
			goto err_out;

		if (ntfs_inode_attach_all_extents(ni))
			goto err_out;
	}
	ntfsck_check_instance_tags(ni);

	ntfsck_check_link_count(ni);

	if (ntfsck_check_inode_fields(ictx->ni, ni, ie, ictx))
		goto remove_index_out;

	if (!(ie_fn->file_attributes & FILE_ATTR_VIEW_INDEX_PRESENT))
		ntfsck_drop_stray_index_roots(ni);

	/* Check file type */
	flags = ntfsck_check_file_type(ni, ictx, ie_fn);
	if (flags < 0)
		goto remove_index_out;

	if (flags & FILE_ATTR_I30_INDEX_PRESENT) {
		ret = ntfsck_check_directory(ni);
		if (ret)
			goto remove_index_out;
	} else if (flags & FILE_ATTR_VIEW_INDEX_PRESENT) {
		ret = ntfsck_check_view_index(ni);
		if (ret)
			goto remove_index_out;
	} else if (ni->mrec->flags & MFT_RECORD_IS_4) {
		ret = ntfsck_check_extend_inode(ni);
		if (ret)
			goto remove_index_out;
	} else {
		ret = ntfsck_check_file(ni);
		if (ret)
			goto remove_index_out;
	}

	/* validate extended attribute chain ($EA / $EA_INFORMATION) */
	ntfsck_check_ea(ni);
	ntfsck_check_si_sparse(ni);

	/* validate reparse point ($REPARSE_POINT / $Extend/$Reparse) */
	ntfsck_check_reparse(ni);
	ntfsck_check_object_id(ni);

	/* validate $SI security_id against $Secure's $SII index */
	ntfsck_check_security_id(ni, ictx->ni);

	/* validate $SI usn against $Extend/$UsnJrnl */
	ntfsck_check_usn(ni);

	/* validate compression units of compressed data attributes */
	ntfsck_check_compressed(ni);

	/* check $FILE_NAME */
	ret = ntfsck_check_file_name_attr(ni, ie_fn, ictx);
	if (ret < 0)
		goto remove_index_out;

	/* FALSE or TRUE? */
	ntfsck_set_mft_record_bitmap(ni, FALSE);
	return STATUS_OK;

remove_index_out:
	ntfsck_check_inode_non_resident(ni, 0);
	return STATUS_NOT_FOUND;

err_out:
	ntfsck_check_inode_non_resident(ni, 0);
	return STATUS_ERROR;
}

static int ntfsck_check_system_inode_detail(ntfs_inode *ni)
{
	if (!ni)
		return STATUS_ERROR;

	switch (ni->mft_no) {
	case FILE_MFT:
	case FILE_MFTMirr:
	case FILE_LogFile:
	case FILE_AttrDef:
	case FILE_Bitmap:
	case FILE_Boot:
	case FILE_BadClus:
	case FILE_UpCase:
		return ntfsck_check_file(ni);
	default:
		return STATUS_OK;
	}
}

static int ntfsck_check_extend_inode(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	BOOL has_data = FALSE;
	BOOL has_logged_stream = FALSE;
	BOOL has_unnamed_data = FALSE;
	int ret;

	if (!ni)
		return STATUS_ERROR;

	if (ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_Q, 2) ||
			ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_O, 2) ||
			ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_R, 2))
		return ntfsck_check_view_index(ni);

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	while (!(ret = ntfs_attrs_walk(ctx))) {
		if (ctx->attr->type == AT_DATA) {
			has_data = TRUE;
			if (!ctx->attr->name_length)
				has_unnamed_data = TRUE;
		} else if (ctx->attr->type == AT_LOGGED_UTILITY_STREAM) {
			has_logged_stream = TRUE;
		}
	}

	if (ret == -1 && errno == ENOENT)
		ret = STATUS_OK;

	ntfs_attr_put_search_ctx(ctx);
	if (ret)
		return STATUS_ERROR;

	if (has_unnamed_data)
		return ntfsck_check_file(ni);

	if (has_data || has_logged_stream)
		return STATUS_OK;

	ntfs_log_error("$Extend sub-file inode(%"PRIu64") has no data or "
			"logged utility stream\n", ni->mft_no);
	return STATUS_ERROR;
}

static int ntfsck_check_system_inode(ntfs_inode *ni, INDEX_ENTRY *ie,
		ntfs_index_context *ictx)
{
	int ret;

	ret = ntfsck_check_inode_non_resident(ni, 1);
	if (ret)
		goto err_out;

	if (ni->attr_list) {
		if (ntfsck_check_attr_list(ni))
			goto err_out;

		if (ntfs_inode_attach_all_extents(ni))
			goto err_out;
	}

	ntfsck_check_link_count(ni);

	if (ntfsck_check_inode_fields(ictx->ni, ni, ie, ictx))
		goto err_out;

	if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
		ret = ntfsck_check_directory(ni);
		if (ret)
			goto err_out;
	} else if (ni->mrec->flags & MFT_RECORD_IS_VIEW_INDEX) {
		ret = ntfsck_check_view_index(ni);
		if (ret)
			goto err_out;
	}

	ret = ntfsck_check_system_inode_detail(ni);
	if (ret)
		goto err_out;

	ntfsck_set_mft_record_bitmap(ni, FALSE);
	return STATUS_OK;

err_out:
	ntfsck_check_inode_non_resident(ni, 0);
	return STATUS_ERROR;
}

static int ntfsck_check_orphan_inode(ntfs_inode *parent_ni, ntfs_inode *ni)
{
	int ret;

	if (ntfsck_check_orphan_inode_fields(parent_ni, ni))
		goto out;

	ret = ntfsck_check_inode_non_resident(ni, 1);
	if (ret)
		goto err_out;

	if (ni->attr_list) {
		if (ntfsck_check_attr_list(ni))
			goto err_out;

		if (ntfs_inode_attach_all_extents(ni))
			goto err_out;
	}
	ntfsck_check_instance_tags(ni);

	if (ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) {
		ret = ntfsck_check_directory(ni);
		if (ret)
			goto err_out;
	} else if (ni->mrec->flags & MFT_RECORD_IS_VIEW_INDEX) {
		ret = ntfsck_check_view_index(ni);
		if (ret)
			goto err_out;
	} else if (ni->mrec->flags & MFT_RECORD_IS_4) {
		ret = ntfsck_check_extend_inode(ni);
		if (ret)
			goto err_out;
	} else {
		ret = ntfsck_check_file(ni);
		if (ret)
			goto err_out;
	}

	/*
	 * Re-linked orphans must get the same attribute validation as inodes
	 * reached through the normal directory walk (see ntfsck_check_inode());
	 * otherwise corruption inside an orphan -- a bad reparse point, a broken
	 * $EA chain, an undecompressable unit -- survives the recovery pass and
	 * is only caught on the next full run, so ntfsck never converges.
	 */
	ntfsck_check_ea(ni);
	ntfsck_check_si_sparse(ni);
	ntfsck_check_reparse(ni);
	ntfsck_check_object_id(ni);
	ntfsck_check_security_id(ni, parent_ni);
	ntfsck_check_usn(ni);
	ntfsck_check_compressed(ni);

	return STATUS_OK;

err_out:
	ntfsck_check_inode_non_resident(ni, 0);
out:
	return STATUS_ERROR;
}

static inline int ntfsck_is_directory(FILE_NAME_ATTR *ie_fn)
{
	if (!(ie_fn->file_attributes & FILE_ATTR_I30_INDEX_PRESENT))
		return 0;

	if (ie_fn->file_name_length == 1) {
		char *filename;

		filename = ntfs_attr_name_get(ie_fn->file_name,
				ie_fn->file_name_length);
		if (!strcmp(filename, ".")) {
			free(filename);
			return 0;
		}
		free(filename);
	}

	return 1;
}

/*
 * Check index and inode which is pointed by index.
 * if pointed inode is directory, then add it to ntfs_dir_list.
 *
 * @vol:	ntfs_volume
 * @ie:		index entry to check
 * @ictx:	index context to handle index entry
 *
 * @return:	return 0, for checking success,
 *		return 1, removal of index due to failure,
 *		return < 0, for other cases
 *
 * After calling ntfs_index_rm(), ictx->entry will point next entry
 * of deleted entry. So caller can distinguish what happened in this
 * function using return value.(if this function return 1, caller do
 * not need to call ntfs_index_next(), cause ictx->entry already point
 * next entry.
 */
static u64 *dir_first_parent;
static u64 nr_dir_first_parent;

static void ntfsck_clear_dir_parents(void)
{
	free(dir_first_parent);
	dir_first_parent = NULL;
	nr_dir_first_parent = 0;
}

static void ntfsck_set_dir_parent(u64 mft_no, u64 parent)
{
	if (mft_no >= nr_dir_first_parent) {
		u64 n = max(mft_no + 1, nr_dir_first_parent * 2);
		u64 *tmp = ntfs_realloc(dir_first_parent, n * sizeof(*tmp));

		if (!tmp)
			return;
		memset(tmp + nr_dir_first_parent, 0,
				(n - nr_dir_first_parent) * sizeof(*tmp));
		dir_first_parent = tmp;
		nr_dir_first_parent = n;
	}
	if (!dir_first_parent[mft_no])
		dir_first_parent[mft_no] = parent;
}

static u64 ntfsck_get_dir_parent(u64 mft_no)
{
	return mft_no < nr_dir_first_parent ? dir_first_parent[mft_no] : 0;
}

static BOOL ntfsck_dir_has_name_in(ntfs_inode *ni, u64 parent)
{
	ntfs_attr_search_ctx *actx;
	BOOL found = FALSE;

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return FALSE;
	while (!found && !ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, actx)) {
		FILE_NAME_ATTR *fn = (FILE_NAME_ATTR *)((u8 *)actx->attr +
				le16_to_cpu(actx->attr->value_offset));

		if (!actx->attr->non_resident &&
				MREF_LE(fn->parent_directory) == parent)
			found = TRUE;
	}
	ntfs_attr_put_search_ctx(actx);
	return found;
}

static BOOL ntfsck_break_dir_hard_link(ntfs_inode *ni, FILE_NAME_ATTR *ie_fn,
		ntfs_index_context *ictx)
{
	ntfs_attr_search_ctx *actx;
	problem_context_t pctx = {0, };
	BOOL broken = FALSE;

	if (MREF_LE(ie_fn->parent_directory) != ictx->ni->mft_no ||
			!ntfsck_dir_has_name_in(ni, ictx->ni->mft_no) ||
			!ntfsck_dir_has_name_in(ni,
				ntfsck_get_dir_parent(ni->mft_no)))
		return FALSE;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, ictx, ni->mrec, NULL,
			ie_fn);
	fsck_err_found();
	if (!ntfs_fix_problem(ni->vol, PR_DIR_HARD_LINK, &pctx))
		return FALSE;

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return FALSE;
	if (ntfsck_find_file_name_attr(ni, ie_fn, actx) &&
			!ntfsck_remove_filename(ni, actx)) {
		broken = TRUE;
		fsck_err_fixed();
	}
	ntfs_attr_put_search_ctx(actx);
	return broken;
}

static BOOL ntfsck_index_apply_pass(void)
{
	return fn_size_repair_apply_pass || fn_parent_seqno_repair_apply_pass ||
		index_reserved_repair_apply_pass;
}

static void ntfsck_count_index_link(u64 mft_no)
{
	if (!ntfsck_index_apply_pass() && (s64)mft_no < fn_index_seen_size &&
			fn_index_seen[mft_no] < 255)
		fn_index_seen[mft_no]++;
}

static BOOL ntfsck_fn_has_ctrl(const FILE_NAME_ATTR *fn)
{
	int i;

	for (i = 0; i < fn->file_name_length; i++)
		if (le16_to_cpu(fn->file_name[i]) < 0x20)
			return TRUE;
	return FALSE;
}

static BOOL ntfsck_index_links_verified(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	int names = 0;

	if (fsck_errors || ni->mft_no >= (u64)fn_index_seen_size ||
			!fn_index_seen[ni->mft_no])
		return FALSE;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return FALSE;
	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		if (ntfsck_fn_has_ctrl((FILE_NAME_ATTR *)((u8 *)ctx->attr +
					le16_to_cpu(ctx->attr->value_offset))))
			names = -1;
		else if (names >= 0)
			names++;
	}
	ntfs_attr_put_search_ctx(ctx);
	return names == fn_index_seen[ni->mft_no] &&
		names == le16_to_cpu(ni->mrec->link_count);
}

static int ntfsck_check_index(ntfs_volume *vol, INDEX_ENTRY *ie,
		ntfs_index_context *ictx)
{
	ntfs_inode *ni;
	struct dir *dir;
	MFT_REF mref;
	u64 mft_no;
	int ret = STATUS_OK;
	FILE_NAME_ATTR *ie_fn = &ie->key.file_name;
	u16 key_len;

	if (!ie)
		return STATUS_ERROR;

	mref = le64_to_cpu(ie->indexed_file);
	mft_no = MREF(mref);
	if ((ntfsck_opened_ni_vol(MREF(mref)) == TRUE) || mft_no == FILE_root)
		return STATUS_OK;

#ifdef DEBUG
	char *filename;
	filename = ntfs_attr_name_get(ie_fn->file_name, ie_fn->file_name_length);
	ntfs_log_info("%s %"PRIu64", %s, ictx->ni %"PRIu64"\n", __func__,
			mft_no, filename, ictx->ni->mft_no);
	free(filename);
#endif

	ni = ntfsck_open_inode(vol, mft_no);
	if (ni) {
		BOOL is_mft_checked = FALSE, confirmed = TRUE;
		BOOL lenient;

		/*
		 * check if mft record is already checked
		 */
		if (ntfs_fsck_mftbmp_get(vol, ni->mft_no)) {
			is_mft_checked = TRUE;

			if ((ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
					!fn_parent_seqno_repair_apply_pass &&
					!fn_size_repair_apply_pass &&
					!index_reserved_repair_apply_pass &&
					ntfsck_get_dir_parent(ni->mft_no) &&
					ntfsck_get_dir_parent(ni->mft_no) !=
					ictx->ni->mft_no &&
					ntfsck_break_dir_hard_link(ni, ie_fn, ictx)) {
				ntfsck_close_inode(ni);
				goto remove_index;
			}

			/* Check every index entry, including additional hard links. */
			if (ntfsck_check_parent_mft_record(ictx->ni, ni, ie, ictx)) {
				corrupt_index_reference_failures++;
				ntfsck_close_inode(ni);
				goto remove_index;
			}

			/* Check file type */
			if (ntfsck_check_file_type(ni, ictx, ie_fn) < 0) {
				corrupt_index_reference_failures++;
				ntfsck_close_inode(ni);
				goto remove_index;
			}

			/* check $FILE_NAME */
			if (ntfsck_check_file_name_attr(ni, ie_fn, ictx) < 0) {
				corrupt_index_reference_failures++;
				ntfsck_close_inode(ni);
				goto remove_index;
			}
			/*
			 * The aggregate FILE_NAME repair pass reuses the bitmap built by the
			 * counting pass. A checked directory must still be queued, otherwise this
			 * second traversal stops at the root and never reaches mismatches in
			 * nested directories.
			 */
			if ((fn_parent_seqno_repair_apply_pass ||
					fn_size_repair_apply_pass ||
					index_reserved_repair_apply_pass) &&
					ntfsck_is_directory(ie_fn)) {
				dir = (struct dir *)ntfs_calloc(sizeof(struct dir));
				if (!dir) {
					ntfs_log_error("Failed to allocate for subdir.\n");
					ntfsck_close_inode(ni);
					ret = STATUS_ERROR;
					goto err_out;
				}
				dir->mft_no = ni->mft_no;
				dir->system = (utils_is_system_metadata(ni) == 1) ||
						((walking_system_dir ||
						  (utils_is_system_metadata(ictx->ni) == 1)) &&
						 (ictx->ni->mft_no != FILE_root));
				ntfs_list_add_tail(&dir->list, &ntfs_dirs_list);
			}
			ntfsck_close_inode(ni);
			ntfsck_count_index_link(mft_no);
			return STATUS_OK;
		}

		/*
		 * Checking for system files or not. Deliberately do not use
		 * utils_is_metadata() here: it also matches ordinary user files carrying
		 * SYSTEM|HIDDEN attributes (e.g. bootmgr, "System Volume Information").
		 */
		lenient = (utils_is_system_metadata(ni) == 1) ||
				((walking_system_dir ||
				  (utils_is_system_metadata(ictx->ni) == 1)) &&
				 (ictx->ni->mft_no != FILE_root));
		if (lenient) {
			/*
			 * Do not check return value because system files can be deleted.
			 * this check may be already done in check system files.
			 */
			ret = ntfsck_check_system_inode(ni, ie, ictx);
			confirmed = ret == STATUS_OK;
		} else {
			ret = ntfsck_check_inode(ni, ie, ictx);
			if (ret == STATUS_NOT_FOUND) {
				corrupt_index_inode_validation_failures++;
				NInoFileNameClearDirty(ni);
				NInoAttrListClearDirty(ni);
				NInoClearDirty(ni);

				/* Do not clear bitmap on disk */
				ntfsck_close_inode(ni);
				goto remove_index;
			} else if (ret) {
				corrupt_index_inode_validation_failures++;
				ntfs_log_debug("Failed to validate inode(%"PRIu64") "
						"from parent(%"PRIu64").\n",
						ni->mft_no, ictx->ni->mft_no);
				ntfsck_close_inode(ni);
				goto remove_index;
			}
		}

		if (ntfsck_is_directory(ie_fn) && is_mft_checked == FALSE) {
			dir = (struct dir *)ntfs_calloc(sizeof(struct dir));
			if (!dir) {
				ntfs_log_error("Failed to allocate for subdir.\n");
				ntfsck_close_inode(ni);
				ret = STATUS_ERROR;
				goto err_out;
			}

			dir->mft_no = ni->mft_no;
			dir->system = lenient;
			ntfsck_set_dir_parent(ni->mft_no, ictx->ni->mft_no);
			ntfsck_close_inode(ni);
			ntfs_list_add_tail(&dir->list, &ntfs_dirs_list);
		} else {
			ret = ntfsck_close_inode_in_dir(ni, ictx->ni);
			if (ret) {
				corrupt_index_sync_failures++;
				ntfs_log_error("Failed to close inode(%"PRIu64")\n",
						ni->mft_no);
				goto remove_index;
			}
		}
		if (confirmed)
			ntfsck_count_index_link(mft_no);
	} else {
		corrupt_index_unopenable_inodes++;
remove_index:
		/*
		 * The key is copied so the entry can be found again and removed
		 * later, and that lookup collates the file name inside it.
		 * key_length and file_name_length come from the disk, and the
		 * walk only proved the entry itself lies inside its buffer: a
		 * key_length larger than the entry made the copy read past the
		 * index (up to 64 KiB). Copy the key only when it and its file
		 * name lie inside the entry; otherwise queue no key, so the
		 * entry is still counted as corrupt and reported as not
		 * removed.
		 */
		if (ntfsck_index_apply_pass())
			return STATUS_OK;
		key_len = le16_to_cpu(ie->key_length);
		if ((u32)key_len + offsetof(INDEX_ENTRY, key) >
				le16_to_cpu(ie->length) ||
				key_len < offsetof(FILE_NAME_ATTR, file_name) ||
				offsetof(FILE_NAME_ATTR, file_name) +
				ie_fn->file_name_length * sizeof(ntfschar) >
				key_len)
			key_len = 0;
		if (key_len && ntfsck_mark_duplicate_corrupt(ictx->ni->mft_no,
					ie->indexed_file, ie_fn, key_len))
			return STATUS_OK;
		fsck_err_found();
		corrupt_index_entries++;
		if (ntfsck_defer_index_repair(NTFSCK_DEFER_CORRUPT_ENTRY,
				ictx->ni->mft_no, ie->indexed_file, ie_fn,
				key_len, 0, 0, key_len &&
				ntfsck_cmp_parent_mft_sequence(ictx->ni, ie_fn)))
			ret = STATUS_ERROR;
		else
			ret = STATUS_OK;
	}

err_out:
	return ret;
}

/*
 * set bitmap of current index allocation's all parent vcn.
 */
static int ntfsck_set_index_bitmap(ntfs_inode *ni, ntfs_index_context *ictx,
		ntfs_attr *bm_na)
{
	INDEX_HEADER *ih;
	s64 vcn = -1;
	s64 pos;	/* ib index of vcn */
	u32 bpos;	/* byte position in bitmap for ib index of vcn */
	u32 old_size;
	u32 new_size;
	u8 *new_ibm;
	int i;

	if (!ictx->ib)
		return STATUS_ERROR;

	if (ni != ictx->ni)
		ntfs_log_error("inode(%p) and ictx->ni(%p) are different\n",
				ni, ictx->ni);

	ih = &ictx->ib->index;
	if ((ih->ih_flags & NODE_MASK) != LEAF_NODE)
		return STATUS_OK;

	vcn = ictx->parent_vcn[ictx->pindex];
	pos = (vcn << ictx->vcn_size_bits) / ictx->block_size;
	bpos = pos >> NTFSCK_BYTE_TO_BITS;

	if (ictx->ni->fsck_ibm_size < bpos + 1) {
		old_size = ictx->ni->fsck_ibm_size;
		new_size = (bpos + 1 + 7) & ~7U;
		new_ibm = ntfs_realloc(ictx->ni->fsck_ibm, new_size);
		if (!new_ibm) {
			ntfs_log_perror("Failed to realloc fsck_ibm(%"PRId64")",
					(s64)new_size);
			return STATUS_ERROR;
		}

		ictx->ni->fsck_ibm = new_ibm;
		memset(ictx->ni->fsck_ibm + old_size, 0, new_size - old_size);
		ictx->ni->fsck_ibm_size = new_size;
	}

	for (i = ictx->pindex; i > 0; i--) {
		vcn = ictx->parent_vcn[i];
		pos = (vcn << ictx->vcn_size_bits) / ictx->block_size;
		ntfs_bit_set(ictx->ni->fsck_ibm, pos, 1);
	}

	return STATUS_OK;
}

static int ntfsck_check_index_bitmap(ntfs_inode *ni, ntfs_attr *bm_na)
{
	s64 ibm_size = 0;
	s64 wcnt = 0;
	s64 old_size;
	u8 *ni_ibm = NULL;	/* for index bitmap reading from disk: $BITMAP */
	u8 *new_ibm = NULL;
	ntfs_volume *vol;
	int ret = STATUS_OK;
	problem_context_t pctx = {0, };

	if (!ni || !ni->fsck_ibm)
		return STATUS_ERROR;

	vol = ni->vol;

	ntfs_init_problem_ctx(&pctx, ni, bm_na, NULL, NULL, ni->mrec, NULL, NULL);

	/* read index bitmap from disk */
	ni_ibm = ntfs_attr_readall(ni, AT_BITMAP, NTFS_INDEX_I30, 4, &ibm_size);
	if (!ni_ibm) {
		ntfs_log_error("Failed to read $BITMAP of inode(%"PRIu64")\n",
				ni->mft_no);
		return STATUS_ERROR;
	}

	if (ibm_size != ni->fsck_ibm_size) {
		ntfs_log_error("\nBitmap changed during check_inodes\n");
		fsck_err_found();

		if (ni->fsck_ibm_size < ibm_size) {
			old_size = ni->fsck_ibm_size;
			new_ibm = ntfs_realloc(ni->fsck_ibm, ibm_size);
			if (!new_ibm) {
				ret = STATUS_ERROR;
				goto out;
			}
			ni->fsck_ibm = new_ibm;
			memset(ni->fsck_ibm + old_size, 0, ibm_size - old_size);
			ni->fsck_ibm_size = ibm_size;
		}

		if (ntfs_fix_problem(vol, PR_IDX_BITMAP_SIZE_MISMATCH, &pctx)) {
			if (ni->fsck_ibm_size > ibm_size) {
				ntfs_log_error("Refusing to grow $BITMAP of inode(%"PRIu64") "
						"during index bitmap verification\n",
						ni->mft_no);
				ret = STATUS_ERROR;
				goto out;
			}

			wcnt = ntfs_attr_pwrite(bm_na, 0, ibm_size, ni->fsck_ibm);
			if (wcnt == ibm_size)
				fsck_err_fixed();
			else {
				ntfs_log_error("Can't write $BITMAP(%"PRId64") "
						"of inode(%"PRIu64")\n", wcnt, ni->mft_no);
				ret = STATUS_ERROR;
			}
		}
		goto out;
	}

	if (memcmp(ni->fsck_ibm, ni_ibm, ibm_size)) {
#ifdef DEBUG
		int pos = 0;
		int remain = 0;

		remain = ibm_size;
		while (remain > 0) {
			ntfs_log_verbose("disk $IA bitmap : %08llx\n",
					*(unsigned long long *)(ni_ibm + pos));
			ntfs_log_verbose("fsck $IA bitmap : %08llx\n",
					*(unsigned long long *)(ni->fsck_ibm + pos));

			remain -= sizeof(unsigned long long);
			pos += sizeof(unsigned long long);
		}
#endif
		fsck_err_found();
		index_bitmap_mismatches++;
		if (ntfsck_defer_index_repair(NTFSCK_DEFER_INDEX_BITMAP,
				ni->mft_no, 0, ni->fsck_ibm, ibm_size, 0, 0, FALSE))
			ret = STATUS_ERROR;
	}

out:
	free(ni_ibm);

	return ret;
}

/* Far beyond any tree the block/record size ratio can produce. */
#define NTFSCK_MAX_INDEX_DEPTH	16

/* ntfsck_check_entries_order() found two entries carrying the same key. */
#define NTFSCK_ORDER_DUPLICATE	1
#define NTFSCK_ORDER_LEAF_DEPTH	2
#define NTFSCK_ORDER_MIXED_NODE	3
#define NTFSCK_ORDER_EMPTY_LEAF	4

static BOOL ntfsck_ie_win32_dos_twins(COLLATION_RULES cr, le64 prev_file,
		const FILE_NAME_ATTR *prev_fn, const INDEX_ENTRY *ie)
{
	u8 a = prev_fn->file_name_type;
	u8 b = ie->key.file_name.file_name_type;

	return cr == COLLATION_FILE_NAME && prev_file == ie->indexed_file &&
		a && b && a + b == FILE_NAME_WIN32_AND_DOS;
}

/*
 * State shared across one in-order index tree walk. The previously visited
 * key is copied out of its node buffer because each level's buffer is freed
 * on the way back up, while the comparison spans node boundaries.
 */
struct ntfsck_order_walk {
	ntfs_index_context *ictx;
	COLLATE collate;
	COLLATION_RULES cr;
	u8 *prev_key;
	u16 prev_key_len;
	le64 prev_file;
	BOOL prev_twin;
	u8 *visited;	/* index blocks already descended into */
	u64 max_ib_bits;
	int depth;
	int leaf_depth;
	BOOL incomplete;
	BOOL collect_dups;
	struct ntfs_list_head dups;
};

static int ntfsck_check_subtree_order(struct ntfsck_order_walk *ow, VCN vcn);

/*
 * Walk the entries of one node in order, descending into a sub-node before
 * its owning entry key is compared. A sorted tree hands the keys to
 * @ow->collate in ascending order, so an inversion between entries that never
 * share a node is caught the same as one between neighbours.
 */
static int ntfsck_check_entries_order(struct ntfsck_order_walk *ow,
		u8 *entries, u8 *entries_end)
{
	ntfs_index_context *ictx = ow->ictx;
	ntfs_volume *vol = ictx->ni->vol;
	INDEX_ENTRY *ie = (INDEX_ENTRY *)entries;
	BOOL is_node = FALSE;
	u16 key_len;

	for (;; ie = (INDEX_ENTRY *)((u8 *)ie + le16_to_cpu(ie->length))) {
		if ((u8 *)ie + sizeof(INDEX_ENTRY_HEADER) > entries_end ||
				(u8 *)ie + le16_to_cpu(ie->length) > entries_end)
			return STATUS_ERROR;

		if ((u8 *)ie == entries) {
			is_node = !!(ie->ie_flags & INDEX_ENTRY_NODE);
			if (!is_node && ow->depth &&
					(ie->ie_flags & INDEX_ENTRY_END))
				return NTFSCK_ORDER_EMPTY_LEAF;
			if (!is_node && ow->leaf_depth < 0)
				ow->leaf_depth = ow->depth;
			else if (!is_node && ow->leaf_depth != ow->depth)
				return NTFSCK_ORDER_LEAF_DEPTH;
		} else if (!!(ie->ie_flags & INDEX_ENTRY_NODE) != is_node)
			return NTFSCK_ORDER_MIXED_NODE;

		if (ie->ie_flags & INDEX_ENTRY_NODE) {
			VCN sub_vcn = ntfs_ie_get_vcn(ie);
			u64 bmp_bit;
			int sub_ret;

			if (sub_vcn < 0)
				return STATUS_ERROR;
			bmp_bit = ((u64)sub_vcn << ictx->vcn_size_bits) /
					ictx->block_size;
			/* A block referenced twice means a cycle. */
			if (bmp_bit >= ow->max_ib_bits ||
					ntfs_bit_get(ow->visited, bmp_bit))
				return STATUS_ERROR;
			ntfs_bit_set(ow->visited, bmp_bit, 1);
			sub_ret = ntfsck_check_subtree_order(ow, sub_vcn);
			if (sub_ret)
				return sub_ret;
		}

		if (ie->ie_flags & INDEX_ENTRY_END)
			break;

		if (!le16_to_cpu(ie->length))
			break;

		key_len = le16_to_cpu(ie->key_length);
		if ((u8 *)&ie->key + key_len >
				(u8 *)ie + le16_to_cpu(ie->length))
			return STATUS_ERROR;

		if (ow->collate && ow->prev_key_len && key_len) {
			int cmp = ow->collate(vol, ow->prev_key,
					ow->prev_key_len, &ie->key, key_len);

			if (cmp > 0)
				return STATUS_ERROR;
			if (cmp) {
				ow->prev_twin = FALSE;
			} else if (!ow->prev_twin &&
					ntfsck_ie_win32_dos_twins(ow->cr,
						ow->prev_file,
						(FILE_NAME_ATTR *)ow->prev_key,
						ie)) {
				ow->prev_twin = TRUE;
				cmp = 1;
			}
			if (!cmp && !ow->collect_dups)
				return NTFSCK_ORDER_DUPLICATE;
			if (!cmp) {
				struct ntfsck_deferred_index *dup;

				dup = ntfsck_new_index_repair(
						NTFSCK_DEFER_DUPLICATE_ENTRY,
						ictx->ni->mft_no, ie->indexed_file,
						&ie->key, key_len, 0, 0, FALSE);
				if (dup)
					ntfs_list_add_tail(&dup->list, &ow->dups);
			}
		}

		memcpy(ow->prev_key, &ie->key, key_len);
		ow->prev_key_len = key_len;
		ow->prev_file = ie->indexed_file;
	}

	return STATUS_OK;
}

/*
 * Read the index block at @vcn and continue the in-order walk inside it. The
 * blocks already passed the per-node checks, but in no-repair mode nothing
 * was written back, so the header fields feeding the entry bounds are guarded
 * again.
 */
static int ntfsck_check_subtree_order(struct ntfsck_order_walk *ow, VCN vcn)
{
	ntfs_index_context *ictx = ow->ictx;
	INDEX_BLOCK *ib;
	u32 entries_offset, index_length;
	int ret = STATUS_ERROR;

	if (ow->depth >= NTFSCK_MAX_INDEX_DEPTH)
		return STATUS_ERROR;

	ib = ntfs_malloc(ictx->block_size);
	if (!ib) {
		ntfs_log_error("Failed to allocate ib buffer\n");
		/* Verified as far as memory allows; never repair on OOM. */
		ow->incomplete = TRUE;
		return STATUS_OK;
	}

	if (ntfs_attr_mst_pread(ictx->ia_na, vcn << ictx->vcn_size_bits, 1,
				ictx->block_size, ib) != 1)
		goto out;

	entries_offset = le32_to_cpu(ib->index.entries_offset);
	index_length = le32_to_cpu(ib->index.index_length);
	if (entries_offset < sizeof(INDEX_HEADER) ||
			index_length < entries_offset ||
			offsetof(INDEX_BLOCK, index) + index_length >
			ictx->block_size)
		goto out;

	ow->depth++;
	ret = ntfsck_check_entries_order(ow,
			(u8 *)&ib->index + entries_offset,
			(u8 *)&ib->index + index_length);
	ow->depth--;
out:
	free(ib);
	return ret;
}

static void ntfsck_fix_view_index_bitmap(ntfs_inode *ni, ntfs_attr *bmp_na,
		u8 *used, s64 len)
{
	problem_context_t pctx = {0, };

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(ni->vol, PR_VIEW_IDX_BITMAP_MISMATCH, &pctx))
		return;
	if (ntfs_attr_pwrite(bmp_na, 0, len, used) == len)
		fsck_err_fixed();
	else
		ntfs_log_perror("Failed to write $BITMAP of inode(%"PRIu64")",
				ni->mft_no);
}

static void ntfsck_queue_duplicate_entries(ntfs_inode *ni,
		struct ntfs_list_head *dups, BOOL queue)
{
	problem_context_t pctx = {0, };

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);
	while (!ntfs_list_empty(dups)) {
		struct ntfsck_deferred_index *dup;

		dup = ntfs_list_entry(dups->next, struct ntfsck_deferred_index,
				list);
		ntfs_list_del(&dup->list);
		if (queue) {
			fsck_err_found();
			if (ntfs_fix_problem(ni->vol, PR_IDX_ENTRY_DUPLICATE,
						&pctx)) {
				ntfs_list_add_tail(&dup->list,
						&ntfsck_deferred_index_repairs);
				continue;
			}
		}
		free(dup);
	}
}

static void ntfsck_validate_index_blocks(ntfs_volume *vol,
		ntfs_index_context *ictx)
{
	problem_code_t init_problem = PR_INDEX_INITIALIZE;
	ntfs_attr *bmp_na = NULL;
	s64 bmp_len = 0;
	INDEX_ALLOCATION *ia;
	INDEX_ENTRY *ie;
	INDEX_HEADER *ih;
	INDEX_ROOT *ir = ictx->ir;
	ntfs_inode *ni = ictx->ni;
	VCN vcn;
	u32 ir_size = le32_to_cpu(ir->index.index_length);
	u32 ir_entries_offset;
	u32 ir_entries_len;
	u8 *ir_buf = NULL, *ia_buf = NULL, *bmp_buf = NULL, *index_end;
	u64 max_ib_bits;
	u32 vcn_per_ib;
	VCN max_vcn;
	int ret = STATUS_OK;
	int ie_ret;
	BOOL ir_repaired = FALSE;
	u64 reserved_entries = 0;
	INDEX_ENTRY *prev_ie = NULL;
	COLLATE collate;
	problem_context_t pctx = {0, };
	BOOL is_i30 = ictx->name_len == 4 &&
			!memcmp(ictx->name, NTFS_INDEX_I30, 4 * sizeof(ntfschar));

	/* NULL for a collation rule without a comparator. */
	collate = ntfs_get_collate_function(ir->collation_rule);

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);

	/*
	 * An index without $INDEX_ALLOCATION still has root entries to validate;
	 * only give up on errors other than the attribute being absent. With no
	 * allocation max_ib_bits stays zero, so any root entry claiming a sub-node
	 * fails its bound check below.
	 */
	max_ib_bits = 0;
	ictx->ia_na = ntfs_attr_open(ni, AT_INDEX_ALLOCATION,
			ictx->name, ictx->name_len);
	if (!ictx->ia_na && errno != ENOENT)
		return;

	if (ictx->ia_na) {
		bmp_na = ntfs_attr_open(ictx->ni, AT_BITMAP,
				ictx->name, ictx->name_len);
		if (!bmp_na) {
			ntfs_log_error("Failed to open bitmap\n");
			goto out;
		}

		/*
		 * One bit per index block, and NTFS pads a bitmap to a multiple of
		 * eight bytes. Only the bits of the blocks that $INDEX_ALLOCATION
		 * holds are ever looked at, so read no more than those: data_size
		 * comes from the disk and sizes the buffers below, and a value far
		 * above what the allocation needs would ask for a bitmap as large as
		 * the volume for a small index. A bitmap longer than that is read as
		 * far as the allocation reaches, the rest has no blocks to describe.
		 */
		if (bmp_na->data_size < 0 || ictx->ia_na->data_size < 0 ||
				(u64)ictx->ia_na->data_size > ntfsck_volume_size(vol)) {
			ntfs_log_error("Index sizes (bitmap %"PRId64", allocation "
					"%"PRId64") do not fit the volume; skipping "
					"the index of inode %"PRIu64"\n",
					bmp_na->data_size, ictx->ia_na->data_size,
					ni->mft_no);
			goto out;
		}
		if (NAttrNonResident(ictx->ia_na) &&
				((ictx->ia_na->data_size |
				  ictx->ia_na->allocated_size) &
				 (ictx->block_size - 1))) {
			s64 size = min(ictx->ia_na->data_size,
					ictx->ia_na->allocated_size) &
					~((s64)ictx->block_size - 1);

			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_IDX_ALLOC_SIZE_NOT_BLOCKS,
						&pctx)) {
				if (!ntfs_non_resident_attr_shrink(ictx->ia_na,
							size))
					fsck_err_fixed();
				else
					ntfs_log_perror("Failed to truncate "
							"$INDEX_ALLOCATION of inode(%"
							PRIu64")", ni->mft_no);
			}
		}

		bmp_len = (((u64)ictx->ia_na->data_size / ictx->block_size + 63) /
				64) * 8;
		if (bmp_len > bmp_na->data_size)
			bmp_len = bmp_na->data_size;

		bmp_buf = ntfs_malloc(bmp_len ? bmp_len : 1);
		if (!bmp_buf) {
			ntfs_log_error("Failed to allocate bitmap buffer\n");
			goto out;
		}

		if (ntfs_attr_pread(bmp_na, 0, bmp_len, bmp_buf) != bmp_len) {
			ntfs_log_perror("Failed to read $BITMAP");
			goto out;
		}

		/* Needed by the sub-node bound checks in both walks below. */
		max_ib_bits = bmp_len << NTFSCK_BYTE_TO_BITS;
	}

	/*
	 * index_length is measured from the start of the INDEX_HEADER, so the
	 * entries occupy only (index_length - entries_offset) bytes. Copy just that
	 * region; using index_length as the copy length would over-read
	 * entries_offset bytes past the last entry (and malloc(0) when index_length
	 * is zero).
	 */
	ir_entries_offset = le32_to_cpu(ir->index.entries_offset);
	if (ir_size < ir_entries_offset ||
			ir_entries_offset < sizeof(INDEX_HEADER) ||
			offsetof(INDEX_ROOT, index) + ir_size >
			le32_to_cpu(ictx->actx->attr->value_length)) {
		ntfs_log_error("INDEX_ROOT of inode %"PRIu64" has an invalid "
				"index_length(%u)/entries_offset(%u)\n",
				ni->mft_no, ir_size, ir_entries_offset);
		goto initialize_index;
	}
	ir_entries_len = ir_size - ir_entries_offset;

	if (le32_to_cpu(ir->index.allocated_size) != ir_size) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_IDX_ROOT_SLACK, &pctx)) {
			if (!ntfs_resident_attr_value_resize(ictx->actx->mrec,
						ictx->actx->attr,
						offsetof(INDEX_ROOT, index) +
						ir_size)) {
				ir->index.allocated_size = cpu_to_le32(ir_size);
				if (ictx->actx->ntfs_ino)
					ntfs_inode_mark_dirty(ictx->actx->ntfs_ino);
				ntfs_inode_mark_dirty(ni);
				fsck_err_fixed();
			} else
				ntfs_log_error("Failed to shrink the index root "
						"of inode(%"PRIu64")\n",
						ni->mft_no);
		}
	}

	ir_buf = ntfs_malloc(ir_entries_len ? ir_entries_len : 1);
	if (!ir_buf) {
		ntfs_log_error("Failed to allocate ir buffer\n");
		goto out;
	}

	memcpy(ir_buf, (u8 *)&ir->index + ir_entries_offset, ir_entries_len);

	/* check entries in INDEX_ROOT */
	ie = (INDEX_ENTRY *)ir_buf;
	ih = &ir->index;
	index_end = (u8 *)ir_buf + ir_entries_len;
	for (; (u8 *)ie < index_end;
			ie = (INDEX_ENTRY *)((u8 *)ie + le16_to_cpu(ie->length))) {
		/*
		 * Check the entry bounds before reading it. The length must also
		 * cover the entry header and, for a node entry, the sub-node VCN
		 * read below; a zero length would not advance this loop.
		 */
		if (!ntfs_ie_fits(ie, index_end)) {
			ntfs_log_error("Index root entry out of bounds in"
					" inode %"PRId64"\n", ni->mft_no);
			goto initialize_index;
		}

		if (ie->ie_flags & INDEX_ENTRY_NODE) {
			VCN vcn = ntfs_ie_get_vcn(ie);
			u64 sub_bmp_pos;

			/*
			 * Bound the sub-node VCN before the bitmap lookup:
			 * ntfs_bit_get() takes no size, so a corrupt VCN would
			 * read far outside bmp_buf.
			 */
			if (vcn < 0)
				goto bad_root_subnode;
			sub_bmp_pos = ((u64)vcn << ictx->vcn_size_bits) /
					ictx->block_size;
			if (sub_bmp_pos >= max_ib_bits ||
					!ntfs_bit_get(bmp_buf, sub_bmp_pos)) {
bad_root_subnode:
				ntfs_log_error("Index allocation subnode of inode(%"PRIu64
						") is in not allocated bitmap cluster\n",
						ni->mft_no);
				goto initialize_index;
			}
		}

		/* The index key must not overflow from the entry. */
		ie_ret = ntfs_index_entry_inconsistent(vol, ie,
				ictx->ir->collation_rule, ni->mft_no, NULL);
		if (ie_ret < 0) {
			ntfs_log_error("Index entry(%p) of inode(%"PRIu64
					") is inconsistent\n", ie, ni->mft_no);
			goto initialize_index;
		}
		if (ie_ret > 0)
			ir_repaired = TRUE;

		/*
		 * Every writer leaves the reserved header field zero and no
		 * reader uses it; a stray value only marks a dirtied entry,
		 * so clear it.
		 */
		if (ie->reserved) {
			if (!index_reserved_repair_apply_pass)
				reserved_entries++;
			else if (index_reserved_repair_approved) {
				ie->reserved = 0;
				ir_repaired = TRUE;
				fsck_err_fixed();
				index_reserved_repairs_applied++;
			}
		}

		/* The last entry cannot contain a name. */
		if (ie->ie_flags & INDEX_ENTRY_END)
			break;

		if (!le16_to_cpu(ie->length))
			break;

		/*
		 * The entries must be sorted by the index collation. A misplaced entry is
		 * invisible to lookups even though the walk sees it - the driver reports
		 * the name missing on a volume fsck called clean - and cannot be patched in
		 * place, so rebuild the index.
		 */
		if (collate && prev_ie && le16_to_cpu(prev_ie->key_length) &&
				le16_to_cpu(ie->key_length)) {
			int cmp = collate(vol, &prev_ie->key,
					le16_to_cpu(prev_ie->key_length),
					&ie->key,
					le16_to_cpu(ie->key_length));

			if (cmp > 0) {
				ntfs_log_error("Index entries of inode(%"PRIu64
						") are out of order\n",
						ni->mft_no);
				goto initialize_index;
			}
			/*
			 * At most one of two entries carrying the same key
			 * is reachable by a lookup; which one is undefined.
			 * Not repairable in place - rebuilding re-inserts
			 * one entry per key.
			 */
			if (!cmp && !is_i30) {
				ntfs_log_error("Index of inode(%"PRIu64") has "
						"duplicate keys\n", ni->mft_no);
				goto initialize_index;
			}
		}
		prev_ie = ie;
	}

	/*
	 * The entries were walked in a scratch copy, so a repair made by
	 * ntfs_index_entry_inconsistent() lives only in ir_buf. Put it back in the
	 * resident INDEX_ROOT and mark the inode dirty; otherwise every repair round
	 * rediscovers the same entry, counts it as found and fixed, and writes
	 * nothing -- fsck never converges.
	 */
	if (ir_repaired) {
		memcpy((u8 *)&ir->index + ir_entries_offset, ir_buf,
				ir_entries_len);
		/*
		 * INDEX_ROOT can be relocated into an extent record, in which
		 * case ir points into that record, not into ni->mrec.
		 */
		if (ictx->actx && ictx->actx->ntfs_ino)
			ntfs_inode_mark_dirty(ictx->actx->ntfs_ino);
		ntfs_inode_mark_dirty(ni);
	}

	/* Root-only index: no blocks to check. */
	if (!ictx->ia_na)
		goto check_order;

	ia_buf = ntfs_malloc(ictx->block_size);
	if (!ia_buf) {
		ntfs_log_error("Failed to allocate ia buffer\n");
		goto out;
	}

	max_vcn = ictx->ia_na->data_size >> ictx->vcn_size_bits;
	vcn_per_ib = ictx->block_size >> ictx->vcn_size_bits;

	/* check index block and entries in INDEX_ALLOCATION */
	for (vcn = 0; vcn < max_vcn; vcn += vcn_per_ib) {
		u32 bmp_bit;	/* bit location in $BITMAP for vcn */
		BOOL mst_salvaged = FALSE;
		BOOL ib_repaired = FALSE;

		/* one bit of $Bitmap represents one index block,
		 * so if vcn size is smaller than ib, one bit represent
		 * the multiple number of vcn.(vcn_per_ib) */
		bmp_bit = (vcn << ictx->vcn_size_bits) / ictx->block_size;
		if (max_ib_bits <= bmp_bit)
			break;

		if (!ntfs_bit_get(bmp_buf, bmp_bit))
			continue;

		if (ntfsck_read_index_block(ictx, vcn,
				(INDEX_BLOCK *)ia_buf, &mst_salvaged)) {
			ntfs_log_error("Failed to read index blocks of inode(%"PRIu64"), %d\n",
					ictx->ni->mft_no, errno);
			goto initialize_index;
		}
		if (ntfsck_repair_index_block(ictx, vcn,
				(INDEX_BLOCK *)ia_buf, mst_salvaged))
			goto initialize_index;

		if (ntfs_index_block_inconsistent(vol, ictx->ia_na,
					(INDEX_ALLOCATION *)ia_buf,
					ictx->block_size, ni->mft_no, vcn)) {
			ntfs_log_error("Index block of inode(%"PRIu64") is inconsistent\n",
					ni->mft_no);
			goto initialize_index;
		}

		/* check index entries in a INDEX_ALLOCATION block */
		ia = (INDEX_ALLOCATION *)ia_buf;
		ih = &ia->index;
		index_end = (u8 *)ih + le32_to_cpu(ih->index_length);
		ie = (INDEX_ENTRY *)((u8 *)&ia->index +
				le32_to_cpu(ia->index.entries_offset));

		prev_ie = NULL;
		for (;; ie = (INDEX_ENTRY *)((u8 *)ie + le16_to_cpu(ie->length))) {
			/*
			 * Check the entry bounds before dereferencing ie. Advancing by ie->length
			 * can move ie past index_end (ntfs_index_block_inconsistent() only
			 * validated the block header, not the entry chain), so reading
			 * ie->ie_flags or the sub-node VCN first would over-read the index block
			 * buffer.
			 */
			if (((u8 *)ie < (u8 *)ia) || !ntfs_ie_fits(ie, index_end)) {
				ntfs_log_error("Index entry out of bounds in inode "
						"(%"PRId64")\n", ni->mft_no);
				goto initialize_index;
			}

			/* check bitmap for sub-node */
			if (ie->ie_flags & INDEX_ENTRY_NODE) {
				VCN vcn = ntfs_ie_get_vcn(ie);

				/* calculate bit location in $Bitmap for vcn */
				bmp_bit = (vcn << ictx->vcn_size_bits) / ictx->block_size;
				if (vcn < 0 || max_ib_bits <= bmp_bit) {
					ntfs_log_error("Subnode of inode(%"PRIu64
							") is larger than max vcn\n",
							ni->mft_no);
					goto initialize_index;
				}

				if (!ntfs_bit_get(bmp_buf, bmp_bit)) {
					ntfs_log_error("Subnode of inode(%"PRIu64
							") is not set on $BITMAP\n",
							ni->mft_no);
					goto initialize_index;
				}
			}

			/* The index key must not overflow from the entry. */
			ie_ret = ntfs_index_entry_inconsistent(vol, ie,
					ictx->ir->collation_rule, ni->mft_no, NULL);
			if (ie_ret < 0) {
				ntfs_log_error("Index entry(%p) of inode(%"PRIu64
						") is inconsistent\n", ie, ni->mft_no);
				goto initialize_index;
			}
			if (ie_ret > 0)
				ib_repaired = TRUE;

			/* Zero reserved header field, as in the root above. */
			if (ie->reserved) {
				if (!index_reserved_repair_apply_pass)
					reserved_entries++;
				else if (index_reserved_repair_approved) {
					ie->reserved = 0;
					ib_repaired = TRUE;
					fsck_err_fixed();
					index_reserved_repairs_applied++;
				}
			}

			/* The last entry cannot contain a name. */
			if (ie->ie_flags & INDEX_ENTRY_END)
				break;

			if (!le16_to_cpu(ie->length))
				break;

			/* Sorted and unique within the node, as in the root. */
			if (collate && prev_ie &&
					le16_to_cpu(prev_ie->key_length) &&
					le16_to_cpu(ie->key_length)) {
				int cmp = collate(vol, &prev_ie->key,
						le16_to_cpu(prev_ie->key_length),
						&ie->key,
						le16_to_cpu(ie->key_length));

				if (cmp > 0) {
					ntfs_log_error("Index entries of inode"
							"(%"PRIu64") are out "
							"of order\n",
							ni->mft_no);
					goto initialize_index;
				}
				if (!cmp && !is_i30) {
					ntfs_log_error("Index of inode(%"PRIu64
							") has duplicate "
							"keys\n", ni->mft_no);
					goto initialize_index;
				}
			}
			prev_ie = ie;
		}

		/*
		 * As with the root, an entry repaired above only exists in ia_buf. Write
		 * the block back rather than rebuilding the whole index: the repair is
		 * enough to make the block walkable, and a discarded one would be
		 * rediscovered on every repair round.
		 */
		if (ib_repaired && ntfs_ib_write(ictx, (INDEX_BLOCK *)ia_buf))
			goto initialize_index;
	}

	/*
	 * The walks above compare only neighbouring entries inside one node, so an
	 * entry that landed in the wrong block - sorted there, but colliding with
	 * the separator keys around it - passes both. Redo the comparison as an
	 * in-order traversal from the root, where any cross-node misplacement shows
	 * up as an inversion.
	 */
check_order:
	{
		struct ntfsck_order_walk ow = {
			.ictx = ictx,
			.collate = collate,
			.cr = ir->collation_rule,
			.max_ib_bits = max_ib_bits,
			.leaf_depth = -1,
			.collect_dups = is_i30,
		};
		int order_ret = STATUS_OK;

		NTFS_INIT_LIST_HEAD(&ow.dups);
		ow.visited = ntfs_calloc(bmp_len ? bmp_len : 1);
		/* Large enough for any key: key_length is 16 bits. */
		ow.prev_key = ntfs_malloc(1 << 16);
		if (ow.visited && ow.prev_key) {
			order_ret = ntfsck_check_entries_order(&ow, ir_buf,
					ir_buf + ir_entries_len);
			if (!order_ret && !ow.incomplete && !is_i30 && bmp_na &&
					memcmp(ow.visited, bmp_buf, bmp_len))
				ntfsck_fix_view_index_bitmap(ni, bmp_na,
						ow.visited, bmp_len);
		}
		free(ow.visited);
		free(ow.prev_key);
		ntfsck_queue_duplicate_entries(ni, &ow.dups, !order_ret);
		if (order_ret) {
			if (order_ret == NTFSCK_ORDER_DUPLICATE)
				ntfs_log_error("Index of inode(%"PRIu64") has "
						"duplicate keys\n", ni->mft_no);
			else if (order_ret == NTFSCK_ORDER_LEAF_DEPTH)
				ntfs_log_error("Index leaves of inode(%"PRIu64
						") are not all at the same "
						"depth\n", ni->mft_no);
			else if (order_ret == NTFSCK_ORDER_MIXED_NODE)
				ntfs_log_error("Index node of inode(%"PRIu64
						") mixes leaf and node "
						"entries\n", ni->mft_no);
			else if (order_ret == NTFSCK_ORDER_EMPTY_LEAF)
				ntfs_log_error("Index of inode(%"PRIu64") has "
						"an empty leaf block\n",
						ni->mft_no);
			else
				ntfs_log_error("Index entries of inode(%"PRIu64
						") are out of order across "
						"nodes\n", ni->mft_no);
			goto initialize_index;
		}
	}
	if (!index_reserved_repair_apply_pass) {
		while (reserved_entries) {
			reserved_entries--;
			fsck_err_found();
			index_reserved_entries++;
		}
	}

out:
	if (ir_buf)
		ntfs_free(ir_buf);

	if (bmp_buf)
		ntfs_free(bmp_buf);

	if (ia_buf)
		ntfs_free(ia_buf);

	if (bmp_na)
		ntfs_attr_close(bmp_na);

	if (ictx->ia_na) {
		ntfs_attr_close(ictx->ia_na);
		ictx->ia_na = NULL;
	}

	return;

initialize_index:

	if (is_i30)
		init_problem = PR_DIR_IDX_INITIALIZE;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(vol, init_problem, &pctx))
		goto out;

	if (ni->mft_no == FILE_root && init_problem == PR_DIR_IDX_INITIALIZE)
		ret = ntfsck_initiaiize_root_index(ni, ictx);
	else
		ret = ntfsck_initialize_named_index_attr(ni,
				ictx->name, ictx->name_len);

	if (ret)
		ntfs_log_perror("Failed to initialize index attributes of inode(%"PRIu64")\n",
				ni->mft_no);
	else
		fsck_err_fixed();

	ntfs_log_info("inode(%"PRIu64") index is initialized\n", ni->mft_no);

	goto out;
}

static int ntfsck_validate_named_index(ntfs_inode *ni,
		ntfschar *name, u32 name_len)
{
	ntfs_attr_search_ctx *ctx = NULL;
	ntfs_index_context *ictx = NULL;
	INDEX_ROOT *ir;
	ntfs_volume *vol;
	int ret = STATUS_ERROR;

	if (!ni || !name || !name_len)
		return STATUS_ERROR;

	vol = ni->vol;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;

	if (ntfs_attr_lookup(AT_INDEX_ROOT, name, name_len, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		ntfs_log_perror("Index root attribute missing in inode %"PRId64"",
				ni->mft_no);
		goto out;
	}
	if (ntfsck_repair_named_index_root(ni, ctx))
		goto out;

	ictx = ntfs_index_ctx_get(ni, name, name_len);
	if (!ictx)
		goto out;

	ir = (INDEX_ROOT *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->value_offset));
	ictx->ir = ir;
	ictx->actx = ctx;
	ctx = NULL;
	ictx->parent_vcn[ictx->pindex] = VCN_INDEX_ROOT_PARENT;
	ictx->is_in_root = TRUE;
	ictx->parent_pos[ictx->pindex] = 0;

	/*
	 * In no-repair mode the header fix above was only counted, so
	 * index_block_size may still hold a corrupt value; refuse to derive
	 * block geometry from one that is out of range or not a power of two.
	 */
	ictx->block_size = le32_to_cpu(ir->index_block_size);
	if (ictx->block_size < NTFS_BLOCK_SIZE ||
			ictx->block_size > NTFSCK_MAX_INDEX_BLOCK_SIZE ||
			(ictx->block_size & (ictx->block_size - 1))) {
		ntfs_log_perror("Index block size (%d) is invalid "
				"(sector size %d)", ictx->block_size,
				NTFS_BLOCK_SIZE);
		goto out;
	}

	if (vol->cluster_size <= ictx->block_size)
		ictx->vcn_size_bits = vol->cluster_size_bits;
	else
		ictx->vcn_size_bits = NTFS_BLOCK_SIZE_BITS;

	ntfsck_validate_index_blocks(vol, ictx);
	ret = STATUS_OK;

out:
	if (ictx)
		ntfs_index_ctx_put(ictx);
	else if (ctx)
		ntfs_attr_put_search_ctx(ctx);

	return ret;
}

static int ntfsck_check_view_index(ntfs_inode *ni)
{
	struct named_index {
		ntfschar *name;
		u32 name_len;
	};
	static const struct named_index indexes[] = {
		{ NTFS_INDEX_SII, 4 },
		{ NTFS_INDEX_SDH, 4 },
		{ NTFS_INDEX_Q, 2 },
		{ NTFS_INDEX_O, 2 },
		{ NTFS_INDEX_R, 2 },
	};
	int i;
	BOOL found_index = FALSE;

	if (!ni)
		return STATUS_ERROR;

	for (i = 0; i < (int)(sizeof(indexes) / sizeof(indexes[0])); i++) {
		if (!ntfs_attr_exist(ni, AT_INDEX_ROOT,
					indexes[i].name, indexes[i].name_len))
			continue;

		found_index = TRUE;
		if (ntfsck_validate_named_index(ni,
					indexes[i].name, indexes[i].name_len))
			return STATUS_ERROR;
	}

	if (!found_index) {
		ntfs_log_error("View index inode(%"PRIu64") has no known index root\n",
				ni->mft_no);
		return STATUS_ERROR;
	}

	return STATUS_OK;
}

static int ntfsck_remove_index(ntfs_inode *parent_ni, ntfs_index_context *ictx,
		INDEX_ENTRY *ie)
{
	void *key;
	int key_len;

	if (!parent_ni || !ie || !ictx)
		return STATUS_ERROR;

	key = &ie->key;
	key_len = le16_to_cpu(ie->key_length);

	ntfs_index_ctx_reinit(ictx);
	if (ntfs_index_lookup(key, key_len, ictx)) {
		ntfs_log_error("Failed to find index entry of inode(%"PRIu64").\n",
				parent_ni->mft_no);
		return STATUS_ERROR;
	}

	if (ntfs_index_rm(ictx))
		return STATUS_ERROR;

	return STATUS_OK;
}

static int ntfsck_check_lostfound_filename(ntfs_inode *ni, ntfs_index_context *ictx)
{
	FILE_NAME_ATTR *fn;
	ATTR_RECORD *attr;
	ntfs_attr_search_ctx *actx = NULL;
	ntfs_inode *root_ni = NULL;
	int ret;

	if (!ni || !ictx || !ictx->ni)
		return STATUS_ERROR;

	root_ni = ictx->ni;

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return STATUS_ERROR;

	ret = ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
			0, NULL, 0, actx);
	if (ret) {
		ntfs_attr_put_search_ctx(actx);
		return STATUS_ERROR;
	}

	attr = actx->attr;
	fn = (FILE_NAME_ATTR *)((u8 *)attr + le16_to_cpu(attr->value_offset));

	if (ntfs_index_lookup(fn, sizeof(FILE_NAME_ATTR), ictx)) {
		ntfs_attr_put_search_ctx(actx);
		return STATUS_ERROR;
	}

	if (MREF_LE(fn->parent_directory) != FILE_root) {
		fn->parent_directory = MK_LE_MREF(FILE_root,
				le16_to_cpu(root_ni->mrec->sequence_number));
		ntfs_inode_mark_dirty(ni);
	}
	ntfs_attr_put_search_ctx(actx);
	return STATUS_OK;
}

static void ntfsck_create_lost_found(ntfs_volume *vol, ntfs_inode *root_ni)
{
	ntfs_inode *lf_ni = NULL; /* lost+found inode */
	int ucs_namelen;
	ntfschar *ucs_name = (ntfschar *)NULL;

	ucs_namelen = ntfs_mbstoucs(FILENAME_LOST_FOUND, &ucs_name);
	if (ucs_namelen < 0)
		return;

	if (!NVolReadOnly(vol)) {
		lf_ni = ntfs_create(root_ni, 0, ucs_name, ucs_namelen, S_IFDIR);
		if (!lf_ni) {
			ntfs_log_error("Failed to create 'lost+found'\n");
			free(ucs_name);
			return;
		}
		ntfs_log_info("%s(%"PRIu64") created\n",
				FILENAME_LOST_FOUND, lf_ni->mft_no);
		vol->lost_found = lf_ni->mft_no;
		ntfsck_set_mft_record_bitmap(lf_ni, TRUE);
		ntfsck_close_inode(lf_ni);
	}

	free(ucs_name);
}

static void ntfsck_check_lost_found(ntfs_volume *vol, ntfs_inode *root_ni,
		ntfs_index_context *ictx)
{
	ntfs_inode *lf_ni = NULL;	/* lost+found inode */
	u64 lf_mftno = (u64)-1;		/* lost+found mft record number */
	INDEX_ENTRY *ie = NULL;
	int ucs_namelen;
	ntfschar *ucs_name = (ntfschar *)NULL;

	ucs_namelen = ntfs_mbstoucs(FILENAME_LOST_FOUND, &ucs_name);
	if (ucs_namelen < 0)
		return;

	ie = __ntfs_inode_lookup_by_name(root_ni, ucs_name, ucs_namelen);
	if (ie) {
		lf_mftno = le64_to_cpu(ie->indexed_file);
		lf_ni = ntfsck_open_inode(vol, MREF(lf_mftno));
		if (!lf_ni) {
			ntfs_log_verbose("Failed to open %s(%"PRIu64").\n",
					FILENAME_LOST_FOUND, MREF(lf_mftno));
			goto err_out;
		}

		/* inode check and parent mft check */
		if (ntfsck_check_lostfound_filename(lf_ni, ictx))
			goto err_out;

		vol->lost_found = lf_ni->mft_no;
		free(ie);
	}

	free(ucs_name);

	if (lf_ni)
		ntfsck_close_inode(lf_ni);
	return;

err_out:
	if (lf_ni)
		ntfsck_close_inode(lf_ni);
	ntfsck_remove_index(root_ni, ictx, ie);
	vol->lost_found = 0;
	if (ie)
		free(ie);
	free(ucs_name);
}

static ntfs_inode *ntfsck_check_root_inode(ntfs_volume *vol)
{
	ntfs_inode *ni;

	ni = ntfsck_open_inode(vol, FILE_root);
	if (!ni)
		/*
		 * The root record is mandatory, so give it the same raw-record salvage
		 * (fixup/BAAD repair, in-use flag) the MFT scan applies to every other
		 * inode before giving up. It is always in use.
		 */
		ni = ntfsck_open_inode_after_raw_mft_check(vol, FILE_root, TRUE);
	if (!ni) {
		ntfs_log_error("Couldn't open the root directory.\n");
		goto err_out;
	}

	if (ni->attr_list) {
		if (ntfsck_check_attr_list(ni))
			goto err_out;

		if (ntfs_inode_attach_all_extents(ni))
			goto err_out;
	}

	/*
	 * A structural failure of the root is fatal to the run, but bail out
	 * gracefully instead of exit()ing from deep in a pass: returning NULL
	 * lets the caller unwind and the top level report the volume as not
	 * fully checked (and keep it dirty) rather than terminating abruptly.
	 */
	if (ntfsck_check_inode_non_resident(ni, 1)) {
		ntfs_log_error("Failed to check non resident attribute of root directory.\n");
		goto err_out;
	}

	if (ntfsck_check_directory(ni)) {
		ntfs_log_error("Failed to check root directory.\n");
		goto err_out;
	}

	ntfsck_set_mft_record_bitmap(ni, FALSE);
	return ni;

err_out:
	if (ni)
		ntfsck_close_inode(ni);
	return NULL;
}

static int ntfsck_scan_index_entries_btree(ntfs_volume *vol)
{
	ntfs_inode *dir_ni;
	struct dir *dir;
	INDEX_ROOT *ir;
	INDEX_ENTRY *next;
	ntfs_attr_search_ctx *ctx = NULL;
	ntfs_index_context *ictx = NULL;
	ntfs_attr *bm_na = NULL;
	int ret;

	dir = (struct dir *)ntfs_calloc(sizeof(struct dir));
	if (!dir) {
		ntfs_log_error("Failed to allocate for subdir.\n");
		return -1;
	}

	dir_ni = ntfsck_open_inode(vol, FILE_root);
	if (!dir_ni) {
		free(dir);
		ntfs_log_error("Failed to open root inode\n");
		return -1;
	}

	dir->mft_no = dir_ni->mft_no;
	ntfsck_close_inode(dir_ni);
	ntfs_list_add(&dir->list, &ntfs_dirs_list);

	progress_init(&prog, 0, total_cnt, 1000, pb_flags);

	while (!ntfs_list_empty(&ntfs_dirs_list)) {

		dir = ntfs_list_entry(ntfs_dirs_list.next, struct dir, list);
		walking_system_dir = dir->system;
		dir_ni = ntfsck_open_inode(vol, dir->mft_no);
		if (!dir_ni) {
			ntfs_log_perror("Failed to open inode (%"PRIu64")\n",
					dir->mft_no);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		ctx = ntfs_attr_get_search_ctx(dir_ni, NULL);
		if (!ctx) {
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		/* Find the index root attribute in the mft record. */
		if (ntfs_attr_lookup(AT_INDEX_ROOT, NTFS_INDEX_I30, 4, CASE_SENSITIVE, 0, NULL,
					0, ctx)) {
			ntfs_log_perror("Index root attribute missing in directory inode "
					"%"PRId64"", dir_ni->mft_no);
			ntfs_attr_put_search_ctx(ctx);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		/*
		 * Repair INDEX_ROOT header fields (index_block_size,
		 * clusters_per_index_block, collation_rule, entries_offset, index_length,
		 * ...) before trusting ir->index_block_size below. View indexes get this
		 * through ntfsck_validate_named_index(); the directory $I30 path needs the
		 * same fix-up, otherwise a corrupt header makes the whole directory skip
		 * repair.
		 */
		if (ntfsck_repair_named_index_root(dir_ni, ctx)) {
			ntfs_attr_put_search_ctx(ctx);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		ictx = ntfs_index_ctx_get(dir_ni, NTFS_INDEX_I30, 4);
		if (!ictx) {
			ntfs_attr_put_search_ctx(ctx);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		/* Get to the index root value. */
		ir = (INDEX_ROOT *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));

		ictx->ir = ir;
		ictx->actx = ctx;
		ictx->parent_vcn[ictx->pindex] = VCN_INDEX_ROOT_PARENT;
		ictx->is_in_root = TRUE;
		ictx->parent_pos[ictx->pindex] = 0;

		/* See ntfsck_validate_named_index() on the extra bounds. */
		ictx->block_size = le32_to_cpu(ir->index_block_size);
		if (ictx->block_size < NTFS_BLOCK_SIZE ||
				ictx->block_size > NTFSCK_MAX_INDEX_BLOCK_SIZE ||
				(ictx->block_size & (ictx->block_size - 1))) {
			ntfs_log_perror("Index block size (%d) is invalid "
					"(sector size %d)", ictx->block_size,
					NTFS_BLOCK_SIZE);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		if (vol->cluster_size <= ictx->block_size)
			ictx->vcn_size_bits = vol->cluster_size_bits;
		else
			ictx->vcn_size_bits = NTFS_BLOCK_SIZE_BITS;

		ntfsck_validate_index_blocks(vol, ictx);

		/*
		 * Re-lookup index root attribute.
		 * Index root position can be updated by calling
		 * ntfsck_validate_index_blocks().
		 */
		ntfs_attr_reinit_search_ctx(ctx);
		/* Find the index root attribute in the mft record. */
		if (ntfs_attr_lookup(AT_INDEX_ROOT, NTFS_INDEX_I30, 4,
					CASE_SENSITIVE, 0, NULL, 0, ctx)) {
			ntfs_log_perror("Index root attribute missing in directory inode "
					"%"PRId64"", dir_ni->mft_no);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}
		ir = (INDEX_ROOT *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));
		ictx->ir = ir;

		/* The first index entry. */
		next = (INDEX_ENTRY *)((u8 *)&ir->index +
				le32_to_cpu(ir->index.entries_offset));

		/*
		 * entries_offset and index_length come from the disk: the first
		 * entry must lie inside the root's value before it is read.
		 */
		if (!ntfs_ie_fits(next, min((u8 *)&ir->index +
					le32_to_cpu(ir->index.index_length),
					(u8 *)ctx->attr + le32_to_cpu(ctx->attr->length)))) {
			ntfs_log_error("Index root entry out of bounds in inode "
					"%"PRIu64"\n", dir_ni->mft_no);
			namespace_walk_failed = TRUE;
			goto err_continue;
		}

		if (next->ie_flags & INDEX_ENTRY_NODE) {
			/* read $IA */
			ictx->ia_na = ntfs_attr_open(dir_ni, AT_INDEX_ALLOCATION,
					ictx->name, ictx->name_len);
			if (!ictx->ia_na) {
				ntfs_log_perror("Failed to open index allocation of inode "
						"%"PRIu64"", dir_ni->mft_no);
				namespace_walk_failed = TRUE;
				goto err_continue;
			}

			/* read $BITMAP */
			bm_na = ntfs_attr_open(dir_ni, AT_BITMAP, NTFS_INDEX_I30, 4);
			if (!bm_na) {
				ntfs_log_perror("Failed to open bitmap of inode "
						"%"PRIu64"", dir_ni->mft_no);
				namespace_walk_failed = TRUE;
				goto err_continue;
			}

			/* allocate for $IA bitmap */
			if (!dir_ni->fsck_ibm) {
				dir_ni->fsck_ibm = ntfs_calloc(bm_na->data_size);
				if (!dir_ni->fsck_ibm) {
					ntfs_log_perror("Failed to allocate fsck_ibm memory\n");
					namespace_walk_failed = TRUE;
					goto err_continue;
				}
				dir_ni->fsck_ibm_size = bm_na->data_size;
			}
		}

		if (next->ie_flags == INDEX_ENTRY_END) {
			/*
			 * 48 means sizeof(INDEX_ROOT) + sizeof(INDEX_ENTRY_HEADER).
			 * If the flags of first entry is only INDEX_ENTRY_END,
			 * which means directory is empty, The value_length of
			 * resident entry should be 48. If It is bigger than
			 * this value, Try to resize it!.
			 */
			if (ctx->attr->value_length != 48) {
				problem_context_t pctx = {0, };
				pctx.ni = dir_ni;

				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_DIR_EMPTY_IE_LENGTH_CORRUPTED, &pctx)) {
					ntfs_resident_attr_value_resize(ctx->mrec, ctx->attr, 48);
					fsck_err_fixed();
				}
			}
			goto next_dir;
		}

		if (next->ie_flags & INDEX_ENTRY_NODE) {
			next = ntfs_index_walk_down(next, ictx);
			if (!next) {
				namespace_walk_failed = TRUE;
				goto next_dir;
			}
		}

		if (!(next->ie_flags & INDEX_ENTRY_END))
			goto check_index;

		while ((next = ntfs_index_next(next, ictx)) != NULL) {
check_index:
			if (!ntfs_fsck_mftbmp_get(vol,
					MREF(le64_to_cpu(next->indexed_file))))
				progress_update(&prog, ++checked_cnt);

			ret = ntfsck_check_index(vol, next, ictx);
			if (ret) {
				next = ictx->entry;
				if (ret < 0 || !ictx->actx || !next) {
					namespace_walk_failed = TRUE;
					break;
				}
				if (!(next->ie_flags & INDEX_ENTRY_END))
					goto check_index;
			}

			/* check bitmap */
			if (bm_na && ictx->ib)
				ntfsck_set_index_bitmap(dir_ni, ictx, bm_na);
		}

next_dir:
		/* compare index allocation bitmap between disk & fsck */
		if (bm_na) {
			if (ntfsck_check_index_bitmap(dir_ni, bm_na)) {
				namespace_walk_failed = TRUE;
				goto err_continue;
			}
		}

err_continue:
		if (bm_na) {
			ntfs_attr_close(bm_na);
			bm_na = NULL;
		}

		if (ictx) {
			ntfs_index_ctx_put(ictx);
			ictx = NULL;
		}

		if (dir_ni && dir_ni->fsck_ibm) {
			free(dir_ni->fsck_ibm);
			dir_ni->fsck_ibm = NULL;
			dir_ni->fsck_ibm_size = 0;
		}

		ntfsck_close_inode(dir_ni);
		ntfs_list_del(&dir->list);
		free(dir);
	}

	progress_update(&prog, total_cnt);

	if (total_cnt < checked_cnt)
		total_cnt = 0;
	else
		total_cnt -= checked_cnt;

	return 0;
}

static int ntfsck_scan_index_entries(ntfs_volume *vol)
{
	int ret;

	fsck_start_step("Check index entries in volume.");

	free(fn_index_seen);
	fn_index_seen_size = vol->mft_na->initialized_size >>
		vol->mft_record_size_bits;
	fn_index_seen = ntfs_calloc(fn_index_seen_size);
	if (!fn_index_seen)
		fn_index_seen_size = 0;
	ret = ntfsck_scan_index_entries_btree(vol);

	fsck_end_step();
	return ret;
}

static void ntfsck_check_mft_records(ntfs_volume *vol)
{
	s64 mft_num, nr_mft_records;
	struct unopenable_mft *entry;
	problem_context_t pctx = {0, };
	BOOL clear_unopenable_mft = FALSE;

	fsck_start_step("Scan orphaned MFTs candidiates.");
	ntfsck_clear_unopenable_mft_list();
	orphan_mft_open_failures = 0;

	if (namespace_walk_failed) {
		fsck_err_found();
		ntfs_print_problem(vol, PR_NAMESPACE_WALK_INCOMPLETE, &pctx);
		fsck_end_step();
		return;
	}

	// For each mft record, verify that it contains a valid file record.
	nr_mft_records = ntfsck_mft_reachable_records(vol);
	ntfs_log_verbose("Checking %"PRId64" MFT records.\n", nr_mft_records);

	progress_init(&prog, 0, nr_mft_records, 1000, pb_flags);

	/*
	 * Force to read first bitmap block to invalidate static cache
	 * array buffer.
	 */
	check_mftrec_in_use(vol, FILE_first_user, 1);
	for (mft_num = FILE_MFT; mft_num < nr_mft_records; mft_num++) {
		if (ntfs_fsck_mftbmp_get(vol, mft_num))
			continue;
		ntfsck_verify_mft_record(vol, mft_num);
		progress_update(&prog, mft_num + 1);
	}
	fsck_end_step();

	if (orphan_mft_open_failures) {
		ntfs_log_error("  * Orphan MFT scan: %"PRIu64" allocated record(s)\n",
				orphan_mft_open_failures);
		ntfs_log_error("    could not be opened.\n");
		ntfs_log_error("    Clear their MFT bitmap entries. Fix it? ");
		clear_unopenable_mft = ntfs_ask_repair(vol);
		if (!clear_unopenable_mft)
			preserve_existing_allocations = TRUE;
	}

	while (!ntfs_list_empty(&unopenable_mft_list)) {
		entry = ntfs_list_entry(unopenable_mft_list.next,
				struct unopenable_mft, list);
		ntfs_list_del(&entry->list);
		if (clear_unopenable_mft) {
			if (!ntfsck_check_mft_record_unused(vol, entry->mft_no) &&
					!ntfs_bitmap_clear_bit(vol->mftbmp_na,
						entry->mft_no)) {
				ntfs_fsck_mftbmp_clear(vol, entry->mft_no);
				check_mftrec_in_use(vol, entry->mft_no, 1);
				clear_mft_cnt++;
				fsck_err_fixed();
			} else
				ntfs_log_error("Failed to clear MFT bitmap of inode "
						"%"PRIu64"\n", entry->mft_no);
		}
		free(entry);
	}

	if (clear_mft_cnt && clear_mft_cnt ==
			(s64)vol->fsck_mft_not_in_use_flag_fix_count) {
		ntfs_log_info("MFT records cleared from allocation: %"PRIu64"\n",
				(u64)clear_mft_cnt);
	} else {
		if (clear_mft_cnt)
			ntfs_log_info("MFT bitmap entries cleared: %"PRIu64"\n",
					(u64)clear_mft_cnt);
		if (vol->fsck_mft_not_in_use_flag_fix_count)
			ntfs_log_info("MFT records marked not in use: %"PRIu64"\n",
					vol->fsck_mft_not_in_use_flag_fix_count);
	}
}

/*
 * Return TRUE when a validated base inode's $ATTRIBUTE_LIST explicitly
 * references @extent_no with @extent_seq. The list was structurally checked
 * in pass 1; bounds are nevertheless repeated here because this predicate is
 * used to decide whether an extent record may be released.
 */
static BOOL ntfsck_attr_list_references_extent(ntfs_inode *base_ni,
		u64 extent_no, u16 extent_seq)
{
	u8 *pos;
	u8 *end;

	if (!base_ni || !base_ni->attr_list || !base_ni->attr_list_size)
		return FALSE;

	pos = base_ni->attr_list;
	end = pos + base_ni->attr_list_size;
	while (pos + offsetof(ATTR_LIST_ENTRY, name) <= end) {
		ATTR_LIST_ENTRY *ale = (ATTR_LIST_ENTRY *)pos;
		u16 length = le16_to_cpu(ale->length);
		u16 name_bytes = ale->name_length * sizeof(ntfschar);

		if (length < offsetof(ATTR_LIST_ENTRY, name) || (length & 7) ||
				pos + length > end ||
				ale->name_offset < offsetof(ATTR_LIST_ENTRY, name) ||
				ale->name_offset + name_bytes > length)
			return FALSE;

		if (MREF_LE(ale->mft_reference) == extent_no &&
				MSEQNO_LE(ale->mft_reference) == extent_seq)
			return TRUE;
		pos += length;
	}

	return FALSE;
}

/*
 * Check every allocated extent record from the record side. Attaching the
 * extents of a reachable base validates references present in its attribute
 * list, but it cannot find an allocated extent which no list references.
 */
#define NTFSCK_MFT_CHUNK	64

struct ntfsck_mft_chunk {
	u8 *buf;
	s64 start, len;
};

static MFT_RECORD *ntfsck_mft_chunk_record(ntfs_volume *vol,
		struct ntfsck_mft_chunk *c, s64 mft_no)
{
	s64 br;

	if (!c->buf)
		c->buf = ntfs_malloc(NTFSCK_MFT_CHUNK <<
				vol->mft_record_size_bits);
	if (!c->buf)
		return NULL;
	if (mft_no < c->start || mft_no >= c->start + c->len) {
		c->start = mft_no;
		br = ntfs_attr_pread(vol->mft_na,
				mft_no << vol->mft_record_size_bits,
				NTFSCK_MFT_CHUNK << vol->mft_record_size_bits,
				c->buf);
		c->len = br > 0 ? br >> vol->mft_record_size_bits : 0;
		if (!c->len)
			return NULL;
	}
	return (MFT_RECORD *)(c->buf + ((mft_no - c->start) <<
				vol->mft_record_size_bits));
}

struct ntfsck_raw_names {
	FILE_NAME_ATTR *fn[8];
	int n;
	BOOL other;
};

static BOOL ntfsck_raw_names_cb(ATTR_RECORD *a, u32 offset, void *priv)
{
	struct ntfsck_raw_names *r = priv;
	FILE_NAME_ATTR *fn;
	u32 vlen = le32_to_cpu(a->value_length);

	if (a->type == AT_ATTRIBUTE_LIST)
		r->other = TRUE;
	if (a->type != AT_FILE_NAME)
		return TRUE;
	fn = (FILE_NAME_ATTR *)((u8 *)a + le16_to_cpu(a->value_offset));
	if (a->non_resident || r->n == 8 ||
			vlen < offsetof(FILE_NAME_ATTR, file_name) ||
			(u32)le16_to_cpu(a->value_offset) + vlen >
			le32_to_cpu(a->length) ||
			offsetof(FILE_NAME_ATTR, file_name) +
			fn->file_name_length * sizeof(ntfschar) > vlen) {
		r->other = TRUE;
		return FALSE;
	}
	r->fn[r->n++] = fn;
	return TRUE;
}

static MFT_RECORD *ntfsck_raw_names(ntfs_volume *vol,
		struct ntfsck_mft_chunk *c, s64 mft_no, MFT_RECORD *m,
		struct ntfsck_raw_names *r)
{
	MFT_RECORD *raw = ntfsck_mft_chunk_record(vol, c, mft_no);

	memset(r, 0, sizeof(*r));
	if (!raw || !ntfs_is_file_record(raw->magic) ||
			!(raw->flags & MFT_RECORD_IN_USE) || raw->base_mft_record)
		return NULL;
	memcpy(m, raw, vol->mft_record_size);
	if (ntfs_mst_post_read_fixup_warn((NTFS_RECORD *)m,
				vol->mft_record_size, FALSE) ||
			!ntfsck_walk_raw_record(vol, m, ntfsck_raw_names_cb, r) ||
			r->other || !r->n)
		return NULL;
	return m;
}

static void ntfsck_verify_extent_records(ntfs_volume *vol)
{
	struct ntfsck_mft_chunk chunk = { NULL, 0, 0 };
	MFT_RECORD *m;
	s64 nr_mft_records;
	s64 mft_no;

	if (namespace_walk_failed)
		return;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return;

	nr_mft_records = ntfsck_mft_reachable_records(vol);
	for (mft_no = FILE_first_user; mft_no < nr_mft_records; mft_no++) {
		ntfs_inode *base_ni = NULL;
		MFT_RECORD *hdr;
		MFT_REF base_ref;
		u64 base_no;
		u16 base_seq;
		u16 extent_seq;
		int base_used;
		int bitmap_used;
		BOOL orphan = FALSE;
		problem_context_t pctx = {0, };

		bitmap_used = check_mftrec_in_use(vol, mft_no, 0);
		if (bitmap_used < 0)
			continue;
		hdr = ntfsck_mft_chunk_record(vol, &chunk, mft_no);
		if (!hdr || !ntfs_is_file_record(hdr->magic) ||
				!(hdr->flags & MFT_RECORD_IN_USE) ||
				!hdr->base_mft_record)
			continue;

		base_ref = le64_to_cpu(hdr->base_mft_record);
		base_no = MREF(base_ref);
		base_seq = MSEQNO(base_ref);
		extent_seq = le16_to_cpu(hdr->sequence_number);
		base_used = base_no < (u64)nr_mft_records ?
			check_mftrec_in_use(vol, base_no, 0) : 0;
		if (base_no == (u64)mft_no || base_no >= (u64)nr_mft_records) {
			orphan = TRUE;
		} else if (base_used > 0) {
			base_ni = ntfsck_open_inode(vol, base_no);
			if (!base_ni) {
				/* Preserve data when the alleged base cannot be verified. */
				ntfs_log_error("Cannot verify base inode(%"PRIu64") "
						"of extent record(%"PRId64").\n",
						base_no, mft_no);
				continue;
			}

			/*
			 * Absence from a list is deletion proof only when the alleged base itself
			 * was reached from root and the reference identifies its current
			 * incarnation. Otherwise preserve the extent for the orphan pass;
			 * corrupted base flags or stale references must never cascade into extent
			 * loss.
			 */
			if (!ntfs_fsck_mftbmp_get(vol, base_no) || !base_seq) {
				ntfsck_close_inode(base_ni);
				continue;
			}

			if (MREF_LE(base_ni->mrec->base_mft_record) ||
					!ntfsck_attr_list_references_extent(base_ni,
						mft_no, extent_seq))
				orphan = TRUE;
		} else if (!base_used &&
				!ntfs_mft_record_read(vol, base_no, m) &&
				(!ntfs_is_file_record(m->magic) ||
				 !(m->flags & MFT_RECORD_IN_USE))) {
			orphan = TRUE;
		} else {
			/* A free or unreadable base bitmap bit is not deletion proof. */
			ntfs_log_error("Cannot verify extent base allocation; "
					"preserving record.\n");
			continue;
		}

		if (base_ni)
			ntfsck_close_inode(base_ni);
		if (!orphan)
			continue;

		pctx.inum = mft_no;
		fsck_err_found();
		chunk.len = 0;
		if (ntfs_fix_problem(vol, PR_ORPHANED_EXTENT_RECORD, &pctx)) {
			if (ntfsck_check_mft_record_unused(vol, mft_no))
				continue;
			if (!bitmap_used) {
				fsck_err_fixed();
				continue;
			}
			if (!ntfs_bitmap_clear_bit(vol->mftbmp_na, mft_no)) {
				ntfs_fsck_mftbmp_clear(vol, mft_no);
				check_mftrec_in_use(vol, mft_no, 1);
				fsck_err_fixed();
			} else {
				ntfs_log_perror("Failed to clear extent record bitmap");
			}
		}
	}

	free(chunk.buf);
	free(m);
}

static int ntfsck_verify_file_name_index(ntfs_inode *parent_ni,
		ntfs_inode *ni, FILE_NAME_ATTR *fn)
{
	ntfs_index_context *ictx;
	INDEX_ENTRY *ie;
	FILE_NAME_ATTR *ie_fn;
	int ret = STATUS_ERROR;

	ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		return STATUS_ERROR;

	if (ntfs_index_lookup(fn, sizeof(FILE_NAME_ATTR), ictx)) {
		if (errno == ENOENT)
			ret = STATUS_NOT_FOUND;
		goto out;
	}

	ie = ictx->entry;
	if (!ie || MREF_LE(ie->indexed_file) != ni->mft_no ||
			ntfsck_check_inode_fields(parent_ni, ni, ie, ictx))
		goto out;

	/*
	 * Only the namespace identity is relevant here. The duplicated times and
	 * sizes in an index $FILE_NAME are allowed to be stale (and commonly are on
	 * Windows-created volumes), so the full metadata comparison used by the
	 * forward index checker would produce false positives.
	 */
	ie_fn = &ie->key.file_name;
	if (ie_fn->parent_directory != fn->parent_directory ||
			ie_fn->file_name_type != fn->file_name_type ||
			ie_fn->file_name_length != fn->file_name_length ||
			memcmp(ie_fn->file_name, fn->file_name,
				fn->file_name_length * sizeof(ntfschar)))
		goto out;

	ret = STATUS_OK;
out:
	ntfs_index_ctx_put(ictx);
	return ret;
}

/*
 * Verify the reverse half of the NTFS namespace invariant. The ordinary
 * directory walk proves INDEX_ENTRY -> MFT/$FILE_NAME.
 */
static void ntfsck_fn_drop_identical_names(ntfs_inode *ni);
static int ntfsck_fn_drop(ntfs_inode *ni, FILE_NAME_ATTR *fn);
static int ntfsck_fn_fix_ctrl(ntfs_inode *ni, FILE_NAME_ATTR *fn, BOOL others);
static int ntfsck_fn_identical_name(FILE_NAME_ATTR **names, int n);

static BOOL ntfsck_raw_links_verified(MFT_RECORD *m,
		struct ntfsck_raw_names *r, s64 mft_no)
{
	int i;

	if (fsck_errors || mft_no >= fn_index_seen_size ||
			r->n != fn_index_seen[mft_no] ||
			r->n != le16_to_cpu(m->link_count) ||
			ntfsck_fn_identical_name(r->fn, r->n) >= 0)
		return FALSE;
	for (i = 0; i < r->n; i++)
		if (ntfsck_fn_has_ctrl(r->fn[i]))
			return FALSE;
	return TRUE;
}

static void ntfsck_verify_file_name_index_links(ntfs_volume *vol)
{
	struct ntfsck_mft_chunk chunk = { NULL, 0, 0 };
	struct ntfsck_raw_names r;
	MFT_RECORD *m;
	s64 nr_mft_records;
	s64 mft_no;
	int errors = fsck_errors;

	if (namespace_walk_failed)
		return;
	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return;

	nr_mft_records = ntfsck_mft_reachable_records(vol);
	for (mft_no = FILE_first_user; mft_no < nr_mft_records; mft_no++) {
		ntfs_inode *ni;
		ntfs_attr_search_ctx *ctx;
		FILE_NAME_ATTR *bad[8], *ctrl[8];
		u16 verified_links = 0;
		u16 names = 0;
		int walk_ret, nbad = 0, nctrl = 0, i;
		BOOL complete = TRUE;

		if (fsck_errors != errors) {
			chunk.len = 0;
			errors = fsck_errors;
		}
		if (check_mftrec_in_use(vol, mft_no, 0) <= 0)
			continue;
		if (ntfsck_raw_names(vol, &chunk, mft_no, m, &r) &&
				ntfsck_raw_links_verified(m, &r, mft_no))
			continue;
		ni = ntfsck_open_inode(vol, mft_no);
		if (!ni)
			continue;
		if (MREF_LE(ni->mrec->base_mft_record)) {
			ntfsck_close_inode(ni);
			continue;
		}
		ntfsck_fn_drop_identical_names(ni);
		if (ntfsck_index_links_verified(ni)) {
			ntfsck_close_inode(ni);
			continue;
		}

		ctx = ntfs_attr_get_search_ctx(ni, NULL);
		if (!ctx) {
			ntfsck_close_inode(ni);
			continue;
		}

		while (!(walk_ret = ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
					CASE_SENSITIVE, 0, NULL, 0, ctx))) {
			FILE_NAME_ATTR *fn;
			FILE_NAME_ATTR *fn_copy;
			ntfs_inode *parent_ni = NULL;
			u64 parent_no;
			u16 parent_seq;
			u32 fn_len;
			int ret = STATUS_ERROR, stale = STATUS_ERROR;
			BOOL linked = FALSE, parent_ok;
			problem_context_t pctx = {0, };

			fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
					le16_to_cpu(ctx->attr->value_offset));
			fn_len = sizeof(FILE_NAME_ATTR) +
					fn->file_name_length * sizeof(ntfschar);
			fn_copy = ntfs_malloc(fn_len);
			if (!fn_copy) {
				complete = FALSE;
				continue;
			}
			memcpy(fn_copy, fn, fn_len);
			names++;
			parent_no = MREF_LE(fn_copy->parent_directory);
			parent_seq = MSEQNO_LE(fn_copy->parent_directory);

			if (parent_no < (u64)nr_mft_records && parent_no != ni->mft_no)
				parent_ni = ntfsck_open_inode(vol, parent_no);
			parent_ok = parent_ni &&
				(parent_ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
				parent_seq && parent_seq ==
				le16_to_cpu(parent_ni->mrec->sequence_number);
			if (parent_ok)
				ret = ntfsck_verify_file_name_index(parent_ni, ni,
						fn_copy);
			else if (parent_ni && (parent_ni->mrec->flags &
						MFT_RECORD_IS_DIRECTORY))
				stale = ntfsck_verify_file_name_index(parent_ni,
						ni, fn_copy);

			if (ret == STATUS_OK) {
				linked = TRUE;
			} else if (ret == STATUS_NOT_FOUND && parent_ni &&
					ntfs_fsck_mftbmp_get(vol, parent_ni->mft_no)) {
				pctx.ni = ni;
				pctx.fn = fn;
				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_FN_INDEX_ENTRY_MISSING, &pctx) &&
						!ntfsck_add_filename_to_parent(vol, parent_ni,
							ni, fn_copy)) {
					linked = TRUE;
					fsck_err_fixed();
				}
			}

			if (linked) {
				verified_links++;
				/* Reachability is inherited only from a reachable parent. */
				if (parent_ni &&
						ntfs_fsck_mftbmp_get(vol, parent_ni->mft_no))
					ntfsck_set_mft_record_bitmap(ni, FALSE);
				if (nctrl < 8 && ntfsck_fn_has_ctrl(fn_copy)) {
					ctrl[nctrl++] = fn_copy;
					fn_copy = NULL;
				}
			} else if (nbad < 8 && !parent_ok && (parent_ni ?
					!(parent_ni->mrec->flags &
						MFT_RECORD_IS_DIRECTORY) ||
					stale == STATUS_NOT_FOUND :
					parent_no >= (u64)nr_mft_records ||
					parent_no == ni->mft_no ||
					!check_mftrec_in_use(vol, parent_no, 0))) {
				bad[nbad++] = fn_copy;
				fn_copy = NULL;
			} else {
				complete = FALSE;
			}

			if (parent_ni)
				ntfsck_close_inode(parent_ni);
			free(fn_copy);
		}
		if (walk_ret && errno != ENOENT)
			complete = FALSE;
		ntfs_attr_put_search_ctx(ctx);

		for (i = 0; i < nbad; i++) {
			problem_context_t pctx = {0, };

			pctx.ni = ni;
			pctx.fn = bad[i];
			if (!verified_links) {
				complete = FALSE;
			} else {
				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_FN_PARENT_MISSING,
							&pctx) &&
						!ntfsck_fn_drop(ni, bad[i])) {
					names--;
					fsck_err_fixed();
				} else {
					complete = FALSE;
				}
			}
			free(bad[i]);
		}

		for (i = 0; i < nctrl; i++) {
			if (ntfsck_fn_fix_ctrl(ni, ctrl[i], verified_links > 1))
				complete = FALSE;
			else if (verified_links > 1) {
				verified_links--;
				names--;
			}
			free(ctrl[i]);
		}

		if (complete && names &&
				verified_links != le16_to_cpu(ni->mrec->link_count)) {
			problem_context_t pctx = {0, };

			pctx.ni = ni;
			pctx.dsize = verified_links;
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_NAMESPACE_LINK_COUNT_MISMATCH,
						&pctx)) {
				ni->mrec->link_count = cpu_to_le16(verified_links);
				ntfs_inode_mark_dirty(ni);
				fsck_err_fixed();
			}
		}

		ntfsck_close_inode(ni);
	}
	free(chunk.buf);
	free(m);
}

enum {
	FN_NS_OK,
	FN_NS_DROP_EXTRA,
	FN_NS_DROP_OTHER_PARENT,
	FN_NS_MERGE_IDENTICAL,
	FN_NS_DOS_TO_BOTH,
	FN_NS_WIN32_TO_POSIX,
	FN_NS_DROP_IDENTICAL,
};

static BOOL ntfsck_fn_same_parent(FILE_NAME_ATTR *a, FILE_NAME_ATTR *b)
{
	return MREF_LE(a->parent_directory) == MREF_LE(b->parent_directory);
}

static BOOL ntfsck_fn_same_name(FILE_NAME_ATTR *a, FILE_NAME_ATTR *b)
{
	return a->file_name_length == b->file_name_length &&
		!memcmp(a->file_name, b->file_name,
			a->file_name_length * sizeof(ntfschar));
}

static int ntfsck_fn_first_win32(FILE_NAME_ATTR **names, int n,
		FILE_NAME_ATTR *dos)
{
	int i;

	for (i = 0; i < n; i++)
		if (names[i]->file_name_type == FILE_NAME_WIN32 &&
				(!dos || ntfsck_fn_same_parent(names[i], dos)))
			return i;
	return -1;
}

static int ntfsck_fn_identical_name(FILE_NAME_ATTR **names, int n)
{
	int i, j;

	for (j = 1; j < n; j++)
		for (i = 0; i < j; i++)
			if (ntfsck_fn_same_parent(names[i], names[j]) &&
					names[i]->file_name_type ==
					names[j]->file_name_type &&
					ntfsck_fn_same_name(names[i], names[j]))
				return j;
	return -1;
}

static int ntfsck_fn_namespace_problem(FILE_NAME_ATTR **names, int n,
		int *idx, int *partner)
{
	int i, k = -1, w;

	*idx = ntfsck_fn_identical_name(names, n);
	if (*idx >= 0)
		return FN_NS_DROP_IDENTICAL;

	for (i = 0; i < n && k < 0; i++)
		if (names[i]->file_name_type == FILE_NAME_WIN32_AND_DOS)
			k = i;
	for (i = 0; i < n && k < 0; i++)
		if (names[i]->file_name_type == FILE_NAME_DOS &&
				ntfsck_fn_first_win32(names, n, names[i]) >= 0)
			k = i;
	for (i = 0; i < n && k < 0; i++)
		if (names[i]->file_name_type == FILE_NAME_DOS)
			k = i;

	for (i = 0; i < n; i++) {
		if (i != k && names[i]->file_name_type == FILE_NAME_DOS) {
			*idx = i;
			return FN_NS_DROP_EXTRA;
		}
	}

	if (k >= 0 && names[k]->file_name_type == FILE_NAME_DOS) {
		*idx = k;
		w = ntfsck_fn_first_win32(names, n, names[k]);
		if (w >= 0 && ntfsck_fn_same_name(names[k], names[w])) {
			*partner = w;
			return FN_NS_MERGE_IDENTICAL;
		}
		if (w < 0)
			return ntfsck_fn_first_win32(names, n, NULL) >= 0 ?
				FN_NS_DROP_OTHER_PARENT : FN_NS_DOS_TO_BOTH;
	}

	for (i = 0; i < n; i++) {
		if (names[i]->file_name_type != FILE_NAME_WIN32)
			continue;
		if (k >= 0 && names[k]->file_name_type == FILE_NAME_DOS &&
				ntfsck_fn_first_win32(names, n, names[k]) == i)
			continue;
		*idx = i;
		return FN_NS_WIN32_TO_POSIX;
	}
	return FN_NS_OK;
}

static int ntfsck_fn_collect(ntfs_inode *ni, FILE_NAME_ATTR ***names_out)
{
	ntfs_attr_search_ctx *ctx;
	FILE_NAME_ATTR **names = NULL, **tmp;
	int n = 0;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return -1;
	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		FILE_NAME_ATTR *fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));
		u32 len = sizeof(FILE_NAME_ATTR) +
			fn->file_name_length * sizeof(ntfschar);

		tmp = realloc(names, (n + 1) * sizeof(*names));
		if (!tmp)
			goto err;
		names = tmp;
		names[n] = ntfs_malloc(len);
		if (!names[n])
			goto err;
		memcpy(names[n++], fn, len);
	}
	if (errno != ENOENT)
		goto err;
	ntfs_attr_put_search_ctx(ctx);
	*names_out = names;
	return n;
err:
	ntfs_attr_put_search_ctx(ctx);
	while (n)
		free(names[--n]);
	free(names);
	return -1;
}

static FILE_NAME_ATTR *ntfsck_fn_attr_lookup(ntfs_attr_search_ctx *ctx,
		FILE_NAME_ATTR *want)
{
	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		FILE_NAME_ATTR *fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));

		if (fn->parent_directory == want->parent_directory &&
				fn->file_name_type == want->file_name_type &&
				ntfsck_fn_same_name(fn, want))
			return fn;
	}
	return NULL;
}

static int ntfsck_fn_reindex(ntfs_inode *parent_ni, ntfs_inode *ni,
		FILE_NAME_ATTR *key)
{
	ntfs_index_context *ictx;
	FILE_NAME_ATTR **names = NULL;
	int ret, n, i;

	for (;;) {
		ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
		if (!ictx)
			return STATUS_ERROR;
		if (ntfs_index_lookup(key, sizeof(FILE_NAME_ATTR), ictx)) {
			ret = errno == ENOENT ? STATUS_OK : STATUS_ERROR;
		} else if (MREF_LE(ictx->entry->indexed_file) != ni->mft_no) {
			ret = STATUS_ERROR;
		} else {
			ret = ntfs_index_rm(ictx);
			ntfs_inode_mark_dirty(parent_ni);
			if (ret != STATUS_ERROR) {
				ntfs_index_ctx_put(ictx);
				continue;
			}
		}
		ntfs_index_ctx_put(ictx);
		break;
	}
	if (ret)
		return ret;

	n = ntfsck_fn_collect(ni, &names);
	if (n < 0)
		return STATUS_ERROR;
	for (i = 0; i < n; i++) {
		if (!ret && MREF_LE(names[i]->parent_directory) ==
				parent_ni->mft_no &&
				ntfsck_fn_same_name(names[i], key) &&
				ntfsck_add_filename_to_parent(ni->vol, parent_ni, ni,
					names[i]))
			ret = STATUS_ERROR;
		free(names[i]);
	}
	free(names);
	return ret;
}

static int ntfsck_fn_set_type(ntfs_inode *ni, FILE_NAME_ATTR *fn, u8 type)
{
	ntfs_attr_search_ctx *ctx;
	FILE_NAME_ATTR *afn;
	int ret = STATUS_ERROR;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;
	afn = ntfsck_fn_attr_lookup(ctx, fn);
	if (afn) {
		afn->file_name_type = type;
		ntfs_inode_mark_dirty(ctx->ntfs_ino);
		ret = STATUS_OK;
	}
	ntfs_attr_put_search_ctx(ctx);
	return ret;
}

static int ntfsck_fn_drop(ntfs_inode *ni, FILE_NAME_ATTR *fn)
{
	ntfs_attr_search_ctx *ctx;
	int ret = STATUS_ERROR;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;
	if (ntfsck_fn_attr_lookup(ctx, fn))
		ret = ntfsck_remove_filename(ni, ctx);
	ntfs_attr_put_search_ctx(ctx);
	return ret;
}

static int ntfsck_fn_fix_ctrl(ntfs_inode *ni, FILE_NAME_ATTR *fn, BOOL others)
{
	ntfs_volume *vol = ni->vol;
	problem_context_t pctx = {0, };
	ntfs_attr_search_ctx *ctx;
	ntfs_index_context *ictx;
	ntfs_inode *parent_ni;
	FILE_NAME_ATTR *new_fn = NULL, *afn = NULL;
	u32 len = sizeof(FILE_NAME_ATTR) +
		fn->file_name_length * sizeof(ntfschar);
	int i, ret = STATUS_ERROR;

	parent_ni = ntfsck_open_inode(vol, MREF_LE(fn->parent_directory));
	if (!parent_ni)
		return STATUS_ERROR;
	pctx.ni = ni;
	pctx.fn = fn;
	fsck_err_found();
	if (others) {
		if (ntfs_fix_problem(vol, PR_FN_NAME_CTRL_REMOVE, &pctx) &&
				!ntfsck_fn_drop(ni, fn) &&
				!ntfsck_fn_reindex(parent_ni, ni, fn))
			ret = STATUS_OK;
		goto out;
	}

	new_fn = ntfs_malloc(len);
	if (!new_fn)
		goto out;
	memcpy(new_fn, fn, len);
	for (i = 0; i < fn->file_name_length; i++)
		if (le16_to_cpu(fn->file_name[i]) < 0x20)
			new_fn->file_name[i] = const_cpu_to_le16('_');
	ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		goto out;
	i = ntfs_index_lookup(new_fn, sizeof(FILE_NAME_ATTR), ictx) &&
		errno == ENOENT;
	ntfs_index_ctx_put(ictx);
	if (!i || !ntfs_fix_problem(vol, PR_FN_NAME_CTRL_RENAME, &pctx))
		goto out;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		goto out;
	afn = ntfsck_fn_attr_lookup(ctx, fn);
	if (afn) {
		memcpy(afn->file_name, new_fn->file_name,
				fn->file_name_length * sizeof(ntfschar));
		ntfs_inode_mark_dirty(ctx->ntfs_ino);
	}
	ntfs_attr_put_search_ctx(ctx);
	if (afn && !ntfsck_fn_reindex(parent_ni, ni, fn) &&
			!ntfsck_add_filename_to_parent(vol, parent_ni, ni, new_fn))
		ret = STATUS_OK;
out:
	if (!ret)
		fsck_err_fixed();
	free(new_fn);
	ntfsck_close_inode(parent_ni);
	return ret;
}

static int ntfsck_fn_namespace_fix(ntfs_inode *ni, int action,
		FILE_NAME_ATTR *fn, FILE_NAME_ATTR *partner)
{
	ntfs_volume *vol = ni->vol;
	ntfs_inode *parent_ni;
	u64 parent_no = MREF_LE(fn->parent_directory);
	int ret = STATUS_ERROR;

	if (parent_no == ni->mft_no || !ntfs_fsck_mftbmp_get(vol, parent_no))
		return STATUS_ERROR;
	parent_ni = ntfsck_open_inode(vol, parent_no);
	if (!parent_ni)
		return STATUS_ERROR;
	if (!(parent_ni->mrec->flags & MFT_RECORD_IS_DIRECTORY))
		goto out;

	switch (action) {
	case FN_NS_DROP_EXTRA:
	case FN_NS_DROP_OTHER_PARENT:
	case FN_NS_DROP_IDENTICAL:
		ret = ntfsck_fn_drop(ni, fn);
		break;
	case FN_NS_MERGE_IDENTICAL:
		ret = ntfsck_fn_drop(ni, fn);
		if (!ret)
			ret = ntfsck_fn_set_type(ni, partner,
					FILE_NAME_WIN32_AND_DOS);
		break;
	case FN_NS_DOS_TO_BOTH:
		ret = ntfsck_fn_set_type(ni, fn, FILE_NAME_WIN32_AND_DOS);
		break;
	case FN_NS_WIN32_TO_POSIX:
		ret = ntfsck_fn_set_type(ni, fn, FILE_NAME_POSIX);
		break;
	}
	if (!ret)
		ret = ntfsck_fn_reindex(parent_ni, ni, fn);
out:
	ntfsck_close_inode(parent_ni);
	return ret;
}

static void ntfsck_fn_drop_identical_names(ntfs_inode *ni)
{
	int round;

	for (round = 0; round < 8; round++) {
		FILE_NAME_ATTR **names = NULL;
		problem_context_t pctx = {0, };
		BOOL fixed = FALSE;
		int n, i, j;

		n = ntfsck_fn_collect(ni, &names);
		if (n < 0)
			return;
		j = ntfsck_fn_identical_name(names, n);
		if (j >= 0) {
			pctx.ni = ni;
			pctx.filename = ntfs_attr_name_get(names[j]->file_name,
					names[j]->file_name_length);
			fsck_err_found();
			if (ntfs_fix_problem(ni->vol, PR_FN_NAME_DUPLICATE, &pctx) &&
					!ntfsck_fn_namespace_fix(ni,
						FN_NS_DROP_IDENTICAL, names[j],
						NULL)) {
				fsck_err_fixed();
				fixed = TRUE;
			}
			ntfs_attr_name_free(&pctx.filename);
		}
		for (i = 0; i < n; i++)
			free(names[i]);
		free(names);
		if (!fixed)
			return;
	}
}

static void ntfsck_normalize_file_name_namespaces(ntfs_volume *vol)
{
	static const problem_code_t codes[] = {
		[FN_NS_DROP_EXTRA] = PR_FN_DOS_NAME_EXTRA,
		[FN_NS_DROP_OTHER_PARENT] = PR_FN_DOS_NAME_OTHER_PARENT,
		[FN_NS_MERGE_IDENTICAL] = PR_FN_DOS_WIN32_IDENTICAL,
		[FN_NS_DOS_TO_BOTH] = PR_FN_WIN32_NAME_MISSING,
		[FN_NS_WIN32_TO_POSIX] = PR_FN_DOS_NAME_MISSING,
		[FN_NS_DROP_IDENTICAL] = PR_FN_NAME_DUPLICATE,
	};
	struct ntfsck_mft_chunk chunk = { NULL, 0, 0 };
	struct ntfsck_raw_names r;
	MFT_RECORD *m;
	s64 nr_mft_records;
	s64 mft_no;
	int errors = fsck_errors;

	if (namespace_walk_failed)
		return;
	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return;

	nr_mft_records = ntfsck_mft_reachable_records(vol);
	for (mft_no = FILE_first_user; mft_no < nr_mft_records; mft_no++) {
		ntfs_inode *ni;
		int round, idx, partner;

		if (fsck_errors != errors) {
			chunk.len = 0;
			errors = fsck_errors;
		}
		if (check_mftrec_in_use(vol, mft_no, 0) <= 0 ||
				!ntfs_fsck_mftbmp_get(vol, mft_no))
			continue;
		if (ntfsck_raw_names(vol, &chunk, mft_no, m, &r) &&
				ntfsck_fn_namespace_problem(r.fn, r.n, &idx,
					&partner) == FN_NS_OK)
			continue;
		ni = ntfsck_open_inode(vol, mft_no);
		if (!ni)
			continue;
		if (MREF_LE(ni->mrec->base_mft_record)) {
			ntfsck_close_inode(ni);
			continue;
		}

		for (round = 0; round < 8; round++) {
			FILE_NAME_ATTR **names = NULL;
			problem_context_t pctx = {0, };
			int n, i, action, idx = -1, partner = -1;
			BOOL fixed = FALSE;

			n = ntfsck_fn_collect(ni, &names);
			if (n < 0)
				break;
			action = ntfsck_fn_namespace_problem(names, n, &idx,
					&partner);
			if (action != FN_NS_OK) {
				pctx.ni = ni;
				pctx.filename = ntfs_attr_name_get(
						names[idx]->file_name,
						names[idx]->file_name_length);
				fsck_err_found();
				if (ntfs_fix_problem(vol, codes[action], &pctx) &&
						!ntfsck_fn_namespace_fix(ni, action,
							names[idx], partner >= 0 ?
							names[partner] : NULL)) {
					fsck_err_fixed();
					fixed = TRUE;
				}
				ntfs_attr_name_free(&pctx.filename);
			}
			for (i = 0; i < n; i++)
				free(names[i]);
			free(names);
			if (!fixed)
				break;
		}
		ntfsck_close_inode(ni);
	}
	free(chunk.buf);
	free(m);
}

/*
 * Final record-level invariant: every allocated base record must have been
 * reached from the root (or seeded as mandatory metadata). This pass is
 * deliberately verification-only; pass 4/5 performs recovery, while a
 * residual here prevents ntfsck from claiming the namespace is clean.
 */
static void ntfsck_verify_namespace_reachability(ntfs_volume *vol)
{
	MFT_RECORD *m;
	s64 nr_mft_records;
	s64 mft_no;

	if (namespace_walk_failed)
		return;
	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return;

	nr_mft_records = ntfsck_mft_reachable_records(vol);
	for (mft_no = FILE_MFT; mft_no < nr_mft_records; mft_no++) {
		problem_context_t pctx = {0, };

		if (check_mftrec_in_use(vol, mft_no, 0) <= 0 ||
				ntfs_fsck_mftbmp_get(vol, mft_no))
			continue;
		if (ntfs_mft_record_read(vol, mft_no, m) ||
				!ntfs_is_file_record(m->magic) ||
				!(m->flags & MFT_RECORD_IN_USE) ||
				MREF_LE(m->base_mft_record))
			continue;

		pctx.inum = mft_no;
		fsck_err_found();
		ntfs_print_problem(vol, PR_NAMESPACE_RECORD_UNREACHABLE, &pctx);
	}
	free(m);
}

/* Flush every pending device write to stable storage. */
static int ntfsck_device_sync(ntfs_volume *vol)
{
	if (!vol || !vol->dev || !vol->dev->d_ops || !vol->dev->d_ops->sync)
		return STATUS_OK;
	return vol->dev->d_ops->sync(vol->dev);
}

static BOOL ntfsck_repair_enabled(void)
{
	return (option.flags & (NTFS_MNT_FS_AUTO_REPAIR |
				NTFS_MNT_FS_ASK_REPAIR |
				NTFS_MNT_FS_YES_REPAIR)) != 0;
}

/* The normal fsck mount can repair metadata before returning a volume. */
static BOOL ntfsck_lacks_ntfs_signature(const char *path)
{
#ifndef NO_NTFS_DEVICE_DEFAULT_IO_OPS
	struct ntfs_device *dev;
	s64 sectors;
	s32 size;
	u8 *buf;
	BOOL lacks = FALSE;

	dev = ntfs_device_alloc(path, 0, &ntfs_device_default_io_ops, NULL);
	if (!dev)
		return FALSE;
	if (dev->d_ops->open(dev, O_RDONLY)) {
		ntfs_device_free(dev);
		return FALSE;
	}
	size = ntfs_device_sector_size_get(dev);
	if (size <= 0)
		size = 512;
	sectors = ntfs_device_size_get(dev, size);
	buf = ntfs_malloc(size);
	if (buf && sectors > 1 &&
			ntfs_pread(dev, 0, size, buf) == size &&
			memcmp(buf + 3, "NTFS    ", 8) &&
			ntfs_pread(dev, (sectors - 1) * size, size, buf) == size &&
			memcmp(buf + 3, "NTFS    ", 8))
		lacks = TRUE;
	free(buf);
	dev->d_ops->close(dev);
	ntfs_device_free(dev);
	return lacks;
#else
	return FALSE;
#endif
}

static int ntfsck_check_hibernation_before_mount(const char *path)
{
#ifndef NO_NTFS_DEVICE_DEFAULT_IO_OPS
	struct ntfs_device *dev;
	ntfs_volume *probe;
	int saved_errors = fsck_errors, saved_fixes = fsck_fixes;
	int ret, err;

	if (!ntfsck_repair_enabled())
		return STATUS_OK;

	dev = ntfs_device_alloc(path, 0, &ntfs_device_default_io_ops, NULL);
	if (!dev)
		return STATUS_ERROR;
	/* Only bootstrap $MFT: unrelated damaged system files need no repair. */
	probe = ntfs_volume_startup(dev, NTFS_MNT_RDONLY);
	if (!probe) {
		ntfs_device_free(dev);
		ret = STATUS_ERROR;
		goto unverified;
	}

	errno = 0;
	ret = ntfs_volume_check_hiberfile(probe, 0);
	err = errno;
	if (!ret)
		goto out;
	if (err != EPERM) {
		ntfs_umount(probe, FALSE);
		goto unverified;
	}
	if (!opt_force) {
		ntfs_log_error("Windows is hibernated on %s; shut down fully or use -f.\n",
				path);
		goto out;
	}

	ntfs_log_warning("Discarding hibernation image on %s before mounting for repair.\n", path);
	/* Reopen only this bootstrap volume; no mount-time repairs run here. */
	if (dev->d_ops->close(dev))
		goto out;
	NDevClearReadOnly(dev);
	if ((dev->d_ops->open)(dev, O_RDWR)) {
		NDevSetReadOnly(dev);
		goto out;
	}
	NVolClearReadOnly(probe);
	if (ntfs_volume_invalidate_hiberfile(probe) || dev->d_ops->sync(dev)) {
		ntfs_log_perror("Failed to invalidate hiberfil.sys before repair");
		goto out;
	}
	ret = STATUS_OK;
out:
	/* Optional inodes were not loaded; do not carry ENOENT into release. */
	errno = 0;
	if (ntfs_umount(probe, FALSE))
		ret = STATUS_ERROR;
	fsck_errors = saved_errors;
	fsck_fixes = saved_fixes;
	return ret;

unverified:
	fsck_errors = saved_errors;
	fsck_fixes = saved_fixes;
	if (opt_force) {
		ntfs_log_warning("Cannot check hibernation on %s before bootstrap recovery; proceeding with -f.\n",
				path);
		return STATUS_OK;
	}
	ntfs_log_error("Cannot verify hibernation on %s; bootstrap repair requires -f.\n", path);
	return STATUS_ERROR;
#else
	(void)path;
	errno = EOPNOTSUPP;
	return STATUS_ERROR;
#endif
}

/*
 * ntfsck_begin_repair - open a crash-safe repair transaction.
 *
 * Before the first repair write, durably record on disk that a repair is in
 * progress by making sure VOLUME_IS_DIRTY is set and flushed. If ntfsck is
 * then interrupted, the volume stays marked dirty and is re-checked on the
 * next run instead of being trusted as clean. This is the same fail-safe
 * guarantee a write-ahead log provides - an interrupted repair never leaves
 * the volume advertised as consistent - enforced here at the volume level.
 * The matching commit is ntfsck_reset_dirty(), which only runs after all
 * repair writes have been flushed (see main()).
 */
static int ntfsck_begin_repair(ntfs_volume *vol)
{
	if (!ntfsck_repair_enabled())
		return STATUS_OK;

	/*
	 * A volume that could only be opened read-only cannot be repaired:
	 * its writes would be skipped and the repairs reported as done.
	 */
	if (NVolReadOnly(vol) || NDevReadOnly(vol->dev)) {
		ntfs_log_error("Cannot repair %s: it could only be opened "
				"read-only.\n", vol->dev->d_name);
		fsck_operational_errors++;
		return STATUS_ERROR;
	}

	if (!(vol->flags & VOLUME_IS_DIRTY)) {
		le16 flags = vol->flags | VOLUME_IS_DIRTY;

		if (ntfs_volume_write_flags(vol, flags)) {
			ntfs_log_error("Failed to mark volume dirty before "
					"repair.\n");
			return STATUS_ERROR;
		}
	}

	/* Make the in-progress marker durable before touching metadata. */
	if (ntfsck_device_sync(vol)) {
		ntfs_log_error("Failed to flush the volume dirty flag.\n");
		return STATUS_ERROR;
	}

	return STATUS_OK;
}

/*
 * Write the inodes the volume keeps open, which unmount would otherwise
 * write after the dirty flag is cleared: a repair kept in memory, such as a
 * changed $MFT record, must reach the disk while the volume is still dirty.
 */
static int ntfsck_sync_open_inodes(ntfs_volume *vol)
{
	ntfs_inode *open[] = { vol->lcnbmp_ni, vol->mft_ni, vol->mftmirr_ni,
			vol->secure_ni, badclus.ni };
	unsigned int i;

	for (i = 0; i < sizeof(open) / sizeof(open[0]); i++)
		if (open[i] && NInoDirty(open[i]) && ntfs_inode_sync(open[i]))
			return STATUS_ERROR;
	return STATUS_OK;
}

static int ntfsck_reset_dirty(ntfs_volume *vol)
{
	le16 flags;

	if (!(vol->flags & VOLUME_IS_DIRTY))
		return STATUS_OK;

	ntfs_log_verbose("Resetting dirty flag.\n");

	if (ntfsck_sync_open_inodes(vol)) {
		ntfs_log_error("Failed to write open inodes before clearing "
				"the dirty flag.\n");
		return STATUS_ERROR;
	}

	/*
	 * Commit point of the repair transaction: every repair write must be
	 * on stable storage before the volume is advertised clean, otherwise a
	 * power loss between clearing the flag and flushing the data would
	 * leave a "clean" but inconsistent volume.
	 */
	if (ntfsck_device_sync(vol)) {
		ntfs_log_error("Device sync before clearing dirty flag failed.\n");
		return STATUS_ERROR;
	}

	flags = vol->flags & ~VOLUME_IS_DIRTY;

	if (ntfs_volume_write_flags(vol, flags)) {
		ntfs_log_error("Error setting volume flags.\n");
		return STATUS_ERROR;
	}
	return 0;
}

static void ntfsck_close_step_header(void)
{
	if (fsck_step_header_open) {
		ntfs_log_info("\n");
		fsck_step_header_open = FALSE;
	}
}

static int ntfsck_check_log_readonly(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na = NULL;
	RESTART_PAGE_HEADER *rp = NULL;
	RESTART_AREA *ra;
	int ret = STATUS_ERROR;

	ni = ntfs_inode_open(vol, FILE_LogFile);
	if (!ni)
		return ret;
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na || !ntfs_check_logfile(na, &rp))
		goto out;
	if (rp && !ntfs_is_chkd_record(rp->magic)) {
		ra = (RESTART_AREA *)((u8 *)rp +
				le16_to_cpu(rp->restart_area_offset));
		if (ra->client_in_use_list != LOGFILE_NO_CLIENT &&
				!(ra->flags & RESTART_VOLUME_IS_CLEAN)) {
			ntfsck_close_step_header();
			ntfs_log_warning("Read-only check skips journal recovery. Results may reflect metadata that has not been replayed.\n");
		}
	}
	ret = STATUS_OK;
out:
	free(rp);
	if (na)
		ntfs_attr_close(na);
	if (ntfs_inode_close(ni))
		ret = STATUS_ERROR;
	return ret;
}

static void ntfsck_set_repair_flags(ntfs_volume *vol)
{
	NVolSetFsck(vol);
	if (option.flags & NTFS_MNT_FS_AUTO_REPAIR)
		NVolSetFsAutoRepair(vol);
	if (option.flags & NTFS_MNT_FS_YES_REPAIR)
		NVolSetFsYesRepair(vol);
	if (option.flags & NTFS_MNT_FS_ASK_REPAIR)
		NVolSetFsAskRepair(vol);
	if (option.flags & NTFS_MNT_FS_NO_REPAIR)
		NVolSetFsNoRepair(vol);
}

static BOOL ntfsck_logfile_is_v2(ntfs_volume *vol)
{
	RESTART_PAGE_HEADER rp;
	ntfs_inode *ni;
	ntfs_attr *na;
	BOOL v2 = FALSE;

	ni = ntfs_inode_open(vol, FILE_LogFile);
	if (!ni)
		return FALSE;
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na) {
		if (ntfs_attr_pread(na, 0, sizeof(rp), &rp) == sizeof(rp) &&
				(ntfs_is_rstr_record(rp.magic) ||
				 ntfs_is_chkd_record(rp.magic)) &&
				sle16_to_cpu(rp.major_ver) == 2)
			v2 = TRUE;
		ntfs_attr_close(na);
	}
	ntfs_inode_close(ni);
	return v2;
}

static int ntfsck_reopen_rw(struct ntfs_device *dev, ntfs_volume *vol)
{
	if (!NVolReadOnly(vol))
		return STATUS_OK;
	if (dev->d_ops->close(dev))
		return STATUS_ERROR;
	NDevClearReadOnly(dev);
	if ((dev->d_ops->open)(dev, O_RDWR)) {
		NDevSetReadOnly(dev);
		return STATUS_ERROR;
	}
	NVolClearReadOnly(vol);
	return STATUS_OK;
}

/* Replay before a full fsck mount can normalize any metadata. */
static int ntfsck_replay_log(const char *path)
{
#ifndef NO_NTFS_DEVICE_DEFAULT_IO_OPS
	struct ntfs_device *dev;
	struct ntfs_journal_replay *replay = NULL;
	ntfs_volume *probe;
	int saved_errors = fsck_errors, saved_fixes = fsck_fixes;
	int saved_operational = fsck_operational_errors;
	int ret;

	dev = ntfs_device_alloc(path, 0, &ntfs_device_default_io_ops, NULL);
	if (!dev)
		return STATUS_ERROR;
	probe = ntfs_volume_startup(dev, NTFS_MNT_RDONLY);
	if (!probe && opt_force && ntfsck_repair_enabled()) {
		/* Repair only the boot sector and records needed to reach the journal. */
		fsck_errors = saved_errors;
		fsck_fixes = saved_fixes;
		NDevClearReadOnly(dev);
		probe = ntfs_volume_startup(dev, option.flags);
	}
	if (!probe) {
		/*
		 * A failed open, allocation or repair write during the probe is
		 * an operational error. Otherwise the volume failed to load,
		 * which is taken as damage left, reported through the summary.
		 */
		int operational = fsck_operational_errors != saved_operational;
		int err = errno;

		ntfs_device_free(dev);
		if (operational) {
			errno = err;
			ntfs_log_perror("Cannot start the check on %s", path);
			return RETURN_OPERATIONAL_ERROR;
		}
		fsck_err_found();
		return STATUS_ERROR;
	}
	fsck_start_step("Recover logfile.");
	if (option.flags & NTFS_MNT_FS_NO_REPAIR) {
		if (ntfsck_check_log_readonly(probe)) {
			fsck_err_found();
			ntfsck_close_step_header();
			ntfs_log_error("Cannot check $LogFile. Continuing with the read-only filesystem scan.\n");
		}
		ret = STATUS_OK;
		goto out;
	}
	ret = ntfs_journal_replay_prepare(probe, &replay);
	if (!ret) {
		if (ntfsck_logfile_is_v2(probe)) {
			problem_context_t pctx = {0, };

			ntfsck_set_repair_flags(probe);
			fsck_err_found();
			if (ntfs_fix_problem(probe, PR_LOGFILE_V2_RESET, &pctx) &&
					!ntfsck_reopen_rw(dev, probe) &&
					!ntfs_logfile_reset(probe))
				fsck_err_fixed();
		}
		goto out;
	}
	fsck_err_found();
	ntfsck_set_repair_flags(probe);
	if (ret < 0) {
		if (opt_reset_log || NVolFsAskRepair(probe)) {
			ntfs_log_error("$LogFile cannot be replayed. Reset it; "
					"its unreplayed changes are lost. Fix it? ");
			if ((opt_reset_log && !NVolFsAskRepair(probe)) ||
					ntfs_ask_repair(probe)) {
				ret = ntfsck_reopen_rw(dev, probe);
				if (!ret)
					ret = ntfs_logfile_reset(probe);
				if (!ret) {
					fsck_err_fixed();
					goto out;
				}
				ntfs_log_perror("Failed to reset $LogFile");
			}
		}
		ntfs_log_error("Journal preserved; stopping before the filesystem scan.\n");
		ret = STATUS_ERROR;
		goto out;
	}
	ntfs_log_error("Replay the journal before scanning the filesystem. Fix it? ");
	if (!ntfs_ask_repair(probe)) {
		ret = STATUS_ERROR;
		goto out;
	}
	if (ntfsck_reopen_rw(dev, probe)) {
		ret = STATUS_ERROR;
		goto out;
	}
	ret = ntfs_journal_replay_commit(replay);
	if (!ret && ntfsck_logfile_is_v2(probe))
		ret = ntfs_logfile_reset(probe);
	if (!ret)
		fsck_err_fixed();
	else
		ntfs_log_perror("Failed to commit journal recovery");
out:
	ntfs_journal_replay_free(replay);
	fsck_end_step();
	errno = 0;
	if (ntfs_umount(probe, FALSE))
		ret = STATUS_ERROR;
	return ret ? STATUS_ERROR : STATUS_OK;
#else
	(void)path;
	return STATUS_ERROR;
#endif
}

static inline BOOL ntfsck_opened_ni_vol(s64 mft_num)
{
	BOOL is_opened = FALSE;

	switch (mft_num) {
	case FILE_BadClus:
		return badclus.ni != NULL;
		case FILE_MFT:
		case FILE_MFTMirr:
		case FILE_Volume:
		case FILE_Bitmap:
		case FILE_Secure:
			is_opened = TRUE;
	}

	return is_opened;
}

static ntfs_inode *ntfsck_get_opened_ni_vol(ntfs_volume *vol, s64 mft_num)
{
	ntfs_inode *ni = NULL;

	switch (mft_num) {
	case FILE_BadClus:
		ni = badclus.ni;
		break;
		case FILE_MFT:
			ni = vol->mft_ni;
			break;
		case FILE_MFTMirr:
			ni = vol->mftmirr_ni;
			break;
		case FILE_Volume:
			ni = vol->vol_ni;
			break;
		case FILE_Bitmap:
			ni = vol->lcnbmp_ni;
			break;
		case FILE_Secure:
			ni = vol->secure_ni;
	}

	return ni;
}

/*
 * $SDS layout constants. Security descriptors are stored in 0x40000-byte
 * blocks that alternate primary / backup: block 0 is primary, block 1 holds
 * the byte-for-byte backup of block 0, block 2 is primary again, and so on.
 */
#define NTFSCK_SDS_BLOCK	0x40000
#define NTFSCK_SDS_ALIGN	16
/* On-disk $SDS entry header size (before the embedded descriptor). */
#define NTFSCK_SDS_HDR		((u32)offsetof(SDS_ENTRY, sid))
#define NTFSCK_SDS_DEFAULT_SIZE	0xfc

/*
 * ntfsck_security_hash - Windows security-descriptor hash.
 *
 * The hash accumulates 32-bit little-endian words of the self-relative
 * descriptor with a rotate-left-by-3 between each step. This is the value
 * cached in the $SDS entry header and mirrored in the $SII / $SDH indices.
 */
static le32 ntfsck_security_hash(const SECURITY_DESCRIPTOR_RELATIVE *sd, u32 len)
{
	const le32 *pos = (const le32 *)sd;
	const le32 *end = pos + (len >> 2);
	u32 hash = 0;

	while (pos < end) {
		hash = (hash << 3) | (hash >> (32 - 3));
		hash += le32_to_cpu(*pos);
		pos++;
	}
	return cpu_to_le32(hash);
}

/* A nonzero component offset must name a contained, DWORD-aligned object. */
static BOOL ntfsck_security_sid_valid(const u8 *base, u32 len, u32 off)
{
	const SID *sid;
	u32 hdr = offsetof(SID, sub_authority);

	if (!off)
		return TRUE;
	if (off < sizeof(SECURITY_DESCRIPTOR_RELATIVE) || (off & 3) ||
	    off > len || hdr > len - off)
		return FALSE;
	sid = (const SID *)(base + off);
	return ntfs_valid_sid(sid) &&
		sid->sub_authority_count <= (len - off - hdr) / sizeof(le32);
}

static BOOL ntfsck_security_acl_valid(const u8 *base, u32 len, u32 off)
{
	const ACL *acl;
	const u8 *pos;
	u32 size, remaining, i;

	if (!off)
		return TRUE;
	if (off < sizeof(SECURITY_DESCRIPTOR_RELATIVE) || (off & 3) ||
	    off > len || sizeof(ACL) > len - off)
		return FALSE;
	acl = (const ACL *)(base + off);
	if (acl->revision != ACL_REVISION &&
	    acl->revision != ACL_REVISION_DS)
		return FALSE;
	size = le16_to_cpu(acl->size);
	if (size < sizeof(*acl) || size > len - off)
		return FALSE;

	remaining = size - sizeof(*acl);
	pos = (const u8 *)(acl + 1);
	for (i = 0; i < le16_to_cpu(acl->ace_count); i++) {
		const ACE_HEADER *ace;

		if (remaining < sizeof(*ace))
			return FALSE;
		ace = (const ACE_HEADER *)pos;
		size = le16_to_cpu(ace->size);
		if (size < sizeof(*ace) || (size & 3) || size > remaining)
			return FALSE;
		pos += size;
		remaining -= size;
	}
	/* ACLs may retain unused space after the last ACE. */
	return TRUE;
}

/*
 * $Secure:$SDS stores SDS_ENTRY records with SECURITY_DESCRIPTOR_HEADER
 * fields followed by a SECURITY_DESCRIPTOR_RELATIVE payload.
 *
 * Validate self-relative component bounds and generic ACE framing, not
 * ACE-type-specific payloads or access-control semantics. A matching hash
 * alone does not establish that the descriptor has a valid layout.
 */
static BOOL ntfsck_security_descriptor_layout_valid(const SECURITY_DESCRIPTOR_RELATIVE *sd,
						    u32 len)
{
	const u8 *base = (const u8 *)sd;

	if (len < sizeof(*sd) || !(sd->control & SE_SELF_RELATIVE))
		return FALSE;
	if (!ntfsck_security_sid_valid(base, len, le32_to_cpu(sd->owner)) ||
	    !ntfsck_security_sid_valid(base, len, le32_to_cpu(sd->group)))
		return FALSE;
	if ((sd->control & SE_SACL_PRESENT) &&
	    !ntfsck_security_acl_valid(base, len, le32_to_cpu(sd->sacl)))
		return FALSE;
	if ((sd->control & SE_DACL_PRESENT) &&
	    !ntfsck_security_acl_valid(base, len, le32_to_cpu(sd->dacl)))
		return FALSE;
	return TRUE;
}

/*
 * ntfsck_secure_is_live - is this $SDS entry part of the authoritative live set?
 *
 * $SDS is not a densely packed array: Windows leaves gaps and stale descriptors
 * between live entries as security_ids are added and retired, and only the $SII
 * index (keyed by security_id) authoritatively enumerates the descriptors the
 * filesystem actually uses. An entry is live iff $SII lists its security_id and
 * points back at the very offset the entry occupies; anything else is dead space
 * that must not be validated or reported as corrupt.
 */
static int ntfsck_secure_is_live(ntfs_index_context *sii, le32 sid, le64 offset)
{
	const INDEX_ENTRY *ie;
	const SECURITY_DESCRIPTOR_HEADER *h;
	SII_INDEX_KEY key;
	u16 doff;

	if (!sii)
		return 0;

	ntfs_index_ctx_reinit(sii);
	key.security_id = sid;
	if (ntfs_index_lookup(&key, sizeof(key), sii))
		return 0;

	ie = sii->entry;
	doff = le16_to_cpu(ie->data_offset);
	if (doff + sizeof(*h) > le16_to_cpu(ie->length))
		return 0;

	h = (const SECURITY_DESCRIPTOR_HEADER *)((const u8 *)ie + doff);
	return h->offset == offset;
}

/*
 * Does @ictx already hold an entry for @key whose cached header matches @ref?
 * Used to decide whether $SDH needs rebuilding without reporting each
 * descriptor.
 */
static BOOL ntfsck_secure_index_present(ntfs_index_context *ictx,
		const void *key, int key_len,
		const SECURITY_DESCRIPTOR_HEADER *ref)
{
	const INDEX_ENTRY *ie;
	const SECURITY_DESCRIPTOR_HEADER *h;
	u16 doff;

	if (!ictx)
		return FALSE;

	ntfs_index_ctx_reinit(ictx);
	if (ntfs_index_lookup(key, key_len, ictx))
		return FALSE;

	ie = ictx->entry;
	doff = le16_to_cpu(ie->data_offset);
	if (doff + sizeof(*h) > le16_to_cpu(ie->length))
		return FALSE;

	h = (const SECURITY_DESCRIPTOR_HEADER *)((const u8 *)ie + doff);
	return h->hash == ref->hash && h->security_id == ref->security_id &&
			h->offset == ref->offset && h->length == ref->length;
}

/*
 * $Secure:$SDS is walked in blocks up to its data_size, which comes from the
 * disk. A real stream fits its allocation and the volume; a damaged size
 * made the walks read billions of blocks. Return FALSE for such a size.
 */
static BOOL ntfsck_sds_size_valid(ntfs_attr *na)
{
	return na->data_size >= 0 && na->data_size <= na->allocated_size &&
		(u64)na->data_size <= ntfsck_volume_size(na->ni->vol);
}

static int ntfsck_reset_secure_index(ntfs_inode *ni, ntfschar *name,
		COLLATION_RULES collation_rule)
{
	if (ntfs_attr_exist(ni, AT_INDEX_ROOT, name, 4))
		return ntfsck_initialize_named_index_attr(ni, name, 4);
	return ntfsck_create_empty_index_root(ni, name, 4, AT_UNUSED,
			collation_rule);
}

static int ntfsck_secure_index_add(ntfs_inode *ni, BOOL sii,
		const SECURITY_DESCRIPTOR_HEADER *h)
{
	u8 iebuf[sizeof(INDEX_ENTRY)];
	INDEX_ENTRY *ie = (INDEX_ENTRY *)iebuf;
	ntfs_index_context *ictx;
	int err;

	memset(iebuf, 0, sizeof(iebuf));
	ie->data_length = const_cpu_to_le16(sizeof(*h));
	if (sii) {
		ie->data_offset = const_cpu_to_le16(0x14);
		ie->length = const_cpu_to_le16(0x28);
		ie->key_length = const_cpu_to_le16(sizeof(SII_INDEX_KEY));
		ie->key.sii.security_id = h->security_id;
	} else {
		ie->data_offset = const_cpu_to_le16(0x18);
		ie->length = const_cpu_to_le16(0x30);
		ie->key_length = const_cpu_to_le16(sizeof(SDH_INDEX_KEY));
		ie->key.sdh.hash = h->hash;
		ie->key.sdh.security_id = h->security_id;
		((SDH_INDEX_DATA *)(iebuf + 0x18))->reserved_II =
			const_cpu_to_le32(0x00490049);
	}
	memcpy(iebuf + le16_to_cpu(ie->data_offset), h, sizeof(*h));

	/*
	 * Use a fresh context per insert: ntfs_ie_add() leaves a
	 * modified index block only marked dirty in icx->ib, and
	 * a subsequent ntfs_index_lookup() on the same context
	 * reads a fresh block from disk, discarding the pending
	 * write. ntfs_index_ctx_put() flushes it, so scope each
	 * add to its own get/put pair as ntfs_index_add_filename
	 * does.
	 */
	ictx = ntfs_index_ctx_get(ni, sii ? NTFS_INDEX_SII : NTFS_INDEX_SDH, 4);
	if (!ictx)
		return -1;
	err = ntfs_ie_add(ictx, ie);
	ntfs_index_ctx_put(ictx);
	return err;
}

/*
 * ntfsck_rebuild_secure_sdh - regenerate $Secure's $SDH index from $SDS/$SII.
 *
 * $SDH is a pure accelerator: it maps a descriptor's hash to the same
 * {hash, security_id, offset, length} header $SII already holds, so it can be
 * rebuilt losslessly from the two authoritative sources without touching a
 * single access control entry. That is the only safe way to repair it -- the
 * index block itself may be gone -- and it is exactly what an interrupted
 * "add security descriptor" transaction leaves behind: $SDS and $SII updated,
 * $SDH not.
 *
 * Empty $SDH (dropping its now corrupt index allocation and bitmap, resetting
 * the root to a bare end entry), then walk $SDS and re-insert one entry for
 * every descriptor $SII still lists as live. @sii must be present and sound;
 * without it the live set is unknowable and the index must be left alone.
 */
static int ntfsck_rebuild_secure_sdh(ntfs_inode *ni, ntfs_index_context *sii)
{
	ntfs_attr *na = NULL;
	u8 *pbuf = NULL;
	s64 data_size, base;
	int ret = -1;

	if (!sii)
		return -1;

	/* Empty $SDH so it can be repopulated from scratch. */
	if (ntfsck_reset_secure_index(ni, NTFS_INDEX_SDH,
				COLLATION_NTOFS_SECURITY_HASH))
		return -1;

	na = ntfs_attr_open(ni, AT_DATA, STREAM_SDS, 4);
	if (!na || !ntfsck_sds_size_valid(na))
		goto out;
	data_size = na->data_size;

	pbuf = ntfs_malloc(NTFSCK_SDS_BLOCK);
	if (!pbuf)
		goto out;

	for (base = 0; base < data_size; base += 2 * NTFSCK_SDS_BLOCK) {
		s64 plen = data_size - base;
		s64 p;

		if (plen > NTFSCK_SDS_BLOCK)
			plen = NTFSCK_SDS_BLOCK;
		if (ntfs_attr_pread(na, base, plen, pbuf) != plen)
			goto out;

		p = 0;
		while (p + (s64)NTFSCK_SDS_HDR <= plen) {
			SDS_ENTRY *e = (SDS_ENTRY *)(pbuf + p);
			u32 length = le32_to_cpu(e->length);

			if (!length && !le32_to_cpu(e->security_id))
				break;
			if (le64_to_cpu(e->offset) != (u64)(base + p) ||
					length < NTFSCK_SDS_HDR ||
					p + length > plen) {
				p += NTFSCK_SDS_ALIGN;
				continue;
			}
			if (ntfsck_secure_is_live(sii, e->security_id,
						e->offset) &&
					ntfsck_secure_index_add(ni, FALSE,
						(SECURITY_DESCRIPTOR_HEADER *)e))
				goto out;
			p = (p + length + NTFSCK_SDS_ALIGN - 1) &
					~(s64)(NTFSCK_SDS_ALIGN - 1);
		}
	}

	/*
	 * Any index allocation the inserts promoted the root into was allocated
	 * through ntfs_cluster_alloc(), which already recorded those clusters in
	 * fsck's own lcn bitmap; re-marking them here would trip a false cluster
	 * duplication and corrupt the freshly built runlist.
	 */
	if (ntfs_inode_sync(ni))
		goto out;

	ret = 0;
out:
	if (na)
		ntfs_attr_close(na);
	free(pbuf);
	return ret;
}

static BOOL ntfsck_sds_entry_valid(const u8 *buf, s64 len, s64 p, s64 pos)
{
	const SDS_ENTRY *e = (const SDS_ENTRY *)(buf + p);
	const SECURITY_DESCRIPTOR_RELATIVE *sd;
	u32 length, descr_len;

	if (len < p + (s64)NTFSCK_SDS_HDR)
		return FALSE;
	length = le32_to_cpu(e->length);
	if (le64_to_cpu(e->offset) != (u64)pos || length < NTFSCK_SDS_HDR ||
			p + length > len)
		return FALSE;
	descr_len = length - NTFSCK_SDS_HDR;
	sd = (const SECURITY_DESCRIPTOR_RELATIVE *)(buf + p + NTFSCK_SDS_HDR);
	return descr_len >= sizeof(SECURITY_DESCRIPTOR_RELATIVE) &&
		sd->revision == SECURITY_DESCRIPTOR_REVISION &&
		ntfsck_security_descriptor_layout_valid(sd, descr_len) &&
		ntfsck_security_hash(sd, descr_len) == e->hash;
}

static BOOL ntfsck_sds_backup_entry_valid(const u8 *bbuf, s64 blen, s64 p,
		const SDS_ENTRY *primary)
{
	const SDS_ENTRY *b = (const SDS_ENTRY *)(bbuf + p);

	return blen >= p + (s64)NTFSCK_SDS_HDR &&
		b->length == primary->length &&
		b->security_id == primary->security_id &&
		ntfsck_sds_entry_valid(bbuf, blen, p,
				le64_to_cpu(primary->offset));
}

static BOOL ntfsck_sds_read_pair(ntfs_attr *na, s64 base, u8 *pbuf, s64 *plen,
		u8 *bbuf, s64 *blen)
{
	*plen = na->data_size - base;
	if (*plen > NTFSCK_SDS_BLOCK)
		*plen = NTFSCK_SDS_BLOCK;
	if (ntfs_attr_pread(na, base, *plen, pbuf) != *plen)
		return FALSE;

	*blen = na->data_size - (base + NTFSCK_SDS_BLOCK);
	if (*blen > NTFSCK_SDS_BLOCK)
		*blen = NTFSCK_SDS_BLOCK;
	if (*blen <= 0 || ntfs_attr_pread(na, base + NTFSCK_SDS_BLOCK, *blen,
				bbuf) != *blen)
		*blen = 0;
	return TRUE;
}

enum {
	NTFSCK_SII_REF_OK,
	NTFSCK_SII_REF_BAD,
	NTFSCK_SII_REF_DROP,
};

static int ntfsck_check_sii_ref(ntfs_attr *na,
		const SECURITY_DESCRIPTOR_HEADER *h, problem_context_t *pctx)
{
	ntfs_volume *vol = na->ni->vol;
	u64 off = le64_to_cpu(h->offset);
	u32 len = le32_to_cpu(h->length);
	u8 *pb = NULL, *bb = NULL, *fix = NULL;
	SDS_ENTRY *pe;
	u64 stored;
	BOOL self_offset;
	int ret = NTFSCK_SII_REF_BAD;

	if (len < NTFSCK_SDS_HDR || (off & (NTFSCK_SDS_ALIGN - 1)) ||
			(off & NTFSCK_SDS_BLOCK) ||
			(off & (NTFSCK_SDS_BLOCK - 1)) + len > NTFSCK_SDS_BLOCK ||
			off + len > (u64)na->data_size)
		return NTFSCK_SII_REF_BAD;
	pb = ntfs_malloc(len);
	bb = ntfs_malloc(len);
	if (!pb || !bb || ntfs_attr_pread(na, off, len, pb) != (s64)len)
		goto out;
	if (!memcmp(pb, h, sizeof(*h))) {
		ret = NTFSCK_SII_REF_OK;
		goto out;
	}

	pe = (SDS_ENTRY *)pb;
	stored = le64_to_cpu(pe->offset);
	self_offset = pe->hash == h->hash &&
		pe->security_id == h->security_id && pe->length == h->length;
	if (off + NTFSCK_SDS_BLOCK + len <= (u64)na->data_size &&
			ntfs_attr_pread(na, off + NTFSCK_SDS_BLOCK, len, bb) ==
			(s64)len) {
		((SDS_ENTRY *)bb)->offset = h->offset;
		if (!memcmp(bb, h, sizeof(*h)) &&
				ntfsck_sds_entry_valid(bb, len, 0, off))
			fix = bb;
	}
	if (!fix && self_offset) {
		pe->offset = h->offset;
		if (ntfsck_sds_entry_valid(pb, len, 0, off))
			fix = pb;
	}
	if (!fix && !self_offset)
		goto out;

	fsck_err_found();
	if (self_offset)
		ntfs_log_error("$Secure $SDS: entry with security_id 0x%x at "
				"offset 0x%"PRIx64" stores offset 0x%"PRIx64"\n",
				le32_to_cpu(h->security_id), off, stored);
	else
		ntfs_log_error("$Secure $SDS: entry header at offset "
				"0x%"PRIx64" does not match $SII (security_id "
				"0x%x)\n", off, le32_to_cpu(h->security_id));
	ret = NTFSCK_SII_REF_OK;
	if (fix) {
		if (ntfs_fix_problem(vol, PR_SECURE_SDS_HEADER_RESTORE, pctx) &&
				ntfs_attr_pwrite(na, off, len, fix) == (s64)len)
			fsck_err_fixed();
	} else if (ntfs_fix_problem(vol, PR_SECURE_SDS_OFFSET_DROP, pctx))
		ret = NTFSCK_SII_REF_DROP;
out:
	free(pb);
	free(bb);
	return ret;
}

static BOOL ntfsck_secure_index_drop(ntfs_inode *ni, ntfschar *name,
		const void *key, int key_len)
{
	ntfs_index_context *ictx;
	BOOL ok;

	if (!ntfs_attr_exist(ni, AT_INDEX_ROOT, name, 4))
		return FALSE;
	ictx = ntfs_index_ctx_get(ni, name, 4);
	if (!ictx)
		return FALSE;
	ok = !ntfs_index_lookup(key, key_len, ictx) && !ntfs_index_rm(ictx);
	ntfs_index_ctx_put(ictx);
	return ok;
}

static int ntfsck_audit_secure_sii(ntfs_attr *na, ntfs_index_context *sii,
		problem_context_t *pctx)
{
	SDH_INDEX_KEY *drop = NULL, *tmp;
	int bad = 0, nr_drop = 0, alloc_drop = 0, i;
	SII_INDEX_KEY key;
	INDEX_ENTRY *ie;

	ntfs_index_ctx_reinit(sii);
	key.security_id = const_cpu_to_le32(0);
	if (ntfs_index_lookup(&key, sizeof(key), sii) && errno != ENOENT) {
		ntfs_log_error("$Secure $SII: index is unreadable\n");
		return 1;
	}

	ie = sii->entry;
	if (ie && (ie->ie_flags & INDEX_ENTRY_END))
		ie = ntfs_index_next(ie, sii);
	for (; ie; ie = ntfs_index_next(ie, sii)) {
		u16 doff = le16_to_cpu(ie->data_offset);
		const SECURITY_DESCRIPTOR_HEADER *h =
			(const SECURITY_DESCRIPTOR_HEADER *)((u8 *)ie + doff);
		int ref = NTFSCK_SII_REF_BAD;

		if (le16_to_cpu(ie->key_length) == sizeof(SII_INDEX_KEY) &&
				doff + sizeof(*h) <= le16_to_cpu(ie->length) &&
				h->security_id == ie->key.sii.security_id)
			ref = ntfsck_check_sii_ref(na, h, pctx);
		if (ref == NTFSCK_SII_REF_BAD) {
			ntfs_log_error("$Secure $SII: entry for security_id "
					"0x%x does not match $SDS\n",
					le32_to_cpu(ie->key.sii.security_id));
			bad++;
		} else if (ref == NTFSCK_SII_REF_DROP) {
			if (nr_drop == alloc_drop) {
				tmp = ntfs_realloc(drop, (alloc_drop + 16) *
						sizeof(*drop));
				if (!tmp)
					continue;
				drop = tmp;
				alloc_drop += 16;
			}
			drop[nr_drop].hash = h->hash;
			drop[nr_drop++].security_id = h->security_id;
		}
	}
	ntfs_index_ctx_reinit(sii);

	for (i = 0; i < nr_drop; i++) {
		key.security_id = drop[i].security_id;
		if (ntfsck_secure_index_drop(na->ni, NTFS_INDEX_SII, &key,
					sizeof(key))) {
			ntfsck_secure_index_drop(na->ni, NTFS_INDEX_SDH,
					&drop[i], sizeof(drop[i]));
			fsck_err_fixed();
		}
	}
	if (nr_drop)
		ntfs_inode_sync(na->ni);
	free(drop);
	return bad;
}

struct ntfsck_sds_live {
	SECURITY_DESCRIPTOR_HEADER h;
	BOOL indexed;
};

static int ntfsck_sds_live_cmp(const void *a, const void *b)
{
	const struct ntfsck_sds_live *x = a, *y = b;
	u32 xs = le32_to_cpu(x->h.security_id);
	u32 ys = le32_to_cpu(y->h.security_id);
	u64 xo = le64_to_cpu(x->h.offset), yo = le64_to_cpu(y->h.offset);

	if (xs != ys)
		return xs < ys ? -1 : 1;
	return xo < yo ? -1 : xo > yo;
}

static int ntfsck_collect_secure_live(ntfs_attr *na, ntfs_index_context *sii,
		u8 *pbuf, u8 *bbuf, struct ntfsck_sds_live **out)
{
	struct ntfsck_sds_live *live = NULL, *tmp;
	int n = 0, alloc = 0, i, j, k, keep;
	s64 base;

	for (base = 0; base < na->data_size; base += 2 * NTFSCK_SDS_BLOCK) {
		s64 plen, blen, p = 0;

		if (!ntfsck_sds_read_pair(na, base, pbuf, &plen, bbuf, &blen))
			goto err;
		while (p + (s64)NTFSCK_SDS_HDR <= plen) {
			SDS_ENTRY *e = (SDS_ENTRY *)(pbuf + p);
			u32 length = le32_to_cpu(e->length);
			const u8 *src = NULL;

			if (!length && !le32_to_cpu(e->security_id))
				break;
			if (le64_to_cpu(e->offset) != (u64)(base + p) ||
					length < NTFSCK_SDS_HDR ||
					p + length > plen) {
				p += NTFSCK_SDS_ALIGN;
				continue;
			}
			if (ntfsck_sds_entry_valid(pbuf, plen, p, base + p))
				src = pbuf + p;
			else if (ntfsck_sds_backup_entry_valid(bbuf, blen, p, e))
				src = bbuf + p;
			if (src) {
				if (n == alloc) {
					alloc = alloc ? alloc * 2 : 64;
					tmp = ntfs_realloc(live,
							alloc * sizeof(*live));
					if (!tmp)
						goto err;
					live = tmp;
				}
				memcpy(&live[n].h, src, sizeof(live[n].h));
				live[n].indexed = ntfsck_secure_is_live(sii,
						live[n].h.security_id,
						live[n].h.offset);
				n++;
			}
			p = (p + length + NTFSCK_SDS_ALIGN - 1) &
					~(s64)(NTFSCK_SDS_ALIGN - 1);
		}
	}

	if (n)
		qsort(live, n, sizeof(*live), ntfsck_sds_live_cmp);
	for (i = j = 0; i < n; i = k) {
		keep = -1;
		for (k = i; k < n && live[k].h.security_id ==
				live[i].h.security_id; k++)
			if (live[k].indexed)
				keep = k;
		if (keep < 0)
			keep = k - 1;
		if (k - i > 1)
			ntfs_log_error("$Secure $SDS: security_id 0x%x is used "
					"by %d entries; keeping the one at offset "
					"0x%"PRIx64"\n",
					le32_to_cpu(live[i].h.security_id), k - i,
					le64_to_cpu(live[keep].h.offset));
		live[j++] = live[keep];
	}
	*out = live;
	return j;
err:
	free(live);
	return -1;
}

static int ntfsck_rebuild_secure_sii(ntfs_inode *ni,
		const struct ntfsck_sds_live *live, int nr_live)
{
	int i;

	if (ntfsck_reset_secure_index(ni, NTFS_INDEX_SII,
				COLLATION_NTOFS_ULONG))
		return -1;
	for (i = 0; i < nr_live; i++)
		if (ntfsck_secure_index_add(ni, TRUE, &live[i].h))
			return -1;
	return ntfs_inode_sync(ni);
}

static int ntfsck_create_secure_sds(ntfs_inode *ni)
{
	s64 size = NTFSCK_SDS_BLOCK + NTFSCK_SDS_DEFAULT_SIZE;
	ntfs_attr *na;
	char *buf;
	int ret = -1;

	buf = ntfs_calloc(size);
	if (!buf)
		return -1;
	init_secure_sds(buf);
	memcpy(buf + NTFSCK_SDS_BLOCK, buf, NTFSCK_SDS_DEFAULT_SIZE);
	if (ntfs_attr_add(ni, AT_DATA, STREAM_SDS, 4, NULL, 0))
		goto out;
	na = ntfs_attr_open(ni, AT_DATA, STREAM_SDS, 4);
	if (!na)
		goto out;
	if (!ntfs_attr_truncate_solid(na, size) &&
			ntfs_attr_pwrite(na, 0, size, buf) == size &&
			!ntfs_inode_sync(ni))
		ret = 0;
	ntfs_attr_close(na);
out:
	free(buf);
	return ret;
}

/*
 * ntfsck_check_secure - deep cross-validation of $Secure ($SDS).
 *
 * $SII must point every security_id at an $SDS entry with the same header;
 * when it is missing or does not, it is rebuilt from the valid $SDS entries.
 * Then the $SDS stream is walked one primary/backup block pair at a time.
 * Because $SDS legitimately contains gaps and retired descriptors between
 * live entries, only the entries the $SII index still references are
 * validated; dead space is skipped rather than mistaken for corruption. For
 * every live descriptor it verifies:
 *   - the entry's self-recorded offset matches its physical position;
 *   - the entry length and descriptor stay within the stream;
 *   - the descriptor revision is valid;
 *   - the recomputed hash matches the hash cached in the entry header;
 *   - the backup copy (primary offset + 0x40000) is byte-identical;
 *   - the $SDH index entry for the descriptor exists and its cached
 *     {hash, security_id, offset, length} header agrees with $SDS.
 *
 * A damaged copy is only ever replaced by a copy that validates.
 */
static void ntfsck_check_secure(ntfs_inode *ni)
{
	ntfs_volume *vol = ni->vol;
	ntfs_attr *na;
	ntfs_index_context *sii = NULL, *sdh = NULL;
	struct ntfsck_sds_live *live = NULL;
	u8 *pbuf = NULL, *bbuf = NULL;
	s64 data_size, base;
	int sdh_bad = 0, sii_bad = 0, nr_live;
	BOOL rebuilt;
	problem_context_t pctx = {0, };

	if (vol->major_ver >= 3 &&
			!ntfs_attr_exist(ni, AT_DATA, STREAM_SDS, 4)) {
		ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
				NULL, NULL);
		fsck_err_found();
		ntfs_log_error("$Secure: $SDS stream is missing\n");
		if (!ntfs_fix_problem(vol, PR_SECURE_SDS_MISSING, &pctx) ||
				ntfsck_create_secure_sds(ni))
			return;
		fsck_err_fixed();
	}

	na = ntfs_attr_open(ni, AT_DATA, STREAM_SDS, 4);
	if (!na)
		return;		/* no $SDS stream - nothing to validate */

	if (!ntfsck_sds_size_valid(na)) {
		fsck_err_found();
		ntfs_log_error("$Secure $SDS size (%"PRId64") does not fit its "
				"allocation or the volume; not checking it\n",
				na->data_size);
		goto out;
	}
	data_size = na->data_size;
	if (data_size < (s64)NTFSCK_SDS_HDR)
		goto out;

	pbuf = ntfs_malloc(NTFSCK_SDS_BLOCK);
	bbuf = ntfs_malloc(NTFSCK_SDS_BLOCK);
	if (!pbuf || !bbuf)
		goto out;

	ntfs_init_problem_ctx(&pctx, ni, na, NULL, NULL, ni->mrec, NULL, NULL);

	if (ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_SII, 4)) {
		sii = ntfs_index_ctx_get(ni, NTFS_INDEX_SII, 4);
		if (sii)
			sii_bad = ntfsck_audit_secure_sii(na, sii, &pctx);
	} else {
		ntfs_log_error("$Secure: $SII index is missing\n");
		sii_bad = 1;
	}
	if (sii_bad) {
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_SECURE_SII_REBUILD, &pctx)) {
			nr_live = ntfsck_collect_secure_live(na, sii, pbuf,
					bbuf, &live);
			if (sii)
				ntfs_index_ctx_put(sii);
			sii = NULL;
			rebuilt = nr_live >= 0 &&
				!ntfsck_rebuild_secure_sii(ni, live, nr_live);
			if (ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_SII, 4))
				sii = ntfs_index_ctx_get(ni, NTFS_INDEX_SII, 4);
			if (rebuilt && sii && !ntfsck_rebuild_secure_sdh(ni, sii))
				fsck_err_fixed();
		}
	}

	if (ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_SDH, 4))
		sdh = ntfs_index_ctx_get(ni, NTFS_INDEX_SDH, 4);

	/* Iterate over primary blocks; each has its backup 0x40000 later. */
	for (base = 0; base < data_size; base += 2 * NTFSCK_SDS_BLOCK) {
		s64 plen, blen;
		s64 p;

		if (!ntfsck_sds_read_pair(na, base, pbuf, &plen, bbuf, &blen))
			break;

		p = 0;
		while (p + (s64)NTFSCK_SDS_HDR <= plen) {
			SDS_ENTRY *e = (SDS_ENTRY *)(pbuf + p);
			u32 length = le32_to_cpu(e->length);
			u32 descr_len;
			SECURITY_DESCRIPTOR_RELATIVE *sd;
			SECURITY_DESCRIPTOR_HEADER ref;
			SDH_INDEX_KEY sdhkey;
			BOOL primary_valid = FALSE;
			problem_code_t code = PR_SECURE_SDS_ENTRY_CORRUPTED;

			/* A zero-length entry marks the end of this block. */
			if (!length && !le32_to_cpu(e->security_id))
				break;

			/*
			 * A live entry records its own stream offset and stays within the block.
			 * Anything else at this 16-byte slot is a gap or a retired descriptor, so
			 * resync onto the next slot instead of flagging dead space as corrupt.
			 */
			if (le64_to_cpu(e->offset) != (u64)(base + p) ||
					length < NTFSCK_SDS_HDR ||
					p + length > plen) {
				p += NTFSCK_SDS_ALIGN;
				continue;
			}

			/*
			 * Only validate descriptors $SII still references; an
			 * entry $SII does not point back to is retired and must
			 * not be reported.
			 */
			if (!ntfsck_secure_is_live(sii, e->security_id,
						e->offset))
				goto next_entry;

			descr_len = length - NTFSCK_SDS_HDR;
			sd = (SECURITY_DESCRIPTOR_RELATIVE *)(pbuf + p +
					NTFSCK_SDS_HDR);

			if (descr_len < sizeof(SECURITY_DESCRIPTOR_RELATIVE) ||
					sd->revision != SECURITY_DESCRIPTOR_REVISION) {
				fsck_err_found();
				ntfs_log_error("$Secure $SDS: descriptor at offset "
						"%"PRId64" is invalid\n", base + p);
				code = PR_SECURE_SDS_ENTRY_CORRUPTED;
			} else if (!ntfsck_security_descriptor_layout_valid(sd, descr_len)) {
				fsck_err_found();
				ntfs_log_error("$Secure $SDS: %s at offset %" PRId64 "\n",
					       "descriptor structure invalid", base + p);
				code = PR_SECURE_SDS_DESCRIPTOR_MALFORMED;
			} else if (ntfsck_security_hash(sd, descr_len) != e->hash) {
				fsck_err_found();
				ntfs_log_error("$Secure $SDS: hash mismatch at "
						"offset %"PRId64" (id=%u)\n",
						base + p,
						le32_to_cpu(e->security_id));
				code = PR_SECURE_SDS_HASH_MISMATCH;
			} else {
				primary_valid = TRUE;
			}

			if (!primary_valid) {
				BOOL restore = ntfsck_sds_backup_entry_valid(bbuf,
						blen, p, e);

				if (ntfs_fix_problem(vol, code, &pctx) && restore &&
						ntfs_attr_pwrite(na, base + p, length,
							bbuf + p) == (s64)length) {
					memcpy(pbuf + p, bbuf + p, length);
					primary_valid = TRUE;
					fsck_err_fixed();
				}
			}

			/*
			 * Compare against the backup copy when available. The
			 * primary may be used to restore the backup only after
			 * its header, descriptor layout and hash all validate.
			 */
			if (blen >= p + (s64)length &&
					memcmp(pbuf + p, bbuf + p, length)) {
				fsck_err_found();
				ntfs_log_error("$Secure $SDS: backup copy differs "
						"at offset %"PRId64"\n", base + p);
				if (primary_valid && ntfs_fix_problem(vol,
						PR_SECURE_SDS_MIRROR_MISMATCH, &pctx)) {
					if (ntfs_attr_pwrite(na,
							base + NTFSCK_SDS_BLOCK + p,
							length, pbuf + p) ==
							(s64)length) {
						memcpy(bbuf + p, pbuf + p, length);
						fsck_err_fixed();
					}
				}
			}

			ref.hash = e->hash;
			ref.security_id = e->security_id;
			ref.offset = e->offset;
			ref.length = e->length;

			/*
			 * $SDH is derived, so a single wrong entry condemns the
			 * whole index: aggregate here and rebuild once below
			 * rather than report each descriptor.
			 */
			sdhkey.hash = e->hash;
			sdhkey.security_id = e->security_id;
			if (sdh && !ntfsck_secure_index_present(sdh, &sdhkey,
						sizeof(sdhkey), &ref))
				sdh_bad++;

next_entry:
			p = (p + length + NTFSCK_SDS_ALIGN - 1) &
					~(s64)(NTFSCK_SDS_ALIGN - 1);
		}
	}

	/*
	 * Rebuild $SDH as a whole when it disagrees with $SDS, but only when
	 * $SII is there to name the live set it must be rebuilt from.
	 */
	if (sdh_bad && sii) {
		fsck_err_found();
		ntfs_log_error("Inode(%"PRIu64"): $Secure $SDH index does not "
				"match $SDS (%d descriptor%s)\n", ni->mft_no,
				sdh_bad, sdh_bad > 1 ? "s" : "");
		if (ntfs_fix_problem(vol, PR_SECURE_SDH_MISMATCH, &pctx)) {
			ntfs_index_ctx_put(sdh);
			sdh = NULL;
			if (!ntfsck_rebuild_secure_sdh(ni, sii))
				fsck_err_fixed();
		}
	}
	if (!ntfs_attr_exist(ni, AT_INDEX_ROOT, NTFS_INDEX_SDH, 4)) {
		fsck_err_found();
		ntfs_log_error("$Secure: $SDH index is missing\n");
		if (sii && ntfs_fix_problem(vol, PR_SECURE_SDH_MISMATCH, &pctx) &&
				!ntfsck_rebuild_secure_sdh(ni, sii))
			fsck_err_fixed();
	}

out:
	if (sii)
		ntfs_index_ctx_put(sii);
	if (sdh)
		ntfs_index_ctx_put(sdh);
	free(live);
	free(pbuf);
	free(bbuf);
	ntfs_attr_close(na);
}

static BOOL ntfsck_upcase_plausible(const ntfschar *t, u32 len)
{
	u32 i, u;

	for (i = 0; i < len; i++) {
		u = le16_to_cpu(t[i]);
		if (i >= 'a' && i <= 'z') {
			if (u != i - 'a' + 'A')
				return FALSE;
		} else if (i < 0x80) {
			if (u != i)
				return FALSE;
		} else if (u != i && (!u || u == 0xffff || u >= len ||
					le16_to_cpu(t[u]) != u)) {
			return FALSE;
		}
	}
	return TRUE;
}

static int ntfsck_drop_unnamed_data(ntfs_inode *ni)
{
	ntfs_attr_search_ctx *ctx;
	int ret = 0;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return -1;
	while (!ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx)) {
		if (ntfs_attr_record_rm(ctx)) {
			ret = -1;
			break;
		}
		ntfs_attr_reinit_search_ctx(ctx);
	}
	if (!ret && errno != ENOENT)
		ret = -1;
	ntfs_attr_put_search_ctx(ctx);
	return ret;
}

/*
 * ntfsck_check_upcase - restore $UpCase to its canonical size and content.
 *
 * $UpCase/$DATA must hold the full 65536-character upcase table (131072
 * bytes). ntfs_device_mount() already regenerates a table whose ASCII range
 * is corrupt, but a size that is merely truncated -- with the low characters
 * still intact -- passes that check and leaves the collation table short,
 * which silently breaks case-insensitive name comparisons. When the on-disk
 * size differs from the default, rewrite both the size and the contents from
 * the standard table (this mirrors ntfs_upcase_repair()).
 */
static void ntfsck_check_upcase(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na = NULL;
	ntfschar *uc = NULL, *disk = NULL;
	u32 uc_len;
	s64 uc_bytes;
	problem_code_t code = 0;
	problem_context_t pctx = {0, };

	ni = ntfsck_open_inode(vol, FILE_UpCase);
	if (!ni)
		return;

	uc_len = ntfs_upcase_build_default(&uc);
	if (!uc_len || !uc)
		goto out;
	uc_bytes = (s64)uc_len << 1;

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na && na->name_len) {
		ntfs_attr_close(na);
		na = NULL;
		errno = ENOENT;
	}
	if (!na) {
		if (errno != ENOENT)
			goto out;
		code = PR_UPCASE_DATA_MISSING;
	} else if (na->data_size != uc_bytes) {
		code = PR_UPCASE_CORRUPTED;
	} else {
		disk = ntfs_malloc(uc_bytes);
		if (!disk)
			goto out;
		if (ntfs_attr_pread(na, 0, uc_bytes, disk) != uc_bytes)
			code = PR_UPCASE_UNREADABLE;
		else if (memcmp(disk, uc, uc_bytes) &&
				!ntfsck_upcase_plausible(disk, uc_len))
			code = PR_UPCASE_CONTENT_CORRUPTED;
	}
	if (!code)
		goto out;

	ntfs_init_problem_ctx(&pctx, ni, na, NULL, NULL, ni->mrec, NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(vol, code, &pctx))
		goto out;
	if (code == PR_UPCASE_UNREADABLE) {
		if (ntfs_attr_rm(na) && ntfsck_drop_unnamed_data(ni))
			goto out;
		ntfs_attr_close(na);
		na = NULL;
	}
	if (!na) {
		if (ntfs_attr_add(ni, AT_DATA, AT_UNNAMED, 0, NULL, 0))
			goto out;
		na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
		if (!na)
			goto out;
	}
	if (!ntfs_attr_truncate(na, uc_bytes) &&
			ntfs_attr_pwrite(na, 0, uc_bytes, uc) == uc_bytes) {
		/* Adopt the fresh table for the rest of fsck. */
		free(vol->upcase);
		vol->upcase = uc;
		vol->upcase_len = uc_len;
		uc = NULL;
		ntfs_inode_mark_dirty(ni);
		ntfsck_check_inode_non_resident(ni, 0);
		fsck_err_fixed();
	}
out:
	free(disk);
	free(uc);
	if (na)
		ntfs_attr_close(na);
	ntfsck_close_inode(ni);
}

static BOOL ntfsck_boot_runs_overlap(runlist_element *rl, s64 boot_clusters)
{
	for (; rl && rl->length; rl++) {
		if (rl->lcn >= 0 && rl->lcn < boot_clusters)
			return TRUE;
	}
	return FALSE;
}

static int ntfsck_rebuild_boot_data(ntfs_inode *ni, s64 boot_clusters)
{
	ntfs_volume *vol = ni->vol;
	ntfs_attr_search_ctx *ctx;
	runlist_element *rl;
	ntfs_attr *na;
	s64 data_size = min(8192, boot_clusters << vol->cluster_size_bits);
	int ret = STATUS_ERROR;

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na && !NAttrNonResident(na)) {
		int err = ntfs_attr_rm(na);

		ntfs_attr_close(na);
		if (err)
			return STATUS_ERROR;
		na = NULL;
	}
	if (!na) {
		if (ntfs_non_resident_attr_record_add(ni, AT_DATA, AT_UNNAMED,
					0, 0, 8, const_cpu_to_le16(0)) < 0)
			return STATUS_ERROR;
		na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
		if (!na)
			return STATUS_ERROR;
	}

	rl = ntfs_calloc(2 * sizeof(runlist_element));
	if (!rl)
		goto out;
	rl[0].vcn = 0;
	rl[0].lcn = 0;
	rl[0].length = boot_clusters;
	rl[1].vcn = boot_clusters;
	rl[1].lcn = LCN_ENOENT;
	rl[1].length = 0;
	free(na->rl);
	na->rl = rl;
	NAttrSetRunlistDirty(na);
	na->allocated_size = boot_clusters << vol->cluster_size_bits;
	na->data_size = data_size;
	na->initialized_size = data_size;
	if (ntfs_attr_update_mapping_pairs(na, 0))
		goto out;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		goto out;
	if (!ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx) && ctx->attr->non_resident) {
		ctx->attr->allocated_size = cpu_to_sle64(na->allocated_size);
		ctx->attr->data_size = cpu_to_sle64(data_size);
		ctx->attr->initialized_size = cpu_to_sle64(data_size);
		ntfs_inode_mark_dirty(ctx->ntfs_ino);
		ret = STATUS_OK;
	}
	ntfs_attr_put_search_ctx(ctx);
out:
	ntfs_attr_close(na);
	return ret;
}

static void ntfsck_check_boot_file(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na;
	s64 boot_clusters;
	BOOL valid = FALSE;
	BOOL overlap = FALSE;
	problem_context_t pctx = {0, };

	boot_clusters = (8192 + vol->cluster_size - 1) >> vol->cluster_size_bits;

	ni = ntfsck_open_inode(vol, FILE_Boot);
	if (!ni) {
		ntfs_fsck_set_lcnbmp_range(vol, 0, boot_clusters, 1);
		return;
	}

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na && NAttrNonResident(na) && !ntfs_attr_map_whole_runlist(na) &&
			na->rl) {
		valid = na->rl[0].vcn == 0 && na->rl[0].lcn == 0 &&
			na->rl[0].length >= boot_clusters;
		overlap = ntfsck_boot_runs_overlap(na->rl, boot_clusters);
	}
	if (na)
		ntfs_attr_close(na);

	if (valid)
		goto out;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);
	fsck_err_found();
	if (ntfs_fix_problem(vol, PR_BOOT_FILE_CLUSTER_ZERO_MISSING, &pctx) &&
			!ntfsck_rebuild_boot_data(ni, boot_clusters)) {
		fsck_err_fixed();
		goto out;
	}

	if (!overlap)
		ntfs_fsck_set_lcnbmp_range(vol, 0, boot_clusters, 1);
out:
	ntfsck_close_inode(ni);
}

/*
 * The number of mft records $MFTMirr mirrors, as ntfs_boot_sector_parse()
 * derives it from the volume geometry. vol->mftmirr_size cannot be used: when
 * $MFTMirr is short, ntfs_device_mount() lowers it to whatever could be read,
 * so it describes the damage rather than the expected value.
 */
static int ntfsck_expected_mftmirr_size(const ntfs_volume *vol)
{
	if (vol->cluster_size <= 4 * vol->mft_record_size)
		return 4;
	return vol->cluster_size >> vol->mft_record_size_bits;
}

static int ntfsck_replace_data_run(ntfs_inode *ni, runlist *rl, s64 size)
{
	ntfs_volume *vol = ni->vol;
	ntfs_attr_search_ctx *ctx;
	ntfs_attr *na;
	runlist *old;
	s64 clusters = 0;
	int i, ret = STATUS_ERROR;

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na && errno != ENOENT)
		goto free_rl;
	if (na && NAttrNonResident(na) && !ntfs_attr_map_whole_runlist(na)) {
		for (old = na->rl; old && old->length; old++)
			if (old->lcn >= 0 && old->lcn < vol->nr_clusters &&
					old->length <= vol->nr_clusters - old->lcn)
				ntfs_fsck_set_lcnbmp_range(vol, old->lcn,
						old->length, 0);
	}
	ntfs_attr_close(na);
	na = NULL;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		goto free_rl;
	while (!ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx)) {
		if (ntfs_attr_record_rm(ctx) &&
				ntfs_attr_exist(ni, AT_DATA, AT_UNNAMED, 0)) {
			ntfs_attr_put_search_ctx(ctx);
			goto free_rl;
		}
		ntfs_attr_reinit_search_ctx(ctx);
	}
	ntfs_attr_put_search_ctx(ctx);

	if (ntfs_non_resident_attr_record_add(ni, AT_DATA, AT_UNNAMED, 0, 0,
				8, const_cpu_to_le16(0)) < 0)
		goto free_rl;
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na)
		goto free_rl;

	for (i = 0; rl[i].length; i++)
		clusters += rl[i].length;
	free(na->rl);
	na->rl = rl;
	NAttrSetRunlistDirty(na);
	na->allocated_size = clusters << vol->cluster_size_bits;
	na->data_size = size;
	na->initialized_size = size;
	if (ntfs_attr_update_mapping_pairs(na, 0))
		goto out;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		goto out;
	if (!ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx) && ctx->attr->non_resident) {
		ctx->attr->allocated_size = cpu_to_sle64(na->allocated_size);
		ctx->attr->data_size = cpu_to_sle64(size);
		ctx->attr->initialized_size = cpu_to_sle64(size);
		ntfs_inode_mark_dirty(ctx->ntfs_ino);
		ret = STATUS_OK;
	}
	ntfs_attr_put_search_ctx(ctx);
out:
	ntfs_attr_close(na);
	return ret;
free_rl:
	ntfs_cluster_free_from_rl(vol, rl);
	free(rl);
	return ret;
}

static int ntfsck_write_boot_mftmirr_lcn(ntfs_volume *vol, LCN lcn)
{
	s64 pos[2] = { 0, vol->nr_sectors << vol->sector_size_bits };
	NTFS_BOOT_SECTOR *bs;
	int i, ret = STATUS_ERROR;

	bs = ntfs_malloc(vol->sector_size);
	if (!bs)
		return ret;
	for (i = 0; i < 2; i++) {
		if (ntfs_pread(vol->dev, pos[i], vol->sector_size, bs) !=
				vol->sector_size) {
			if (i)
				continue;
			goto out;
		}
		if (i && !ntfs_boot_sector_is_valid(bs))
			continue;
		bs->mftmirr_lcn = cpu_to_sle64(lcn);
		if (bs->checksum)
			bs->checksum = cpu_to_le32(ntfs_boot_sector_checksum(bs));
		if (ntfs_pwrite(vol->dev, pos[i], vol->sector_size, bs) !=
				vol->sector_size)
			goto out;
	}
	ret = STATUS_OK;
out:
	free(bs);
	return ret;
}

static LCN ntfsck_mftmirr_run_lcn(ntfs_volume *vol, s64 size)
{
	ntfs_attr *na = vol->mftmirr_na;

	if (!na || !NAttrNonResident(na) || ntfs_attr_map_runlist(na, 0) ||
			!na->rl || na->rl[0].vcn || na->rl[0].lcn < 0 ||
			na->rl[0].length > vol->nr_clusters - na->rl[0].lcn ||
			(na->rl[0].length << vol->cluster_size_bits) < size)
		return -1;
	return na->rl[0].lcn;
}

static BOOL ntfsck_mftmirr_owned_elsewhere(ntfs_volume *vol, LCN lcn,
		s64 clusters)
{
	ntfs_attr *na = vol->mftmirr_na;
	runlist *rl;
	u8 byte;
	LCN c;

	for (c = lcn; c < lcn + clusters; c++) {
		byte = 0;
		ntfs_fsck_or_alloc_lcnbmp(vol, c >> 3, 1, &byte);
		if (!(byte & (1 << (c & 7))))
			continue;
		if (!na || !NAttrNonResident(na) ||
				ntfs_attr_map_whole_runlist(na))
			return TRUE;
		for (rl = na->rl; rl->length; rl++)
			if (rl->lcn >= 0 && c >= rl->lcn && c < rl->lcn + rl->length)
				break;
		if (!rl->length)
			return TRUE;
	}
	return FALSE;
}

static BOOL ntfsck_mftmirr_copy_valid(ntfs_volume *vol, LCN lcn, s64 size,
		const u8 *mft)
{
	u32 rs = vol->mft_record_size;
	MFT_RECORD *m, *ref;
	BOOL ret = FALSE;
	u8 *buf;
	int i;

	if (lcn <= 0 || lcn >= vol->nr_clusters ||
			(size >> vol->cluster_size_bits) > vol->nr_clusters - lcn)
		return FALSE;
	buf = ntfs_malloc(size);
	if (!buf)
		return FALSE;
	if (ntfs_pread(vol->dev, lcn << vol->cluster_size_bits, size, buf) !=
			size)
		goto out;
	for (i = FILE_MFT; i <= FILE_Volume; i++) {
		m = (MFT_RECORD *)(buf + i * rs);
		ref = (MFT_RECORD *)(mft + i * rs);
		if (!ntfs_is_file_record(m->magic) ||
				ntfs_mst_post_read_fixup((NTFS_RECORD *)m, rs) ||
				m->sequence_number != ref->sequence_number ||
				(le16_to_cpu(m->usa_ofs) >= 0x30 &&
				 le32_to_cpu(m->mft_record_number) != (u32)i))
			goto out;
	}
	ret = TRUE;
out:
	free(buf);
	return ret;
}

static int ntfsck_place_mftmirr(ntfs_volume *vol, s64 size, const u8 *mft,
		LCN run_lcn, LCN boot_lcn, LCN target)
{
	ntfs_inode *ni = vol->mftmirr_ni;
	s64 clusters = size >> vol->cluster_size_bits;
	BOOL allocated = target < 0;
	runlist *rl = NULL;

	if (allocated) {
		rl = ntfs_cluster_alloc(vol, 0, clusters, -1, DATA_ZONE);
		if (!rl)
			return STATUS_ERROR;
		target = rl[0].lcn;
		if (rl[0].length != clusters) {
			ntfs_cluster_free_from_rl(vol, rl);
			free(rl);
			return STATUS_ERROR;
		}
	} else if (target != run_lcn) {
		rl = ntfs_calloc(2 * sizeof(runlist_element));
		if (!rl)
			return STATUS_ERROR;
		rl[0].lcn = target;
		rl[0].length = clusters;
		rl[1].vcn = clusters;
		rl[1].lcn = LCN_ENOENT;
	}

	if (ntfs_pwrite(vol->dev, target << vol->cluster_size_bits, size,
				mft) != size) {
		free(rl);
		return STATUS_ERROR;
	}
	if (rl) {
		ntfs_attr_close(vol->mftmirr_na);
		vol->mftmirr_na = NULL;
		if (ntfsck_replace_data_run(ni, rl, size))
			return STATUS_ERROR;
		vol->mftmirr_na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
		if (!vol->mftmirr_na)
			return STATUS_ERROR;
		if (!allocated) {
			if (ntfs_bitmap_set_run(vol->lcnbmp_na, target, clusters))
				return STATUS_ERROR;
			ntfs_fsck_set_lcnbmp_range(vol, target, clusters, 1);
		}
	}
	vol->mftmirr_lcn = target;
	vol->mftmirr_size = size >> vol->mft_record_size_bits;
	NVolClearMftMirrBad(vol);
	if (ntfs_inode_sync(ni))
		return STATUS_ERROR;
	if (boot_lcn != target && ntfsck_write_boot_mftmirr_lcn(vol, target))
		return STATUS_ERROR;
	return STATUS_OK;
}

static void ntfsck_fix_mftmirr_location(ntfs_volume *vol, s64 size,
		problem_context_t *pctx)
{
	problem_code_t code = PR_MFTMIRR_DATA_NOT_CONTIGUOUS;
	NTFS_BOOT_SECTOR *bs;
	LCN run_lcn, boot_lcn, target = -1;
	u8 *mft;

	mft = ntfs_malloc(size);
	bs = ntfs_malloc(vol->sector_size);
	if (!mft || !bs ||
			ntfs_attr_pread(vol->mft_na, 0, size, mft) != size ||
			ntfs_pread(vol->dev, 0, vol->sector_size, bs) !=
			vol->sector_size)
		goto out;
	boot_lcn = sle64_to_cpu(bs->mftmirr_lcn);
	run_lcn = ntfsck_mftmirr_run_lcn(vol, size);

	if (run_lcn >= 0 && ntfsck_mftmirr_copy_valid(vol, run_lcn, size, mft)) {
		target = run_lcn;
		code = PR_MFTMIRR_BOOT_LCN_MISMATCH;
	} else if (ntfsck_mftmirr_copy_valid(vol, boot_lcn, size, mft) &&
			!ntfsck_mftmirr_owned_elsewhere(vol, boot_lcn,
				size >> vol->cluster_size_bits)) {
		target = boot_lcn;
		code = PR_MFTMIRR_DATA_MISPLACED;
	}

	pctx->dsize = target;
	fsck_err_found();
	if (ntfs_fix_problem(vol, code, pctx) &&
			!ntfsck_place_mftmirr(vol, size, mft, run_lcn, boot_lcn,
				target))
		fsck_err_fixed();
out:
	free(bs);
	free(mft);
}

static void ntfsck_check_logfile(ntfs_volume *vol)
{
	problem_context_t pctx = {0, };
	ntfs_inode *ni;
	ntfs_attr *na;
	runlist *rl;
	s64 size;
	BOOL small;

	ni = ntfsck_open_inode(vol, FILE_LogFile);
	if (!ni)
		return;
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	size = ntfs_logfile_default_size(vol->nr_clusters <<
			vol->cluster_size_bits);
	small = na && NAttrNonResident(na) && !NInoAttrList(ni) &&
		na->data_size < 2048LL * 1024 && na->data_size < size;
	if (na ? NAttrNonResident(na) && !NInoAttrList(ni) && !small :
			errno != ENOENT)
		goto out;

	if (!small && na && NAttrNonResident(na) &&
			na->data_size >= 256 << 10 &&
			(u64)na->data_size <= MaxLogFileSize)
		size = na->data_size;
	size = (size + vol->cluster_size - 1) & ~(s64)(vol->cluster_size - 1);
	ntfs_attr_close(na);
	na = NULL;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec, NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(vol, small ? PR_LOGFILE_TOO_SMALL :
				PR_LOGFILE_DATA_INVALID, &pctx))
		goto out;
	rl = ntfs_cluster_alloc(vol, 0, size >> vol->cluster_size_bits, -1,
			DATA_ZONE);
	if (!rl || ntfsck_replace_data_run(ni, rl, size))
		goto out;
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na)
		goto out;
	NVolClearLogFileEmpty(vol);
	if (ntfs_empty_logfile(na) || ntfs_inode_sync(ni))
		goto out;
	for (rl = na->rl; rl->length; rl++)
		ntfs_fsck_set_lcnbmp_range(vol, rl->lcn, rl->length, 0);
	if (NInoAttrList(ni) && !ntfs_attrlist_need(ni)) {
		ntfs_attr_close(na);
		na = ntfs_attr_open(ni, AT_ATTRIBUTE_LIST, AT_UNNAMED, 0);
		if (!na || ntfs_attr_rm(na))
			goto out;
	}
	if (!NInoAttrList(ni) && !ntfs_inode_sync(ni))
		fsck_err_fixed();
out:
	ntfs_attr_close(na);
	ntfsck_close_inode(ni);
}

/*
 * ntfsck_check_mftmirr - restore $MFTMirr to its canonical size.
 *
 * $MFTMirr/$DATA holds a copy of the first mftmirr_size mft records, a size
 * fixed by the volume geometry. A truncated mirror still mounts -- the mount
 * path just compares fewer records -- but ntfs_mft_records_write() then stops
 * mirroring the records that fell off the end (it skips anything past
 * initialized_size), so the mirror silently drifts from $MFT and is useless
 * for the recovery it exists to provide.
 *
 * Resize the attribute and rewrite its contents from $MFT. Growing it back
 * without refilling it would leave zeroed records behind, which the next mount
 * would report as a $MFT/$MFTMirr mismatch.
 */
static void ntfsck_check_mftmirr(ntfs_volume *vol)
{
	ntfs_attr *na = vol->mftmirr_na;
	int mirr_size = ntfsck_expected_mftmirr_size(vol);
	s64 expected = (s64)mirr_size << vol->mft_record_size_bits;
	problem_context_t pctx = {0, };
	u8 *buf;

	ntfs_init_problem_ctx(&pctx, vol->mftmirr_ni, na, NULL, NULL,
			vol->mftmirr_ni->mrec, NULL, NULL);
	if (NVolMftMirrBad(vol)) {
		ntfsck_fix_mftmirr_location(vol, expected, &pctx);
		na = vol->mftmirr_na;
		if (NVolMftMirrBad(vol))
			return;
	}

	if (na->data_size == expected && na->initialized_size == expected)
		return;

	pctx.dsize = expected;
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_MFTMIRR_SIZE_MISMATCH, &pctx))
		return;

	if (ntfs_attr_truncate(na, expected)) {
		ntfs_log_error("Failed to resize $MFTMirr to %"PRId64"\n",
				expected);
		return;
	}

	buf = ntfs_malloc(expected);
	if (!buf)
		return;

	/*
	 * Copy the records raw, update sequence array included. The mirror is
	 * validated by a plain memcmp() against $MFT, and ntfs_attr_mst_pwrite()
	 * would run its own pre-write fixup and leave every copied record with an
	 * update sequence number one ahead of the original.
	 */
	if (ntfs_attr_pread(vol->mft_na, 0, expected, buf) != expected) {
		ntfs_log_error("Failed to read the first %d records of $MFT\n",
				mirr_size);
		free(buf);
		return;
	}

	if (ntfs_attr_pwrite(na, 0, expected, buf) != expected) {
		ntfs_log_error("Failed to write %d records to $MFTMirr\n",
				mirr_size);
		free(buf);
		return;
	}
	free(buf);

	vol->mftmirr_size = mirr_size;

	/*
	 * Record 1 was copied from $MFT before the new size reached the disk,
	 * so the mirror now holds a stale copy of the very inode being resized.
	 * Sync it: the write goes through ntfs_mft_records_write(), which - now
	 * that mftmirr_size and the mirror's initialized_size cover record 1 -
	 * refreshes both $MFT and the mirror.
	 *
	 * It also cannot wait until unmount. __ntfs_volume_release() releases
	 * vol->mft_na before syncing vol->mftmirr_ni, and ntfs_mft_records_write()
	 * fails with EINVAL once mft_na is gone, so a dirty inode 1 is dropped.
	 */
	if (ntfs_inode_sync(vol->mftmirr_ni)) {
		ntfs_log_perror("Failed to sync $MFTMirr");
		return;
	}

	fsck_err_fixed();
}

static int ntfsck_validate_system_file(ntfs_inode *ni)
{
	ntfs_volume *vol = ni->vol;
	problem_context_t pctx = {0, };
	s64 max_lcnbmp_size;

	pctx.ni = ni;

	switch (ni->mft_no) {
	case FILE_MFT:
	case FILE_MFTMirr:
	case FILE_LogFile:
	case FILE_Volume:
	case FILE_AttrDef:
	case FILE_Boot:
	case FILE_BadClus:
	case FILE_Secure:
	case FILE_UpCase:
	case FILE_Extend:
		if (ntfsck_check_inode_non_resident(ni, 1))
			return -EIO;

		if ((ni->mrec->flags & MFT_RECORD_IS_DIRECTORY) &&
				ntfsck_check_directory(ni))
			return -EIO;

		/* Deep cross-validation of the security database. */
		if (ni->mft_no == FILE_Secure)
			ntfsck_check_secure(ni);

		/* The mirror's size follows from the volume geometry. */
		if (ni->mft_no == FILE_MFTMirr)
			ntfsck_check_mftmirr(vol);
		break;
	case FILE_Bitmap:
		if (ntfs_attr_map_whole_runlist(vol->lcnbmp_na)) {
			ntfs_log_perror("Failed to map runlist\n");
			return -EIO;
		}

		/* Check cluster run of $DATA attribute */
		if (ntfsck_check_runlist(vol->lcnbmp_na, 1, NULL, NULL, NULL)) {
			ntfs_log_error("Failed to check and setbit runlist. "
					"Leaving inconsistent metadata.\n");
			return -EIO;
		}

		/* Check if data size is valid. */
		max_lcnbmp_size = (vol->nr_clusters + 7) >> 3;
		ntfs_log_verbose("max_lcnbmp_size : %"PRId64", "
				"lcnbmp data_size : %"PRId64"\n",
				max_lcnbmp_size, vol->lcnbmp_na->data_size);
		/*
		 * $Bitmap holds one bit per cluster of this volume, so it cannot be
		 * longer than the volume itself. data_size comes from the disk: a
		 * value outside that range (a sign bit set, or more bytes than the
		 * volume has) makes the difference below meaningless, and the
		 * difference is what the repair allocates. Leave such a size to the
		 * checks that read the attribute itself.
		 */
		if (vol->lcnbmp_na->data_size < 0 ||
				(u64)vol->lcnbmp_na->data_size >
				ntfsck_volume_size(vol)) {
			ntfs_log_error("$Bitmap size (%"PRId64") does not fit the "
					"volume (%"PRIu64" bytes); leaving it "
					"unchanged\n", vol->lcnbmp_na->data_size,
					ntfsck_volume_size(vol));
			fsck_err_found();
			return -EIO;
		}
		if (max_lcnbmp_size > vol->lcnbmp_na->data_size) {
			u8 *zero_bm;
			s64 written;
			s64 zero_bm_size =
				max_lcnbmp_size - vol->lcnbmp_na->data_size;

			pctx.ni = vol->lcnbmp_na->ni;
			pctx.na = vol->lcnbmp_na;
			pctx.dsize = max_lcnbmp_size;
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_BITMAP_MFT_SIZE_MISMATCH, &pctx)) {
				zero_bm = ntfs_calloc(max_lcnbmp_size -
						vol->lcnbmp_na->data_size);
				if (!zero_bm) {
					ntfs_log_error("Failed to allocat zero_bm\n");
					return -ENOMEM;
				}

				written = ntfs_attr_pwrite(vol->lcnbmp_na,
						vol->lcnbmp_na->data_size,
						zero_bm_size, zero_bm);
				ntfs_free(zero_bm);
				if (written != zero_bm_size) {
					ntfs_log_error("lcn bitmap write failed, pos:%"PRId64", "
							"count:%"PRId64", written:%"PRId64"\n",
							vol->lcnbmp_na->data_size,
							zero_bm_size, written);
					return -EIO;
				}
				fsck_err_fixed();
			}
		}
		break;
	}

	return 0;
}

static int ntfsck_check_system_files(ntfs_volume *vol)
{
	ntfs_inode *sys_ni, *root_ni;
	ntfs_attr_search_ctx *root_ctx, *sys_ctx;
	ntfs_index_context *ictx;
	INDEX_ENTRY *ie;
	FILE_NAME_ATTR *fn;
	FILE_NAME_ATTR *ie_fn;
	s64 mft_num;
	int ret = STATUS_ERROR;
	int is_used;
	BOOL trivial;	/* represent system file is trivial or not */
	int errors_at_file;	/* fsck_errors when this file's checks began */
	u64 stale_at_file;	/* stale_index_sequence_entries at the same point */

	fsck_start_step("Check system files.");

	progress_init(&prog, 0, FILE_first_user, 1, pb_flags);

	root_ni = ntfsck_check_root_inode(vol);
	if (!root_ni) {
		ntfs_log_error("Couldn't open the root directory.\n");
		fsck_end_step();
		return ret;
	}

	root_ctx = ntfs_attr_get_search_ctx(root_ni, NULL);
	if (!root_ctx)
		goto close_inode;

	ictx = ntfs_index_ctx_get(root_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		goto put_attr_ctx;

	/* check lost found here */
	ntfsck_check_lost_found(vol, root_ni, ictx);
	ntfs_index_ctx_reinit(ictx);

	/* Restore a truncated $UpCase collation table to its full size. */
	ntfsck_check_upcase(vol);
	ntfsck_check_logfile(vol);

	progress_update(&prog, 1);

	/*
	 * System MFT entries should be verified checked by ntfs_device_mount().
	 * Here just account number of clusters that is used by system MFT
	 * entries.
	 */
	for (mft_num = FILE_MFT; mft_num < FILE_first_user; mft_num++) {
		progress_update(&prog, mft_num + 2);
		errors_at_file = fsck_errors;
		stale_at_file = stale_index_sequence_entries;
		if (vol->major_ver < 3 && mft_num == FILE_Extend)
			continue;

		trivial = FALSE;

		sys_ni = ntfsck_get_opened_ni_vol(vol, mft_num);
		if (!sys_ni) {
			if (mft_num == FILE_root)
				continue;

			/* check only already opened inode and reserved inode */
			if (mft_num < FILE_reserved12)
				continue;

			sys_ni = ntfsck_open_inode(vol, mft_num);
			if (!sys_ni) {
				ntfs_log_error("Failed to open system file(%"PRId64")\n",
						mft_num);
				/* A reserved record that cannot be opened is damage left. */
				fsck_err_found();
				continue;
			}
			trivial = TRUE;
		}

		is_used = utils_mftrec_in_use(vol, mft_num);
		if (is_used < 0) {
			ntfs_log_error("Can't read system file(%"PRIu64") bitmap\n",
					mft_num);
			ntfsck_close_inode(sys_ni);
			goto check_trivial;
		}

		if (sys_ni->attr_list && ntfsck_check_attr_list(sys_ni)) {
			ntfsck_close_inode(sys_ni);
			goto check_trivial;
		}

		if (ntfs_inode_attach_all_extents(sys_ni)) {
			ntfsck_close_inode(sys_ni);
			goto check_trivial;
		}
		ntfsck_set_mft_record_bitmap(sys_ni, FALSE);

		/* do not check any more about reserved inode */
		if (mft_num >= FILE_reserved12) {
			ntfsck_close_inode(sys_ni);
			continue;
		}

		/* Validate mft entry of system file */
		ret = ntfsck_validate_system_file(sys_ni);
		if (ret)
			goto check_trivial;

		sys_ctx = ntfs_attr_get_search_ctx(sys_ni, NULL);
		if (!sys_ctx) {
			ntfsck_close_inode(sys_ni);
			ret = STATUS_ERROR;
			goto put_index_ctx;
		}

		ret = ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, sys_ctx);
		if (ret) {
			ntfs_log_error("Failed to lookup file name attribute of %"PRId64" system file\n",
					mft_num);
			ntfs_attr_put_search_ctx(sys_ctx);
			ntfsck_close_inode(sys_ni);
			goto check_trivial;
		}

		fn = (FILE_NAME_ATTR *)((u8 *)sys_ctx->attr +
				le16_to_cpu(sys_ctx->attr->value_offset));

		/*
		 * Index entries of system files must exist. Check whether
		 * the index entries for system files is in the $INDEX_ROOT
		 * of the $Root mft entry using ntfs_index_lookup().
		 */
		ret = ntfs_index_lookup(fn,
				le32_to_cpu(sys_ctx->attr->value_length), ictx);
		if (ret) {
			problem_context_t pctx = {0, };
			int lookup_err = errno;

			if (lookup_err != ENOENT) {
				/*
				 * A hard (non-ENOENT) lookup error means the root $I30 index itself is
				 * corrupt, not that this one entry is missing. The system-file entries
				 * cannot be verified against an unreadable index, and failing here would
				 * abort the whole run before pass 3 (ntfsck_scan_index_entries) gets to
				 * wipe and repopulate the root index.
				 */
				ntfs_log_error("Root $I30 index is unreadable; "
						"deferring system-file entry checks "
						"to the index rebuild pass\n");
				ntfs_attr_put_search_ctx(sys_ctx);
				ntfsck_close_inode(sys_ni);
				for (mft_num = FILE_reserved12;
						mft_num < FILE_first_user; mft_num++)
					if (utils_mftrec_in_use(vol, mft_num) > 0)
						ntfs_fsck_mftbmp_set(vol, mft_num);
				ret = STATUS_OK;
				goto put_index_ctx;
			}

			ntfs_init_problem_ctx(&pctx, sys_ni, NULL, NULL,
					ictx, NULL, NULL, fn);
			fsck_err_found();
			if (!ntfs_fix_problem(vol,
					PR_ROOT_MISSING_SYSTEM_FILE_ENTRY, &pctx) ||
					ntfsck_add_filename_to_parent(vol, root_ni,
						sys_ni, fn)) {
				ntfs_attr_put_search_ctx(sys_ctx);
				ntfsck_close_inode(sys_ni);
				goto check_trivial;
			}

			ntfs_index_ctx_reinit(ictx);
			ret = ntfs_index_lookup(fn,
					le32_to_cpu(sys_ctx->attr->value_length), ictx);
			if (ret) {
				ntfs_log_error("Failed to restore system file entry"
						"(%"PRId64") in root\n", mft_num);
				ntfs_attr_put_search_ctx(sys_ctx);
				ntfsck_close_inode(sys_ni);
				goto check_trivial;
			}
			fsck_err_fixed();
		}

		ie = ictx->entry;
		ie_fn = (FILE_NAME_ATTR *)&ie->key.file_name;
		ntfs_attr_put_search_ctx(sys_ctx);

		/* As for other files: repair a wrong link count before the field checks. */
		ntfsck_check_link_count(sys_ni);
		if (ntfsck_check_inode_fields(root_ni, sys_ni, ie, ictx) ||
				ntfsck_check_file_type(sys_ni, ictx, ie_fn) < 0 ||
				ntfsck_check_file_name_attr(sys_ni, ie_fn, ictx) < 0) {
			ntfsck_close_inode(sys_ni);
			goto check_trivial;
		}

		ntfs_index_ctx_reinit(ictx);
		if (ntfsck_opened_ni_vol(mft_num) == TRUE)
			continue;

		ntfsck_close_inode(sys_ni);
		continue;

check_trivial:
		/*
		 * A failed check that recorded nothing is still damage left. A stale
		 * index sequence number is counted later by its own repair.
		 */
		if (fsck_errors == errors_at_file &&
				stale_index_sequence_entries == stale_at_file)
			fsck_err_found();
		if (trivial == FALSE) {
			ret = STATUS_ERROR;
			goto put_index_ctx;
		} else {
			continue;
		}
	}

	ret = STATUS_OK;

put_index_ctx:
	ntfs_index_ctx_put(ictx);
put_attr_ctx:
	ntfs_attr_put_search_ctx(root_ctx);
close_inode:
	ntfsck_close_inode(root_ni);

	fsck_end_step();
	return ret;
}

typedef u8 *(*get_bmp_func)(ntfs_volume *, s64);

/*
 * Count clusters that the on-disk $Bitmap marks in-use but the fsck-computed
 * bitmap marks free. These are the clusters a FINAL apply would release.
 */
/*
 * Bytes of $Bitmap or $MFT/$BITMAP that describe something: one bit per
 * cluster of the volume, or per record that can exist (see
 * ntfsck_mft_reachable_records()). The loops that compare, count or write
 * these bitmaps walk them in blocks up to their data_size, which comes from
 * the disk; when its repair is declined, a damaged value made them read, and
 * ask for working blocks, far past both, for hours. They stop here instead;
 * the size itself is reported by the checks of $Bitmap and $MFT/$BITMAP.
 */
static s64 ntfsck_bitmap_bytes(ntfs_volume *vol, ntfs_attr *na)
{
	s64 bound;

	if (na == vol->lcnbmp_na)
		bound = (vol->nr_clusters + 7) >> 3;
	else
		bound = (ntfsck_mft_reachable_records(vol) + 7) >> 3;
	return na->data_size < bound ? na->data_size : bound;
}

static s64 ntfsck_bitmap_count_to_free(ntfs_volume *vol, ntfs_attr *na,
		get_bmp_func func)
{
	s64 count, pos, total, remain, rcnt;
	s64 to_free = 0;
	u8 *disk_bm, *fsck_bm;
	s64 j;

	disk_bm = ntfs_calloc(NTFS_BUF_SIZE);
	if (!disk_bm)
		return -1;

	pos = 0;
	count = NTFS_BUF_SIZE;
	total = ntfsck_bitmap_bytes(vol, na);
	remain = total;
	if (total < count)
		count = total;

	while (1) {
		memset(disk_bm, 0, NTFS_BUF_SIZE);
		rcnt = ntfs_attr_pread(na, pos, count, disk_bm);
		if (rcnt != count) {
			free(disk_bm);
			return -1;
		}

		fsck_bm = func(vol, pos);
		/* bits set on disk but clear in fsck => would be freed */
		for (j = 0; j < count; j++) {
			u8 b = disk_bm[j] & ~fsck_bm[j];

			if (b)
				to_free += __builtin_popcount((unsigned)b);
		}

		pos += count;
		remain -= count;
		if (remain && remain < NTFS_BUF_SIZE)
			count = remain;
		if (!remain)
			break;
	}

	free(disk_bm);
	return to_free;
}

/*
 * Consensus barrier for a cluster $Bitmap mass-free. When the FINAL apply
 * would release a large fraction of the volume, the scan that produced the
 * fsck ground-truth must itself be trustworthy; otherwise we may be about to
 * free clusters that belong to files we simply failed to read.
 *
 * Three independent indicators are evaluated; if two or more fail, the
 * mass-free is refused (the caller keeps the on-disk bits set - the safe
 * direction, which leaks space but never destroys data).
 *
 * Returns TRUE if the mass-free must be blocked.
 */
static BOOL ntfsck_bitmap_consensus_block(ntfs_volume *vol, s64 to_free)
{
	s64 nr_clusters = vol->nr_clusters;
	int fails = 0;

	/* Only engage for a genuine mass-free (> 5% of the volume). */
	if (nr_clusters <= 0 || to_free * 20 < nr_clusters)
		return FALSE;

	/* Indicator 1: EIO rate during the MFT scan must be < 0.1%. */
	if (total_inuse_mft > 0 && fsck_scan_eio * 1000 > total_inuse_mft)
		fails++;

	/* Indicator 2: MFT yield (opened / in-use) must be > 90%. */
	if (total_inuse_mft > 0 &&
			total_valid_mft * 100 < total_inuse_mft * 90)
		fails++;

	/* Indicator 3: lost-cluster ratio must be < 10% of the volume. */
	if (to_free * 10 >= nr_clusters)
		fails++;

	if (fails >= 2) {
		ntfs_log_error("Cluster bitmap consensus failed: to_free=%"PRId64
				" of %"PRId64" clusters, in-use MFT=%"PRId64
				", valid MFT=%"PRId64", scan EIO=%"PRId64
				" (indicators failed=%d)\n",
				to_free, nr_clusters, total_inuse_mft,
				total_valid_mft, fsck_scan_eio, fails);
		return TRUE;
	}
	return FALSE;
}
static int ntfsck_count_bitmap_mismatches(ntfs_volume *vol, ntfs_attr *na,
		get_bmp_func func, u64 *mismatches)
{
	s64 count, pos, total, remain;
	s64 rcnt;
	u8 *disk_bm;
	u8 *fsck_bm;

	if (!mismatches || (na != vol->lcnbmp_na && na != vol->mftbmp_na))
		return STATUS_ERROR;

	disk_bm = ntfs_calloc(NTFS_BUF_SIZE);
	if (!disk_bm)
		return STATUS_ERROR;

	pos = 0;
	count = NTFS_BUF_SIZE;
	total = ntfsck_bitmap_bytes(vol, na);
	remain = total;
	if (total < count)
		count = total;

	while (remain > 0) {
		rcnt = ntfs_attr_pread(na, pos, count, disk_bm);
		if (rcnt != count) {
			ntfs_log_error("Couldn't get $Bitmap while counting mismatches\n");
			free(disk_bm);
			return STATUS_ERROR;
		}

		fsck_bm = func(vol, pos);
		if (memcmp(fsck_bm, disk_bm, count))
			(*mismatches)++;

		pos += count;
		remain -= count;
		if (remain && remain < NTFS_BUF_SIZE)
			count = remain;
	}

	free(disk_bm);
	return STATUS_OK;
}

static int ntfsck_apply_bitmap(ntfs_volume *vol, ntfs_attr *na, get_bmp_func func,
		int wtype, BOOL repair_decided, BOOL repair_approved)
{
	s64 count, pos, total, remain;
	s64 rcnt, wcnt = 0;
	u8 *disk_bm;
	u8 *fsck_bm;
	u8 *dbmb;
	u8 *fbmb;
	s64 word_count;
	s64 tail_bytes;
	unsigned long i;
	unsigned long *dbml;
	unsigned long *fbml;
	int ret = STATUS_OK;
	BOOL block_mass_free = FALSE;
	BOOL added;
	problem_context_t pctx = {0, };

	if (na != vol->lcnbmp_na && na != vol->mftbmp_na)
		return STATUS_ERROR;

	/*
	 * Before a FINAL cluster-bitmap apply, decide whether the scan is
	 * trustworthy enough to free a large number of clusters. Only the cluster
	 * bitmap is subject to this barrier - the MFT bitmap is validated
	 * record-by-record elsewhere.
	 */
	if (na == vol->lcnbmp_na && wtype == FSCK_BMP_FINAL) {
		s64 to_free = ntfsck_bitmap_count_to_free(vol, na, func);

		if (to_free > 0)
			block_mass_free = ntfsck_bitmap_consensus_block(vol,
					to_free);
	}

	disk_bm = ntfs_calloc(NTFS_BUF_SIZE);
	if (!disk_bm)
		return STATUS_ERROR;

	pos = 0;
	count = NTFS_BUF_SIZE;
	total = ntfsck_bitmap_bytes(vol, na);
	remain = total;

	if (total < count)
		count = total;

	ntfs_init_problem_ctx(&pctx, na->ni, na, NULL, NULL, na->ni->mrec, NULL, NULL);

	if (block_mass_free) {
		fsck_err_found();
		ntfs_fix_problem(vol, PR_CLUSTER_BITMAP_CONSENSUS_FAIL, &pctx);
	}

	/* apply btimap(fsck OR lcnbmp) to disk */
	while (1) {
		/* read bitmap from disk */
		memset(disk_bm, 0, NTFS_BUF_SIZE);
		rcnt = ntfs_attr_pread(na, pos, count, disk_bm);
		if (rcnt == STATUS_ERROR) {
			ntfs_log_error("Couldn't get $Bitmap $DATA");
			ret = STATUS_ERROR;
			break;
		}

		if (rcnt != count) {
			ntfs_log_error("Couldn't get $Bitmap, read count error\n");
			ret = STATUS_ERROR;
			break;
		}

		fsck_bm = func(vol, pos);
		added = FALSE;

		if (!memcmp(fsck_bm, disk_bm, count))
			goto next;

		/* ondisk lcnbmp OR fsck lcnbmp */
		word_count = count / sizeof(unsigned long);
		tail_bytes = count % sizeof(unsigned long);
		for (i = 0; i < word_count; i++) {
			dbml = (unsigned long *)disk_bm + i;
			fbml = (unsigned long *)fsck_bm + i;
			if (*dbml != *fbml) {
				if (*fbml & ~*dbml)
					added = TRUE;
#ifdef DEBUG
				ntfs_log_info("%s bitmap(%d):\n",
						na->type == 0xb0 ? "MFT" : "LCN", wtype);
				ntfs_log_info("1:difference pos(%"PRIu64":%lu:%"PRIu64
						"): %0lx:%0lx\n", pos, i,
						(pos + (i * sizeof(unsigned long))) << 3, *dbml, *fbml);
#endif
				*dbml |= *fbml;
#ifdef DEBUG
				ntfs_log_info("2:difference pos(%"PRIu64":%lu:%"PRIu64
						"): %0lx:%0lx\n\n", pos, i,
						(pos + (i * sizeof(unsigned long))) << 3, *dbml, *fbml);
#endif
			}
		}

		dbmb = disk_bm + (word_count * sizeof(unsigned long));
		fbmb = fsck_bm + (word_count * sizeof(unsigned long));
		for (i = 0; i < tail_bytes; i++) {
			if (fbmb[i] & ~dbmb[i])
				added = TRUE;
			dbmb[i] |= fbmb[i];
		}

		if (wtype == FSCK_BMP_FINAL)
			fsck_err_found();

		if (repair_decided ? repair_approved :
				ntfs_fix_problem(vol, na == vol->mftbmp_na ?
					PR_MFT_BITMAP_MISMATCH :
					PR_CLUSTER_BITMAP_MISMATCH, &pctx)) {
			if (wtype == FSCK_BMP_INITIAL)
				wcnt = ntfs_attr_pwrite(na, pos, count, disk_bm);
			else if (block_mass_free || preserve_existing_allocations) {
				/*
				 * Consensus barrier tripped: write the OR of disk and fsck bitmaps so
				 * that used clusters are still marked, but no cluster is freed.
				 */
				wcnt = ntfs_attr_pwrite(na, pos, count, disk_bm);
			} else if (wtype == FSCK_BMP_FINAL) {
				wcnt = ntfs_attr_pwrite(na, pos, count, fsck_bm);
				fsck_err_fixed();
			}

			if (wcnt != count) {
				ntfs_log_error("Cluster bitmap write failed, "
						"pos:%"PRId64 "count:%"PRId64", writtne:%"PRId64"\n",
						pos, count, wcnt);
				free(disk_bm);
				return STATUS_ERROR;
			}
			if (wtype == FSCK_BMP_INITIAL && added) {
				fsck_err_found();
				fsck_err_fixed();
			}
		}

next:
		pos += count;
		remain -= count;
		if (remain && remain < NTFS_BUF_SIZE)
			count = remain;

		if (!remain)
			break;
	}

	free(disk_bm);
	return ret;
}

static BOOL ntfsck_is_bad_stream(const ATTR_RECORD *a)
{
	return a->type == AT_DATA && a->name_length == 4 &&
		!memcmp((const u8 *)a + le16_to_cpu(a->name_offset),
			badclus_name, sizeof(badclus_name));
}

static int ntfsck_badclus_add_range(ntfs_volume *vol, LCN lcn, s64 length)
{
	runlist_element *ranges;
	size_t capacity;

	if (lcn < 0 || lcn >= vol->nr_clusters || length <= 0) {
		badclus.damaged = badclus.unknown = TRUE;
		return STATUS_OK;
	}
	if (length > vol->nr_clusters - lcn) {
		length = vol->nr_clusters - lcn;
		badclus.damaged = badclus.unknown = TRUE;
	}
	if (badclus.count == badclus.capacity) {
		capacity = badclus.capacity ? badclus.capacity * 2 : 16;
		ranges = ntfs_realloc(badclus.ranges, capacity * sizeof(*ranges));
		if (!ranges)
			return STATUS_ERROR;
		badclus.ranges = ranges;
		badclus.capacity = capacity;
	}
	badclus.ranges[badclus.count++] = (runlist_element) {
		.vcn = lcn, .lcn = lcn, .length = length,
	};
	return STATUS_OK;
}

static int ntfsck_badclus_range_cmp(const void *left, const void *right)
{
	const runlist_element *a = left, *b = right;

	return (a->lcn > b->lcn) - (a->lcn < b->lcn);
}

static void ntfsck_badclus_merge_ranges(void)
{
	size_t i, count = 0;

	if (!badclus.count)
		return;
	qsort(badclus.ranges, badclus.count, sizeof(*badclus.ranges),
			ntfsck_badclus_range_cmp);
	for (i = 0; i < badclus.count; i++) {
		runlist_element *cur = &badclus.ranges[i];

		if (count && cur->lcn <= badclus.ranges[count - 1].lcn +
				badclus.ranges[count - 1].length) {
			runlist_element *prev = &badclus.ranges[count - 1];

			if (cur->lcn + cur->length > prev->lcn + prev->length)
				prev->length = cur->lcn + cur->length - prev->lcn;
		} else
			badclus.ranges[count++] = *cur;
	}
	badclus.count = count;
}

static u64 ntfsck_badclus_number(const u8 *bytes, unsigned int size)
{
	u64 value = 0;
	unsigned int i;

	for (i = 0; i < size; i++)
		value |= (u64)bytes[i] << (i * 8);
	return value;
}

/* Decode independently of corrupt size/highest_vcn fields, keeping valid runs. */
static int ntfsck_badclus_decode(ntfs_volume *vol, ATTR_RECORD *a, s64 *covered)
{
	const u8 *p = (const u8 *)a + le16_to_cpu(a->mapping_pairs_offset);
	const u8 *end = (const u8 *)a + le32_to_cpu(a->length);
	s64 vcn = sle64_to_cpu(a->lowest_vcn), lcn = 0;
	u64 length, delta, magnitude;
	unsigned int length_size, offset_size;

	if (vcn < 0 || vcn != *covered) {
		badclus.damaged = badclus.unknown = TRUE;
		vcn = *covered;
	}
	while (p < end && *p) {
		length_size = *p & 15;
		offset_size = *p++ >> 4;
		if (!length_size || length_size > 8 || offset_size > 8 ||
				(size_t)(end - p) < length_size + offset_size)
			goto incomplete;
		length = ntfsck_badclus_number(p, length_size);
		p += length_size;
		if (!length || length > (u64)(INT64_MAX - vcn))
			goto incomplete;
		if (offset_size) {
			delta = ntfsck_badclus_number(p, offset_size);
			if (p[offset_size - 1] & 0x80) {
				if (offset_size < 8)
					delta |= ~0ULL << (offset_size * 8);
				magnitude = 0ULL - delta;
				if (magnitude > (u64)lcn)
					goto incomplete;
				lcn -= magnitude;
			} else {
				if (delta > (u64)(INT64_MAX - lcn))
					goto incomplete;
				lcn += delta;
			}
			if (ntfsck_badclus_add_range(vol, lcn, length))
				return STATUS_ERROR;
			if (lcn != vcn) {
				/* A bad-cluster reservation must map a cluster to itself. */
				badclus.damaged = badclus.unknown = TRUE;
				if (ntfsck_badclus_add_range(vol, vcn, length))
					return STATUS_ERROR;
			}
		}
		p += offset_size;
		vcn += length;
	}
	if (p == end)
		goto incomplete;
	if (sle64_to_cpu(a->highest_vcn) != vcn - 1)
		badclus.damaged = TRUE;
	*covered = vcn;
	return STATUS_OK;
incomplete:
	badclus.damaged = badclus.unknown = TRUE;
	*covered = vcn;
	return STATUS_OK;
}

static int ntfsck_badclus_reserve(ntfs_volume *vol, size_t first)
{
	size_t i;

	for (i = first; i < badclus.count; i++)
		if (ntfs_fsck_set_alloc_lcnbmp_range(vol, badclus.ranges[i].lcn,
				badclus.ranges[i].length) ||
			ntfs_fsck_set_lcnbmp_range(vol, badclus.ranges[i].lcn,
				badclus.ranges[i].length, 1))
			return STATUS_ERROR;
	return STATUS_OK;
}

/* Reserve bad clusters before other inodes can claim or relocate them. */
static int ntfsck_prepare_badclus(ntfs_volume *vol)
{
	ntfs_inode *ni;
	s64 covered = 0, size = vol->nr_clusters << vol->cluster_size_bits;
	BOOL found = FALSE, unnamed = FALSE;
	int i, ret;

	ni = ntfsck_open_inode(vol, FILE_BadClus);
	if (!ni)
		ni = ntfsck_open_inode_after_raw_mft_check(vol, FILE_BadClus, TRUE);
	badclus.ni = ni;
	if (!ni || (ni->attr_list && ntfs_inode_attach_all_extents(ni)))
		goto fail;
	for (i = -1; i < ni->nr_extents; i++) {
		ntfs_inode *record = i < 0 ? ni : ni->extent_nis[i];
		ntfs_attr_search_ctx *ctx = ntfs_attr_get_search_ctx(NULL, record->mrec);

		if (!ctx)
			goto fail;
		while (!(ret = ntfs_attrs_walk(ctx))) {
			ATTR_RECORD *a = ctx->attr;

			if (a->type == AT_DATA && !a->name_length) {
				BOOL nonempty;

				unnamed = TRUE;
				if (a->non_resident) {
					const u8 *pairs;

					pairs = (u8 *)a + le16_to_cpu(a->mapping_pairs_offset);
					nonempty = a->allocated_size || a->data_size ||
						a->initialized_size || *pairs;
				} else
					nonempty = a->value_length != 0;
				if (nonempty) {
					ntfs_attr_put_search_ctx(ctx);
					goto fail;
				}
			}
			if (!ntfsck_is_bad_stream(a))
				continue;
			found = TRUE;
			if (!a->non_resident) {
				badclus.damaged = badclus.unknown = TRUE;
				continue;
			}
			if (!a->lowest_vcn &&
					(sle64_to_cpu(a->allocated_size) != size ||
					 sle64_to_cpu(a->data_size) != size ||
					 sle64_to_cpu(a->initialized_size) < 0 ||
					 sle64_to_cpu(a->initialized_size) > size))
				badclus.damaged = TRUE;
			if (a->flags || a->compression_unit)
				badclus.damaged = TRUE;
			if (ntfsck_badclus_decode(vol, a, &covered)) {
				ntfs_attr_put_search_ctx(ctx);
				goto fail;
			}
		}
		ntfs_attr_put_search_ctx(ctx);
		if (errno != ENOENT)
			goto fail;
	}
	if (!found || covered != vol->nr_clusters)
		badclus.damaged = badclus.unknown = TRUE;
	if (!unnamed)
		badclus.damaged = TRUE;
	ntfsck_badclus_merge_ranges();
	if (ntfsck_badclus_reserve(vol, 0))
		goto fail;
	if (badclus.damaged) {
		fsck_err_found();
		ntfs_log_error("$BadClus: missing or inconsistent $DATA attributes.\n");
	}
	return STATUS_OK;
fail:
	fsck_err_found();
	ntfs_log_error("$BadClus cannot be verified; preserving its record and cluster bitmap.\n");
	return STATUS_ERROR;
}

/* Without a complete $Bad, unclaimed allocated clusters cannot be freed. */
static int ntfsck_badclus_recover_unclaimed(ntfs_volume *vol)
{
	u8 disk[NTFS_BUF_SIZE], owned[NTFS_BUF_SIZE];
	u8 *checked;
	s64 pos, count, byte, bit, lcn, start = -1;
	size_t first = badclus.count;

	for (pos = 0; pos < (vol->nr_clusters + 7) / 8; pos += count) {
		count = min((s64)NTFS_BUF_SIZE, (vol->nr_clusters + 7) / 8 - pos);
		if (ntfs_attr_pread(vol->lcnbmp_na, pos, count, disk) != count)
			return STATUS_ERROR;
		memset(owned, 0, count);
		ntfs_fsck_or_alloc_lcnbmp(vol, pos, count, owned);
		checked = ntfs_fsck_find_lcnbmp_block(vol, pos);
		for (byte = 0; byte < count; byte++) {
			u8 unclaimed = disk[byte] & ~(owned[byte] | checked[byte]);

			for (bit = 0; bit < 8; bit++) {
				lcn = (pos + byte) * 8 + bit;
				if (lcn >= vol->nr_clusters)
					break;
				if (unclaimed & (1 << bit)) {
					if (start < 0)
						start = lcn;
				} else if (start >= 0) {
					if (ntfsck_badclus_add_range(vol, start, lcn - start))
						return STATUS_ERROR;
					start = -1;
				}
			}
		}
	}
	if (start >= 0 && ntfsck_badclus_add_range(vol, start, vol->nr_clusters - start))
		return STATUS_ERROR;
	if (ntfsck_badclus_reserve(vol, first))
		return STATUS_ERROR;
	ntfsck_badclus_merge_ranges();
	return STATUS_OK;
}

static int ntfsck_rebuild_badclus(ntfs_volume *vol)
{
	ntfs_inode *ni = badclus.ni;
	ntfs_attr_search_ctx *ctx;
	ntfs_attr *na = NULL;
	runlist *rl;
	size_t i, count = 0;
	VCN vcn = 0;
	s64 size = vol->nr_clusters << vol->cluster_size_bits;
	int ret = STATUS_ERROR;

	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return STATUS_ERROR;
	if (!ntfs_attr_lookup(AT_DATA, badclus_name, 4, CASE_SENSITIVE, 0, NULL, 0, ctx) &&
			!ctx->attr->non_resident) {
		if (ntfs_attr_record_rm(ctx))
			goto out;
	}
	ntfs_attr_reinit_search_ctx(ctx);
	if (ntfs_attr_lookup(AT_DATA, badclus_name, 4, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		if (errno != ENOENT || ntfs_non_resident_attr_record_add(ni,
				AT_DATA, badclus_name, 4, 0, 1, const_cpu_to_le16(0)) < 0)
			goto out;
	}
	ntfs_attr_reinit_search_ctx(ctx);
	if (ntfs_attr_lookup(AT_DATA, badclus_name, 4, CASE_SENSITIVE, 0, NULL, 0, ctx))
		goto out;
	if (ctx->ntfs_ino == ni) {
		ctx->attr->lowest_vcn = const_cpu_to_sle64(0);
		ntfs_inode_mark_dirty(ni);
	}
	na = ntfs_attr_open(ni, AT_DATA, badclus_name, 4);
	if (!na)
		goto out;
	/* Mapping-pairs helpers require page-rounded runlist storage. */
	rl = ntfs_malloc(((2 * badclus.count + 2) * sizeof(*rl) + 0xfff) & ~(size_t)0xfff);
	if (!rl)
		goto out;
	for (i = 0; i < badclus.count; i++) {
		if (vcn < badclus.ranges[i].lcn)
			rl[count++] = (runlist_element) {
				.vcn = vcn, .lcn = LCN_HOLE,
				.length = badclus.ranges[i].lcn - vcn,
			};
		rl[count++] = badclus.ranges[i];
		vcn = badclus.ranges[i].lcn + badclus.ranges[i].length;
	}
	if (vcn < vol->nr_clusters)
		rl[count++] = (runlist_element) {
			.vcn = vcn, .lcn = LCN_HOLE, .length = vol->nr_clusters - vcn,
		};
	rl[count] = (runlist_element) {
		.vcn = vol->nr_clusters, .lcn = LCN_ENOENT, .length = 0,
	};
	free(na->rl);
	na->rl = rl;
	na->allocated_size = na->data_size = size;
	na->initialized_size = 0;
	na->data_flags = const_cpu_to_le16(0);
	NAttrSetFullyMapped(na);
	NAttrSetRunlistDirty(na);
	if (ntfs_attr_update_mapping_pairs(na, 0))
		goto out;
	ntfs_attr_reinit_search_ctx(ctx);
	while (!ntfs_attr_lookup(AT_DATA, badclus_name, 4, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		/* $Bad has holes without the normal sparse-file attribute flags. */
		ctx->attr->flags = const_cpu_to_le16(0);
		ctx->attr->compression_unit = 0;
		if (!ctx->attr->lowest_vcn) {
			ctx->attr->allocated_size = ctx->attr->data_size = cpu_to_sle64(size);
			ctx->attr->initialized_size = const_cpu_to_sle64(0);
		}
		ntfs_inode_mark_dirty(ctx->ntfs_ino);
	}
	if (errno != ENOENT)
		goto out;
	if (!ntfs_attr_exist(ni, AT_DATA, AT_UNNAMED, 0) &&
			ntfs_attr_add(ni, AT_DATA, AT_UNNAMED, 0, NULL, 0))
		goto out;
	if (ntfs_inode_sync(ni))
		goto out;
	ntfsck_set_mft_record_bitmap(ni, FALSE);
	ret = STATUS_OK;
out:
	if (na)
		ntfs_attr_close(na);
	ntfs_attr_put_search_ctx(ctx);
	return ret;
}

static int ntfsck_finish_badclus(ntfs_volume *vol)
{
	if (!badclus.damaged)
		return STATUS_OK;
	if (badclus.unknown && ntfsck_badclus_recover_unclaimed(vol))
		return STATUS_ERROR;
	if (badclus.unknown)
		ntfs_log_error("$BadClus: reserving unclaimed allocated clusters in $Bad.\n");
	ntfs_log_error("Rebuild $BadClus:$Bad from the retained reservations. Fix it? ");
	if (!ntfs_ask_repair(vol))
		return badclus.unknown ? STATUS_ERROR : STATUS_OK;
	if (ntfsck_rebuild_badclus(vol))
		return STATUS_ERROR;
	fsck_err_fixed();
	return STATUS_OK;
}

#define NTFSCK_SCAN_CHUNK	(1 << 20)

static struct {
	LCN *lcns;
	size_t count;
	size_t capacity;
	BOOL done;
} scan_bad;

struct scan_bad_owner {
	u64 mft_no;
	VCN vcn;
	u32 type;
	BOOL found;
};

static BOOL ntfsck_badclus_contains(LCN lcn)
{
	size_t lo = 0, hi = badclus.count;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const runlist_element *r = &badclus.ranges[mid];

		if (lcn < r->lcn)
			hi = mid;
		else if (lcn >= r->lcn + r->length)
			lo = mid + 1;
		else
			return TRUE;
	}
	return FALSE;
}

static int ntfsck_scan_bad_note(LCN lcn)
{
	LCN *lcns;
	size_t capacity;

	if (scan_bad.count == scan_bad.capacity) {
		capacity = scan_bad.capacity ? scan_bad.capacity * 2 : 64;
		lcns = ntfs_realloc(scan_bad.lcns, capacity * sizeof(*lcns));
		if (!lcns)
			return STATUS_ERROR;
		scan_bad.lcns = lcns;
		scan_bad.capacity = capacity;
	}
	scan_bad.lcns[scan_bad.count++] = lcn;
	return STATUS_OK;
}

static int ntfsck_scan_bad_open(ntfs_volume *vol, size_t *align)
{
	int sector = ntfs_device_sector_size_get(vol->dev);

	*align = 4096;
#ifdef O_DIRECT
	if (sector > 0 && !(vol->cluster_size % sector)) {
		int fd = open(vol->dev->d_name, O_RDONLY | O_DIRECT);

		if (fd >= 0) {
			if ((size_t)sector > *align)
				*align = sector;
			return fd;
		}
	}
#endif
	return open(vol->dev->d_name, O_RDONLY);
}

static int ntfsck_scan_bad_read(ntfs_volume *vol)
{
	s64 csize = vol->cluster_size, lcn, i, n, dev_size;
	s64 step = max((s64)1, (s64)(NTFSCK_SCAN_CHUNK >> vol->cluster_size_bits));
	int fd, ret = STATUS_ERROR;
	size_t align;
	void *buf;

	fd = ntfsck_scan_bad_open(vol, &align);
	if (fd < 0) {
		ntfs_log_perror("Failed to open %s for the surface scan",
				vol->dev->d_name);
		return STATUS_ERROR;
	}
	if (posix_memalign(&buf, align, step * csize)) {
		ntfs_log_error("Failed to allocate the surface scan buffer.\n");
		close(fd);
		return STATUS_ERROR;
	}
	dev_size = lseek(fd, 0, SEEK_END);
	progress_init(&prog, 0, vol->nr_clusters, 1000, pb_flags);
	for (lcn = 0; lcn < vol->nr_clusters; lcn += n) {
		n = min(step, vol->nr_clusters - lcn);
		if (pread(fd, buf, n * csize, lcn * csize) != n * csize) {
			for (i = lcn; i < lcn + n; i++) {
				ssize_t got;

				if (ntfsck_badclus_contains(i))
					continue;
				got = pread(fd, buf, csize, i * csize);
				if (got == csize)
					continue;
				if (got >= 0 && i * csize + got >= dev_size) {
					ntfs_log_verbose("Surface scan stopped at the "
							"end of the device, cluster "
							"%"PRId64".\n", i);
					ret = STATUS_OK;
					goto out;
				}
				if (ntfsck_scan_bad_note(i))
					goto out;
			}
		}
		progress_update(&prog, lcn + n);
	}
	ret = STATUS_OK;
out:
	close(fd);
	free(buf);
	return ret;
}

static int ntfsck_scan_bad_find_owners(ntfs_volume *vol, const LCN *lcns,
		size_t count, struct scan_bad_owner *own)
{
	s64 mft_no, nr_mft_records = ntfsck_mft_reachable_records(vol);
	MFT_RECORD *m;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return STATUS_ERROR;
	for (mft_no = 0; mft_no < nr_mft_records; mft_no++) {
		ntfs_attr_search_ctx *ctx;
		u64 base;

		if (ntfs_mft_record_read(vol, mft_no, m) ||
				!ntfs_is_file_record(m->magic) ||
				!(m->flags & MFT_RECORD_IN_USE))
			continue;
		base = MREF_LE(m->base_mft_record);
		if (!base)
			base = mft_no;
		ctx = ntfs_attr_get_search_ctx(NULL, m);
		if (!ctx) {
			free(m);
			return STATUS_ERROR;
		}
		while (!ntfs_attrs_walk(ctx)) {
			ATTR_RECORD *a = ctx->attr;
			runlist_element *rl, *r;

			if (!a->non_resident ||
					(base == FILE_BadClus && ntfsck_is_bad_stream(a)))
				continue;
			rl = ntfs_mapping_pairs_decompress(vol, a, NULL);
			if (!rl)
				continue;
			for (r = rl; r->length; r++) {
				size_t lo = 0, hi = count;

				if (r->lcn < 0)
					continue;
				while (lo < hi) {
					size_t mid = lo + (hi - lo) / 2;

					if (lcns[mid] < r->lcn)
						lo = mid + 1;
					else
						hi = mid;
				}
				for (; lo < count && lcns[lo] < r->lcn + r->length; lo++) {
					own[lo].found = TRUE;
					own[lo].mft_no = base;
					own[lo].type = le32_to_cpu(a->type);
					own[lo].vcn = r->vcn + lcns[lo] - r->lcn;
				}
			}
			free(rl);
		}
		ntfs_attr_put_search_ctx(ctx);
	}
	free(m);
	return STATUS_OK;
}

static BOOL ntfsck_lcn_in_use(ntfs_volume *vol, LCN lcn)
{
	s64 byte = lcn >> NTFSCK_BYTE_TO_BITS;
	u8 *bm = ntfs_fsck_find_lcnbmp_block(vol, byte);

	return (bm[byte & (NTFS_BUF_SIZE - 1)] >> (lcn & 7)) & 1;
}

static int ntfsck_scan_bad_clusters(ntfs_volume *vol)
{
	struct scan_bad_owner *own = NULL;
	problem_context_t pctx = {0, };
	size_t i, j, count = 0, nfree = 0, first = badclus.count;
	LCN *lcns = NULL;
	int ret = STATUS_ERROR;

	if (!opt_scan_bad)
		return STATUS_OK;
	fsck_start_step("Verify every cluster of the volume.");
	if (!scan_bad.done) {
		if (ntfsck_scan_bad_read(vol)) {
			fsck_end_step();
			return STATUS_ERROR;
		}
		scan_bad.done = TRUE;
	}
	fsck_end_step();
	if (!scan_bad.count)
		return STATUS_OK;
	lcns = ntfs_malloc(scan_bad.count * sizeof(*lcns));
	own = ntfs_calloc(scan_bad.count * sizeof(*own));
	if (!lcns || !own)
		goto out;
	for (i = 0; i < scan_bad.count; i++)
		if (!ntfsck_badclus_contains(scan_bad.lcns[i]))
			lcns[count++] = scan_bad.lcns[i];
	if (count && ntfsck_scan_bad_find_owners(vol, lcns, count, own))
		goto out;
	for (i = 0; i < count; i = j) {
		for (j = i + 1; j < count && own[j].found == own[i].found &&
				lcns[j] == lcns[j - 1] + 1 &&
				(!own[i].found || (own[j].mft_no == own[i].mft_no &&
				 own[j].type == own[i].type &&
				 own[j].vcn == own[j - 1].vcn + 1)); j++)
			;
		if (own[i].found) {
			fsck_err_found();
			ntfs_log_error("Inode %"PRIu64": clusters %"PRId64"-%"PRId64
					" (attribute 0x%x, vcn %"PRId64") cannot be "
					"read; restore the file from a backup.\n",
					own[i].mft_no, lcns[i], lcns[j - 1],
					own[i].type, own[i].vcn);
		} else
			nfree += j - i;
	}
	for (i = 0; i < count; i++) {
		if (own[i].found || !ntfsck_lcn_in_use(vol, lcns[i]))
			continue;
		fsck_err_found();
		ntfs_log_error("Cluster %"PRId64" is in use but cannot be read.\n",
				lcns[i]);
		nfree--;
		own[i].found = TRUE;
	}
	if (nfree) {
		fsck_err_found();
		pctx.dsize = nfree;
		if (ntfs_fix_problem(vol, PR_BADCLUS_ADD, &pctx)) {
			for (i = 0; i < count; i++)
				if (!own[i].found &&
						ntfsck_badclus_add_range(vol, lcns[i], 1))
					goto out;
			if (ntfsck_badclus_reserve(vol, first))
				goto out;
			ntfsck_badclus_merge_ranges();
			if (ntfsck_rebuild_badclus(vol))
				goto out;
			for (i = 0; i < count; i++)
				if (!own[i].found &&
						ntfs_bitmap_set_bit(vol->lcnbmp_na, lcns[i]))
					goto out;
			fsck_err_fixed();
		}
	}
	ret = STATUS_OK;
out:
	free(lcns);
	free(own);
	return ret;
}

static int ntfsck_check_orphaned_mft(ntfs_volume *vol)
{
	struct orphan_mft *entry = NULL;
	ntfs_inode *root_ni;
	u64 cnt = 1;
	u64 orphan_mft_no;
	u64 bitmap_mismatches = 0;
	BOOL repair_orphans = FALSE;
	BOOL bitmap_repair_decided = FALSE;
	BOOL repair_bitmaps = FALSE;
	int ret = STATUS_OK;

	fsck_start_step("Check orphaned mft.");
	if (ntfsck_finish_badclus(vol)) {
		fsck_end_step();
		return STATUS_ERROR;
	}

	if (ntfsck_count_bitmap_mismatches(vol, vol->lcnbmp_na,
			ntfs_fsck_find_lcnbmp_block, &bitmap_mismatches) ||
		ntfsck_count_bitmap_mismatches(vol, vol->mftbmp_na,
			ntfs_fsck_find_mftbmp_block, &bitmap_mismatches)) {
		fsck_end_step();
		return STATUS_ERROR;
	}
	fsck_end_step();
	if (bitmap_mismatches) {
		ntfs_log_error("  * Found %"PRIu64" inconsistent bitmap block(s).\n",
				bitmap_mismatches);
		ntfs_log_error("    Apply bitmap updates to disk? ");
		repair_bitmaps = ntfs_ask_repair(vol);
		bitmap_repair_decided = TRUE;
	}

	if (ntfsck_apply_bitmap(vol, vol->lcnbmp_na,
			ntfs_fsck_find_lcnbmp_block, FSCK_BMP_INITIAL,
			bitmap_repair_decided, repair_bitmaps))
		return STATUS_ERROR;
	if (ntfsck_apply_bitmap(vol, vol->mftbmp_na,
			ntfs_fsck_find_mftbmp_block, FSCK_BMP_INITIAL,
			bitmap_repair_decided, repair_bitmaps))
		return STATUS_ERROR;

	progress_init(&prog, 0, orphan_cnt + 1, 1000, pb_flags);

	progress_update(&prog, cnt);

	/*
	 * Relinking every orphan uses the same recovery policy. Ask once for the
	 * complete candidate set instead of requiring an answer per MFT record, then
	 * retain individual accounting for the actual work below.
	 */
	if (!ntfs_list_empty(&oc_list_head)) {
		ntfs_log_error("  * Found %"PRIu64" orphaned file(s).\n", orphan_cnt);
		ntfs_log_error("    Restore their index entries to the original "
				"parents or lost+found. Fix it? ");
		repair_orphans = ntfs_ask_repair(vol);
		if (!repair_orphans)
			preserve_existing_allocations = TRUE;
	}

	if (repair_orphans && !vol->lost_found) {
		root_ni = ntfsck_open_inode(vol, FILE_root);
		if (!root_ni) {
			ntfs_log_error("Failed to open root inode\n");
			return STATUS_ERROR;
		}
		ntfsck_create_lost_found(vol, root_ni);
		ntfsck_close_inode(root_ni);
	}

	/* check orphaned mft */
	while (!ntfs_list_empty(&oc_list_head)) {
		entry = ntfs_list_entry(oc_list_head.next, struct orphan_mft, oc_list);

		if (!entry->counted) {
			entry->counted = TRUE;
			cnt++;
			fsck_err_found();
		}
		if (repair_orphans) {
			int orphan_ret;

			orphan_mft_no = entry->mft_no;
			orphan_ret = ntfsck_add_index_entry_orphaned_file(vol, entry);
			if (orphan_ret == STATUS_KEEP_SEARCHING) {
				orphan_recovery_changed = TRUE;
				continue;
			}
			if (orphan_ret) {
				/*
				 * The helper has moved and released this entry. Continue draining the
				 * candidate list so no stale candidates survive into another repair pass,
				 * but preserve the failed status.
				 */
				ntfs_log_error("failed to add entry(%"PRIu64
						") orphaned file\n",
						orphan_mft_no);
				ret = STATUS_ERROR;
				continue;
			}
			fsck_err_fixed();
			orphan_recovery_changed = TRUE;
			progress_update(&prog, cnt);
		} else {
			ntfs_list_del(&entry->oc_list);
			free(entry);
		}
	}
	if (orphan_missing_parent_references || orphan_parent_add_failures) {
		ntfs_log_error("Orphan recovery:");
		if (orphan_missing_parent_references)
			ntfs_log_error(" %"PRIu64" missing parent reference(s)",
					orphan_missing_parent_references);
		if (orphan_missing_parent_references && orphan_parent_add_failures)
			ntfs_log_error(",");
		if (orphan_parent_add_failures)
			ntfs_log_error(" %"PRIu64" parent add failure(s)",
					orphan_parent_add_failures);
		if (orphan_parent_index_conflicts)
			ntfs_log_error(" (%"PRIu64" conflicting parent index "
					"reference(s))",
					orphan_parent_index_conflicts);
		ntfs_log_error("; %"PRIu64" filename(s) moved to lost+found",
				orphan_lost_found_relinks);
		if (orphan_filename_removals)
			ntfs_log_error(", %"PRIu64" unrelinkable filename(s) "
					"removed", orphan_filename_removals);
		ntfs_log_error(".\n");
	}

	/* Orphan recovery can create new bitmap changes after the first count. */
	if (!bitmap_repair_decided) {
		if (ntfsck_count_bitmap_mismatches(vol, vol->lcnbmp_na,
				ntfs_fsck_find_lcnbmp_block, &bitmap_mismatches) ||
				ntfsck_count_bitmap_mismatches(vol, vol->mftbmp_na,
				ntfs_fsck_find_mftbmp_block, &bitmap_mismatches))
			return STATUS_ERROR;
		if (bitmap_mismatches) {
			ntfs_log_error("  * Found %"PRIu64" inconsistent bitmap block(s).\n",
					bitmap_mismatches);
			ntfs_log_error("    Apply bitmap updates to disk? ");
			repair_bitmaps = ntfs_ask_repair(vol);
			bitmap_repair_decided = TRUE;
		}
	}

	if (ntfsck_apply_bitmap(vol, vol->lcnbmp_na,
			ntfs_fsck_find_lcnbmp_block, FSCK_BMP_FINAL,
			bitmap_repair_decided, repair_bitmaps))
		return STATUS_ERROR;
	if (ntfsck_apply_bitmap(vol, vol->mftbmp_na,
			ntfs_fsck_find_mftbmp_block, FSCK_BMP_FINAL,
			bitmap_repair_decided, repair_bitmaps))
		return STATUS_ERROR;
	if (repair_bitmaps)
		ntfsck_clear_freed_record_flags(vol);
	ntfsck_clear_mft_bitmap_padding(vol);

	return ret;
}

static void ntfsck_clear_mft_bitmap_padding(ntfs_volume *vol)
{
	problem_context_t pctx = {0, };
	s64 nr = ntfsck_mft_reachable_records(vol);
	s64 first = nr >> 3, size = vol->mftbmp_na->data_size, i;
	u8 *buf;
	BOOL set = FALSE;

	if (first >= size)
		return;
	buf = ntfs_malloc(size - first);
	if (!buf)
		return;
	if (ntfs_attr_pread(vol->mftbmp_na, first, size - first, buf) !=
			size - first)
		goto out;
	if (nr & 7) {
		u8 keep = (1 << (nr & 7)) - 1;

		if (buf[0] & ~keep)
			set = TRUE;
		buf[0] &= keep;
		i = 1;
	} else {
		i = 0;
	}
	for (; i < size - first; i++) {
		if (buf[i])
			set = TRUE;
		buf[i] = 0;
	}
	if (!set)
		goto out;
	fsck_err_found();
	if (ntfs_fix_problem(vol, PR_MFT_BITMAP_PADDING, &pctx) &&
			ntfs_attr_pwrite(vol->mftbmp_na, first, size - first, buf) ==
			size - first)
		fsck_err_fixed();
out:
	free(buf);
}

static int _ntfsck_check_backup_boot(ntfs_volume *vol, s64 sector, u8 *buf)
{
	NTFS_BOOT_SECTOR *bs = (NTFS_BOOT_SECTOR *)buf;
	s64 backup_boot_pos;
	u8 spc_bits;	/* sector per cluster bits */

	spc_bits = vol->cluster_size_bits - vol->sector_size_bits;
	backup_boot_pos = sector << vol->sector_size_bits;
	if (ntfs_pread(vol->dev, backup_boot_pos, vol->sector_size, buf) !=
			vol->sector_size) {
		ntfs_log_error("Failed to read backup boot sector on %s.\n",
				(sector == vol->nr_sectors) ?
				"last sector" : "middle sector");
		return STATUS_ERROR;
	}

	/* The legacy location may contain ordinary data instead of a backup. */
	if ((sector != vol->nr_sectors && bs->oem_id != magicNTFS) ||
			!ntfs_boot_sector_is_valid(bs))
		return STATUS_ERROR;

	ntfs_fsck_set_lcnbmp_range(vol, sector >> spc_bits, 1, 1);
	return STATUS_OK;
}

/* Validate both boot sectors and repair a copy from a validated source. */
static int ntfsck_check_backup_boot(ntfs_volume *vol)
{
	struct stat st;
	s64 bb_sector, device_sectors;
	u8 spc_bits;	/* sector per cluster bits */
	u8 *bb_buf, *primary;
	NTFS_BOOT_SECTOR *primary_bs, *backup_bs;
	BOOL backup_outside_device;
	BOOL valid = FALSE;
	BOOL primary_valid;
	BOOL old_location = FALSE;
	int ret = STATUS_OK;

	spc_bits = vol->cluster_size_bits - vol->sector_size_bits;
	bb_buf = ntfs_malloc(vol->sector_size);
	if (!bb_buf)
		return -ENOMEM;
	primary = ntfs_malloc(vol->sector_size);
	if (!primary) {
		free(bb_buf);
		return -ENOMEM;
	}
	if (ntfs_pread(vol->dev, 0, vol->sector_size, primary) !=
			vol->sector_size) {
		ntfs_log_error("Failed to read primary boot sector.\n");
		fsck_operational_errors++;
		ret = STATUS_ERROR;
		goto out;
	}
	primary_bs = (NTFS_BOOT_SECTOR *)primary;
	backup_bs = (NTFS_BOOT_SECTOR *)bb_buf;
	primary_valid = ntfs_boot_sector_is_valid(primary_bs);

	if (!vol->dev->d_ops->stat(vol->dev, &st) &&
			S_ISREG(st.st_mode) && st.st_size > 0)
		device_sectors = st.st_size / vol->sector_size;
	else
		device_sectors = ntfs_device_size_get(vol->dev, vol->sector_size);
	backup_outside_device = device_sectors >= 0 &&
			vol->nr_sectors >= device_sectors;

	/* check backup boot sector located in last sector (normal) */
	bb_sector = vol->nr_sectors;
	if (!backup_outside_device &&
			!_ntfsck_check_backup_boot(vol, bb_sector, bb_buf)) {
		valid = TRUE;
		goto compare;
	}

	/* check backup boot sector located in the middle of cluster (some cases) */
	bb_sector = (vol->nr_clusters / 2) << spc_bits;
	if ((device_sectors < 0 || bb_sector < device_sectors) &&
			!_ntfsck_check_backup_boot(vol, bb_sector, bb_buf)) {
		ntfs_log_verbose("Found backup boot sector in the middle of the volume"
				"(pos:%"PRId64").\n", bb_sector >> spc_bits);
		valid = TRUE;
		old_location = TRUE;
	}

compare:
	/*
	 * An invalid checksum in the primary must not be copied to the backup.
	 * When all preceding fields agree, a valid backup supplies just the
	 * checksum. Keep the boot code in both sectors intact.
	 */
	if (!primary_valid) {
		fsck_err_found();
		ntfs_log_error("Primary boot sector is invalid.\n");
		if (!valid || old_location ||
				primary_bs->end_of_sector_marker !=
				const_cpu_to_le16(0xaa55) ||
				!primary_bs->checksum ||
				le32_to_cpu(primary_bs->checksum) ==
				ntfs_boot_sector_checksum(primary_bs) ||
				memcmp(primary, bb_buf,
					offsetof(NTFS_BOOT_SECTOR, checksum))) {
			ret = STATUS_ERROR;
			goto out;
		}
		ntfs_log_error("Restore the primary boot checksum from the backup? ");
		if (!ntfs_ask_repair(vol)) {
			ret = STATUS_ERROR;
			goto out;
		}
		if (ntfs_pwrite(vol->dev, offsetof(NTFS_BOOT_SECTOR, checksum),
				sizeof(primary_bs->checksum),
				&backup_bs->checksum) !=
				sizeof(primary_bs->checksum)) {
			ret = STATUS_ERROR;
			goto out;
		}
		primary_bs->checksum = backup_bs->checksum;
		fsck_err_fixed();
	}

	/* Boot code may differ, and zero is a valid omitted checksum. */
	if (valid && memcmp(primary, bb_buf,
				offsetof(NTFS_BOOT_SECTOR, checksum)) == 0)
		goto out;

	if (!valid && backup_outside_device) {
		ntfs_log_warning("Backup boot sector is outside the device; "
				"skipping its verification.\n");
		goto out;
	}

	fsck_err_found();
	ntfs_log_error("Backup boot sector is %s.\n",
			valid ? "inconsistent with the primary" : "missing or invalid");
	/* A differing geometry may belong to another volume. */
	if (valid && memcmp(primary + offsetof(NTFS_BOOT_SECTOR, bpb),
				bb_buf + offsetof(NTFS_BOOT_SECTOR, bpb),
				offsetof(NTFS_BOOT_SECTOR, volume_serial_number) -
				offsetof(NTFS_BOOT_SECTOR, bpb))) {
		ntfs_log_error("Backup boot geometry differs; preserving both copies.\n");
		ret = STATUS_ERROR;
		goto out;
	}
	if (old_location) {
		ntfs_log_error("Preserving the legacy middle-sector backup.\n");
		ret = STATUS_ERROR;
		goto out;
	}
	ntfs_log_error("Copy the primary boot sector to the backup? ");
	if (!ntfs_ask_repair(vol)) {
		ret = STATUS_ERROR;
		goto out;
	}
	bb_sector = vol->nr_sectors;
	if (ntfs_device_size_get(vol->dev, vol->sector_size) <= bb_sector) {
		ntfs_log_error("No sector is available for the backup boot sector.\n");
		ret = STATUS_ERROR;
		goto out;
	}
	if (ntfs_pwrite(vol->dev, bb_sector << vol->sector_size_bits,
				vol->sector_size, primary) != vol->sector_size) {
		ret = STATUS_ERROR;
		goto out;
	}
	fsck_err_fixed();
out:
	free(primary);
	free(bb_buf);
	return ret;
}

/*
 * The references that were minted while the record still had its real
 * sequence number are the only place it survives. For a base record ask the
 * directory index entry each $FILE_NAME points back to; for an extent record
 * ask the $ATTRIBUTE_LIST entries naming it.
 */
static u16 ntfsck_recover_seq_no(ntfs_inode *base_ni, ntfs_inode *ni)
{
	ntfs_attr_search_ctx *actx;
	FILE_NAME_ATTR *fn;
	u16 seq_no = 0;

	if (base_ni != ni) {
		u8 *al = base_ni->attr_list;
		u8 *al_end = al + base_ni->attr_list_size;
		ATTR_LIST_ENTRY *ale;
		u16 ale_len;

		while (al + sizeof(ATTR_LIST_ENTRY) <= al_end) {
			ale = (ATTR_LIST_ENTRY *)al;
			ale_len = le16_to_cpu(ale->length);
			if (ale_len < sizeof(ATTR_LIST_ENTRY) ||
					al + ale_len > al_end)
				break;
			if (MREF_LE(ale->mft_reference) == ni->mft_no &&
					MSEQNO_LE(ale->mft_reference))
				return MSEQNO_LE(ale->mft_reference);
			al += ale_len;
		}
		return 1;
	}

	actx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!actx)
		return 1;
	while (!seq_no && !ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
				CASE_SENSITIVE, 0, NULL, 0, actx)) {
		ntfs_inode *parent_ni;
		ntfs_index_context *ictx;

		fn = (FILE_NAME_ATTR *)((u8 *)actx->attr +
				le16_to_cpu(actx->attr->value_offset));
		if (MREF_LE(fn->parent_directory) == ni->mft_no)
			continue;
		parent_ni = ntfsck_open_inode(ni->vol,
				MREF_LE(fn->parent_directory));
		if (!parent_ni)
			continue;
		ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
		if (ictx) {
			if (!ntfs_index_lookup(fn, sizeof(FILE_NAME_ATTR),
						ictx) &&
					MREF_LE(ictx->entry->indexed_file) ==
					ni->mft_no)
				seq_no = MSEQNO_LE(ictx->entry->indexed_file);
			ntfs_index_ctx_put(ictx);
		}
		ntfsck_close_inode(parent_ni);
	}
	ntfs_attr_put_search_ctx(actx);

	return seq_no ? seq_no : 1;
}

/*
 * A zero sequence number can never be caught as stale: reference checks skip
 * validation when the sequence in the reference is zero, and the record free
 * path refuses to increment a zero sequence, so references minted from such a
 * record keep resolving to whatever occupies the slot later. Restore the
 * sequence number a surviving reference still remembers (one when none does),
 * together with the references that must match the record exactly: the
 * $ATTRIBUTE_LIST entries naming this record and, for a base record, the back
 * reference held by each extent record.
 */
static void ntfsck_fix_zero_seq_no(ntfs_inode *base_ni, ntfs_inode *ni)
{
	problem_context_t pctx = {0, };
	u16 seq_no;
	s32 i;

	ntfs_init_problem_ctx(&pctx, ni, NULL, NULL, NULL, ni->mrec,
			NULL, NULL);
	fsck_err_found();
	if (!ntfs_fix_problem(ni->vol, PR_MFT_SEQNO_ZERO, &pctx))
		return;

	seq_no = ntfsck_recover_seq_no(base_ni, ni);
	ni->mrec->sequence_number = cpu_to_le16(seq_no);

	if (base_ni->attr_list) {
		u8 *al = base_ni->attr_list;
		u8 *al_end = al + base_ni->attr_list_size;
		ATTR_LIST_ENTRY *ale;
		u16 ale_len;

		while (al + sizeof(ATTR_LIST_ENTRY) <= al_end) {
			ale = (ATTR_LIST_ENTRY *)al;
			ale_len = le16_to_cpu(ale->length);
			if (ale_len < sizeof(ATTR_LIST_ENTRY) ||
					al + ale_len > al_end)
				break;
			if (MREF_LE(ale->mft_reference) == ni->mft_no &&
					MSEQNO_LE(ale->mft_reference) !=
					seq_no) {
				ale->mft_reference =
					MK_LE_MREF(ni->mft_no, seq_no);
				NInoAttrListSetDirty(base_ni);
			}
			al += ale_len;
		}
	}

	if (base_ni == ni) {
		for (i = 0; i < ni->nr_extents; i++) {
			ntfs_inode *eni = ni->extent_nis[i];

			if (eni->mrec->base_mft_record ==
					MK_LE_MREF(ni->mft_no, seq_no))
				continue;
			eni->mrec->base_mft_record =
				MK_LE_MREF(ni->mft_no, seq_no);
			ntfs_inode_mark_dirty(eni);
		}
	}

	ntfs_inode_mark_dirty(ni);
	fsck_err_fixed();
}

static void ntfsck_check_seq_no(ntfs_inode *ni)
{
	s32 i;

	if (!ni->mrec->sequence_number)
		ntfsck_fix_zero_seq_no(ni, ni);
	for (i = 0; i < ni->nr_extents; i++) {
		if (!ni->extent_nis[i]->mrec->sequence_number)
			ntfsck_fix_zero_seq_no(ni, ni->extent_nis[i]);
	}
}

/*
 * ntfs_extent_inode_open() rejects an extent record whose sequence number no
 * longer matches the $ATTRIBUTE_LIST reference, so an extent whose sequence
 * number was wiped to zero makes the whole base inode unattachable and parse
 * #2 would tear it down. The reference still remembers the real sequence
 * number: restore it raw before retrying the attach (the field sits in the
 * first sector of the record, outside the multi sector transfer protection).
 */
static int ntfsck_salvage_extent_seq_no(ntfs_inode *ni)
{
	ntfs_volume *vol = ni->vol;
	u8 *al = ni->attr_list;
	u8 *al_end = al + ni->attr_list_size;
	ATTR_LIST_ENTRY *ale;
	u16 ale_len;
	int salvaged = 0;

	if (!NVolFsck(vol) || !vol->mft_na || !al)
		return STATUS_ERROR;

	while (al + sizeof(ATTR_LIST_ENTRY) <= al_end) {
		u64 mft_no;
		u16 seq_no;
		s64 pos;
		u8 *pal;
		MFT_RECORD mrec;
		problem_context_t pctx = {0, };

		ale = (ATTR_LIST_ENTRY *)al;
		ale_len = le16_to_cpu(ale->length);
		if (ale_len < sizeof(ATTR_LIST_ENTRY) || al + ale_len > al_end)
			break;
		al += ale_len;

		mft_no = MREF_LE(ale->mft_reference);
		seq_no = MSEQNO_LE(ale->mft_reference);
		if (mft_no == ni->mft_no || !seq_no)
			continue;
		/* several entries name one extent: handle each record once */
		for (pal = ni->attr_list; pal < (u8 *)ale;
				pal += le16_to_cpu(
					((ATTR_LIST_ENTRY *)pal)->length))
			if (MREF_LE(((ATTR_LIST_ENTRY *)pal)->mft_reference) ==
					mft_no)
				break;
		if (pal < (u8 *)ale)
			continue;
		if ((s64)mft_no + 1 > vol->mft_na->initialized_size >>
				vol->mft_record_size_bits)
			continue;

		pos = (s64)mft_no << vol->mft_record_size_bits;
		if (ntfs_attr_pread(vol->mft_na, pos, sizeof(mrec), &mrec) !=
				sizeof(mrec))
			continue;
		if (!ntfs_is_file_record(mrec.magic) ||
				mrec.sequence_number ||
				!(mrec.flags & MFT_RECORD_IN_USE) ||
				MREF_LE(mrec.base_mft_record) != ni->mft_no)
			continue;

		pctx.inum = mft_no;
		fsck_err_found();
		if (!ntfs_fix_problem(vol, PR_MFT_SEQNO_ZERO, &pctx))
			continue;

		mrec.sequence_number = cpu_to_le16(seq_no);
		if (ntfs_attr_pwrite(vol->mft_na,
					pos + offsetof(MFT_RECORD, sequence_number),
					sizeof(mrec.sequence_number),
					&mrec.sequence_number) !=
				sizeof(mrec.sequence_number)) {
			ntfs_log_error("Failed to restore the sequence number "
					"of mft record(%"PRIu64")\n", mft_no);
			continue;
		}
		if ((s64)mft_no < vol->mftmirr_size && !NVolMftMirrBad(vol))
			ntfs_attr_pwrite(vol->mftmirr_na,
					pos + offsetof(MFT_RECORD, sequence_number),
					sizeof(mrec.sequence_number),
					&mrec.sequence_number);
		fsck_err_fixed();
		salvaged++;
	}

	return salvaged ? STATUS_OK : STATUS_ERROR;
}

static s64 *preserved_records;
static size_t nr_preserved_records, alloc_preserved_records;

static BOOL ntfsck_record_preserved(s64 mft_num);

static void ntfsck_preserve_record(s64 mft_num)
{
	if (ntfsck_record_preserved(mft_num))
		return;
	if (nr_preserved_records == alloc_preserved_records) {
		size_t n = alloc_preserved_records ? alloc_preserved_records * 2 : 16;
		s64 *tmp = ntfs_realloc(preserved_records, n * sizeof(*tmp));

		if (!tmp)
			return;
		preserved_records = tmp;
		alloc_preserved_records = n;
	}
	preserved_records[nr_preserved_records++] = mft_num;
}

static BOOL ntfsck_record_preserved(s64 mft_num)
{
	size_t i;

	for (i = 0; i < nr_preserved_records; i++)
		if (preserved_records[i] == mft_num)
			return TRUE;
	return FALSE;
}

static void ntfsck_clear_freed_record_flags(ntfs_volume *vol)
{
	MFT_RECORD hdr;
	s64 nr, mft_num;

	nr = ntfsck_mft_reachable_records(vol);
	check_mftrec_in_use(vol, FILE_first_user, 1);
	for (mft_num = FILE_first_user; mft_num < nr; mft_num++) {
		if (check_mftrec_in_use(vol, mft_num, 0) ||
				ntfsck_record_preserved(mft_num) ||
				ntfs_attr_pread(vol->mft_na,
					mft_num << vol->mft_record_size_bits,
					sizeof(hdr), &hdr) != sizeof(hdr) ||
				!ntfs_is_file_record(hdr.magic) ||
				!(hdr.flags & MFT_RECORD_IN_USE))
			continue;
		ntfsck_check_mft_record_unused(vol, mft_num);
	}
}

static BOOL ntfsck_raw_record_has_attr_list(ntfs_volume *vol, s64 mft_num)
{
	MFT_RECORD *m;
	u32 al_off = 0;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return TRUE;
	if (ntfs_mft_record_read(vol, mft_num, m) ||
			!ntfsck_walk_raw_record(vol, m,
				ntfsck_find_raw_attr_list_cb, &al_off))
		al_off = 0;
	ntfs_free(m);
	return al_off != 0;
}

static BOOL ntfsck_flag_only_record(ntfs_volume *vol, s64 mft_num)
{
	MFT_RECORD mrec;
	problem_context_t pctx = {0, };

	if (mft_num < FILE_first_user ||
			(mft_num + 1) << vol->mft_record_size_bits >
			vol->mft_na->initialized_size ||
			ntfs_attr_pread(vol->mft_na,
				mft_num << vol->mft_record_size_bits,
				sizeof(mrec), &mrec) != sizeof(mrec) ||
			!ntfs_is_file_record(mrec.magic) ||
			!(mrec.flags & MFT_RECORD_IN_USE))
		return FALSE;

	pctx.inum = mft_num;
	fsck_err_found();
	return ntfs_fix_problem(vol, PR_MFT_BITMAP_BIT_CLEAR, &pctx);
}

static BOOL ntfsck_set_mft_bit(ntfs_volume *vol, s64 mft_num)
{
	if (ntfs_bitmap_set_bit(vol->mftbmp_na, mft_num))
		return FALSE;
	ntfs_fsck_mftbmp_clear(vol, mft_num);
	check_mftrec_in_use(vol, mft_num, 1);
	return TRUE;
}

static int ntfsck_scan_mft_record(ntfs_volume *vol, s64 mft_num)
{
	ntfs_inode *ni = NULL;
	int is_used;
	BOOL raw_retry_done = FALSE;
	BOOL flag_only = FALSE;

	is_used = check_mftrec_in_use(vol, mft_num, 0);
	if (!is_used && ntfsck_flag_only_record(vol, mft_num)) {
		flag_only = TRUE;
		is_used = 1;
	}
	if (is_used < 0) {
		ntfs_log_error("Error getting bit value for record %"PRId64".\n",
				mft_num);
		return STATUS_ERROR;
	} else if (!is_used) {
		if (mft_num < FILE_Extend) {
			ntfs_log_error("Record(%"PRId64") unused. Fixing or fail about system files.\n",
					mft_num);
		}
		return STATUS_ERROR;
	}

	/* The bitmap says this record is allocated (in-use). */
	total_inuse_mft++;

	ni = ntfsck_open_inode(vol, mft_num);
	if (!ni) {
		if (errno == EIO)
			fsck_scan_eio++;
		raw_retry_done = TRUE;
		ni = ntfsck_open_inode_after_raw_mft_check(vol, mft_num,
				is_used > 0);
	}
	if (!ni) {
		if (ntfsck_raw_record_has_attr_list(vol, mft_num))
			ntfsck_preserve_record(mft_num);
		else if (flag_only && !ntfsck_check_mft_record_unused(vol,
					mft_num))
			fsck_err_fixed();
		return STATUS_ERROR;
	}

	total_valid_mft++;

	retry_validate:
	if (ni->attr_list) {
		if (ntfsck_check_attr_list(ni))
			goto err_check_inode;

		if (ntfs_inode_attach_all_extents(ni) &&
				(ntfsck_salvage_extent_seq_no(ni) ||
				 ntfs_inode_attach_all_extents(ni)) &&
				(ntfsck_repair_attr_list_refs(ni) ||
				 ntfs_inode_attach_all_extents(ni)))
			goto err_check_inode;
	}

	ntfsck_check_seq_no(ni);
	if (flag_only && ntfsck_set_mft_bit(vol, mft_num))
		fsck_err_fixed();

	/*
	 * TODO:
	 * now, set cluster bitmap on every runlists of attributes in inode,
	 * it's heavy operation. so it's better to use fsck cluster bitmap
	 * and applying it to disk in this function
	 */
	ntfsck_update_lcn_bitmap(ni);
	ntfsck_close_inode(ni);
	return STATUS_OK;

err_check_inode:
	ntfs_log_trace("Delete orphaned candidate inode(%"PRIu64")\n", ni->mft_no);
	ntfsck_close_inode(ni);
	ni = NULL;

	if (!raw_retry_done) {
		raw_retry_done = TRUE;
		ni = ntfsck_open_inode_after_raw_mft_check(vol, mft_num,
				is_used > 0);
		if (ni)
			goto retry_validate;
	}

	if (ntfsck_raw_record_has_attr_list(vol, mft_num)) {
		ntfsck_preserve_record(mft_num);
		return STATUS_ERROR;
	}
	if (!ntfsck_check_mft_record_unused(vol, mft_num) && flag_only)
		fsck_err_fixed();
	ntfs_fsck_mftbmp_clear(vol, mft_num);
	check_mftrec_in_use(vol, mft_num, 1);
	return STATUS_ERROR;
}

/*
 * The last mft record between $MFT/$DATA's initialized_size and @max_size that
 * was ever written: its multi sector transfer fixup verifies, it carries the
 * FILE magic, and it names itself. Returns -1 when there is no such record.
 *
 * $MFT/$BITMAP would be the obvious oracle and it is the wrong one. The bits
 * between the record count and the byte-rounded end of the bitmap are padding,
 * and on volumes Windows wrote they are not always zero; reading them as
 * evidence grows $MFT over records nobody ever created.
 */
static s64 ntfsck_last_written_mft_record(ntfs_volume *vol, s64 reach,
		s64 max_size)
{
	ntfs_attr *na = vol->mft_na;
	s64 saved_init = na->initialized_size;
	s64 saved_data = na->data_size;
	BOOL saved_warn = NVolNoFixupWarn(vol);
	s64 rec, end, last = -1;
	MFT_RECORD *m;

	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return -1;

	rec = reach >> vol->mft_record_size_bits;
	end = max_size >> vol->mft_record_size_bits;

	/* Most of what we are about to read is not an mft record at all. */
	NVolSetNoFixupWarn(vol);

	/*
	 * ntfs_attr_pread() stops at data_size and serves zeroes above
	 * initialized_size rather than touching the disk, and above them is
	 * precisely where we need to look. The bump is in memory and lasts only for
	 * the scan.
	 */
	na->data_size = max_size;
	na->initialized_size = max_size;

	for (; rec < end; rec++) {
		if (ntfs_attr_mst_pread(na, rec << vol->mft_record_size_bits, 1,
					vol->mft_record_size, m) != 1)
			continue;
		if (!ntfs_is_file_record(m->magic))
			continue;
		/*
		 * Only allocated records can be hidden to any effect. A freed record keeps
		 * its FILE magic, and often even its stale MFT_RECORD_IN_USE flag (delete
		 * clears the $MFT/$BITMAP bit, not necessarily the record header), so the
		 * record's own flag is not trustworthy here.
		 */
		if (check_mftrec_in_use(vol, rec, 1) <= 0)
			continue;
		if (le32_to_cpu(m->bytes_allocated) != vol->mft_record_size)
			continue;
		if (le32_to_cpu(m->bytes_in_use) > vol->mft_record_size)
			continue;
		/*
		 * Only an ntfs 3.1 record carries its own number, and without it a stale
		 * record cannot be told from a live one. Leave the older layouts alone
		 * rather than guess.
		 */
		if (le16_to_cpu(m->usa_ofs) < 0x30 ||
				le32_to_cpu(m->mft_record_number) != rec)
			continue;
		last = rec;
	}

	na->initialized_size = saved_init;
	na->data_size = saved_data;
	if (!saved_warn)
		NVolClearNoFixupWarn(vol);
	free(m);
	return last;
}

/*
 * Rewrite $MFT/$DATA's own size fields. $MFT is being walked by everything
 * else, so update the attribute record, the open attribute and the inode
 * together, and get the record on disk before pass 1 reads it back.
 */
static int ntfsck_set_mft_size(ntfs_volume *vol, s64 data_size, s64 init_size)
{
	ntfs_attr_search_ctx *ctx;

	ctx = ntfs_attr_get_search_ctx(vol->mft_ni, NULL);
	if (!ctx)
		return -1;

	if (ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, CASE_SENSITIVE, 0, NULL, 0,
				ctx)) {
		ntfs_log_perror("Failed to look up $MFT/$DATA");
		ntfs_attr_put_search_ctx(ctx);
		return -1;
	}

	ctx->attr->data_size = cpu_to_sle64(data_size);
	ctx->attr->initialized_size = cpu_to_sle64(init_size);
	ntfs_inode_mark_dirty(ctx->ntfs_ino);
	ntfs_attr_put_search_ctx(ctx);

	vol->mft_na->data_size = data_size;
	vol->mft_na->initialized_size = init_size;
	vol->mft_ni->data_size = data_size;

	if (ntfs_inode_sync(vol->mft_ni)) {
		ntfs_log_perror("Failed to sync $MFT");
		return -1;
	}

	return 0;
}

/*
 * ntfsck_check_mft_size - make $MFT/$DATA describe the records it really holds.
 *
 * Nothing can reach a record past initialized_size, nor past data_size: reads
 * stop at the one and are served zeroes above the other, so the inode cannot be
 * opened, and pass 3 then reads every index entry naming it as a dangling
 * reference and deletes it. A $DATA short by a few records costs the entire
 * directory tree below them.
 *
 * Those records are intact, though. They sit inside the runlist that mount
 * already validated against allocated_size, so find the last one that was ever
 * written and grow $DATA back over it. Growing further would be guesswork: the
 * space above holds nothing anyone wrote, and a $DATA that already reaches
 * beyond it is just an $MFT with freed records at the end.
 *
 * In the other direction the runlist is the authority. Mount rejects an
 * allocated_size that disagrees with it, so bytes past the allocation are not
 * addressable at all and a size claiming them can only be wrong.
 */
static void ntfsck_check_mft_size(ntfs_volume *vol)
{
	ntfs_attr *na = vol->mft_na;
	problem_context_t pctx = {0, };
	s64 last, expected, max_size, reach;

	max_size = (na->allocated_size >> vol->mft_record_size_bits) <<
		vol->mft_record_size_bits;

	if (na->data_size > max_size || na->initialized_size > max_size) {
		s64 init_size = na->initialized_size > max_size ?
			max_size : na->initialized_size;

		ntfs_init_problem_ctx(&pctx, vol->mft_ni, na, NULL, NULL,
				vol->mft_ni->mrec, NULL, NULL);
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_MFT_SIZE_EXCEEDS_ALLOCATION, &pctx) &&
				!ntfsck_set_mft_size(vol, max_size, init_size))
			fsck_err_fixed();
	}

	/* A record is reachable only below both sizes. */
	reach = na->data_size < na->initialized_size ?
		na->data_size : na->initialized_size;
	if (reach >= max_size)
		return;

	last = ntfsck_last_written_mft_record(vol, reach, max_size);
	if (last < 0)
		return;

	expected = (last + 1) << vol->mft_record_size_bits;
	if (reach >= expected)
		return;

	ntfs_init_problem_ctx(&pctx, vol->mft_ni, na, NULL, NULL,
			vol->mft_ni->mrec, NULL, NULL);
	pctx.dsize = expected;
	fsck_err_found();
	if (ntfs_fix_problem(vol, PR_MFT_SIZE_HIDES_RECORDS, &pctx) &&
			!ntfsck_set_mft_size(vol,
				na->data_size > expected ? na->data_size : expected,
				expected))
		fsck_err_fixed();
}

/*
 * ntfsck_check_mft_bitmap_size - make $MFT/$BITMAP cover every mft record.
 *
 * A record past the end of $MFT/$BITMAP reads as free: pass 1 skips it, so
 * its clusters are never accounted and the final cluster-bitmap apply frees
 * them, while a record the directory walk still reaches keeps its in-use bit
 * only in fsck's memory - the bitmap applies stop at data_size, the bit is
 * silently dropped, and record allocation can hand the record out again.
 * So the bitmap must reach full coverage before pass 1 decides anything.
 *
 * The extension cannot be plain zeroes: the bits it restores are the very
 * in-use information that was lost. Rebuild them from the record headers -
 * a record whose header carries a record magic and MFT_RECORD_IN_USE is
 * marked allocated, and pass 1 then validates or clears it like any other;
 * the reverse guess would silently abandon live records.
 */
static void ntfsck_check_mft_bitmap_size(ntfs_volume *vol)
{
	ntfs_attr *bm_na = vol->mftbmp_na;
	MFT_RECORD mrec;
	problem_context_t pctx = {0, };
	s64 nr_recs, end, expected, aligned, covered, tail_size, rec;
	s64 max_recs;
	u8 *tail;

	nr_recs = vol->mft_na->data_size >> vol->mft_record_size_bits;
	/*
	 * $MFT and its bitmap live in the volume, so neither can be larger than it:
	 * $MFT cannot hold more records than the volume has room for, and $MFT/$BITMAP
	 * cannot be longer than the volume. Both sizes come from the disk, and the
	 * tail buffer below is sized from them.
	 */
	max_recs = ntfsck_volume_size(vol) >> vol->mft_record_size_bits;
	if (nr_recs < 0 || nr_recs > max_recs)
		nr_recs = max_recs;
	if (bm_na->data_size < 0 ||
			(u64)bm_na->data_size > ntfsck_volume_size(vol)) {
		ntfs_log_error("$MFT/$BITMAP size (%"PRId64") does not fit the "
				"volume; leaving it unchanged\n", bm_na->data_size);
		fsck_err_found();
		return;
	}
	expected = (nr_recs + 7) >> 3;
	if (bm_na->data_size >= expected)
		return;

	ntfs_init_problem_ctx(&pctx, vol->mft_ni, bm_na, NULL, NULL,
			vol->mft_ni->mrec, NULL, NULL);
	pctx.dsize = expected;
	fsck_err_found();
	if (!ntfs_fix_problem(vol, PR_MFT_BITMAP_SIZE_MISMATCH, &pctx))
		return;

	/* NTFS keeps the bitmap in 8-byte units; grow to the next boundary. */
	aligned = (expected + 7) & ~7;
	covered = bm_na->data_size << 3;
	tail_size = aligned - bm_na->data_size;
	tail = ntfs_calloc(tail_size);
	if (!tail)
		return;

	/* Records above initialized_size were never written and stay free. */
	end = vol->mft_na->initialized_size >> vol->mft_record_size_bits;
	if (end > nr_recs)
		end = nr_recs;

	/*
	 * Only the header is inspected, and its fields all sit before the
	 * first update sequence slot, so a plain read is enough.
	 */
	for (rec = covered; rec < end; rec++) {
		if (ntfs_attr_pread(vol->mft_na,
					rec << vol->mft_record_size_bits,
					offsetof(MFT_RECORD, bytes_in_use),
					&mrec) !=
				offsetof(MFT_RECORD, bytes_in_use)) {
			ntfs_log_error("Failed to read mft record(%"PRId64
					") header\n", rec);
			free(tail);
			return;
		}

		if ((ntfs_is_file_record(mrec.magic) ||
					ntfs_is_baad_record(mrec.magic)) &&
				(mrec.flags & MFT_RECORD_IN_USE))
			ntfs_bit_set(tail, rec - covered, 1);
	}

	if (ntfs_attr_pwrite(bm_na, bm_na->data_size, tail_size, tail) !=
			tail_size) {
		ntfs_log_error("Failed to extend $MFT/$BITMAP to %"PRId64
				" bytes\n", aligned);
		free(tail);
		return;
	}
	free(tail);

	/* The in-use cache may hold the window the extension just rewrote. */
	check_mftrec_in_use(vol, covered, 1);
	fsck_err_fixed();
}

static void ntfsck_rebuild_preserved_attr_lists(ntfs_volume *vol)
{
	s64 *todo;
	size_t i, n = nr_preserved_records;

	if (!n)
		return;
	todo = ntfs_malloc(n * sizeof(*todo));
	if (!todo)
		return;
	memcpy(todo, preserved_records, n * sizeof(*todo));
	for (i = 0; i < n; i++)
		ntfsck_rebuild_raw_attr_list(vol, todo[i], NTFSCK_AL_SEED);
	for (i = 0; i < n; i++) {
		size_t k;
		BOOL flag_only = !check_mftrec_in_use(vol, todo[i], 0);

		if (!ntfsck_rebuild_raw_attr_list(vol, todo[i],
					NTFSCK_AL_NONRESIDENT) ||
				!ntfsck_set_mft_bit(vol, todo[i]))
			continue;
		if (flag_only)
			fsck_err_fixed();
		for (k = 0; k < nr_preserved_records; k++) {
			if (preserved_records[k] == todo[i]) {
				preserved_records[k] =
					preserved_records[--nr_preserved_records];
				break;
			}
		}
		if (!ntfsck_scan_mft_record(vol, todo[i]))
			total_cnt++;
	}
	free(todo);
	nr_preserved_records = 0;
}

static void ntfsck_scan_mft_records(ntfs_volume *vol)
{
	s64 mft_num, nr_mft_records;
	problem_context_t pctx = {0, };

	fsck_start_step("Scan mft entries in volume.");

	/* For each reachable mft record, verify that it is a valid file record. */
	nr_mft_records = ntfsck_mft_reachable_records(vol);
	ntfs_log_verbose("Scanning maximum %"PRId64" MFT records.\n", nr_mft_records);

	ntfs_print_message(vol, PR_PRE_SCAN_MFT, &pctx);

	progress_init(&prog, 0, nr_mft_records, 1000, pb_flags);

	/*
	 * Force to read first bitmap block to invalidate static cache
	 * array buffer.
	 */
	for (mft_num = FILE_MFT; mft_num < nr_mft_records; mft_num++) {
		if (!ntfsck_scan_mft_record(vol, mft_num))
			total_cnt++;
		progress_update(&prog, mft_num + 1);
	}
	ntfsck_rebuild_preserved_attr_lists(vol);

	fsck_end_step();
}

/*
 * Upper bound on repair rounds. Each round strictly reduces the number of
 * errors left (see the loop in main()), so a handful of rounds is plenty; the
 * cap only guards against a pathological volume that never settles.
 */
#define NTFSCK_MAX_REPAIR_ROUNDS	8

static void ntfsck_queue_orphan(u64 mft_no)
{
	struct orphan_mft *of;

	if (ntfsck_get_oc_list_entry(&oc_list_head, mft_no))
		return;
	of = ntfs_calloc(sizeof(*of));
	if (!of)
		return;
	of->mft_no = mft_no;
	ntfs_list_add_tail(&of->oc_list, &oc_list_head);
	orphan_cnt++;
}

static INDEX_ENTRY *ntfsck_find_duplicate_entry(ntfs_volume *vol,
		ntfs_index_context *ictx, struct ntfsck_deferred_index *repair,
		FILE_NAME_ATTR *start, BOOL exact)
{
	FILE_NAME_ATTR *fn = (FILE_NAME_ATTR *)repair->data;
	INDEX_ENTRY *ie;

	if (ntfs_index_lookup(start, offsetof(FILE_NAME_ATTR, file_name) +
				start->file_name_length * sizeof(ntfschar),
				ictx) && errno != ENOENT)
		return NULL;

	for (ie = ictx->entry; ie; ie = ntfs_index_next(ie, ictx)) {
		FILE_NAME_ATTR *ie_fn = &ie->key.file_name;
		int cmp;

		if (ie->ie_flags & INDEX_ENTRY_END)
			continue;
		cmp = ictx->collate(vol, fn, repair->data_len, &ie->key,
				le16_to_cpu(ie->key_length));
		if (cmp < 0)
			break;
		if (cmp || ie->indexed_file != repair->indexed_file)
			continue;
		if (!exact ||
				(ie_fn->file_name_type == fn->file_name_type &&
				 ie_fn->file_name_length == fn->file_name_length &&
				 !memcmp(ie_fn->file_name, fn->file_name,
					 fn->file_name_length * sizeof(ntfschar)))) {
			ictx->entry = ie;
			return ie;
		}
	}
	return NULL;
}

static int ntfsck_remove_duplicate_entry(ntfs_volume *vol,
		struct ntfsck_deferred_index *repair)
{
	ntfs_inode *parent_ni;
	ntfs_index_context *ictx = NULL;
	FILE_NAME_ATTR *start;
	BOOL linked = FALSE;
	int ret = STATUS_ERROR;
	int rm_ret, removed = 0;

	start = ntfs_malloc(repair->data_len);
	if (!start)
		return STATUS_ERROR;
	memcpy(start, repair->data, repair->data_len);
	if (start->file_name_length)
		start->file_name_length--;

	parent_ni = ntfsck_open_inode(vol, repair->parent_mft_no);
	if (!parent_ni)
		goto free;
	if (ntfs_inode_attach_all_extents(parent_ni))
		goto close;
	ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
	if (!ictx)
		goto close;
	for (;;) {
		ntfs_index_ctx_reinit(ictx);
		if (!ntfsck_find_duplicate_entry(vol, ictx, repair, start, TRUE))
			break;
		rm_ret = ntfs_index_rm(ictx);
		if (rm_ret == STATUS_KEEP_SEARCHING) {
			ntfs_inode_mark_dirty(ictx->actx->ntfs_ino);
			continue;
		}
		if (rm_ret != STATUS_OK)
			goto put;
		ntfs_index_entry_mark_dirty(ictx);
		removed++;
		if (!repair->all_copies)
			break;
	}
	if (!removed)
		goto put;
	ntfs_inode_mark_dirty(parent_ni);
	ret = STATUS_OK;
	ntfs_index_ctx_reinit(ictx);
	linked = ntfsck_find_duplicate_entry(vol, ictx, repair, start,
			FALSE) != NULL;
put:
	ntfs_index_ctx_put(ictx);
close:
	ntfsck_close_inode(parent_ni);
free:
	free(start);
	if (!ret && !linked)
		ntfsck_queue_orphan(MREF_LE(repair->indexed_file));
	return ret;
}

static void ntfsck_apply_deferred_index_repairs(ntfs_volume *vol,
		BOOL corrupt_only)
{
	struct ntfs_list_head *pos;
	u64 failed_corrupt_entries = 0;

	/* Restore checked allocation bitmaps before removals mutate the trees. */
	ntfs_list_for_each(pos, &ntfsck_deferred_index_repairs) {
		struct ntfsck_deferred_index *repair;
		ntfs_inode *ni;
		ntfs_attr *na;
		s64 written;

		repair = ntfs_list_entry(pos, struct ntfsck_deferred_index, list);
		if (corrupt_only)
			continue;
		if (repair->type != NTFSCK_DEFER_INDEX_BITMAP ||
				!index_bitmap_repair_approved)
			continue;
		ni = ntfsck_open_inode(vol, repair->parent_mft_no);
		if (!ni)
			continue;
		na = ntfs_attr_open(ni, AT_BITMAP, NTFS_INDEX_I30, 4);
		if (!na) {
			ntfsck_close_inode(ni);
			continue;
		}
		written = ntfs_attr_pwrite(na, 0, repair->data_len,
				repair->data);
		ntfs_attr_close(na);
		ntfsck_close_inode(ni);
		if (written == repair->data_len)
			fsck_err_fixed();
		else
			ntfs_log_error("Can't write $BITMAP of inode(%"PRIu64")\n",
					repair->parent_mft_no);
	}

	ntfs_list_for_each(pos, &ntfsck_deferred_index_repairs) {
		struct ntfsck_deferred_index *repair;
		ntfs_inode *parent_ni;
		ntfs_index_context *ictx;
		BOOL fixed = FALSE;

		repair = ntfs_list_entry(pos, struct ntfsck_deferred_index, list);
		if (repair->type == NTFSCK_DEFER_DUPLICATE_ENTRY) {
			if (!corrupt_only)
				continue;
			if (!ntfsck_remove_duplicate_entry(vol, repair))
				fsck_err_fixed();
			else
				ntfs_log_error("Failed to remove a duplicate index "
						"entry of inode(%"PRIu64")\n",
						repair->parent_mft_no);
			continue;
		}
		if (corrupt_only !=
				(repair->type == NTFSCK_DEFER_CORRUPT_ENTRY))
			continue;
		if (repair->type == NTFSCK_DEFER_INDEX_BITMAP)
			continue;
		if (!corrupt_index_repair_approved)
			continue;

		parent_ni = ntfsck_open_inode(vol, repair->parent_mft_no);
		if (!parent_ni) {
			failed_corrupt_entries++;
			continue;
		}
		if (ntfs_inode_attach_all_extents(parent_ni)) {
			ntfsck_close_inode(parent_ni);
			failed_corrupt_entries++;
			continue;
		}
		ictx = ntfs_index_ctx_get(parent_ni, NTFS_INDEX_I30, 4);
		if (!ictx) {
			ntfsck_close_inode(parent_ni);
			failed_corrupt_entries++;
			continue;
		}
		/* No key was queued when the entry's key was not readable. */
		if (repair->data_len &&
				!ntfs_index_lookup(repair->data,
					repair->data_len, ictx) &&
				ictx->entry->indexed_file == repair->indexed_file) {
			if (!ntfs_index_rm(ictx)) {
				fixed = TRUE;
				ntfs_inode_mark_dirty(parent_ni);
				ntfs_index_entry_mark_dirty(ictx);
			}
		}
		ntfs_index_ctx_put(ictx);
		ntfsck_close_inode(parent_ni);
		if (fixed) {
			fsck_err_fixed();
			if (repair->parent_seqno_mismatch &&
					fn_parent_seqno_repairs_applied <
					fn_parent_seqno_mismatches) {
				fsck_err_fixed();
				fn_parent_seqno_repairs_applied++;
			}
		} else
			failed_corrupt_entries++;
	}
	if (failed_corrupt_entries) {
		ntfs_log_error("  * Deferred directory index repairs could not be "
				"applied.\n");
		ntfs_log_error("    Corrupted entries not removed: %"PRIu64"\n",
				failed_corrupt_entries);
	}

	/*
	 * Size repairs must use the live traversal context. Looking each key up
	 * again after the count pass fails on damaged directory B-trees even when
	 * their sequential walk is still usable.
	 */
	if (!corrupt_only &&
			((fn_size_repair_approved &&
				(fn_allocated_size_mismatches || fn_data_size_mismatches)) ||
			 (fn_parent_seqno_repair_approved &&
				fn_parent_seqno_mismatches) ||
			 (index_reserved_repair_approved && index_reserved_entries))) {
		u64 expected_parent_seqno = fn_parent_seqno_mismatches;
		u64 expected_reserved = index_reserved_entries;

		index_reserved_repairs_applied = 0;
		fn_size_repair_apply_pass = TRUE;
		fn_parent_seqno_repair_apply_pass = TRUE;
		index_reserved_repair_apply_pass = TRUE;
		if (ntfsck_scan_index_entries_btree(vol))
			ntfs_log_error("  * Deferred directory index repair traversal "
					"failed.\n");
		fn_size_repair_apply_pass = FALSE;
		fn_parent_seqno_repair_apply_pass = FALSE;
		index_reserved_repair_apply_pass = FALSE;
		if (index_reserved_repairs_applied < expected_reserved)
			ntfs_log_error("  * Index reserved fields not cleared: %"PRIu64"\n",
					expected_reserved - index_reserved_repairs_applied);
		if (fn_parent_seqno_repairs_applied < expected_parent_seqno)
			ntfs_log_error("  * FILE_NAME parent references not updated: %"PRIu64"\n",
					expected_parent_seqno - fn_parent_seqno_repairs_applied);
	}
}

static void ntfsck_apply_deferred_reparse_repairs(ntfs_volume *vol)
{
	struct ntfs_list_head *pos;

	if (!reparse_index_repair_approved)
		return;
	ntfs_list_for_each(pos, &ntfsck_deferred_reparse_repairs) {
		struct ntfsck_deferred_reparse *repair;
		ntfs_inode *ni;

		repair = ntfs_list_entry(pos, struct ntfsck_deferred_reparse,
				list);
		ni = ntfsck_open_inode(vol, repair->mft_no);
		if (!ni)
			continue;
		if (ntfs_reparse_index_check(ni, repair->reparse_tag, TRUE) == 1)
			fsck_err_fixed();
		else
			ntfs_log_error("Failed to add $Reparse entry of inode(%"PRIu64
					")\n", repair->mft_no);
		ntfsck_close_inode(ni);
	}
}

static void ntfsck_ask_index_repairs(ntfs_volume *vol)
{
	if (index_bitmap_mismatches) {
		if (index_bitmap_repair_decided)
			goto corrupt_entries;
		ntfs_log_error("  * Directory index bitmap: %"PRIu64" mismatch(es) "
				"were found.\n", index_bitmap_mismatches);
		ntfs_log_error("    Apply the checked bitmaps to disk. Fix it? ");
		index_bitmap_repair_approved = ntfs_ask_repair(vol);
		index_bitmap_repair_decided = TRUE;
	}
corrupt_entries:
	if (corrupt_index_entries) {
		if (corrupt_index_repair_decided)
			goto file_name_sizes;
		ntfs_log_error("  * Directory index: %"PRIu64" corrupted entry(ies)\n",
				corrupt_index_entries);
		if (corrupt_index_unopenable_inodes)
			ntfs_log_error("    %"PRIu64" entry(ies) reference an inode "
					"that could not be opened.\n",
					corrupt_index_unopenable_inodes);
		if (corrupt_index_reference_failures)
			ntfs_log_error("    %"PRIu64" entry(ies) disagree with their "
					"inode or $FILE_NAME reference.\n",
					corrupt_index_reference_failures);
		if (corrupt_index_inode_validation_failures)
			ntfs_log_error("    %"PRIu64" entry(ies) point to an inode "
					"which failed validation.\n",
					corrupt_index_inode_validation_failures);
		if (corrupt_index_sync_failures)
			ntfs_log_error("    %"PRIu64" entry(ies) could not be "
					"synchronized after validation.\n",
					corrupt_index_sync_failures);
		if (stale_index_sequence_entries) {
			ntfs_log_error("    (%"PRIu64" stale sequence-number "
					"reference(s))\n",
					stale_index_sequence_entries);
			ntfs_log_error("    were found. ");
		} else
			ntfs_log_error("    were found. ");
		ntfs_log_error("Remove them from their parents. "
				"Fix it? ");
		corrupt_index_repair_approved = ntfs_ask_repair(vol);
		corrupt_index_repair_decided = TRUE;
	}
file_name_sizes:
	if (fn_allocated_size_mismatches || fn_data_size_mismatches) {
		if (!fn_size_repair_decided) {
			fn_size_repair_approved = NVolFsck(vol) && !NVolFsNoRepair(vol);
			fn_size_repair_decided = TRUE;
		}
	}
	if (index_reserved_entries && !index_reserved_repair_decided) {
		ntfs_log_error("  * Index entry reserved field: %"PRIu64" non-zero "
				"field(s) were found.\n", index_reserved_entries);
		ntfs_log_error("    Clear them. Fix it? ");
		index_reserved_repair_approved = ntfs_ask_repair(vol);
		index_reserved_repair_decided = TRUE;
	}
	if (fn_parent_seqno_mismatches && !fn_parent_seqno_repair_decided) {
		ntfs_log_error("  * FILE_NAME parent sequence: %"PRIu64
				" mismatch(es) were found.\n",
				fn_parent_seqno_mismatches);
		ntfs_log_error("    Update their parent references. Fix it? ");
		fn_parent_seqno_repair_approved = ntfs_ask_repair(vol);
		fn_parent_seqno_repair_decided = TRUE;
	}
}

static void ntfsck_ask_reparse_index_repairs(ntfs_volume *vol)
{
	if (!missing_reparse_index_entries || reparse_index_repair_decided)
		return;

	ntfs_log_error("  * $Extend/$Reparse index: %"PRIu64" missing entry(ies)\n",
			missing_reparse_index_entries);
	ntfs_log_error("    were found. Add them to the index. Fix it? ");
	reparse_index_repair_approved = ntfs_ask_repair(vol);
	reparse_index_repair_decided = TRUE;
}

static void ntfsck_ask_cluster_dup_repairs(ntfs_volume *vol)
{
	if (!(cluster_dup_affected_attrs || vol->fsck_lcn_range_dup_count) ||
			cluster_dup_repair_decided)
		return;

	ntfs_log_error("  * Cluster duplication:\n");
	if (cluster_dup_affected_attrs) {
		ntfs_log_error("    Duplicated clusters: %"PRIu64"\n",
				cluster_dup_clusters);
		ntfs_log_error("    Affected attributes: %"PRIu64"\n",
				cluster_dup_affected_attrs);
	}
	if (vol->fsck_lcn_range_dup_count)
		ntfs_log_error("    Cluster conflicts outside runlist scans: %"PRIu64
				"\n", vol->fsck_lcn_range_dup_count);
	if (!cluster_dup_affected_attrs) {
		ntfs_log_error("    Automatic runlist repair is unavailable.\n");
		cluster_dup_repair_decided = TRUE;
		return;
	}
	ntfs_log_error("    Repair and apply the affected attribute runlists to disk.\n");
	ntfs_log_error("    Fix it? ");
	cluster_dup_repair_approved = ntfs_ask_repair(vol);
	cluster_dup_repair_decided = TRUE;
	cluster_dup_repair_retry = cluster_dup_repair_approved;
}

/*
 * ntfsck_run_repair_passes - run the whole check/repair sequence once.
 *
 * Returns 0 when every pass ran to completion, -1 on a critical error that
 * makes continuing pointless. Accumulates into the global fsck_errors /
 * fsck_fixes counters; the caller resets those (and re-mounts) between rounds.
 *
 * @orphan_changed, when non-NULL, is set TRUE if orphan recovery (pass 5)
 * applied any fix this round. That pass relinks inodes and can leave new,
 * uncounted on-disk corruption behind -- a relinked inode's INDEX_ROOT header
 * -- which only the next round's checks would find, so the caller must
 * re-verify rather than stop on errors==fixes when it happened.
 */
static int ntfsck_run_repair_passes(ntfs_volume *vol, BOOL *orphan_changed)
{
	int ret = 0;
	BOOL saved_fixup_suppress;

	if (orphan_changed)
		*orphan_changed = FALSE;
	memset(&badclus, 0, sizeof(badclus));
	ntfsck_clear_deferred_repairs();
	free(fixup_candidate_bitmap);
	fixup_candidate_bitmap = NULL;
	fixup_candidate_bitmap_size = 0;
	fixup_salvage_candidates = 0;
	fixup_salvaged_records = 0;
	fn_size_repair_apply_pass = FALSE;
	fn_allocated_size_mismatches = 0;
	fn_data_size_mismatches = 0;
	fn_parent_seqno_repair_apply_pass = FALSE;
	fn_parent_seqno_mismatches = 0;
	fn_parent_seqno_repairs_applied = 0;
	index_reserved_repair_apply_pass = FALSE;
	index_reserved_entries = 0;
	index_reserved_repairs_applied = 0;
	corrupt_index_entries = 0;
	stale_index_sequence_entries = 0;
	corrupt_index_unopenable_inodes = 0;
	corrupt_index_reference_failures = 0;
	corrupt_index_inode_validation_failures = 0;
	corrupt_index_sync_failures = 0;
	index_bitmap_mismatches = 0;
	missing_reparse_index_entries = 0;
	cluster_dup_affected_attrs = 0;
	cluster_dup_clusters = 0;
	cluster_dup_attr_list_incomplete = FALSE;
	ntfsck_clear_cluster_dup_attrs();
	clear_mft_cnt = 0;
	orphan_missing_parent_references = 0;
	orphan_parent_add_failures = 0;
	orphan_parent_index_conflicts = 0;
	orphan_lost_found_relinks = 0;
	orphan_filename_removals = 0;
	orphan_recovery_changed = FALSE;
	ntfsck_clear_orphan_list();
	orphan_cnt = 0;
	nr_preserved_records = 0;
	ntfsck_clear_dir_parents();
	ntfsck_clear_objid_notes();
	corrupt_nonresident_runlists = 0;
	preserve_existing_allocations = FALSE;
	saved_fixup_suppress = NVolFsckSuppressFixupWarn(vol);
	NVolSetFsckSuppressFixupWarn(vol);

	/* $MFT must be whole before pass 1 decides which records exist. */
	ntfsck_check_mft_size(vol);

	/* And its bitmap must cover every record the sizes now describe. */
	ntfsck_check_mft_bitmap_size(vol);
	if (ntfsck_prepare_badclus(vol)) {
		ret = -1;
		goto out;
	}

	/*
	 * Clear $Extend/$Deleted before pass 1 counts anything: it holds files
	 * left by a POSIX delete (unlink of an open file) that a crash cut short
	 * before the final close. chkdsk empties it at boot; doing the same here
	 * frees those records and clusters before the bitmaps are built from them.
	 */
	ntfsck_empty_deleted_dir(vol);
	ntfsck_check_boot_file(vol);

	/* pass 1 */
	ntfsck_scan_mft_records(vol);
	if (fixup_salvage_candidates && ntfsck_repair_enabled()) {
		if (!fixup_repair_decided) {
			ntfs_log_error("NTFS fixup: %"PRIu64" salvageable MFT record(s) "
					"were found. Recover them before changing the "
					"namespace? ", fixup_salvage_candidates);
			fixup_repair_approved = ntfs_ask_repair(vol);
			fixup_repair_decided = TRUE;
			if (fixup_repair_approved) {
				fixup_repair_retry = TRUE;
				ret = NTFSCK_RESTART_AFTER_FIXUP;
				goto out;
			}
		}
		/*
		 * A declined or failed salvage leaves ownership uncertain. Never
		 * remove its directory entry or release its MFT/cluster bits.
		 */
		if (!fixup_repair_approved ||
				fixup_salvaged_records < fixup_salvage_candidates) {
			ntfs_log_error("Leaving the namespace and allocation bitmaps "
					"unchanged while MFT fixups remain unresolved.\n");
			ret = NTFSCK_UNRESOLVED_FIXUP;
			goto out;
		}
	}

	ntfsck_check_extend_dir(vol);

	/* pass 2 */
	if (ntfsck_check_system_files(vol)) {
		ret = -1;
		goto out;
	}

	mrec_temp_buf = ntfs_malloc(vol->sector_size);
	if (!mrec_temp_buf) {
		ntfs_log_perror("Couldn't allocate mrec_temp_buf buffer");
		ret = -1;
		goto out;
	}

	/* pass 3 */
	namespace_walk_failed = FALSE;
	if (ntfsck_scan_index_entries(vol)) {
		ntfs_log_error("Stop processing fsck due to critical problems\n");
		ret = -1;
		goto out;
	}
	ntfsck_ask_index_repairs(vol);
	/*
	 * Repair duplicated index-allocation clusters before any deferred index
	 * removal can mutate a block shared by two directory inodes.
	 */
	ntfsck_ask_cluster_dup_repairs(vol);
	if (cluster_dup_repair_approved && cluster_dup_affected_attrs) {
		if (ntfsck_repair_cluster_dup_attrs(vol)) {
			ntfs_log_error("Failed to separate duplicated cluster runlists.\n");
			ret = -1;
			goto out;
		}
		cluster_dup_repair_retry = FALSE;
	}

	/*
	 * Validate extent records from the reverse direction. This catches an
	 * allocated extent which no base $ATTRIBUTE_LIST claims, a case the normal
	 * attach-all-extents path cannot discover.
	 */
	ntfsck_verify_extent_records(vol);

	/* pass 4 */
	/* apply mft bitmap & cluster bitmap to disk */
	ntfsck_check_mft_records(vol);
	if (namespace_walk_failed) {
		ret = -1;
		goto out;
	}
	ntfsck_apply_deferred_index_repairs(vol, TRUE);

	/* pass 5 */
	if (ntfsck_check_orphaned_mft(vol)) {
		ret = -1;
		goto out;
	}
	ntfsck_verify_extent_records(vol);
	/* Apply non-corrupt deferred index repairs after orphan recovery. */
	ntfsck_apply_deferred_index_repairs(vol, FALSE);

	/*
	 * The pass-3 reachability bitmap predates orphan recovery. Validate it only
	 * when this round made no orphan changes; otherwise the mandatory
	 * remount/recheck round rebuilds it from the repaired namespace first.
	 */
	if (!orphan_recovery_changed) {
		ntfsck_verify_file_name_index_links(vol);
		ntfsck_normalize_file_name_namespaces(vol);
		ntfsck_verify_namespace_reachability(vol);
	}
	if (orphan_changed)
		*orphan_changed = orphan_recovery_changed;

	/*
	 * After the orphan pass settled which records survive, sweep the
	 * $Extend/$Reparse index for entries left behind by records that
	 * did not.
	 */
	ntfsck_check_extend_files(vol);
	ntfsck_recheck_unindexed_reparse(vol);
	ntfsck_check_reparse_index(vol);
	ntfsck_ask_reparse_index_repairs(vol);
	ntfsck_apply_deferred_reparse_repairs(vol);
	ntfsck_check_object_id_index(vol);
	ntfsck_check_usnjrnl(vol);
	if (ntfsck_scan_bad_clusters(vol))
		ret = -1;

out:
	if (badclus.ni) {
		ntfs_inode *ni = badclus.ni;

		badclus.ni = NULL;
		if (ntfs_inode_close(ni)) {
			fsck_err_found();
			ret = -1;
		}
	}
	free(badclus.ranges);
	badclus.ranges = NULL;
	free(fn_index_seen);
	fn_index_seen = NULL;
	fn_index_seen_size = 0;
	if (corrupt_nonresident_runlists) {
		ntfs_log_error("  * Non-resident cluster run: %"PRIu64" corrupted "
				"attribute(s) were found.\n",
				corrupt_nonresident_runlists);
	}
	if (vol->fsck_corrupt_mft_record_count) {
		ntfs_log_error("  * Corrupted MFT records: %"PRIu64" occurrence(s) "
				"were found.\n", vol->fsck_corrupt_mft_record_count);
	}
	if (vol->fsck_mft_seqno_mismatch_count)
		ntfs_log_error("  * MFT SeqNo mismatches: %"PRIu64".\n",
				vol->fsck_mft_seqno_mismatch_count);
	if (vol->fsck_mft_next_attr_instance_fix_count) {
		ntfs_log_error("  * MFT next attribute instance: %"PRIu64" corrupted "
				"record(s) were %s.\n",
				vol->fsck_mft_next_attr_instance_fix_count,
				NVolFsNoRepair(vol) ? "found" : "fixed");
	}
	if (vol->fsck_mft_in_use_flag_fix_count) {
		ntfs_log_error("  * MFT in-use flag: %"PRIu64" record(s) were restored "
				"from the MFT bitmap.\n",
				vol->fsck_mft_in_use_flag_fix_count);
	}
	if (vol->fsck_missing_standard_information_count) {
		ntfs_log_error("  * STANDARD_INFORMATION: %"PRIu64" base record(s) "
				"are missing the attribute.\n",
				vol->fsck_missing_standard_information_count);
	}
	/*
	 * The record counts above include records checked while the volume
	 * was mounted, before this round's passes; reset them only once they
	 * are reported.
	 */
	vol->fsck_mft_next_attr_instance_fix_count = 0;
	vol->fsck_mft_in_use_flag_fix_count = 0;
	vol->fsck_mft_not_in_use_flag_fix_count = 0;
	vol->fsck_missing_standard_information_count = 0;
	vol->fsck_corrupt_mft_record_count = 0;
	vol->fsck_mft_seqno_mismatch_count = 0;
	if (fixup_salvage_candidates && ret != NTFSCK_RESTART_AFTER_FIXUP) {
		ntfs_log_error("NTFS fixup: %"PRIu64" salvageable MFT record(s) "
				"were found", fixup_salvage_candidates);
		if (!fixup_repair_decided) {
			ntfs_log_error(", recover them. Fix it? ");
			fixup_repair_approved = ntfs_ask_repair(vol);
			fixup_repair_decided = TRUE;
			fixup_repair_retry = fixup_repair_approved;
		} else if (fixup_repair_approved)
			ntfs_log_error("; %"PRIu64" recovered using the previous "
					"approval.\n", fixup_salvaged_records);
		else
			ntfs_log_error("; repair was not approved.\n");
	}
		ntfsck_clear_deferred_repairs();
	ntfsck_clear_cluster_dup_attrs();
	if (!saved_fixup_suppress)
		NVolClearFsckSuppressFixupWarn(vol);
	/* the volume is re-mounted between rounds; drop the cached $SII ctx */
	ntfsck_put_sii_ctx();
	ntfsck_usnjrnl_size = NTFSCK_USNJRNL_UNKNOWN;
	free(mrec_temp_buf);
	mrec_temp_buf = NULL;
	return ret;
}

/**
 * main - Does just what C99 claim it does.
 *
 * For more details on arguments and results, check the man page.
 */
int main(int argc, char **argv)
{
	ntfs_volume *vol = NULL;
	const char *path = NULL;
	int c, errors = 0, ret;
	/*
	 * fsck_errors/fsck_fixes are reset between repair rounds, so they only
	 * ever describe the final round. Accumulate every round into these to
	 * report what the whole run did.
	 */
	int total_errors = 0, total_fixes = 0;
	int operational_before_mount;
	unsigned long mnt_flags;
	BOOL check_dirty_only = FALSE;

	ntfs_log_set_handler(ntfs_log_handler_outerr);

	ntfs_log_set_levels(NTFS_LOG_LEVEL_INFO);
	ntfs_log_clear_levels(NTFS_LOG_LEVEL_TRACE|NTFS_LOG_LEVEL_ENTER|NTFS_LOG_LEVEL_LEAVE);
	/* Parse headers carry the final completion status; suppress transient bars. */
	pb_flags = 0;
	option.verbose = 0;
	opterr = 0;
	option.flags = NTFS_MNT_FSCK | NTFS_MNT_IGNORE_HIBERFILE;

	while ((c = getopt_long(argc, argv, "aCfnpqryhSvVD:", opts, NULL)) != EOF) {
		switch (c) {
		case 'a':
		case 'p':
			if (option.flags & (NTFS_MNT_FS_NO_REPAIR |
						NTFS_MNT_FS_ASK_REPAIR |
						NTFS_MNT_FS_YES_REPAIR) ||
					check_dirty_only == TRUE) {
conflict_option:
				ntfs_log_error("\n%s: "
						"Only one of the optinos -a/-p, -C, -n, -r or -y may be specified.\n",
						NTFS_PROGS);

				exit(RETURN_USAGE_OR_SYNTAX_ERROR);
			}

			option.flags |= NTFS_MNT_FS_AUTO_REPAIR;
			break;
		case 'C':	/* exclusive with others */
			if (option.flags & (NTFS_MNT_FS_AUTO_REPAIR |
						NTFS_MNT_FS_ASK_REPAIR |
						NTFS_MNT_FS_YES_REPAIR)) {
				goto conflict_option;
			}

			option.flags &= ~NTFS_MNT_FSCK;
			option.flags |= NTFS_MNT_FS_NO_REPAIR;
			check_dirty_only = TRUE;
			break;
		case 'n':
			if (option.flags & (NTFS_MNT_FS_AUTO_REPAIR |
						NTFS_MNT_FS_ASK_REPAIR |
						NTFS_MNT_FS_YES_REPAIR) ||
					check_dirty_only == TRUE) {
				goto conflict_option;
			}

			option.flags |= NTFS_MNT_FS_NO_REPAIR | NTFS_MNT_RDONLY;
			break;
		case 'q':
			pb_flags |= ~NTFS_PROGBAR;
			break;
		case 'S':
			opt_salvage = TRUE;
			break;
		case 'f':
			opt_force = TRUE;
			break;
		case 'L':
			opt_reset_log = TRUE;
			break;
		case 'B':
			opt_scan_bad = TRUE;
			break;
		case 'D':
			/* Consumed by libntfs ntfs_fsck_mount() via getenv(). */
			setenv("NTFSCK_SCRATCH_DIR", optarg, 1);
			break;
		case 'r':
			if (option.flags & (NTFS_MNT_FS_AUTO_REPAIR |
						NTFS_MNT_FS_NO_REPAIR |
						NTFS_MNT_FS_YES_REPAIR) ||
					check_dirty_only == TRUE) {
				goto conflict_option;
			}

			option.flags |= NTFS_MNT_FS_ASK_REPAIR;
			break;
		case 'y':
			if (option.flags & (NTFS_MNT_FS_AUTO_REPAIR |
						NTFS_MNT_FS_NO_REPAIR |
						NTFS_MNT_FS_ASK_REPAIR) ||
					check_dirty_only == TRUE) {
				goto conflict_option;
			}

			option.flags |= NTFS_MNT_FS_YES_REPAIR;
			break;
		case 'h':
			usage(0);
		case '?':
			usage(1);
			break;
		case 'v':
			option.verbose = 1;
			ntfs_log_set_levels(NTFS_LOG_LEVEL_VERBOSE);
			break;
		case 'V':
			version();
			break;
		default:
			ntfs_log_info("ERROR: Unknown option '%s'.\n", argv[optind - 1]);
			usage(1);
		}
	}

	/* If not set fsck repair option, set default fsck flags to ASK mode. */
	if (!(option.flags & (NTFS_MNT_FS_AUTO_REPAIR |
					NTFS_MNT_FS_NO_REPAIR |
					NTFS_MNT_FS_ASK_REPAIR |
					NTFS_MNT_FS_YES_REPAIR))) {
		option.flags |= NTFS_MNT_FS_ASK_REPAIR;
	}

	/*
	 * Salvage-aggressive mode only makes sense together with a repair mode: it
	 * performs destructive recovery (e.g. sparsing out compression units that
	 * will not decompress). With a read-only check it has nothing to act on, so
	 * warn and disable it rather than silently doing extra work.
	 */
	if (opt_salvage) {
		if (option.flags & (NTFS_MNT_FS_NO_REPAIR | NTFS_MNT_RDONLY) ||
				check_dirty_only == TRUE) {
			ntfs_log_warning("Salvage mode (-S) has no effect without "
					"a repair mode; ignoring it.\n");
			opt_salvage = FALSE;
		} else {
			ntfs_log_warning("Salvage-aggressive mode enabled: "
					"unrecoverable data may be discarded to "
					"make the volume usable.\n");
		}
	}

	/*
	 * Force mode only matters to the repair modes: the read-only checks
	 * proceed on a hibernated volume anyway.
	 */
	if (opt_force && ((option.flags & NTFS_MNT_FS_NO_REPAIR) ||
				check_dirty_only == TRUE)) {
		ntfs_log_warning("Force mode (-f) has no effect without a "
				"repair mode; ignoring it.\n");
		opt_force = FALSE;
	}

	if (optind != argc - 1)
		usage(1);
	path = argv[optind];

	if (!ntfs_check_if_mounted(path, &mnt_flags)) {
		if ((mnt_flags & NTFS_MF_MOUNTED)) {
			if (!(mnt_flags & NTFS_MF_READONLY)) {
				ntfs_log_error("Refusing to operate on read-write mounted device %s.\n",
						path);
				exit(1);
			}

			if (option.flags != (NTFS_MNT_FS_NO_REPAIR | NTFS_MNT_RDONLY)) {
				ntfs_log_error("Refusing to change filesystem on read mounted device %s.\n",
						path);
				exit(1);
			}
		}
	} else {
		/*
		 * Checking or repairing a volume that may be mounted is unsafe
		 * and its result unreliable: stop before touching it.
		 */
		ntfs_log_perror("Failed to determine whether %s is mounted",
				path);
		return RETURN_OPERATIONAL_ERROR;
	}

	if (ntfsck_lacks_ntfs_signature(path)) {
		ntfs_log_error("%s does not contain an NTFS filesystem.\n", path);
		return RETURN_OPERATIONAL_ERROR;
	}

	if (ntfsck_check_hibernation_before_mount(path))
		return RETURN_OPERATIONAL_ERROR;

	if (!check_dirty_only) {
		int operational_before_replay = fsck_operational_errors;
		int replay = ntfsck_replay_log(path);

		if (replay == RETURN_OPERATIONAL_ERROR)
			return RETURN_OPERATIONAL_ERROR;
		if (replay) {
			/* An open, allocation or repair write that failed here is operational. */
			if (fsck_operational_errors != operational_before_replay)
				return RETURN_OPERATIONAL_ERROR;
			/* Damage left: it must be counted, so the summary cannot say clean. */
			if (fsck_errors - fsck_fixes <= 0)
				fsck_err_found();
			goto err_out;
		}
	}

	operational_before_mount = fsck_operational_errors;
	vol = ntfs_fsck_mount(path, option.flags);
	if (!vol) {
		/*
		 * Defined the error code RETURN_FS_NOT_SUPPORT(64),
		 * but not use now, just return RETURN_OPERATIONAL_ERROR
		 * like ext4 filesystem.
		 */
		if (errno == EOPNOTSUPP) {
			ntfs_log_error("The superblock does not describe a valid NTFS.\n");
			exit(RETURN_OPERATIONAL_ERROR);
		}

		if (check_dirty_only == TRUE) {
			ntfs_log_info("Check volume: Volume mount failed, Consider volume is dirty.\n");
			exit(RETURN_FS_ERRORS_LEFT_UNCORRECTED);
		}

		ntfs_log_error("ntfsck mount failed, errno : %d\n", errno);
		/*
		 * An open, allocation or repair write that failed during the mount
		 * is an operational error. Otherwise the mount found damage, which
		 * is left and reported through the summary.
		 */
		if (fsck_operational_errors != operational_before_mount)
			goto operational_error;
		fsck_err_found();
		goto err_out;
	}

	/* Just return the volume dirty flags when '-C' option is specified. */
	if (check_dirty_only == TRUE) {
		if (vol->flags & VOLUME_IS_DIRTY) {
			ntfs_log_info("Check volume: Volume is dirty.\n");
			exit(RETURN_FS_ERRORS_LEFT_UNCORRECTED);
		} else {
			ntfs_log_warning("Check volume: Volume is clean.\n");
			exit(RETURN_FS_NO_ERRORS);
		}
	}

	/*
	 * A hibernated Windows (including one shut down with fast startup) keeps a
	 * memory image in hiberfil.sys and expects the volume to be exactly as it
	 * left it: any repair corrupts the volume the moment Windows resumes. Refuse
	 * the repair modes and let only the read-only check proceed.
	 */
	errno = 0;
	if (ntfs_volume_check_hiberfile(vol, 0) < 0 && errno == EPERM) {
		if (ntfsck_repair_enabled() && !opt_force) {
			ntfs_log_error("Windows is hibernated on %s. Resume and "
					"shut down Windows fully (no hibernation "
					"or fast restarting), then run ntfsck "
					"again, or force the repair with -f "
					"(discards the hibernated state).\n",
					path);
			ntfs_fsck_umount(vol);
			return RETURN_OPERATIONAL_ERROR;
		}
		if (ntfsck_repair_enabled()) {
			ntfs_log_warning("Windows is hibernated on %s; forced "
					"repair requested, discarding the "
					"hibernation image.\n", path);
			if (ntfs_volume_invalidate_hiberfile(vol) ||
					ntfsck_device_sync(vol)) {
				ntfs_log_perror("Failed to invalidate "
						"hiberfil.sys; Windows may "
						"try to resume from it");
				ntfs_fsck_umount(vol);
				return RETURN_OPERATIONAL_ERROR;
			}
		} else
			ntfs_log_warning("Windows is hibernated; the volume "
					"reflects the state of a suspended "
					"system.\n");
	}

	/*
	 * Run the check/repair sequence until the volume stops changing. A single
	 * sweep is not always enough: a later pass can legitimately disturb
	 * something an earlier pass already validated -- most notably orphan
	 * recovery (pass 5) re-links inodes into directories the index scan (pass 3)
	 * has already walked, and reparse/index removals touch view indexes checked
	 * earlier in the run.
	 */
	{
		int max_rounds = ntfsck_repair_enabled() ?
				NTFSCK_MAX_REPAIR_ROUNDS : 1;
		int prev_fixes = -1;
		u64 prev_orphan_candidates = 0;
		BOOL have_prev_orphan_candidates = FALSE;
		int round;

		fixup_repair_decided = FALSE;
		fixup_repair_approved = FALSE;
		fixup_repair_retry = FALSE;
		fn_size_repair_decided = FALSE;
		fn_size_repair_approved = FALSE;
		fn_parent_seqno_repair_decided = FALSE;
		fn_parent_seqno_repair_approved = FALSE;
		corrupt_index_repair_decided = FALSE;
		corrupt_index_repair_approved = FALSE;
		index_bitmap_repair_decided = FALSE;
		index_bitmap_repair_approved = FALSE;
		index_reserved_repair_decided = FALSE;
		index_reserved_repair_approved = FALSE;
		reparse_index_repair_decided = FALSE;
		reparse_index_repair_approved = FALSE;
		stale_reparse_repair_decided = FALSE;
		stale_reparse_repair_approved = FALSE;
		cluster_dup_repair_decided = FALSE;
		cluster_dup_repair_approved = FALSE;
		cluster_dup_repair_retry = FALSE;
		for (round = 0; ; round++) {
			BOOL orphan_changed = FALSE;
			u64 deferred_errors;
			int operational_at_start = fsck_operational_errors;
			int boot_ret;

			vol->fsck_lcn_range_dup_count = 0;

			/* Open a crash-safe repair transaction before any write. */
			if (ntfsck_begin_repair(vol))
				goto operational_error;
			boot_ret = ntfsck_check_backup_boot(vol);
			if (boot_ret == -ENOMEM ||
					fsck_operational_errors != operational_at_start)
				goto operational_error;

			/* errno is read on failure below; clear any stale value. */
			errno = 0;
			int pass_ret = ntfsck_run_repair_passes(vol, &orphan_changed);

			if (pass_ret == NTFSCK_RESTART_AFTER_FIXUP) {
				if (fixup_salvage_candidates >= (u64)fsck_errors)
					fsck_errors = 0;
				else
					fsck_errors -= fixup_salvage_candidates;
				fixup_repair_retry = FALSE;
				goto next_round;
			}
			if (pass_ret == NTFSCK_UNRESOLVED_FIXUP)
				goto err_out;
			if (pass_ret) {
				/*
				 * The passes stopped before the end of the scan. An
				 * open, allocation or repair write that failed during
				 * this round (or an allocation failure reported by
				 * errno) is an operational error.
				 */
				int err = errno;

				if ((ntfsck_repair_enabled() && NVolReadOnly(vol)) ||
						fsck_operational_errors != operational_at_start ||
						err == ENOMEM) {
					ntfs_log_error("The check stopped before it finished.\n");
					goto operational_error;
				}
				/*
				 * Otherwise a check stopped on damage. The rest of the
				 * volume was not checked, so the run must not end as
				 * clean. If this round repaired something, re-check in
				 * a fresh round: a repair can leave the in-memory state
				 * stale. If not, the damage is left and the volume stays
				 * marked dirty.
				 */
				if (fsck_fixes > 0 && round + 1 < max_rounds) {
					ntfs_log_info("The check stopped after repairs; "
							"re-checking.\n");
					goto next_round;
				}
				ntfs_log_error("The check stopped before it finished; "
						"the rest of the volume was not checked.\n");
				if (fsck_errors - fsck_fixes <= 0)
					fsck_err_failed();
				goto err_out;
			}
			if (orphan_changed) {
				if (have_prev_orphan_candidates &&
						orphan_cnt >= prev_orphan_candidates) {
					ntfs_log_error("Orphan recovery did not converge: "
							"%"PRIu64" candidate(s) remain after "
							"the previous repair round.\n", orphan_cnt);
					fsck_err_found();
					break;
				}
				prev_orphan_candidates = orphan_cnt;
				have_prev_orphan_candidates = TRUE;
			}
			if (fixup_repair_retry || cluster_dup_repair_retry) {
				/*
				 * MFT salvage is the one aggregate repair that still needs a raw reread
				 * after remount. Do not include its preflight candidates in the whole-run
				 * totals because the retry counts and fixes them together.
				 */
				deferred_errors = 0;
				if (fixup_repair_retry)
					deferred_errors += fixup_salvage_candidates;
				if (cluster_dup_repair_retry)
					deferred_errors += cluster_dup_affected_attrs;
				if (deferred_errors >= (u64)fsck_errors)
					fsck_errors = 0;
				else
					fsck_errors -= deferred_errors;
				fixup_repair_retry = FALSE;
				cluster_dup_repair_retry = FALSE;
				goto next_round;
			}

			/*
			 * A round that repaired everything it found leaves
			 * nothing for another round to do. A round that repaired
			 * nothing cannot do better next time either: what is left
			 * is what this build cannot fix. Only a round that fixed
			 * some but not all of what it found is worth repeating --
			 * an earlier repair may have unblocked a check that could
			 * not run the first time.
			 *
			 * The one exception is orphan recovery: it relinks inodes
			 * and can leave a fresh, uncounted inconsistency behind (a
			 * relinked inode's INDEX_ROOT header), so a round that
			 * fixed everything it found but did rebuild an orphan must
			 * still be re-verified. Otherwise this never re-verifies a
			 * repair: a fix that is counted but never written back, or
			 * one that disturbs a structure an earlier pass already
			 * accepted, ends the run reporting success and only the
			 * next invocation finds it.
			 */
			if (fsck_errors == fsck_fixes && !orphan_changed)
				break;			/* nothing left to repair */
			if (fsck_fixes == 0)
				break;			/* nothing changed; the rest is unfixable */
			if (round + 1 >= max_rounds)
				break;			/* iteration cap reached */
			if (prev_fixes >= 0 && fsck_fixes >= prev_fixes &&
					(fsck_errors - fsck_fixes) > 0)
				break;			/* not converging: give up */
			prev_fixes = fsck_fixes;

	next_round:
			ntfs_log_info("Repairs applied; re-checking the volume "
					"(round %d)...\n", round + 2);

			/* Re-mount for a fresh, self-consistent fsck state. */
			ret = ntfs_fsck_umount(vol);
			vol = NULL;
			if (ret) {
				ntfs_log_error("Failed to complete the repair round.\n");
				goto operational_error;
			}
			total_errors += fsck_errors;
			total_fixes += fsck_fixes;
			fsck_errors = 0;
			fsck_fixes = 0;
			total_cnt = 0;
			checked_cnt = 0;

			operational_before_mount = fsck_operational_errors;
			vol = ntfs_fsck_mount(path, option.flags);
			if (!vol) {
				ntfs_log_error("Failed to re-mount %s for repair "
						"round %d (errno %d)\n", path,
						round + 2, errno);
				/* A failed open, allocation or write: operational. */
				if (fsck_operational_errors != operational_before_mount)
					goto operational_error;
				fsck_err_found();
				goto err_out;
			}
		}
	}

err_out:
	/*
	 * An open, allocation or repair write that failed anywhere in the run,
	 * even one its caller handled by skipping work, leaves the result
	 * unproven: never report it as clean or clear the dirty flag.
	 */
	if (fsck_operational_errors) {
		ntfs_log_error("An open, allocation or write failed during the "
				"check; the result is not reliable.\n");
		goto operational_error;
	}

	/*
	 * Errors left are the ones the final round could not fix; the rounds before
	 * it ended with their own errors already repaired. The found and fixed
	 * totals, though, span the whole run -- reporting only the final round would
	 * hide every repair that made the volume clean.
	 */
	errors = fsck_errors - fsck_fixes;
	total_errors += fsck_errors;
	total_fixes += fsck_fixes;
	if (errors) {
		ret = RETURN_FS_ERRORS_LEFT_UNCORRECTED;
	} else {
		if (total_fixes)
			ret = RETURN_FS_ERRORS_CORRECTED;
		else
			ret = RETURN_FS_NO_ERRORS;
	}

	if (!errors && vol && ntfsck_repair_enabled() &&
		ntfsck_reset_dirty(vol))
		goto operational_error;

	if (vol) {
		int unmount_ret = ntfs_fsck_umount(vol);

		vol = NULL;
		if (unmount_ret) {
			ntfs_log_error("Failed to close the volume after repair.\n");
			goto operational_error;
		}
	}

	if (errors)
		ntfs_log_info("%d errors left (errors:%d, fixed:%d)\n",
				errors, total_errors, total_fixes);
	else
		ntfs_log_info("Clean, No errors found or left (errors:%d, fixed:%d)\n",
				total_errors, total_fixes);

	return ret;
operational_error:
	if (vol) {
		/* Cleanup must not retry dirty metadata after a terminal failure. */
		NVolSetReadOnly(vol);
		NDevSetReadOnly(vol->dev);
		ntfs_fsck_umount(vol);
	}
	return RETURN_OPERATIONAL_ERROR;
}
