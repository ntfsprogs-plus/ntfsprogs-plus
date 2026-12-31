/**
 * volume.c - NTFS volume handling code. Originated from the Linux-NTFS project.
 *
 * Copyright (c) 2000-2006 Anton Altaparmakov
 * Copyright (c) 2002-2009 Szabolcs Szakacsits
 * Copyright (c) 2004-2005 Richard Russon
 * Copyright (c) 2010      Jean-Pierre Andre
 *
 * This program/include file is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as published
 * by the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program/include file is distributed in the hope that it will be
 * useful, but WITHOUT ANY WARRANTY; without even the implied warranty
 * of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program (in the main directory of the NTFS-3G
 * distribution in the file COPYING); if not, write to the Free Software
 * Foundation,Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STDIO_H
#include <stdio.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#include <ctype.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_ERRNO_H
#include <errno.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif
#ifdef HAVE_LOCALE_H
#include <locale.h>
#endif

#if defined(__sun) && defined (__SVR4)
#include <sys/mnttab.h>
#endif

#include "param.h"
#include "compat.h"
#include "volume.h"
#include "attrib.h"
#include "mft.h"
#include "bootsect.h"
#include "device.h"
#include "debug.h"
#include "inode.h"
#include "runlist.h"
#include "logfile.h"
#include "dir.h"
#include "logging.h"
#include "mst.h"
#include "cache.h"
#include "realpath.h"
#include "misc.h"
#include "security.h"
#include "problem.h"

const char *ntfs_home =
"News, support and information:  https://github.com/ntfsprogs-plus/ntfsprogs-plus/\n";

static const char *fallback_readonly_msg =
"Falling back to read-only mount because the NTFS partition is in an\n"
"unsafe state. Please resume and shutdown Windows fully (no hibernation\n"
"or fast restarting.)\n";

int fsck_errors;
int fsck_fixes;
int fsck_write_failures;
int fsck_operational_errors;

/*
 * A repair write or flush failed: stop writing to the volume and count the
 * failure, so the caller can report an operational error even after the
 * volume object is gone. Checks that only find damage do not count here.
 */
static void ntfs_repair_write_failed(ntfs_volume *vol)
{
	fsck_write_failures++;
	fsck_operational_errors++;
	NVolSetReadOnly(vol);
	if (vol->dev)
		NDevSetReadOnly(vol->dev);
}

/**
 * ntfs_volume_alloc - Create an NTFS volume object and initialise it
 *
 * Description...
 *
 * Returns:
 */
ntfs_volume *ntfs_volume_alloc(void)
{
	return ntfs_calloc(sizeof(ntfs_volume));
}

static void ntfs_attr_free(ntfs_attr **na)
{
	if (na && *na) {
		ntfs_attr_close(*na);
		*na = NULL;
	}
}

static int ntfs_inode_free(ntfs_inode **ni)
{
	int ret = 0;

	if (ni && *ni) {
		ret = ntfs_inode_close(*ni);
		*ni = NULL;
	}

	return ret;
}

static void ntfs_error_set(int *err)
{
	if (!*err)
		*err = errno;
}

static void ntfs_release_error(ntfs_volume *v, int *err)
{
	if (!*err)
		*err = errno ? errno : EIO;
	/* A failed final write must not be retried by later inode closes. */
	NVolSetReadOnly(v);
	if (v->dev)
		NDevSetReadOnly(v->dev);
}

/**
 * __ntfs_volume_release - Destroy an NTFS volume object
 * @v:
 *
 * Description...
 *
 * Returns:
 */
static int __ntfs_volume_release(ntfs_volume *v)
{
	int err = 0;

	if (ntfs_close_secure(v))
		ntfs_release_error(v, &err);

	if (ntfs_inode_free(&v->vol_ni))
		ntfs_release_error(v, &err);
	/*
	 * FIXME: Inodes must be synced before closing
	 * attributes, otherwise unmount could fail.
	 */
	if (v->lcnbmp_ni && NInoDirty(v->lcnbmp_ni) && !NVolReadOnly(v) &&
			ntfs_inode_sync(v->lcnbmp_ni))
		ntfs_release_error(v, &err);
	ntfs_attr_free(&v->lcnbmp_na);
	if (ntfs_inode_free(&v->lcnbmp_ni))
		ntfs_release_error(v, &err);

	if (v->mft_ni && NInoDirty(v->mft_ni) && !NVolReadOnly(v) &&
			ntfs_inode_sync(v->mft_ni))
		ntfs_release_error(v, &err);
	ntfs_attr_free(&v->mftbmp_na);
	ntfs_attr_free(&v->mft_na);
	if (ntfs_inode_free(&v->mft_ni))
		ntfs_release_error(v, &err);

	if (v->mftmirr_ni && NInoDirty(v->mftmirr_ni) && !NVolReadOnly(v) &&
			ntfs_inode_sync(v->mftmirr_ni))
		ntfs_release_error(v, &err);
	ntfs_attr_free(&v->mftmirr_na);
	if (ntfs_inode_free(&v->mftmirr_ni))
		ntfs_release_error(v, &err);

	if (v->dev) {
		struct ntfs_device *dev = v->dev;

		/* The volume is going away; nothing may call back into it. */
		dev->d_before_write = NULL;
		if (dev->d_ops->sync(dev))
			ntfs_release_error(v, &err);
		if (dev->d_ops->close(dev))
			ntfs_release_error(v, &err);
	}

	ntfs_free_lru_caches(v);
	while (v->fsck_err_seen_pages)
		free(v->fsck_err_seen[--v->fsck_err_seen_pages]);
	free(v->fsck_err_seen);
	free(v->vol_name);
	free(v->upcase);
	if (v->locase) free(v->locase);
	free(v->attrdef);
	free(v);

	errno = err;
	return errno ? -1 : 0;
}

static int ntfs_attr_setup_flag(ntfs_inode *ni)
{
	STANDARD_INFORMATION *si;
	s64 lth;
	int r;

	si = (STANDARD_INFORMATION*)ntfs_attr_readall(ni,
			AT_STANDARD_INFORMATION, AT_UNNAMED, 0, &lth);
	if (si) {
		if ((u64)lth >= offsetof(STANDARD_INFORMATION, owner_id))
			ni->flags = si->file_attributes;
		free(si);
		r = 0;
	} else {
		ntfs_log_error("Failed to get standard information of $MFT\n");
		r = -1;
	}
	return (r);
}

/* Checking a record for a recovery copy must not repair it. */
static int ntfs_mount_record_check(ntfs_volume *vol, MFT_REF mref, MFT_RECORD *m)
{
	BOOL fsck = NVolFsck(vol);
	int ret;

	NVolClearFsck(vol);
	ret = ntfs_mft_record_check(vol, mref, m);
	if (fsck)
		NVolSetFsck(vol);
	return ret;
}

static BOOL ntfs_mftmirr_semantic_valid(ntfs_volume *vol, MFT_RECORD *m,
		u64 mftno);

/*
 * Both copies of a record failed the check. Repair a copy of each candidate
 * in memory, $MFT first, and keep the first one that then passes the check
 * without repairs and, for a named system file, the system-record checks
 * (in use, base record, linked). Nothing is written here. Counts from a candidate that is
 * not kept are undone, since that repair is discarded.
 *
 * Returns 0 with the repaired record in @out, or -1 if neither copy can be
 * repaired.
 */
static int ntfs_mount_record_repair(ntfs_volume *vol, MFT_REF mref,
		const MFT_RECORD *mrec, const MFT_RECORD *mrec2, MFT_RECORD *out)
{
	const MFT_RECORD *cand[2] = { mrec, mrec2 };
	int errors = fsck_errors, fixes = fsck_fixes;
	int k;

	if (!NVolFsck(vol))
		return -1;
	for (k = 0; k < 2; k++) {
		memcpy(out, cand[k], vol->mft_record_size);
		if (!ntfs_mft_record_check_in_memory(vol, mref, out) &&
				!ntfs_mount_record_check(vol, mref, out) &&
				(mref >= 12 ||
				 ntfs_mftmirr_semantic_valid(vol, out, mref)))
			return 0;
		fsck_errors = errors;
		fsck_fixes = fixes;
	}
	return -1;
}

/**
 * ntfs_mft_load - load the $MFT and setup the ntfs volume with it
 * @vol:	ntfs volume whose $MFT to load
 *
 * Load $MFT from @vol and setup @vol with it. After calling this function the
 * volume @vol is ready for use by all read access functions provided by the
 * ntfs library.
 *
 * Return 0 on success and -1 on error with errno set to the error code.
 */
static BOOL ntfs_valid_resident_file_name_attr(ntfs_volume *vol,
		ntfs_attr_search_ctx *ctx)
{
	u8 *mrec_start, *mrec_end, *attr_start;
	ATTR_RECORD *attr;
	u32 attr_length, value_length;
	u16 value_offset;

	if (!vol || !ctx || !ctx->mrec || !ctx->attr)
		return FALSE;
	mrec_start = (u8 *)ctx->mrec;
	mrec_end = mrec_start + vol->mft_record_size;
	attr_start = (u8 *)ctx->attr;
	if (attr_start < mrec_start ||
			attr_start > mrec_end - offsetof(ATTR_RECORD, resident_end))
		return FALSE;
	attr = ctx->attr;
	if (attr->non_resident)
		return FALSE;
	attr_length = le32_to_cpu(attr->length);
	value_length = le32_to_cpu(attr->value_length);
	value_offset = le16_to_cpu(attr->value_offset);
	if (attr_length < offsetof(ATTR_RECORD, resident_end) ||
			attr_length > (u32)(mrec_end - attr_start) ||
			value_offset > attr_length ||
			value_length > attr_length - value_offset ||
			value_length < offsetof(FILE_NAME_ATTR, file_name))
		return FALSE;
	if (value_length < offsetof(FILE_NAME_ATTR, file_name) +
			((FILE_NAME_ATTR *)(attr_start + value_offset))->file_name_length *
			sizeof(ntfschar))
		return FALSE;
	return TRUE;
}

static int ntfs_mft_load(ntfs_volume *vol)
{
	VCN next_vcn, last_vcn, highest_vcn;
	s64 l;
	MFT_RECORD *mb = NULL;
	ntfs_attr_search_ctx *ctx = NULL;
	ATTR_RECORD *a;
	int eo;
	char *filename;
	FILE_NAME_ATTR *fn;

	/* Manually setup an ntfs_inode. */
	vol->mft_ni = ntfs_inode_allocate(vol);
	mb = ntfs_malloc(vol->mft_record_size);
	if (!vol->mft_ni || !mb) {
		ntfs_log_perror("Error allocating memory for $MFT");
		goto error_exit;
	}
	vol->mft_ni->mft_no = FILE_MFT;
	vol->mft_ni->mrec = mb;
	/* Can't use any of the higher level functions yet! */
	l = ntfs_mst_pread(vol->dev, vol->mft_lcn << vol->cluster_size_bits, 1,
			vol->mft_record_size, mb);
	if (l != 1) {
		if (l != -1)
			errno = EIO;
		ntfs_log_perror("Error reading $MFT");
		goto error_exit;
	}

	if (ntfs_mount_record_check(vol, 0, mb))
		goto error_exit;

	if (mb->flags != MFT_RECORD_IN_USE) {
		errno = ENOENT;
		goto error_exit;
	}

	ctx = ntfs_attr_get_search_ctx(vol->mft_ni, NULL);
	if (!ctx)
		goto error_exit;

	/* Check if there is $SI attribute in $MFT. */
	if (ntfs_attr_lookup(AT_STANDARD_INFORMATION, AT_UNNAMED,
				0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		ntfs_log_perror("No STANDARD_INFORMATION in $MFT record\n");
		goto error_exit;
	}

	if (le32_to_cpu(ctx->attr->value_length) <
			offsetof(STANDARD_INFORMATION, owner_id)) {
		ntfs_log_error("Corrupt STANDARD_INFORMATION in $MFT record\n");
		goto error_exit;
	}

	/* Find the $ATTRIBUTE_LIST attribute in $MFT if present. */
	if (ntfs_attr_lookup(AT_ATTRIBUTE_LIST, AT_UNNAMED, 0, 0, 0, NULL, 0,
				ctx)) {
		if (errno != ENOENT) {
			ntfs_log_error("$MFT has corrupt attribute list.\n");
			goto io_error_exit;
		}
		goto mft_has_no_attr_list;
	}
	NInoSetAttrList(vol->mft_ni);
	l = ntfs_get_attribute_value_length(ctx->attr);
	if (l <= 0 || l > 0x40000) {
		ntfs_log_error("$MFT/$ATTR_LIST invalid length (%lld).\n",
				(long long)l);
		goto io_error_exit;
	}
	vol->mft_ni->attr_list_size = l;
	vol->mft_ni->attr_list = ntfs_malloc(l);
	if (!vol->mft_ni->attr_list)
		goto error_exit;

	l = ntfs_get_attribute_value(vol, ctx->attr, vol->mft_ni->attr_list);
	if (!l) {
		ntfs_log_error("Failed to get value of $MFT/$ATTR_LIST.\n");
		goto io_error_exit;
	}
	if ((l != vol->mft_ni->attr_list_size)
			|| (l < (s64)offsetof(ATTR_LIST_ENTRY, name))) {
		ntfs_log_error("Partial read of $MFT/$ATTR_LIST (%lld != "
				"%u or < %d).\n", (long long)l,
				vol->mft_ni->attr_list_size,
				(int)offsetof(ATTR_LIST_ENTRY, name));
		goto io_error_exit;
	}

mft_has_no_attr_list:

	if (ntfs_attr_setup_flag(vol->mft_ni))
		goto error_exit;

	/* We now have a fully setup ntfs inode for $MFT in vol->mft_ni. */

	/* Get an ntfs attribute for $MFT/$DATA and set it up, too. */
	vol->mft_na = ntfs_attr_open(vol->mft_ni, AT_DATA, AT_UNNAMED, 0);
	if (!vol->mft_na) {
		ntfs_log_perror("Failed to open ntfs attribute");
		goto error_exit;
	}
	/* Read all extents from the $DATA attribute in $MFT. */
	ntfs_attr_reinit_search_ctx(ctx);
	last_vcn = vol->mft_na->allocated_size >> vol->cluster_size_bits;
	highest_vcn = next_vcn = 0;
	a = NULL;
	while (!ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, 0, next_vcn, NULL, 0,
				ctx)) {
		runlist_element *nrl;

		a = ctx->attr;
		/* $MFT must be non-resident. */
		if (!a->non_resident) {
			ntfs_log_error("$MFT must be non-resident.\n");
			goto io_error_exit;
		}
		/* $MFT must be uncompressed and unencrypted. */
		if (a->flags & ATTR_COMPRESSION_MASK ||
				a->flags & ATTR_IS_ENCRYPTED) {
			ntfs_log_error("$MFT must be uncompressed and "
					"unencrypted.\n");
			goto io_error_exit;
		}
		/*
		 * Decompress the mapping pairs array of this extent and merge
		 * the result into the existing runlist. No need for locking
		 * as we have exclusive access to the inode at this time and we
		 * are a mount in progress task, too.
		 */
		nrl = ntfs_mapping_pairs_decompress(vol, a, vol->mft_na->rl);
		if (!nrl) {
			ntfs_log_perror("ntfs_mapping_pairs_decompress() failed");
			goto error_exit;
		}
		/* Make sure $DATA is the MFT itself */
		if (nrl->lcn != vol->mft_lcn) {
			ntfs_log_perror("The MFT is not self-contained");
			goto error_exit;
		}
		vol->mft_na->rl = nrl;

		/* Get the lowest vcn for the next extent. */
		highest_vcn = sle64_to_cpu(a->highest_vcn);
		next_vcn = highest_vcn + 1;

		/* Only one extent or error, which we catch below. */
		if (next_vcn <= 0)
			break;

		/* Avoid endless loops due to corruption. */
		if (next_vcn < sle64_to_cpu(a->lowest_vcn)) {
			ntfs_log_error("$MFT has corrupt attribute list.\n");
			goto io_error_exit;
		}
	}
	if (!a) {
		ntfs_log_error("$MFT/$DATA attribute not found.\n");
		goto io_error_exit;
	}
	if (highest_vcn && highest_vcn != last_vcn - 1) {
		ntfs_log_error("Failed to load runlist for $MFT/$DATA.\n");
		ntfs_log_error("highest_vcn = 0x%llx, last_vcn - 1 = 0x%llx\n",
				(long long)highest_vcn, (long long)last_vcn - 1);
		goto io_error_exit;
	}

	ntfs_attr_reinit_search_ctx(ctx);
	/* Check if there is $FN attribute in $MFT. */
	if (ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED,
				0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		ntfs_log_perror("No FILE_NAME in $MFT record\n");
		goto error_exit;
	}

	/* Check if filename is "$MFT" */
	if (!ntfs_valid_resident_file_name_attr(vol, ctx)) {
		ntfs_log_error("Corrupt FILE_NAME in $MFT record\n");
		errno = EIO;
		goto error_exit;
	}
	fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->value_offset));
	filename = ntfs_attr_name_get(fn->file_name, fn->file_name_length);
	if (!filename || strcmp(filename, "$MFT")) {
		ntfs_log_error("filename of $MFT record is not '$MFT'(%s)\n",
				filename);
		if (filename)
			ntfs_attr_name_free(&filename);
		goto error_exit;
	}
	ntfs_attr_name_free(&filename);

	/* Done with the $Mft mft record. */
	ntfs_attr_put_search_ctx(ctx);
	ctx = NULL;

	/* Update the size fields in the inode. */
	vol->mft_ni->data_size = vol->mft_na->data_size;
	vol->mft_ni->allocated_size = vol->mft_na->allocated_size;
	set_nino_flag(vol->mft_ni, KnownSize);

	/*
	 * The volume is now setup so we can use all read access functions.
	 */
	vol->mftbmp_na = ntfs_attr_open(vol->mft_ni, AT_BITMAP, AT_UNNAMED, 0);
	if (!vol->mftbmp_na) {
		ntfs_log_perror("Failed to open $MFT/$BITMAP");
		goto error_exit;
	}
	return 0;
io_error_exit:
	errno = EIO;
error_exit:
	eo = errno;
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	if (vol->mft_na) {
		ntfs_attr_close(vol->mft_na);
		vol->mft_na = NULL;
	}

	if (vol->mft_ni) {
		ntfs_inode_close(vol->mft_ni);
		vol->mft_ni = NULL;
	}
	errno = eo;
	return -1;
}

static BOOL ntfs_mftmirr_run_ok(ntfs_volume *vol)
{
	ntfs_attr *na = vol->mftmirr_na;
	s64 size = (s64)vol->mftmirr_size << vol->mft_record_size_bits;

	return na && NAttrNonResident(na) &&
		!ntfs_attr_map_runlist(na, 0) && na->rl &&
		!na->rl[0].vcn && na->rl[0].lcn >= 0 &&
		na->rl[0].length <= vol->nr_clusters - na->rl[0].lcn &&
		(na->rl[0].length << vol->cluster_size_bits) >= size;
}

/**
 * ntfs_mftmirr_load - load the $MFTMirr and setup the ntfs volume with it
 * @vol:	ntfs volume whose $MFTMirr to load
 *
 * Load $MFTMirr from @vol and setup @vol with it. After calling this function
 * the volume @vol is ready for use by all write access functions provided by
 * the ntfs library (assuming ntfs_mft_load() has been called successfully
 * beforehand).
 *
 * Return 0 on success and -1 on error with errno set to the error code.
 */
static int ntfs_mftmirr_load(ntfs_volume *vol)
{
	int err;
	char *filename = NULL;
	FILE_NAME_ATTR *fn;
	ntfs_attr_search_ctx *ctx = NULL;

	vol->mftmirr_ni = ntfs_inode_open(vol, FILE_MFTMirr);
	if (!vol->mftmirr_ni) {
		ntfs_log_perror("Failed to open inode $MFTMirr");
		return -1;
	}

	if (vol->mftmirr_ni->mrec->flags != MFT_RECORD_IN_USE) {
		errno = ENOENT;
		goto error_exit;
	}

	vol->mftmirr_na = ntfs_attr_open(vol->mftmirr_ni, AT_DATA, AT_UNNAMED, 0);
	if (NVolFsck(vol) || NVolReadOnly(vol)) {
		if (!ntfs_mftmirr_run_ok(vol) ||
				vol->mftmirr_na->rl->lcn != vol->mftmirr_lcn)
			NVolSetMftMirrBad(vol);
	} else if (!vol->mftmirr_na) {
		ntfs_log_perror("Failed to open $MFTMirr/$DATA");
		goto error_exit;
	} else if (ntfs_attr_map_runlist(vol->mftmirr_na, 0) < 0) {
		ntfs_log_perror("Failed to map runlist of $MFTMirr/$DATA");
		goto error_exit;
	} else if (vol->mftmirr_na->rl->lcn != vol->mftmirr_lcn) {
		ntfs_log_error("Bad $MFTMirr lcn 0x%llx, want 0x%llx\n",
				(long long)vol->mftmirr_na->rl->lcn,
				(long long)vol->mftmirr_lcn);
		goto error_exit;
	}

	ctx = ntfs_attr_get_search_ctx(vol->mftmirr_ni, NULL);
	if (!ctx)
		goto error_exit;

	/* Check if there is $FN attribute in $MFT. */
	if (ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED,
				0, CASE_SENSITIVE, 0, NULL, 0, ctx)) {
		ntfs_log_perror("No FILE_NAME in $MFTMirr record\n");
		goto error_exit;
	}

	/* Check if filename is "$MFTMirr" */
	if (!ntfs_valid_resident_file_name_attr(vol, ctx)) {
		ntfs_log_error("Corrupt FILE_NAME in $MFTMirr record\n");
		errno = EIO;
		goto error_exit;
	}
	fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->value_offset));
	filename = ntfs_attr_name_get(fn->file_name, fn->file_name_length);
	if (!filename || strcmp(filename, "$MFTMirr")) {
		ntfs_log_error("filename of $MFT record is not '$MFTMirr'(%s)\n",
				filename);
		goto error_exit;
	}
	ntfs_attr_name_free(&filename);
	ntfs_attr_put_search_ctx(ctx);
	return 0;

error_exit:
	err = errno;
	if (filename)
		ntfs_attr_name_free(&filename);
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	if (vol->mftmirr_na) {
		ntfs_attr_close(vol->mftmirr_na);
		vol->mftmirr_na = NULL;
	}
	ntfs_inode_close(vol->mftmirr_ni);
	vol->mftmirr_ni = NULL;
	errno = err;
	return -1;
}

/*
 *	Try an alternate boot sector and fix the real one
 *
 *	Only after successful checks is the boot sector rewritten.
 *
 *	The alternate boot sector is not rewritten, either because it
 *	was found correct, or because we truncated the file system
 *	and the last actual sector might be part of some file.
 *
 *	Returns 0 on success, -1 for an unusable candidate, -2 on commit failure.
 */

static int ntfs_volume_before_write(struct ntfs_device *dev);

static int ntfsck_fix_boot_sector(ntfs_volume *vol, char *full_bs,
		s64 read_sector, s64 fix_sectors, s32 sector_size)
{
	s64 br, bw;
	int res;
	s64 got_sectors;
	le16 sector_size_le;
	NTFS_BOOT_SECTOR *bs;

	res = -1;
	br = ntfs_pread(vol->dev, read_sector*sector_size, sector_size, full_bs);
	if (br != sector_size) {
		if (br != -1)
			errno = EINVAL;
		if (!br)
			ntfs_log_error("Failed to read alternate bootsector (size=0)\n");
		else
			ntfs_log_perror("Error reading alternate bootsector");
	} else {
		bs = (NTFS_BOOT_SECTOR *)full_bs;
		got_sectors = sle64_to_cpu(bs->number_of_sectors);
		/* alignment problem on Sparc, even doing memcpy() */
		sector_size_le = cpu_to_le16(sector_size);
		if (!memcmp(&sector_size_le, &bs->bpb.bytes_per_sector, 2) &&
				ntfs_boot_sector_is_valid(bs)) {
			bs->number_of_sectors = cpu_to_sle64(fix_sectors);
			if (bs->checksum)
				bs->checksum =
					cpu_to_le32(ntfs_boot_sector_checksum(bs));
			if (ntfs_boot_sector_parse(vol, bs))
				return res;
			ntfs_log_info("The alternate bootsector is usable\n");
			if (fix_sectors != got_sectors)
				ntfs_log_info("Set sector count to %lld instead of %lld\n",
						(long long)fix_sectors,
						(long long)got_sectors);
			/* fix the normal boot sector */
			ntfs_log_info("Rewriting the bootsector\n");
			bw = ntfs_pwrite(vol->dev, 0, sector_size, full_bs);
			if (bw == sector_size) {
				if (vol->dev->d_ops->sync(vol->dev)) {
					ntfs_log_perror("Failed to flush repaired boot sector");
					ntfs_repair_write_failed(vol);
					return -2;
				}
				res = 0;
			}
			else {
				if (bw != -1)
					errno = EIO;
				if (!bw)
					ntfs_log_error("Failed to rewrite the bootsector (size=0)\n");
				else
					ntfs_log_perror("Error rewriting the bootsector");
				ntfs_repair_write_failed(vol);
				return -2;
			}
		}
		if (!res)
			ntfs_log_verbose("The boot sector has been rewritten\n");
	}
	return res;
}

/**
 * Return: 0 ok, 1 error.
 */
static BOOL ntfsck_verify_boot_sector(ntfs_volume *vol)
{
	NTFS_BOOT_SECTOR *ntfs_boot;
	s32 sector_size;
	struct ntfs_device *dev = vol->dev;
	int res = 1;
	BOOL bad_jump;

	sector_size = ntfs_device_sector_size_get(dev);
	if (sector_size <= 0)
		sector_size = 512;

	ntfs_boot = ntfs_malloc(sector_size);
	if (!ntfs_boot)
		return 1;

	if (ntfs_pread(dev, 0, sector_size, ntfs_boot) != sector_size) {
		ntfs_log_error("Failed to read boot sector.\n");
		ntfs_free(ntfs_boot);
		return 1;
	}

	bad_jump = (ntfs_boot->jump[0] != 0xeb) ||
			((ntfs_boot->jump[1] != 0x52) && (ntfs_boot->jump[1] != 0x5b)) ||
			(ntfs_boot->jump[2] != 0x90);
	if (bad_jump)
		ntfs_log_error("Boot sector: Bad jump.\n");
	if (ntfs_boot->end_of_sector_marker !=
			const_cpu_to_le16(0xaa55))
		ntfs_log_error("Boot sector: Bad end marker.\n");

	if (!bad_jump &&
			ntfs_boot->end_of_sector_marker ==
			const_cpu_to_le16(0xaa55) &&
			ntfs_boot_sector_is_ntfs(ntfs_boot) &&
			(ntfs_boot_sector_parse(vol, ntfs_boot) == 0))
		goto out;

	if (NVolFsck(vol)) {
		problem_context_t pctx = {0, };

		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_BOOT_SECTOR_INVALID, &pctx)) {
			s64 actual_sectors, shown_sectors;
			int fixed = -1;

			actual_sectors = ntfs_device_size_get(dev, sector_size) - 1;
			shown_sectors = sle64_to_cpu(ntfs_boot->number_of_sectors);
			/* first try the actual last sector */
			if (actual_sectors > 0)
				fixed = ntfsck_fix_boot_sector(vol, (char *)ntfs_boot,
					actual_sectors, actual_sectors, sector_size);

			/* then try the shown last sector, if less than actual */
			if (fixed == -1 && shown_sectors > 0 &&
					shown_sectors < actual_sectors)
				fixed = ntfsck_fix_boot_sector(vol, (char *)ntfs_boot,
					shown_sectors, shown_sectors, sector_size);

			/* then try reducing the number of sectors to actual value */
			if (fixed == -1 && shown_sectors > actual_sectors)
				fixed = ntfsck_fix_boot_sector(vol, (char *)ntfs_boot,
					0, actual_sectors, sector_size);
			res = fixed != 0;
			if (res) {
				ntfs_log_error("Boot sector: failed to fix boot sector\n");
				ntfs_free(ntfs_boot);
				return res;
			} else
				fsck_err_fixed();
		} else if (res) {
			ntfs_free(ntfs_boot);
			return 1;
		}
	} else {
		ntfs_log_error("Boot sector: invalid boot sector\n");
		ntfs_free(ntfs_boot);
		return 1;
	}

out:
	if (NVolFsck(vol))
		ntfs_log_verbose("Boot sector verification complete.\n");

	// todo: if partition, query bios and match heads/tracks?
	ntfs_free(ntfs_boot);
	return 0;
}

/*
 * ntfs_recover_mft : recover mft record of 'mftno' in dest_mft lcn from 'src_mrec'
 *
 * vol : ntfs_volume structure
 * src_mrec : source MFT_RECORD structure for recovering
 * dest_mft : destination mft lcn (for $MFT or $MFTMirr)
 * mftno : mft record number to recover in $MFT or $MFTMirr,
 *         it should be less than vol->mftmirr_size.
 */
static int ntfs_recover_mft(ntfs_volume *vol, MFT_RECORD *src_mrec, LCN dest_mft, u64 mftno)
{
	MFT_RECORD *mwrite;
	u16 usn;
	u16 usa_ofs;
	le16 le_usn;
	le16 *usa_pos;
	s64 dest_pos;

	if (mftno >= vol->mftmirr_size)
		return -EINVAL;

	mwrite = ntfs_malloc(vol->mft_record_size);
	if (!mwrite)
		return -EIO;

	memcpy(mwrite, src_mrec, vol->mft_record_size);

	usa_ofs = le16_to_cpu(mwrite->usa_ofs);
	usa_pos = (le16 *)((u8 *)mwrite + usa_ofs);
	usn = le16_to_cpup(usa_pos);
	/*
	 * ntfs_mst_pwrite will increase usn in function
	 * so decrease by one to make same usn with source mrec
	 */
	le_usn = cpu_to_le16(usn - 1);
	*usa_pos = le_usn;

	dest_pos = (dest_mft << vol->cluster_size_bits) +
		(mftno * vol->mft_record_size);

	if (ntfs_mst_pwrite(vol->dev, dest_pos, 1,
				vol->mft_record_size, mwrite) != 1) {
		ntfs_log_perror("Error correcting mft record(%"PRIu64") of (%"PRIu64").",
				mftno, dest_mft);
		ntfs_repair_write_failed(vol);
		ntfs_free(mwrite);
		return -EIO;
	}
	if (vol->dev->d_ops->sync(vol->dev)) {
		ntfs_log_perror("Failed to flush recovered mft record(%"PRIu64")", mftno);
		ntfs_repair_write_failed(vol);
		ntfs_free(mwrite);
		return -EIO;
	}

#ifdef DEBUG
	ntfs_mst_pread(vol->dev, dest_pos, 1, vol->mft_record_size, mwrite);
	if (memcmp(mwrite, src_mrec, vol->mft_record_size)) {
		ntfs_log_error("After recover $MFT/$MFTMirr, both are differ!!\n");
		ntfs_free(mwrite);
		return -EIO;
	}
#endif

	ntfs_free(mwrite);

	return 0;
}

static VOLUME_INFORMATION *ntfs_mount_vol_info(ntfs_volume *vol,
		MFT_RECORD *m)
{
	u32 used = le32_to_cpu(m->bytes_in_use);
	u32 off = le16_to_cpu(m->attrs_offset);
	u32 len, vlen;
	u16 voff;
	ATTR_RECORD *a;

	if (used > vol->mft_record_size)
		return NULL;
	while (off + offsetof(ATTR_RECORD, flags) <= used) {
		a = (ATTR_RECORD *)((u8 *)m + off);
		if (a->type == AT_END)
			break;
		len = le32_to_cpu(a->length);
		if (!len || len > used - off)
			break;
		if (a->type == AT_VOLUME_INFORMATION && !a->non_resident &&
				len >= offsetof(ATTR_RECORD, resident_end)) {
			voff = le16_to_cpu(a->value_offset);
			vlen = le32_to_cpu(a->value_length);
			if (vlen < offsetof(VOLUME_INFORMATION, flags) + 2 ||
					voff > len || vlen > len - voff)
				return NULL;
			return (VOLUME_INFORMATION *)((u8 *)a + voff);
		}
		off += len;
	}
	return NULL;
}

/*
 * Set VOLUME_IS_DIRTY in the volume information of a $Volume record.
 * Returns 1 if it was already set, 0 if it is set now, or -1 if the record
 * has no usable volume information.
 */
static int ntfs_mount_set_dirty(ntfs_volume *vol, MFT_RECORD *m)
{
	VOLUME_INFORMATION *vi = ntfs_mount_vol_info(vol, m);

	if (!vi)
		return -1;
	if (vi->flags & VOLUME_IS_DIRTY)
		return 1;
	vi->flags |= VOLUME_IS_DIRTY;
	return 0;
}

static int ntfs_mount_insert_vol_info(ntfs_volume *vol, MFT_RECORD *m)
{
	u32 used = le32_to_cpu(m->bytes_in_use);
	u32 off = le16_to_cpu(m->attrs_offset);
	u32 voff = offsetof(ATTR_RECORD, resident_end);
	u32 alen = (voff + sizeof(VOLUME_INFORMATION) + 7) & ~7;
	u32 ins = 0, len;
	u16 inst = le16_to_cpu(m->next_attr_instance);
	ATTR_RECORD *a;
	VOLUME_INFORMATION *vi;

	if (used > le32_to_cpu(m->bytes_allocated) ||
			used > vol->mft_record_size ||
			alen > le32_to_cpu(m->bytes_allocated) - used)
		return -1;
	for (;;) {
		if (off + sizeof(le32) > used)
			return -1;
		a = (ATTR_RECORD *)((u8 *)m + off);
		if (!ins && (a->type == AT_END || le32_to_cpu(a->type) >
					le32_to_cpu(AT_VOLUME_INFORMATION)))
			ins = off;
		if (a->type == AT_END)
			break;
		if (a->type == AT_VOLUME_INFORMATION ||
				off + offsetof(ATTR_RECORD, flags) > used)
			return -1;
		len = le32_to_cpu(a->length);
		if (!len || len > used - off)
			return -1;
		if (le16_to_cpu(a->instance) >= inst)
			inst = le16_to_cpu(a->instance) + 1;
		off += len;
	}
	memmove((u8 *)m + ins + alen, (u8 *)m + ins, used - ins);
	a = (ATTR_RECORD *)((u8 *)m + ins);
	memset(a, 0, alen);
	a->type = AT_VOLUME_INFORMATION;
	a->length = cpu_to_le32(alen);
	a->name_offset = cpu_to_le16(voff);
	a->instance = cpu_to_le16(inst);
	a->value_length = cpu_to_le32(sizeof(VOLUME_INFORMATION));
	a->value_offset = cpu_to_le16(voff);
	vi = (VOLUME_INFORMATION *)((u8 *)a + voff);
	vi->major_ver = 3;
	vi->minor_ver = 1;
	vi->flags = VOLUME_IS_DIRTY;
	m->bytes_in_use = cpu_to_le32(used + alen);
	m->next_attr_instance = cpu_to_le16(inst + 1);
	return 0;
}

static int ntfs_mount_vol_info_recreate(ntfs_volume *vol,
		const MFT_RECORD *src)
{
	int (*before)(struct ntfs_device *) = vol->dev->d_before_write;
	problem_context_t pctx = {0, };
	MFT_RECORD *m;
	int ret = -1;

	if (!NVolFsck(vol) || vol->fsck_vol_info_tried)
		return -1;
	vol->fsck_vol_info_tried = TRUE;
	fsck_err_found();
	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return -1;
	memcpy(m, src, vol->mft_record_size);
	if (ntfs_mount_insert_vol_info(vol, m)) {
		ntfs_log_error("Cannot add volume information to $Volume\n");
		goto out;
	}
	if (!ntfs_fix_problem(vol, PR_VOLUME_INFO_MISSING, &pctx))
		goto out;
	vol->dev->d_before_write = NULL;
	if (ntfs_recover_mft(vol, m, vol->mft_lcn, FILE_Volume) ||
			(!NVolMftMirrBad(vol) &&
			 ntfs_recover_mft(vol, m, vol->mftmirr_lcn, FILE_Volume))) {
		vol->dev->d_before_write = before;
		goto out;
	}
	fsck_err_fixed();
	ret = 0;
out:
	free(m);
	return ret;
}

/* No copy of $Volume can carry the dirty flag: write nothing. */
static int ntfs_mount_no_mark(void)
{
	ntfs_log_error("Cannot mark the volume dirty; not repairing.\n");
	errno = EIO;
	return -1;
}

/*
 * Set VOLUME_IS_DIRTY in each copy of $Volume on disk (the $MFT and the
 * $MFTMirr copy) that passes the check, and write and flush it. A copy that
 * already carries the flag is not written again. If neither copy passes,
 * repair $Volume first, as the mount would when it reaches it, and write it
 * with the flag to both copies. The records are read and written directly,
 * so this works before $MFT is loaded.
 *
 * Returns 0 when the volume is marked, or -1 with errno set.
 */
static int ntfs_mount_mark_dirty_from_disk(ntfs_volume *vol)
{
	LCN lcn[2] = { vol->mft_lcn, vol->mftmirr_lcn };
	MFT_RECORD *copy[2], *fix, *bare = NULL;
	u8 *buf;
	int k, n = 0, ret = -1;

	if (vol->mftmirr_size <= FILE_Volume || !vol->mft_record_size)
		return ntfs_mount_no_mark();
	buf = ntfs_calloc(3 * vol->mft_record_size);
	if (!buf)
		return -1;
	fix = (MFT_RECORD *)(buf + 2 * vol->mft_record_size);
	for (k = 0; k < 2; k++) {
		int set;

		copy[k] = (MFT_RECORD *)(buf + k * vol->mft_record_size);
		if (k && NVolMftMirrBad(vol))
			continue;
		/* A copy that cannot be read fails the check. */
		if (ntfs_mst_pread(vol->dev, (lcn[k] << vol->cluster_size_bits) +
					FILE_Volume * vol->mft_record_size, 1,
					vol->mft_record_size, copy[k]) != 1)
			memset(copy[k], 0, vol->mft_record_size);
		if (ntfs_mount_record_check(vol, FILE_Volume, copy[k]))
			continue;
		set = ntfs_mount_set_dirty(vol, copy[k]);
		if (set < 0) {
			if (!bare)
				bare = copy[k];
			continue;
		}
		if (!set && ntfs_recover_mft(vol, copy[k], lcn[k], FILE_Volume))
			goto out;
		n++;
	}
	if (n) {
		ret = 0;
		goto out;
	}
	if (bare) {
		if (ntfs_mount_vol_info_recreate(vol, bare))
			ret = ntfs_mount_no_mark();
		else
			ret = 0;
		goto out;
	}
	if (ntfs_mount_record_repair(vol, FILE_Volume, copy[0], copy[1], fix) ||
			ntfs_mount_set_dirty(vol, fix) < 0) {
		ret = ntfs_mount_no_mark();
		goto out;
	}
	for (k = 0; k < (NVolMftMirrBad(vol) ? 1 : 2); k++)
		if (ntfs_recover_mft(vol, fix, lcn[k], FILE_Volume))
			goto out;
	ret = 0;
out:
	free(buf);
	return ret;
}

/*
 * Write a record repaired during mount. The volume is marked dirty before
 * the first write (ntfs_volume_before_write()). A $Volume record written
 * here carries the flag too, so it cannot clear that mark.
 */
static int ntfs_mount_recover(ntfs_volume *vol, MFT_RECORD *src, LCN dest,
		u64 mftno)
{
	if (mftno == FILE_Volume && ntfs_mount_set_dirty(vol, src) < 0)
		return ntfs_mount_no_mark();
	return ntfs_recover_mft(vol, src, dest, mftno);
}

static int ntfs_recover_mft_from_mftmirr(ntfs_volume *vol, const u64 mftno)
{
	MFT_RECORD *mrec;
	int err = 0;

	mrec = ntfs_malloc(vol->mft_record_size);
	if (!mrec)
		return -ENOMEM;

	if (ntfs_mst_pread(vol->dev,
				(vol->mftmirr_lcn << vol->cluster_size_bits) +
				mftno * vol->mft_record_size,
				1, vol->mft_record_size, mrec) != 1) {
		err = -EIO;
		goto err_out;
	}

	if (ntfs_mount_record_check(vol, mftno, mrec)) {
		err = -EIO;
		goto err_out;
	}

	if (ntfs_recover_mft(vol, mrec, vol->mft_lcn, mftno)) {
		ntfs_log_perror("Error correcting $MFT record");
		err = -EIO;
		goto err_out;
	}

err_out:
	ntfs_free(mrec);
	return err;
}

/**
 * ntfs_volume_startup - allocate and setup an ntfs volume
 * @dev:	device to open
 * @flags:	optional mount flags
 *
 * Load, verify, and parse bootsector; load and setup $MFT and $MFTMirr. After
 * calling this function, the volume is setup sufficiently to call all read
 * and write access functions provided by the library.
 *
 * Return the allocated volume structure on success and NULL on error with
 * errno set to the error code.
 */
ntfs_volume *ntfs_volume_startup(struct ntfs_device *dev,
		ntfs_mount_flags flags)
{
	LCN mft_zone_size, mft_lcn;
	ntfs_volume *vol;
	int eo;
	BOOL try_recover_mft = FALSE;
	problem_context_t pctx = {0, };

	if (!dev || !dev->d_ops || !dev->d_name) {
		errno = EINVAL;
		ntfs_log_perror("%s: dev = %p", __FUNCTION__, dev);
		return NULL;
	}

	/* Allocate the volume structure. */
	vol = ntfs_volume_alloc();
	if (!vol)
		goto error_exit;

	/* Create the default upcase table. */
	vol->upcase_len = ntfs_upcase_build_default(&vol->upcase);
	if (!vol->upcase_len || !vol->upcase)
		goto error_exit;

	/* Default with no locase table and case sensitive file names */
	vol->locase = (ntfschar*)NULL;
	NVolSetCaseSensitive(vol);

	/* by default, all files are shown and not marked hidden */
	NVolSetShowSysFiles(vol);
	NVolSetShowHidFiles(vol);
	NVolClearHideDotFiles(vol);
	/* set default compression */
#if DEFAULT_COMPRESSION
	NVolSetCompression(vol);
#else
	NVolClearCompression(vol);
#endif
	if (flags & NTFS_MNT_RDONLY)
		NVolSetReadOnly(vol);

	if (flags & NTFS_MNT_FSCK)
		NVolSetFsck(vol);

	if (flags & NTFS_MNT_FS_YES_REPAIR)
		NVolSetFsYesRepair(vol);
	else if (flags & NTFS_MNT_FS_ASK_REPAIR)
		NVolSetFsAskRepair(vol);
	else if (flags & NTFS_MNT_FS_AUTO_REPAIR)
		NVolSetFsAutoRepair(vol);
	else if (flags & NTFS_MNT_FS_NO_REPAIR)
		NVolSetFsNoRepair(vol);

	/* ...->open needs bracketing to compile with glibc 2.7 */
	if ((dev->d_ops->open)(dev, NVolReadOnly(vol) ? O_RDONLY: O_RDWR)) {
		if (!NVolReadOnly(vol) && (errno == EROFS)) {
			if ((dev->d_ops->open)(dev, O_RDONLY)) {
				ntfs_log_perror("Error opening read-only '%s'",
						dev->d_name);
				goto error_exit;
			} else {
				ntfs_log_info("Error opening '%s' read-write\n",
						dev->d_name);
				NVolSetReadOnly(vol);
			}
		} else {
			ntfs_log_perror("Error opening '%s'", dev->d_name);
			goto error_exit;
		}
	}
	/* Attach the device to the volume. */
	vol->dev = dev;
	/* A run that may repair marks the volume dirty before its first write. */
	if (NVolFsck(vol) && !NVolFsNoRepair(vol) && !NVolReadOnly(vol)) {
		dev->d_before_write = ntfs_volume_before_write;
		dev->d_before_write_data = vol;
	}

	if (ntfsck_verify_boot_sector(vol)) {
		errno = EOPNOTSUPP;
		goto error_exit;
	}

	/* Now set the device block size to the sector size. */
	if (ntfs_device_block_size_set(vol->dev, vol->sector_size))
		ntfs_log_debug("Failed to set the device block size to the "
				"sector size.  This may affect performance "
				"but should be harmless otherwise.  Error: "
				"%s\n", strerror(errno));

	/* We now initialize the cluster allocator. */
	vol->full_zones = 0;
	mft_zone_size = vol->nr_clusters >> 3;      /* 12.5% */

	/* Setup the mft zone. */
	vol->mft_zone_start = vol->mft_zone_pos = vol->mft_lcn;
	ntfs_log_debug("mft_zone_pos = 0x%llx\n", (long long)vol->mft_zone_pos);

	/*
	 * Calculate the mft_lcn for an unmodified NTFS volume (see mkntfs
	 * source) and if the actual mft_lcn is in the expected place or even
	 * further to the front of the volume, extend the mft_zone to cover the
	 * beginning of the volume as well. This is in order to protect the
	 * area reserved for the mft bitmap as well within the mft_zone itself.
	 * On non-standard volumes we don't protect it as the overhead would be
	 * higher than the speed increase we would get by doing it.
	 */
	mft_lcn = (8192 + 2 * vol->cluster_size - 1) / vol->cluster_size;
	if (mft_lcn * vol->cluster_size < 16 * 1024)
		mft_lcn = (16 * 1024 + vol->cluster_size - 1) /
			vol->cluster_size;
	if (vol->mft_zone_start <= mft_lcn)
		vol->mft_zone_start = 0;
	ntfs_log_debug("mft_zone_start = 0x%llx\n", (long long)vol->mft_zone_start);

	/*
	 * Need to cap the mft zone on non-standard volumes so that it does
	 * not point outside the boundaries of the volume. We do this by
	 * halving the zone size until we are inside the volume.
	 */
	vol->mft_zone_end = vol->mft_lcn + mft_zone_size;
	while (vol->mft_zone_end >= vol->nr_clusters) {
		mft_zone_size >>= 1;
		if (!mft_zone_size) {
			errno = EINVAL;
			goto error_exit;
		}
		vol->mft_zone_end = vol->mft_lcn + mft_zone_size;
	}
	ntfs_log_debug("mft_zone_end = 0x%llx\n", (long long)vol->mft_zone_end);

	/*
	 * Set the current position within each data zone to the start of the
	 * respective zone.
	 */
	vol->data1_zone_pos = vol->mft_zone_end;
	ntfs_log_debug("data1_zone_pos = %lld\n", (long long)vol->data1_zone_pos);
	vol->data2_zone_pos = 0;
	ntfs_log_debug("data2_zone_pos = %lld\n", (long long)vol->data2_zone_pos);

	/* Set the mft data allocation position to mft record 24. */
	vol->mft_data_pos = 24;

	/*
	 * The cluster allocator is now fully operational.
	 */

reload_mft:
	/* Need to setup $MFT so we can use the library read functions. */
	if (ntfs_mft_load(vol) < 0) {
		if (try_recover_mft == FALSE) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_MOUNT_LOAD_MFT_FAILURE, &pctx)) {
				if (!ntfs_recover_mft_from_mftmirr(vol, 0)) {
					ntfs_log_info("Try to reload $MFT after updating it using $MFTMirr\n");
					try_recover_mft = TRUE;
					fsck_err_fixed();
					goto reload_mft;
				}
			}
		} else
			ntfs_log_perror("Failed to load $MFT");
		goto error_exit;
	}

	try_recover_mft = FALSE;
reload_mft_mirr:
	/* Need to setup $MFTMirr so we can use the write functions, too. */
	if (ntfs_mftmirr_load(vol) < 0) {
		if (try_recover_mft == FALSE) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_MOUNT_LOAD_MFTMIRR_FAILURE, &pctx)) {
				if (!ntfs_recover_mft_from_mftmirr(vol, 1)) {
					ntfs_log_info("Try to reload $MFTMirr after updating it using $MFT\n");
					try_recover_mft = TRUE;
					fsck_err_fixed();
					goto reload_mft_mirr;
				}
			}
		} else
			ntfs_log_perror("Failed to load $MFTMirr");
		goto error_exit;
	}
	return vol;
error_exit:
	eo = errno;
	if (vol)
		__ntfs_volume_release(vol);
	errno = eo;
	return NULL;
}

/**
 * ntfs_volume_check_logfile - check logfile on target volume
 * @vol:	volume on which to check logfile
 *
 * Return 0 on success and -1 on error with errno set error code.
 */
static int ntfs_volume_check_logfile(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na = NULL;
	RESTART_PAGE_HEADER *rp = NULL;
	int err = 0;

	ni = ntfs_inode_open(vol, FILE_LogFile);
	if (!ni) {
		ntfs_log_perror("Failed to open inode FILE_LogFile");
		errno = EIO;
		return -1;
	}

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na) {
		ntfs_log_perror("Failed to open $FILE_LogFile/$DATA");
		err = EIO;
		goto out;
	}

	if (!ntfs_check_logfile(na, &rp))
		err = EOPNOTSUPP;
	/*
	 * If the latest restart page was identified as version
	 * 2.0, then Windows may have kept a cached copy of
	 * metadata for fast restarting, and we should not mount.
	 * Hibernation will be seen the same way on a non
	 * Windows-system partition, so we have to use the same
	 * error code (EPERM).
	 * The restart page may also be identified as version 2.0
	 * when access to the file system is terminated abruptly
	 * by unplugging or power cut, so mounting is also rejected
	 * after such an event.
	 */
	if (rp
			&& (rp->major_ver == const_cpu_to_le16(2))
			&& (rp->minor_ver == const_cpu_to_le16(0))) {
		ntfs_log_error("Metadata kept in Windows cache, refused to mount.\n");
		err = EPERM;
	}
	free(rp);
	ntfs_attr_close(na);
out:
	if (ntfs_inode_close(ni))
		ntfs_error_set(&err);
	if (err) {
		errno = err;
		return -1;
	}
	return 0;
}

/**
 * ntfs_hiberfile_open - Find and open '/hiberfil.sys'
 * @vol:    An ntfs volume obtained from ntfs_mount
 *
 * Return:  inode  Success, hiberfil.sys is valid
 *	    NULL   hiberfil.sys doesn't exist or some other error occurred
 */
static u64 ntfs_hiberfile_scan(ntfs_volume *vol, const char *name)
{
	size_t len = strlen(name);
	MFT_RECORD *m;
	s64 nr, rec;
	u64 found = (u64)-1;

	if (!vol->mft_na) {
		errno = EIO;
		return found;
	}
	m = ntfs_malloc(vol->mft_record_size);
	if (!m)
		return found;
	nr = vol->mft_na->initialized_size >> vol->mft_record_size_bits;
	for (rec = FILE_first_user; rec < nr && found == (u64)-1; rec++) {
		ATTR_RECORD *a;
		MFT_RECORD hdr;
		u32 off;

		if (ntfs_attr_pread(vol->mft_na, rec << vol->mft_record_size_bits,
					sizeof(hdr), &hdr) != sizeof(hdr) ||
				!ntfs_is_file_record(hdr.magic) ||
				!(hdr.flags & MFT_RECORD_IN_USE) ||
				hdr.base_mft_record ||
				ntfs_attr_pread(vol->mft_na, rec << vol->mft_record_size_bits,
					vol->mft_record_size, m) != vol->mft_record_size ||
				ntfs_mst_post_read_fixup((NTFS_RECORD *)m,
					vol->mft_record_size) ||
				!ntfs_is_file_record(m->magic) ||
				!(m->flags & MFT_RECORD_IN_USE) || m->base_mft_record ||
				le32_to_cpu(m->bytes_in_use) > vol->mft_record_size)
			continue;
		off = le16_to_cpu(m->attrs_offset);
		while (off + offsetof(ATTR_RECORD, resident_end) <=
				le32_to_cpu(m->bytes_in_use)) {
			FILE_NAME_ATTR *fn;
			size_t i;

			a = (ATTR_RECORD *)((u8 *)m + off);
			if (a->type == AT_END ||
					le32_to_cpu(a->length) <
					offsetof(ATTR_RECORD, resident_end) ||
					off + le32_to_cpu(a->length) >
					le32_to_cpu(m->bytes_in_use))
				break;
			off += le32_to_cpu(a->length);
			if (a->type != AT_FILE_NAME || a->non_resident ||
					le16_to_cpu(a->value_offset) +
					sizeof(FILE_NAME_ATTR) + len * 2 >
					le32_to_cpu(a->length))
				continue;
			fn = (FILE_NAME_ATTR *)((u8 *)a +
					le16_to_cpu(a->value_offset));
			if (MREF_LE(fn->parent_directory) != FILE_root ||
					fn->file_name_length != len)
				continue;
			for (i = 0; i < len; i++)
				if (le16_to_cpu(fn->file_name[i]) > 0x7f ||
						tolower(le16_to_cpu(fn->file_name[i])) !=
						tolower((unsigned char)name[i]))
					break;
			if (i == len) {
				found = rec;
				break;
			}
		}
	}
	free(m);
	if (found == (u64)-1)
		errno = ENOENT;
	return found;
}

static ntfs_inode *ntfs_hiberfile_open(ntfs_volume *vol)
{
	u64 inode;
	ntfs_inode *ni_root;
	ntfs_inode *ni_hibr = NULL;
	ntfschar   *unicode = NULL;
	int unicode_len;
	const char *hiberfile = "hiberfil.sys";

	if (!vol) {
		errno = EINVAL;
		return NULL;
	}

	ni_root = ntfs_inode_open(vol, FILE_root);
	if (!ni_root) {
		ntfs_log_debug("Couldn't open the root directory.\n");
		return NULL;
	}

	unicode_len = ntfs_mbstoucs(hiberfile, &unicode);
	if (unicode_len < 0) {
		ntfs_log_perror("Couldn't convert 'hiberfil.sys' to Unicode");
		goto out;
	}

	inode = ntfs_inode_lookup_by_name(ni_root, unicode, unicode_len);
	if (inode == (u64)-1 && errno != ENOENT)
		inode = ntfs_hiberfile_scan(vol, hiberfile);
	if (inode == (u64)-1) {
		ntfs_log_debug("Couldn't find file '%s'.\n", hiberfile);
		goto out;
	}

	inode = MREF(inode);
	ni_hibr = ntfs_inode_open(vol, inode);
	if (!ni_hibr) {
		ntfs_log_debug("Couldn't open inode %lld.\n", (long long)inode);
		goto out;
	}
out:
	if (ntfs_inode_close(ni_root)) {
		ntfs_inode_close(ni_hibr);
		ni_hibr = NULL;
	}
	free(unicode);
	return ni_hibr;
}


#define NTFS_HIBERFILE_HEADER_SIZE	4096

/**
 * ntfs_volume_check_hiberfile - check hiberfil.sys whether Windows is
 *                               hibernated on the target volume
 * @vol:    volume on which to check hiberfil.sys
 *
 * Return:  0 if Windows isn't hibernated for sure
 *         -1 otherwise and errno is set to the appropriate value
 */
int ntfs_volume_check_hiberfile(ntfs_volume *vol, int verbose)
{
	ntfs_inode *ni;
	ntfs_attr *na = NULL;
	int bytes_read, err;
	char *buf = NULL;

	ni = ntfs_hiberfile_open(vol);
	if (!ni) {
		if (errno == ENOENT)
			return 0;
		return -1;
	}

	buf = ntfs_malloc(NTFS_HIBERFILE_HEADER_SIZE);
	if (!buf)
		goto out;

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na) {
		ntfs_log_perror("Failed to open hiberfil.sys data attribute");
		goto out;
	}

	bytes_read = ntfs_attr_pread(na, 0, NTFS_HIBERFILE_HEADER_SIZE, buf);
	if (bytes_read == -1) {
		ntfs_log_perror("Failed to read hiberfil.sys");
		goto out;
	}
	if (bytes_read < NTFS_HIBERFILE_HEADER_SIZE) {
		if (verbose)
			ntfs_log_error("Hibernated non-system partition, "
					"refused to mount.\n");
		errno = EPERM;
		goto out;
	}
	if ((memcmp(buf, "hibr", 4) == 0)
			||  (memcmp(buf, "HIBR", 4) == 0)) {
		if (verbose)
			ntfs_log_error("Windows is hibernated, refused to mount.\n");
		errno = EPERM;
		goto out;
	}
	/* All right, all header bytes are zero */
	errno = 0;
out:
	if (na)
		ntfs_attr_close(na);
	free(buf);
	err = errno;
	if (ntfs_inode_close(ni))
		ntfs_error_set(&err);
	errno = err;
	return errno ? -1 : 0;
}

/**
 * ntfs_volume_invalidate_hiberfile - discard the hibernation image
 * @vol:    volume holding hiberfil.sys
 *
 * Zero the magic of the hiberfil.sys header so that Windows does not
 * try to resume from a memory image that no longer matches the volume.
 *
 * Return:  0 on success, or when there is nothing to invalidate
 *	   -1 otherwise and errno is set to the appropriate value
 */
int ntfs_volume_invalidate_hiberfile(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na;
	static const char zero_magic[4];
	int err = 0;

	ni = ntfs_hiberfile_open(vol);
	if (!ni) {
		if (errno == ENOENT)
			return 0;
		return -1;
	}

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na) {
		err = errno;
		goto out;
	}

	if (na->data_size >= (s64)sizeof(zero_magic) &&
			ntfs_attr_pwrite(na, 0, sizeof(zero_magic),
				zero_magic) != sizeof(zero_magic))
		err = errno ? errno : EIO;

	ntfs_attr_close(na);
out:
	if (ntfs_inode_close(ni))
		ntfs_error_set(&err);
	errno = err;
	return err ? -1 : 0;
}

/*
 *		Make sure a LOGGED_UTILITY_STREAM attribute named "$TXF_DATA"
 *	on the root directory is resident.
 *	When it is non-resident, the partition cannot be mounted on Vista
 *	(see http://support.microsoft.com/kb/974729)
 *
 *	We take care to avoid this situation, however this can be a
 *	consequence of having used an older version (including older
 *	Windows version), so we had better fix it.
 *
 *	Returns 0 if unneeded or successful
 *		-1 if there was an error, explained by errno
 */

static int fix_txf_data(ntfs_volume *vol)
{
	void *txf_data;
	s64 txf_data_size;
	ntfs_inode *ni;
	ntfs_attr *na;
	int res;

	res = 0;
	ntfs_log_debug("Loading root directory\n");
	ni = ntfs_inode_open(vol, FILE_root);
	if (!ni) {
		ntfs_log_perror("Failed to open root directory");
		res = -1;
	} else {
		/* Get the $TXF_DATA attribute */
		na = ntfs_attr_open(ni, AT_LOGGED_UTILITY_STREAM, TXF_DATA, 9);
		if (na) {
			if (NAttrNonResident(na)) {
				/*
				 * Fix the attribute by truncating, then
				 * rewriting it.
				 */
				ntfs_log_debug("Making $TXF_DATA resident\n");
				txf_data = ntfs_attr_readall(ni,
						AT_LOGGED_UTILITY_STREAM,
						TXF_DATA, 9, &txf_data_size);
				if (txf_data) {
					if (ntfs_attr_truncate(na, 0)
							|| (ntfs_attr_pwrite(na, 0,
									txf_data_size, txf_data)
								!= txf_data_size))
						res = -1;
					free(txf_data);
				}
				if (res)
					ntfs_log_error("Failed to make $TXF_DATA resident\n");
				else
					ntfs_log_error("$TXF_DATA made resident\n");
			}
			ntfs_attr_close(na);
		}
		if (ntfs_inode_close(ni)) {
			ntfs_log_perror("Failed to close root");
			res = -1;
		}
	}
	return (res);
}

/*
 * ntfs_mftmirr_semantic_valid - semantic sanity of a fixed system-file record
 * @vol:	ntfs volume
 * @m:		MFT record to validate
 * @mftno:	expected mft record number (0 .. 11)
 *
 * ntfs_mft_record_check() only proves that a record is *structurally*
 * parseable. Before letting a differing $MFT record overwrite the matching
 * $MFTMirr copy (or vice versa) we confirm the invariants that every live
 * named system-file base record must satisfy. This is the semantic barrier
 * that keeps a structurally-intact-but-semantically-dead record from wiping
 * out the last good copy on the mirror.
 *
 * Only records with a well-known identity (0 .. 11) are covered; the reserved
 * records 12 .. 15 may legitimately be unused, so callers must not apply this
 * to them.
 *
 * Returns TRUE if the record looks semantically sound.
 */
static BOOL ntfs_mftmirr_semantic_valid(ntfs_volume *vol, MFT_RECORD *m,
		u64 mftno)
{
	/* Named system files are always live base records. */
	if (!(m->flags & MFT_RECORD_IN_USE))
		return FALSE;

	/* A live record must have been (re)used at least once. */
	if (le16_to_cpu(m->sequence_number) == 0)
		return FALSE;

	/* System files are base records, never extents. */
	if (le64_to_cpu(m->base_mft_record) != 0)
		return FALSE;

	/* They must be referenced from at least one directory. */
	if (le16_to_cpu(m->link_count) < 1)
		return FALSE;

	if (mftno == FILE_Volume && !ntfs_mount_vol_info(vol, m))
		return FALSE;

	/* On NTFS 3.1+ the record stores its own number; it must match. */
	if ((vol->major_ver > 3 || (vol->major_ver == 3 && vol->minor_ver)) &&
			le16_to_cpu(m->usa_ofs) >= 48) {
		if (le32_to_cpu(m->mft_record_number) != mftno)
			return FALSE;
	}

	return TRUE;
}

/*
 * ntfs_upcase_repair - regenerate a corrupt $UpCase from the default table
 *
 * The ASCII upper-case mapping is invariant across every Windows build, so a
 * $UpCase whose ASCII range is wrong is definitely corrupt and its collation is
 * already broken; rebuilding the standard table is the correct repair (this is
 * also what chkdsk does). Both the in-core table - used by the remainder of
 * the mount and by every fsck pass for name collation - and the on-disk
 * $UpCase/$DATA are replaced.
 *
 * Returns 0 on success, -1 on failure.
 */
static int ntfs_mount_stream_ready(ntfs_volume *vol, ntfs_attr *na, s64 bytes)
{
	runlist_element *rl;
	VCN end = 0;
	VCN needed = (bytes + vol->cluster_size - 1) >> vol->cluster_size_bits;

	if (!NAttrNonResident(na) || na->data_flags || na->allocated_size < bytes) {
		errno = EOPNOTSUPP;
		return -1;
	}
	if (ntfs_attr_map_whole_runlist(na))
		return -1;
	for (rl = na->rl; end < needed && rl->length; ++rl) {
		if (rl->vcn != end || rl->length < 0 || rl->lcn < 0 ||
				rl->lcn >= vol->nr_clusters ||
				rl->length > vol->nr_clusters - rl->lcn) {
			errno = EIO;
			return -1;
		}
		end += rl->length;
	}
	if (end < needed) {
		errno = EIO;
		return -1;
	}
	return 0;
}

/*
 * ntfs_pwrite() calls this before the first write of a run that may repair
 * the volume, whatever makes that write. Set
 * VOLUME_IS_DIRTY in each copy of $Volume on disk and flush it first, so a
 * write that fails or is cut short, or a crash after it, leaves the volume
 * marked. The records are written directly, so this works at any point of
 * the mount, before $MFT or $Volume is loaded. A loaded $Volume gets the
 * flag in memory too, so its next write keeps it.
 *
 * Returns 0 when the volume is marked, or -1 with errno set.
 */
static int ntfs_volume_before_write(struct ntfs_device *dev)
{
	ntfs_volume *vol = dev->d_before_write_data;

	if (ntfs_mount_mark_dirty_from_disk(vol))
		return -1;
	if (vol->vol_ni) {
		if (ntfs_mount_set_dirty(vol, vol->vol_ni->mrec) < 0)
			return ntfs_mount_no_mark();
		vol->flags |= VOLUME_IS_DIRTY;
	}
	return 0;
}

/*
 * ntfs_mft_record_check() writes a record it repaired at once. A repaired
 * $Volume record must carry the dirty flag, or writing it would clear the
 * mark ntfs_volume_before_write() has set.
 *
 * Returns 0, or -1 with errno set if the record has no volume information.
 */
int ntfs_volume_keep_dirty(ntfs_volume *vol, MFT_REF mref, MFT_RECORD *m)
{
	if (MREF(mref) == FILE_Volume && ntfs_mount_set_dirty(vol, m) < 0)
		return ntfs_mount_no_mark();
	return 0;
}

static int ntfs_mount_stream_repair(ntfs_volume *vol, MFT_REF file,
		const void *data, s64 bytes)
{
	ntfs_inode *ni = NULL;
	ntfs_attr *na = NULL;
	ntfs_attr_search_ctx *ctx = NULL;
	int ret = -1;
	int err;
	BOOL wrote = FALSE;

	ni = ntfs_inode_open(vol, file);
	if (!ni)
		goto out;
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na || ntfs_mount_stream_ready(vol, na, bytes))
		goto out;
	/* Publish size metadata only after the replacement data is flushed. */
	{
		/*
		 * One whole-cluster write, with no retry after a failed write. The
		 * slack bytes of a partial last cluster keep their on-disk contents.
		 */
		s64 cs = vol->cluster_size;
		s64 wbytes = (bytes + cs - 1) & ~(cs - 1);
		void *wbuf = (void *)data;
		s64 wr;

		if (wbytes != bytes) {
			wbuf = ntfs_malloc(wbytes);
			if (!wbuf)
				goto out;
			if (ntfs_rl_pread(vol, na->rl, 0, wbytes, wbuf) != wbytes) {
				if (!errno)
					errno = EIO;
				ntfs_free(wbuf);
				goto out;
			}
			memcpy(wbuf, data, bytes);
		}
		wrote = TRUE;
		wr = ntfs_rl_pwrite(vol, na->rl, 0, 0, wbytes, wbuf);
		if (wbuf != (void *)data)
			ntfs_free(wbuf);
		if (wr != wbytes) {
			if (!errno)
				errno = EIO;
			goto out;
		}
	}
	if (vol->dev->d_ops->sync(vol->dev))
		goto out;
	if (na->data_size != bytes || na->initialized_size != bytes) {
		ctx = ntfs_attr_get_search_ctx(ni, NULL);
		if (!ctx || ntfs_attr_lookup(AT_DATA, AT_UNNAMED, 0, 0,
				0, NULL, 0, ctx))
			goto out;
		ctx->attr->data_size = cpu_to_sle64(bytes);
		ctx->attr->initialized_size = cpu_to_sle64(bytes);
		NInoSetDirty(ctx->ntfs_ino);
		na->data_size = na->initialized_size = bytes;
#if CACHE_NIDATA_SIZE
		ni->data_size = bytes;
#endif
	}
	ret = 0;
out:
	err = errno;
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	if (na)
		ntfs_attr_close(na);
	/* After a failed write, the inode close below must not write either. */
	if (ret && wrote) {
		NVolSetReadOnly(vol);
		NDevSetReadOnly(vol->dev);
	}
	if (ni && ntfs_inode_close(ni)) {
		err = errno;
		ret = -1;
	}
	if (!ret && vol->dev->d_ops->sync(vol->dev)) {
		err = errno;
		ret = -1;
	}
	if (ret) {
		errno = err ? err : EIO;
		if (wrote) {
			ntfs_log_perror("Failed to complete the stream repair while mounting");
			ntfs_repair_write_failed(vol);
		} else {
			/* Nothing was written: the damage is left, not an I/O failure. */
			ntfs_log_perror("Cannot repair this stream while mounting");
		}
	}
	return ret;
}

static int ntfs_upcase_repair(ntfs_volume *vol)
{
	ntfschar *uc = NULL;
	u32 len = ntfs_upcase_build_default(&uc);

	if (!len || !uc) {
		free(uc);
		return -1;
	}
	if (ntfs_mount_stream_repair(vol, FILE_UpCase, uc, (s64)len << 1)) {
		free(uc);
		return -1;
	}
	free(vol->upcase);
	vol->upcase = uc;
	vol->upcase_len = len;
	return 0;
}

/*
 * Canonical NTFS 3.x $AttrDef table, byte-for-byte the layout mkntfs writes
 * (mirror of attrdef_ntfs3x_array in src/attrdef.c - keep the two in sync).
 * Used to regenerate a $AttrDef that fails ntfs_attrdef_check().
 */
static const unsigned char ntfs_attrdef_default[2560] = {
0x24, 0x00, 0x53, 0x00, 0x54, 0x00, 0x41, 0x00, 0x4E, 0x00, 0x44, 0x00, 0x41, 0x00, 0x52, 0x00,
0x44, 0x00, 0x5F, 0x00, 0x49, 0x00, 0x4E, 0x00, 0x46, 0x00, 0x4F, 0x00, 0x52, 0x00, 0x4D, 0x00,
0x41, 0x00, 0x54, 0x00, 0x49, 0x00, 0x4F, 0x00, 0x4E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x41, 0x00, 0x54, 0x00, 0x54, 0x00, 0x52, 0x00, 0x49, 0x00, 0x42, 0x00, 0x55, 0x00,
0x54, 0x00, 0x45, 0x00, 0x5F, 0x00, 0x4C, 0x00, 0x49, 0x00, 0x53, 0x00, 0x54, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
0x24, 0x00, 0x46, 0x00, 0x49, 0x00, 0x4C, 0x00, 0x45, 0x00, 0x5F, 0x00, 0x4E, 0x00, 0x41, 0x00,
0x4D, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00,
0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x4F, 0x00, 0x42, 0x00, 0x4A, 0x00, 0x45, 0x00, 0x43, 0x00, 0x54, 0x00, 0x5F, 0x00,
0x49, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x53, 0x00, 0x45, 0x00, 0x43, 0x00, 0x55, 0x00, 0x52, 0x00, 0x49, 0x00, 0x54, 0x00,
0x59, 0x00, 0x5F, 0x00, 0x44, 0x00, 0x45, 0x00, 0x53, 0x00, 0x43, 0x00, 0x52, 0x00, 0x49, 0x00,
0x50, 0x00, 0x54, 0x00, 0x4F, 0x00, 0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
0x24, 0x00, 0x56, 0x00, 0x4F, 0x00, 0x4C, 0x00, 0x55, 0x00, 0x4D, 0x00, 0x45, 0x00, 0x5F, 0x00,
0x4E, 0x00, 0x41, 0x00, 0x4D, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x56, 0x00, 0x4F, 0x00, 0x4C, 0x00, 0x55, 0x00, 0x4D, 0x00, 0x45, 0x00, 0x5F, 0x00,
0x49, 0x00, 0x4E, 0x00, 0x46, 0x00, 0x4F, 0x00, 0x52, 0x00, 0x4D, 0x00, 0x41, 0x00, 0x54, 0x00,
0x49, 0x00, 0x4F, 0x00, 0x4E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x44, 0x00, 0x41, 0x00, 0x54, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
0x24, 0x00, 0x49, 0x00, 0x4E, 0x00, 0x44, 0x00, 0x45, 0x00, 0x58, 0x00, 0x5F, 0x00, 0x52, 0x00,
0x4F, 0x00, 0x4F, 0x00, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
0x24, 0x00, 0x49, 0x00, 0x4E, 0x00, 0x44, 0x00, 0x45, 0x00, 0x58, 0x00, 0x5F, 0x00, 0x41, 0x00,
0x4C, 0x00, 0x4C, 0x00, 0x4F, 0x00, 0x43, 0x00, 0x41, 0x00, 0x54, 0x00, 0x49, 0x00, 0x4F, 0x00,
0x4E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0xA0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
0x24, 0x00, 0x42, 0x00, 0x49, 0x00, 0x54, 0x00, 0x4D, 0x00, 0x41, 0x00, 0x50, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
0x24, 0x00, 0x52, 0x00, 0x45, 0x00, 0x50, 0x00, 0x41, 0x00, 0x52, 0x00, 0x53, 0x00, 0x45, 0x00,
0x5F, 0x00, 0x50, 0x00, 0x4F, 0x00, 0x49, 0x00, 0x4E, 0x00, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x45, 0x00, 0x41, 0x00, 0x5F, 0x00, 0x49, 0x00, 0x4E, 0x00, 0x46, 0x00, 0x4F, 0x00,
0x52, 0x00, 0x4D, 0x00, 0x41, 0x00, 0x54, 0x00, 0x49, 0x00, 0x4F, 0x00, 0x4E, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x45, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
0x24, 0x00, 0x4C, 0x00, 0x4F, 0x00, 0x47, 0x00, 0x47, 0x00, 0x45, 0x00, 0x44, 0x00, 0x5F, 0x00,
0x55, 0x00, 0x54, 0x00, 0x49, 0x00, 0x4C, 0x00, 0x49, 0x00, 0x54, 0x00, 0x59, 0x00, 0x5F, 0x00,
0x53, 0x00, 0x54, 0x00, 0x52, 0x00, 0x45, 0x00, 0x41, 0x00, 0x4D, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static const ATTR_DEF *ntfs_attrdef_default_entry(le32 type)
{
	const ATTR_DEF *ad = (const ATTR_DEF *)ntfs_attrdef_default;
	const u8 *end = ntfs_attrdef_default + sizeof(ntfs_attrdef_default);

	for (; (const u8 *)ad + sizeof(ATTR_DEF) <= end && ad->type; ++ad)
		if (ad->type == type)
			return ad;
	return NULL;
}

static BOOL ntfs_attrdef_entry_matches(const ATTR_DEF *ad,
		const ATTR_DEF *def)
{
	s64 min_size = sle64_to_cpu(ad->min_size);
	s64 max_size = sle64_to_cpu(ad->max_size);
	s64 def_max = sle64_to_cpu(def->max_size);
	int n;

	for (n = 0; n < 0x40 && def->name[n]; n++)
		;
	if (memcmp(ad->name, def->name, min(n + 1, 0x40) * sizeof(ntfschar)))
		return FALSE;
	if (ad->flags != def->flags)
		return FALSE;
	if (min_size > sle64_to_cpu(def->min_size))
		return FALSE;
	if (max_size >= 0 && (def_max < 0 || max_size < def_max))
		return FALSE;
	return TRUE;
}

/*
 * ntfs_attrdef_check - structural/semantic sanity of the loaded $AttrDef
 *
 * Validates only invariants that ntfs_attr_find_in_attrdef() and the attribute
 * bound/residency checks rely on, so a valid but Windows-version-specific table
 * passes and is never rewritten:
 *   - entries are strictly ascending by type (the lookup stops early otherwise),
 *   - each entry has sane size bounds (a negative max_size means "unlimited"),
 *   - the flags of a standard type match the canonical table (a wrong
 *     ATTR_DEF_RESIDENT bit silently mis-drives the resident/non-resident
 *     decision for that attribute -- these flags are identical across every
 *     real NTFS version, so a mismatch means corruption),
 *   - the fundamental types $STANDARD_INFORMATION/$FILE_NAME/$DATA are present.
 *
 * Returns 0 when the table is usable, or the problem code when it is corrupt.
 */
static problem_code_t ntfs_attrdef_check(const ntfs_volume *vol)
{
	const ATTR_DEF *ad;
	const u8 *base = (const u8 *)vol->attrdef;
	s32 len = vol->attrdef_len;
	u32 prev_type = 0;
	int entries = 0, def_entries = 0;
	BOOL ntfs3 = vol->major_ver >= 3;
	BOOL terminated = FALSE;
	BOOL have_si = FALSE, have_fn = FALSE, have_data = FALSE;

	if (!base)
		return PR_ATTRDEF_UNREADABLE;
	if (len % sizeof(ATTR_DEF))
		return PR_ATTRDEF_LENGTH_INVALID;
	if (len < (s32)sizeof(ATTR_DEF))
		return PR_ATTRDEF_CORRUPTED;

	for (ad = vol->attrdef;
			((const u8 *)ad - base) + (s32)sizeof(ATTR_DEF) <= len;
			++ad) {
		u32 type = le32_to_cpu(ad->type);
		s64 min_size = sle64_to_cpu(ad->min_size);
		s64 max_size = sle64_to_cpu(ad->max_size);
		const ATTR_DEF *def = ntfs_attrdef_default_entry(ad->type);

		if (!type) {
			terminated = TRUE;
			break;
		}
		if (type <= prev_type)		/* must be sorted, no duplicates */
			return PR_ATTRDEF_CORRUPTED;
		prev_type = type;

		if (min_size < 0)
			return PR_ATTRDEF_CORRUPTED;
		if (max_size >= 0 && min_size > max_size)
			return PR_ATTRDEF_CORRUPTED;

		if (def && ad->flags != def->flags)
			return PR_ATTRDEF_CORRUPTED;
		if (ntfs3 && (!def || !ntfs_attrdef_entry_matches(ad, def)))
			return PR_ATTRDEF_CORRUPTED;
		entries++;

		if (type == le32_to_cpu(AT_STANDARD_INFORMATION))
			have_si = TRUE;
		else if (type == le32_to_cpu(AT_FILE_NAME))
			have_fn = TRUE;
		else if (type == le32_to_cpu(AT_DATA))
			have_data = TRUE;
	}

	if (!have_si || !have_fn || !have_data)
		return PR_ATTRDEF_CORRUPTED;
	if (ntfs3) {
		for (ad = (const ATTR_DEF *)ntfs_attrdef_default; ad->type; ++ad)
			def_entries++;
		if (!terminated || entries != def_entries)
			return PR_ATTRDEF_CORRUPTED;
	}
	return 0;
}

/*
 * ntfs_attrdef_repair - regenerate a corrupt $AttrDef from the default table
 *
 * Writes the canonical NTFS 3.x table back to $AttrDef/$DATA (recreating the
 * $DATA attribute if it is gone entirely) and replaces the in-core copy used
 * by the rest of the mount and by every fsck pass.
 *
 * Returns 0 on success, -1 on failure. When the $DATA attribute still exists,
 * a failure to rewrite the disk still leaves the in-core copy holding the
 * canonical table, so the rest of this mount runs against a trustworthy
 * $AttrDef. A wholly missing $DATA is left untouched (see below) and returns
 * -1 without altering the in-core copy, so the caller aborts the mount.
 */
static int ntfs_attrdef_repair(ntfs_volume *vol)
{
	void *buf = ntfs_malloc(sizeof(ntfs_attrdef_default));

	if (!buf)
		return -1;
	memcpy(buf, ntfs_attrdef_default, sizeof(ntfs_attrdef_default));
	free(vol->attrdef);
	vol->attrdef = buf;
	vol->attrdef_len = sizeof(ntfs_attrdef_default);
	return ntfs_mount_stream_repair(vol, FILE_AttrDef,
			ntfs_attrdef_default, sizeof(ntfs_attrdef_default));
}

static int ntfs_upcase_load(ntfs_volume *vol, ntfs_inode *ni)
{
	ntfs_attr *na;
	s64 l;
	int ret = -1;

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na && na->name_len) {
		ntfs_attr_close(na);
		na = NULL;
		errno = ENOENT;
	}
	if (!na) {
		ntfs_log_perror("Failed to open $UpCase/$DATA");
		return -1;
	}
	/*
	 * Note: Normally, the upcase table has a length equal to 65536
	 * 2-byte Unicode characters. Anyway we currently can only process
	 * such characters.
	 */
	if ((na->data_size - 2) & ~0x1fffeULL) {
		ntfs_log_error("Error: Upcase table is invalid (want size even "
				"<= 131072).\n");
		errno = EINVAL;
		goto out;
	}
	if (vol->upcase_len != na->data_size >> 1) {
		vol->upcase_len = na->data_size >> 1;
		/* Throw away default table. */
		free(vol->upcase);
		vol->upcase = ntfs_malloc(na->data_size);
		if (!vol->upcase) {
			vol->upcase_len = 0;
			goto out;
		}
	}
	/* Read in the $DATA attribute value into the buffer. */
	l = ntfs_attr_pread(na, 0, na->data_size, vol->upcase);
	if (l != na->data_size) {
		ntfs_log_error("Failed to read $UpCase, unexpected length "
				"(%lld != %lld).\n", (long long)l,
				(long long)na->data_size);
		errno = EIO;
		goto out;
	}
	ret = 0;
out:
	ntfs_attr_close(na);
	return ret;
}

static BOOL ntfs_volume_version_valid(u8 major, u8 minor)
{
	return (major == 1 && minor == 2) || (major == 3 && minor <= 1);
}

static BOOL ntfs_volume_has_extend(ntfs_volume *vol)
{
	MFT_RECORD *m = ntfs_malloc(vol->mft_record_size);
	BOOL ret = FALSE;

	if (m && ntfs_mft_records_read(vol, FILE_Extend, 1, m) == 0 &&
			ntfs_is_file_record(m->magic))
		ret = (m->flags & (MFT_RECORD_IN_USE | MFT_RECORD_IS_DIRECTORY)) ==
			(MFT_RECORD_IN_USE | MFT_RECORD_IS_DIRECTORY);
	free(m);
	return ret;
}

/**
 * ntfs_device_mount - open ntfs volume
 * @dev:	device to open
 * @flags:	optional mount flags
 *
 * This function mounts an ntfs volume. @dev should describe the device which
 * to mount as the ntfs volume.
 *
 * @flags is an optional second parameter. The same flags are used as for
 * the mount system call (man 2 mount). Currently only the following flag
 * is implemented:
 *	NTFS_MNT_RDONLY	- mount volume read-only
 *
 * The function opens the device @dev and verifies that it contains a valid
 * bootsector. Then, it allocates an ntfs_volume structure and initializes
 * some of the values inside the structure from the information stored in the
 * bootsector. It proceeds to load the necessary system files and completes
 * setting up the structure.
 *
 * Return the allocated volume structure on success and NULL on error with
 * errno set to the error code.
 */
ntfs_volume *ntfs_device_mount(struct ntfs_device *dev, ntfs_mount_flags flags)
{
	s64 l;
	ntfs_volume *vol;
	u8 *m = NULL, *m2 = NULL;
	MFT_RECORD *repair_buf = NULL;
	ntfs_attr_search_ctx *ctx = NULL;
	ntfs_inode *ni;
	ntfs_attr *na;
	ATTR_RECORD *a;
	VOLUME_INFORMATION *vinf;
	ntfschar *vname;
	int i, j, eo;
	unsigned int k;
	u32 u;
	BOOL need_fallback_ro;
	problem_code_t attrdef_problem;
	problem_context_t pctx = {0, };

	need_fallback_ro = FALSE;
	vol = ntfs_volume_startup(dev, flags);
	if (!vol)
		return NULL;

	if (!NVolFsck(vol))
		goto skip_compare_mft;

	/* Load data from $MFT and $MFTMirr and compare the contents. */
	m  = ntfs_malloc(vol->mftmirr_size << vol->mft_record_size_bits);
	m2 = ntfs_malloc(vol->mftmirr_size << vol->mft_record_size_bits);
	if (!m || !m2)
		goto error_exit;

	l = ntfs_attr_mst_pread(vol->mft_na, 0, vol->mftmirr_size,
			vol->mft_record_size, m);
	if (l != vol->mftmirr_size) {
		if (l == -1)
			ntfs_log_perror("Failed to read $MFT");
		else {
			ntfs_log_error("Failed to read $MFT, unexpected length "
					"(%lld != %d).\n", (long long)l,
					vol->mftmirr_size);
			errno = EIO;
		}
		goto error_exit;
	}

	if (NVolMftMirrBad(vol)) {
		memset(m2, 0, vol->mftmirr_size << vol->mft_record_size_bits);
		l = vol->mftmirr_size;
	} else
		l = ntfs_attr_mst_pread(vol->mftmirr_na, 0, vol->mftmirr_size,
				vol->mft_record_size, m2);
	if (l != vol->mftmirr_size) {
		if (l == -1) {
			ntfs_log_perror("Failed to read $MFTMirr");
			goto error_exit;
		}
		vol->mftmirr_size = l;
	}

	ntfs_log_debug("Comparing $MFTMirr to $MFT...\n");
	/* Windows 10 does not update the full $MFTMirr any more */
	for (i = 0; (i < vol->mftmirr_size) && (i < FILE_first_user); ++i) {
		MFT_RECORD *mrec, *mrec2;
		const char *ESTR[12] = { "$MFT", "$MFTMirr", "$LogFile",
			"$Volume", "$AttrDef", "root directory", "$Bitmap",
			"$Boot", "$BadClus", "$Secure", "$UpCase", "$Extend" };
		const char *s;
		BOOL use_mirr;

		if (i < 12)
			s = ESTR[i];
		else if (i < 16)
			s = "system file";
		else
			s = "mft record";

		mrec = (MFT_RECORD *)(m + i * vol->mft_record_size);
		mrec2 = (MFT_RECORD *)(m2 + i * vol->mft_record_size);

		use_mirr = FALSE;

		/* check mft record of $MFT */
		if (!ntfs_mount_record_check(vol, FILE_MFT + i, mrec)) {
			if (!memcmp(mrec, mrec2, vol->mft_record_size))
				continue;

			/*
			 * $MFT and $MFTMirr disagree. $MFT is structurally valid, but the default
			 * action - overwriting the mirror with $MFT - is only safe if $MFT is also
			 * semantically valid.
			 */
			if (i < 12 &&
					!ntfs_mftmirr_semantic_valid(vol, mrec, FILE_MFT + i) &&
					!ntfs_mount_record_check(vol, FILE_MFT + i, mrec2) &&
					ntfs_mftmirr_semantic_valid(vol, mrec2, FILE_MFT + i)) {
				fsck_err_found();
				if (ntfs_fix_problem(vol, PR_MOUNT_REPAIRED_MFTMIRR_CORRUPTED, &pctx)) {
					if (ntfs_mount_recover(vol, mrec2, vol->mft_lcn,
								FILE_MFT + i)) {
						ntfs_log_perror("Error correcting $MFT record : %d", i);
						goto io_error_exit;
					}
					fsck_err_fixed();
				} else if (!NVolFsNoRepair(vol)) {
					goto io_error_exit;
				}
				continue;
			}

			if (NVolMftMirrBad(vol) ||
					(i == FILE_Volume && !ntfs_mount_vol_info(vol, mrec) &&
					 !ntfs_mount_vol_info(vol, mrec2)))
				continue;
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_MOUNT_MFT_MFTMIRR_MISMATCH, &pctx)) {
				if (ntfs_mount_recover(vol, mrec, vol->mftmirr_lcn,
							FILE_MFT + i)) {
					ntfs_log_perror("Error correcting $MFTMirror record : %d", i);
					goto io_error_exit;
				}
				fsck_err_fixed();
			}
			continue;
		}

		/* check mft record of $MFTMirror */
		if (!ntfs_mount_record_check(vol, FILE_MFT + i, mrec2))
			use_mirr = TRUE;

		if (use_mirr == FALSE) {
			/*
			 * Neither copy passes. If one can be repaired in memory and then
			 * passes, write that repaired record once to each copy.
			 */
			if (!repair_buf)
				repair_buf = ntfs_malloc(vol->mft_record_size);
			if (repair_buf &&
					!ntfs_mount_record_repair(vol, FILE_MFT + i, mrec,
						mrec2, repair_buf)) {
				if (ntfs_mount_recover(vol, repair_buf, vol->mft_lcn,
							FILE_MFT + i) ||
						(!NVolMftMirrBad(vol) &&
						 ntfs_mount_recover(vol, repair_buf,
							vol->mftmirr_lcn, FILE_MFT + i))) {
					ntfs_log_perror("Error correcting $MFT/$MFTMirr record : %d", i);
					goto io_error_exit;
				}
				continue;
			}
			ntfs_log_error("Both $MFT/$MFTmirr error: Invalid mft record for '%s'\n",
					s);
			fsck_err_found();
			goto io_error_exit;
		}
		fsck_err_found();
		if (ntfs_fix_problem(vol, PR_MOUNT_REPAIRED_MFTMIRR_CORRUPTED, &pctx)) {
			if (ntfs_mount_recover(vol, mrec2, vol->mft_lcn,
						FILE_MFT + i)) {
				ntfs_log_perror("Error correcting $MFT record : %d", i);
				goto io_error_exit;
			}
			fsck_err_fixed();
		} else {
			goto io_error_exit;
		}
	}

	free(repair_buf);
	repair_buf = NULL;
	free(m2);
	free(m);
	m = m2 = NULL;

skip_compare_mft:
	/* Now load the bitmap from $Bitmap. */
	ntfs_log_debug("Loading $Bitmap...\n");
	vol->lcnbmp_ni = ntfs_inode_open(vol, FILE_Bitmap);
	if (!vol->lcnbmp_ni) {
		ntfs_log_perror("Failed to open inode FILE_Bitmap");
		goto error_exit;
	}

	vol->lcnbmp_na = ntfs_attr_open(vol->lcnbmp_ni, AT_DATA, AT_UNNAMED, 0);
	if (!vol->lcnbmp_na) {
		ntfs_log_perror("Failed to open ntfs attribute");
		goto error_exit;
	}

	if (vol->lcnbmp_na->data_size > vol->lcnbmp_na->allocated_size) {
		ntfs_log_error("Corrupt cluster map size (%lld > %lld)\n",
				(long long)vol->lcnbmp_na->data_size,
				(long long)vol->lcnbmp_na->allocated_size);
		goto io_error_exit;
	}

	/* Now load the upcase table from $UpCase. */
	ntfs_log_debug("Loading $UpCase...\n");
	ni = ntfs_inode_open(vol, FILE_UpCase);
	if (!ni) {
		ntfs_log_perror("Failed to open inode FILE_UpCase");
		goto error_exit;
	}
	i = ntfs_upcase_load(vol, ni);
	eo = errno;
	if (ntfs_inode_close(ni)) {
		ntfs_log_perror("Failed to close $UpCase");
		goto error_exit;
	}
	if (i) {
		if (!NVolFsck(vol)) {
			errno = eo;
			goto error_exit;
		}
		ntfs_log_error("$UpCase cannot be read, using the default "
				"table\n");
		free(vol->upcase);
		vol->upcase_len = ntfs_upcase_build_default(&vol->upcase);
		if (!vol->upcase_len || !vol->upcase)
			goto error_exit;
		goto upcase_ok;
	}
	/* Consistency check of $UpCase, restricted to plain ASCII chars */
	k = 0x20;
	while ((k < vol->upcase_len)
			&& (k < 0x7f)
			&& (le16_to_cpu(vol->upcase[k])
				== ((k < 'a') || (k > 'z') ? k : k + 'A' - 'a')))
		k++;
	if (k < 0x7f) {
		/*
		 * The ASCII mapping is corrupt, so the whole table cannot be
		 * trusted. In fsck mode regenerate the standard table instead
		 * of failing the mount outright.
		 */
		if (NVolFsck(vol)) {
			fsck_err_found();
			if (ntfs_fix_problem(vol, PR_UPCASE_CORRUPTED, &pctx)
					&& !ntfs_upcase_repair(vol)) {
				ntfs_log_info("$UpCase regenerated from the "
						"default table\n");
				fsck_err_fixed();
				goto upcase_ok;
			}
		}
		ntfs_log_error("Corrupted file $UpCase\n");
		goto io_error_exit;
	}
upcase_ok:

	/*
	 * Now load $Volume and set the version information and flags in the
	 * vol structure accordingly.
	 */
	ntfs_log_debug("Loading $Volume...\n");
load_volume:
	vol->vol_ni = ntfs_inode_open(vol, FILE_Volume);
	if (!vol->vol_ni) {
		ntfs_log_perror("Failed to open inode FILE_Volume");
		goto error_exit;
	}
	/* Get a search context for the $Volume/$VOLUME_INFORMATION lookup. */
	ctx = ntfs_attr_get_search_ctx(vol->vol_ni, NULL);
	if (!ctx)
		goto error_exit;

	/* Find the $VOLUME_INFORMATION attribute. */
	if (ntfs_attr_lookup(AT_VOLUME_INFORMATION, AT_UNNAMED, 0, 0, 0, NULL,
				0, ctx)) {
		int write_failures = fsck_write_failures;

		if (errno != ENOENT || !NVolFsck(vol)) {
			ntfs_log_perror("$VOLUME_INFORMATION attribute not found in "
					"$Volume");
			goto error_exit;
		}
		if (!ntfs_mount_vol_info_recreate(vol, vol->vol_ni->mrec)) {
			ntfs_attr_put_search_ctx(ctx);
			ctx = NULL;
			if (ntfs_inode_close(vol->vol_ni)) {
				vol->vol_ni = NULL;
				goto error_exit;
			}
			goto load_volume;
		}
		if (fsck_write_failures != write_failures)
			goto error_exit;
		vol->major_ver = 3;
		vol->minor_ver = 1;
		vol->flags = VOLUME_IS_DIRTY;
		goto vol_info_done;
	}
	a = ctx->attr;
	/* Has to be resident. */
	if (a->non_resident) {
		ntfs_log_error("Attribute $VOLUME_INFORMATION must be "
				"resident but it isn't.\n");
		errno = EIO;
		goto error_exit;
	}
	/* Get a pointer to the value of the attribute. */
	vinf = (VOLUME_INFORMATION*)(le16_to_cpu(a->value_offset) + (char*)a);
	/* Sanity checks. */
	if ((char*)vinf + le32_to_cpu(a->value_length) > (char*)ctx->mrec +
			le32_to_cpu(ctx->mrec->bytes_in_use) ||
			le16_to_cpu(a->value_offset) + le32_to_cpu(
				a->value_length) > le32_to_cpu(a->length)) {
		ntfs_log_error("$VOLUME_INFORMATION in $Volume is corrupt.\n");
		errno = EIO;
		goto error_exit;
	}
	if (NVolFsck(vol) &&
			!ntfs_volume_version_valid(vinf->major_ver, vinf->minor_ver)) {
		ntfs_log_error("$Volume has an invalid NTFS version %u.%u\n",
				vinf->major_ver, vinf->minor_ver);
		fsck_err_found();
		if (!ntfs_volume_has_extend(vol)) {
			ntfs_log_error("Cannot tell the NTFS version; leaving it\n");
		} else if (ntfs_fix_problem(vol, PR_VOLUME_VERSION_INVALID,
					&pctx)) {
			vinf->major_ver = 3;
			vinf->minor_ver = 1;
			vinf->flags |= VOLUME_IS_DIRTY;
			ntfs_inode_mark_dirty(vol->vol_ni);
			if (ntfs_inode_sync(vol->vol_ni)) {
				ntfs_log_perror("Failed to write the NTFS version");
				goto error_exit;
			}
			fsck_err_fixed();
		}
	}
	/* Setup vol from the volume information attribute value. */
	vol->major_ver = vinf->major_ver;
	vol->minor_ver = vinf->minor_ver;
	/* Do not use le16_to_cpu() macro here as our VOLUME_FLAGS are
	   defined using cpu_to_le16() macro and hence are consistent. */
	vol->flags = vinf->flags;
vol_info_done:
	/*
	 * Reinitialize the search context for the $Volume/$VOLUME_NAME lookup.
	 */
	ntfs_attr_reinit_search_ctx(ctx);
	if (ntfs_attr_lookup(AT_VOLUME_NAME, AT_UNNAMED, 0, 0, 0, NULL, 0,
				ctx)) {
		if (errno != ENOENT) {
			ntfs_log_perror("Failed to lookup of $VOLUME_NAME in "
					"$Volume failed");
			goto error_exit;
		}
		/*
		 * Attribute not present.  This has been seen in the field.
		 * Treat this the same way as if the attribute was present but
		 * had zero length.
		 */
		vol->vol_name = ntfs_malloc(1);
		if (!vol->vol_name)
			goto error_exit;
		vol->vol_name[0] = '\0';
	} else {
		a = ctx->attr;
		/* Has to be resident. */
		if (a->non_resident) {
			ntfs_log_error("$VOLUME_NAME must be resident.\n");
			errno = EIO;
			goto error_exit;
		}
		/* Get a pointer to the value of the attribute. */
		vname = (ntfschar*)(le16_to_cpu(a->value_offset) + (char*)a);
		u = le32_to_cpu(a->value_length) / 2;
		/*
		 * Convert Unicode volume name to current locale multibyte
		 * format.
		 */
		vol->vol_name = NULL;
		if (ntfs_ucstombs(vname, u, &vol->vol_name, 0) == -1) {
			ntfs_log_perror("Volume name could not be converted "
					"to current locale");
			ntfs_log_debug("Forcing name into ASCII by replacing "
					"non-ASCII characters with underscores.\n");
			vol->vol_name = ntfs_malloc(u + 1);
			if (!vol->vol_name)
				goto error_exit;

			for (j = 0; j < (s32)u; j++) {
				u16 uc = le16_to_cpu(vname[j]);
				if (uc > 0xff)
					uc = (u16)'_';
				vol->vol_name[j] = (char)uc;
			}
			vol->vol_name[u] = '\0';
		}
	}
	ntfs_attr_put_search_ctx(ctx);
	ctx = NULL;
	/* Now load the attribute definitions from $AttrDef. */
	ntfs_log_debug("Loading $AttrDef...\n");
	ni = ntfs_inode_open(vol, FILE_AttrDef);
	if (!ni) {
		ntfs_log_perror("Failed to open $AttrDef");
		goto error_exit;
	}
	/*
	 * Read the attribute-definition table. A missing, oversized or short $DATA
	 * leaves vol->attrdef NULL; the validation step below then treats that
	 * exactly like corrupt content and regenerates it in fsck mode, rather than
	 * failing the mount outright.
	 */
	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (na) {
		if ((u64)na->data_size > 0xffffffLL) {
			/* Too big to be the 24-bit-bounded table; ignore it. */
			ntfs_log_error("Attribute definition table is too big "
					"(max 24-bit allowed).\n");
		} else {
			vol->attrdef_len = na->data_size;
			vol->attrdef = ntfs_malloc(na->data_size);
			if (vol->attrdef && ntfs_attr_pread(na, 0, na->data_size,
						vol->attrdef) != na->data_size) {
				ntfs_log_error("Failed to read $AttrDef.\n");
				free(vol->attrdef);
				vol->attrdef = NULL;
				vol->attrdef_len = 0;
			}
		}
		ntfs_attr_close(na);
	}
	if (ntfs_inode_close(ni)) {
		ntfs_log_perror("Failed to close $AttrDef");
		goto error_exit;
	}

	/*
	 * Validate the $AttrDef. An unreadable or corrupt table would silently
	 * mis-drive every attribute bound/resident check the fsck passes make, so in
	 * fsck mode regenerate the default table.
	 */
	attrdef_problem = ntfs_attrdef_check(vol);
	if (attrdef_problem) {
		if (NVolFsck(vol)) {
			int write_failures = fsck_write_failures;

			fsck_err_found();
			if (!ntfs_fix_problem(vol, attrdef_problem, &pctx)) {
				ntfs_log_error("Corrupted file $AttrDef\n");
			} else if (!ntfs_attrdef_repair(vol)) {
				ntfs_log_info("$AttrDef regenerated from the "
						"default table\n");
				fsck_err_fixed();
			} else if (fsck_write_failures != write_failures) {
				/* A write failed: stop, do not go on with the mount. */
				if (!errno)
					errno = EIO;
				ntfs_log_perror("Failed to repair $AttrDef");
				goto error_exit;
			} else {
				/* Nothing written: carry on with the in-core table. */
				ntfs_log_error("Corrupted file $AttrDef\n");
			}
		}
		if (!vol->attrdef) {
			errno = EIO;
			goto error_exit;
		}
	}

	/* Open $Secure. */
	if (ntfs_open_secure(vol))
		goto error_exit;

	/*
	 * Check for dirty logfile and hibernated Windows.
	 * We care only about read-write mounts.
	 */
	if (!(flags & (NTFS_MNT_RDONLY | NTFS_MNT_FORENSIC))) {
		if (!(flags & NTFS_MNT_IGNORE_HIBERFILE) &&
				ntfs_volume_check_hiberfile(vol, 1) < 0) {
			if (flags & NTFS_MNT_MAY_RDONLY)
				need_fallback_ro = TRUE;
			else
				goto error_exit;
		}
		/*
		 * A dirty or Windows-cached $LogFile (a version 2.0 restart page, left by
		 * fast startup or an abrupt power cut) makes a filesystem driver refuse the
		 * volume, but fsck recovers the journal before its repair mount.
		 * Rejecting the mount here would prevent it from inspecting damaged
		 * journals, so leave the decision to fsck.
		 */
		if (!(flags & NTFS_MNT_FSCK) &&
				ntfs_volume_check_logfile(vol) < 0) {
			/* Always reject cached metadata for now */
			if (!(flags & NTFS_MNT_RECOVER) || (errno == EPERM)) {
				if (flags & NTFS_MNT_MAY_RDONLY)
					need_fallback_ro = TRUE;
				else
					goto error_exit;
			} else {
				ntfs_log_info("The file system wasn't safely "
						"closed on Windows. Fixing.\n");
				if (ntfs_logfile_reset(vol))
					goto error_exit;
			}
		}
		/* make $TXF_DATA resident if present on the root directory */
		if (!(flags & NTFS_MNT_RDONLY) && !need_fallback_ro) {
			if (fix_txf_data(vol))
				goto error_exit;
		}
	}
	if (need_fallback_ro) {
		NVolSetReadOnly(vol);
		ntfs_log_error("%s", fallback_readonly_msg);
	}

	return vol;
io_error_exit:
	errno = EIO;
error_exit:
	eo = errno;
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	if (m)
		free(m);
	if (m2)
		free(m2);
	free(repair_buf);
	__ntfs_volume_release(vol);
	errno = eo;
	return NULL;
}

/**
 * ntfs_mount - open ntfs volume
 * @name:	name of device/file to open
 * @flags:	optional mount flags
 *
 * This function mounts an ntfs volume. @name should contain the name of the
 * device/file to mount as the ntfs volume.
 *
 * @flags is an optional second parameter. The same flags are used as for
 * the mount system call (man 2 mount). Currently only the following flags
 * is implemented:
 *	NTFS_MNT_RDONLY	- mount volume read-only
 *
 * The function opens the device or file @name and verifies that it contains a
 * valid bootsector. Then, it allocates an ntfs_volume structure and initializes
 * some of the values inside the structure from the information stored in the
 * bootsector. It proceeds to load the necessary system files and completes
 * setting up the structure.
 *
 * Return the allocated volume structure on success and NULL on error with
 * errno set to the error code.
 *
 * Note, that a copy is made of @name, and hence it can be discarded as
 * soon as the function returns.
 */
ntfs_volume *ntfs_mount(const char *name __attribute__((unused)),
		ntfs_mount_flags flags __attribute__((unused)))
{
#ifndef NO_NTFS_DEVICE_DEFAULT_IO_OPS
	struct ntfs_device *dev;
	ntfs_volume *vol;

	/* Allocate an ntfs_device structure. */
	dev = ntfs_device_alloc(name, 0, &ntfs_device_default_io_ops, NULL);
	if (!dev)
		return NULL;
	/* Call ntfs_device_mount() to do the actual mount. */
	vol = ntfs_device_mount(dev, flags);
	if (!vol) {
		int eo = errno;
		ntfs_device_free(dev);
		errno = eo;
	} else
		ntfs_create_lru_caches(vol);
	return vol;
#else
	/*
	 * ntfs_mount() makes no sense if NO_NTFS_DEVICE_DEFAULT_IO_OPS is
	 * defined as there are no device operations available in libntfs in
	 * this case.
	 */
	errno = EOPNOTSUPP;
	return NULL;
#endif
}

/**
 * ntfs_umount - close ntfs volume
 * @vol: address of ntfs_volume structure of volume to close
 * @force: if true force close the volume even if it is busy
 *
 * Deallocate all structures (including @vol itself) associated with the ntfs
 * volume @vol.
 *
 * Return 0 on success. On error return -1 with errno set appropriately
 * (most likely to one of EAGAIN, EBUSY or EINVAL). The EAGAIN error means that
 * an operation is in progress and if you try the close later the operation
 * might be completed and the close succeed.
 *
 * If @force is true (i.e. not zero) this function will close the volume even
 * if this means that data might be lost.
 *
 * @vol must have previously been returned by a call to ntfs_mount().
 *
 * @vol itself is deallocated and should no longer be dereferenced after this
 * function returns success. If it returns an error then nothing has been done
 * so it is safe to continue using @vol.
 */
int ntfs_umount(ntfs_volume *vol, const BOOL force __attribute__((unused)))
{
	struct ntfs_device *dev;
	int ret;

	if (!vol) {
		errno = EINVAL;
		return -1;
	}
	dev = vol->dev;
	ret = __ntfs_volume_release(vol);
	ntfs_device_free(dev);
	return ret;
}

#ifdef HAVE_MNTENT_H

/**
 * ntfs_mntent_check - desc
 *
 * If you are wanting to use this, you actually wanted to use
 * ntfs_check_if_mounted(), you just didn't realize. (-:
 *
 * See description of ntfs_check_if_mounted(), below.
 */
static int ntfs_mntent_check(const char *file, unsigned long *mnt_flags)
{
	struct mntent *mnt;
	char *real_file = NULL, *real_fsname = NULL;
	FILE *f;
	int err = 0;

	real_file = ntfs_malloc(PATH_MAX + 1);
	if (!real_file)
		return -1;
	real_fsname = ntfs_malloc(PATH_MAX + 1);
	if (!real_fsname) {
		err = errno;
		goto exit;
	}
	if (!ntfs_realpath_canonicalize(file, real_file)) {
		err = errno;
		goto exit;
	}
	f = setmntent("/proc/mounts", "r");
	if (!f && !(f = setmntent(MOUNTED, "r"))) {
		err = errno;
		goto exit;
	}
	/*
	 * An entry that cannot be read or resolved for lack of memory may be
	 * this device: report the check as failed rather than "not mounted".
	 */
	errno = 0;
	while ((mnt = getmntent(f))) {
		if (!ntfs_realpath_canonicalize(mnt->mnt_fsname, real_fsname)) {
			if (errno == ENOMEM) {
				err = ENOMEM;
				break;
			}
			errno = 0;
			continue;
		}
		if (!strcmp(real_file, real_fsname))
			break;
		errno = 0;
	}
	if (!mnt && !err && errno == ENOMEM)
		err = ENOMEM;
	endmntent(f);
	if (err || !mnt)
		goto exit;
	*mnt_flags = NTFS_MF_MOUNTED;
	if (!strcmp(mnt->mnt_dir, "/"))
		*mnt_flags |= NTFS_MF_ISROOT;
#ifdef HAVE_HASMNTOPT
	if (hasmntopt(mnt, "ro") && !hasmntopt(mnt, "rw"))
		*mnt_flags |= NTFS_MF_READONLY;
#endif
exit:
	free(real_file);
	free(real_fsname);
	if (err) {
		errno = err;
		return -1;
	}
	return 0;
}

#else /* HAVE_MNTENT_H */

#if defined(__sun) && defined (__SVR4)

static int ntfs_mntent_check(const char *file, unsigned long *mnt_flags)
{
	struct mnttab *mnt = NULL;
	char *real_file = NULL, *real_fsname = NULL;
	FILE *f;
	int err = 0;

	real_file = (char*)ntfs_malloc(PATH_MAX + 1);
	if (!real_file)
		return -1;
	real_fsname = (char*)ntfs_malloc(PATH_MAX + 1);
	mnt = (struct mnttab*)ntfs_malloc(MNT_LINE_MAX + 1);
	if (!real_fsname || !mnt) {
		err = errno;
		goto exit;
	}
	if (!ntfs_realpath_canonicalize(file, real_file)) {
		err = errno;
		goto exit;
	}
	if (!(f = fopen(MNTTAB, "r"))) {
		err = errno;
		goto exit;
	}
	while (!getmntent(f, mnt)) {
		if (!ntfs_realpath_canonicalize(mnt->mnt_special, real_fsname))
			continue;
		if (!strcmp(real_file, real_fsname)) {
			*mnt_flags = NTFS_MF_MOUNTED;
			if (!strcmp(mnt->mnt_mountp, "/"))
				*mnt_flags |= NTFS_MF_ISROOT;
			if (hasmntopt(mnt, "ro") && !hasmntopt(mnt, "rw"))
				*mnt_flags |= NTFS_MF_READONLY;
			break;
		}
	}
	fclose(f);
exit:
	free(mnt);
	free(real_file);
	free(real_fsname);
	if (err) {
		errno = err;
		return -1;
	}
	return 0;
}

#endif /* defined(__sun) && defined (__SVR4) */
#endif /* HAVE_MNTENT_H */

/**
 * ntfs_check_if_mounted - check if an ntfs volume is currently mounted
 * @file:	device file to check
 * @mnt_flags:	pointer into which to return the ntfs mount flags (see volume.h)
 *
 * If the running system does not support the {set,get,end}mntent() calls,
 * just return 0 and set *@mnt_flags to zero.
 *
 * When the system does support the calls, ntfs_check_if_mounted() first tries
 * to find the device @file in /etc/mtab (or wherever this is kept on the
 * running system). If it is not found, assume the device is not mounted and
 * return 0 and set *@mnt_flags to zero.
 *
 * If the device @file is found, set the NTFS_MF_MOUNTED flags in *@mnt_flags.
 *
 * Further if @file is mounted as the file system root ("/"), set the flag
 * NTFS_MF_ISROOT in *@mnt_flags.
 *
 * Finally, check if the file system is mounted read-only, and if so set the
 * NTFS_MF_READONLY flag in *@mnt_flags.
 *
 * On success return 0 with *@mnt_flags set to the ntfs mount flags.
 *
 * On error return -1 with errno set to the error code.
 */
int ntfs_check_if_mounted(const char *file __attribute__((unused)),
		unsigned long *mnt_flags)
{
	*mnt_flags = 0;
#if defined(HAVE_MNTENT_H) || (defined(__sun) && defined (__SVR4))
	return ntfs_mntent_check(file, mnt_flags);
#else
	return 0;
#endif
}

/**
 * ntfs_version_is_supported - check if NTFS version is supported.
 * @vol:	ntfs volume whose version we're interested in.
 *
 * The function checks if the NTFS volume version is known or not.
 * Version 1.1 and 1.2 are used by Windows NT3.x and NT4.
 * Version 2.x is used by Windows 2000 Betas.
 * Version 3.0 is used by Windows 2000.
 * Version 3.1 is used by Windows XP, Windows Server 2003 and Longhorn.
 *
 * Return 0 if NTFS version is supported otherwise -1 with errno set.
 *
 * The following error codes are defined:
 *	EOPNOTSUPP - Unknown NTFS version
 *	EINVAL	   - Invalid argument
 */
int ntfs_version_is_supported(ntfs_volume *vol)
{
	u8 major, minor;

	if (!vol) {
		errno = EINVAL;
		return -1;
	}

	major = vol->major_ver;
	minor = vol->minor_ver;

	if (NTFS_V1_1(major, minor) || NTFS_V1_2(major, minor))
		return 0;

	if (NTFS_V2_X(major, minor))
		return 0;

	if (NTFS_V3_0(major, minor) || NTFS_V3_1(major, minor))
		return 0;

	errno = EOPNOTSUPP;
	return -1;
}

/**
 * ntfs_logfile_reset - "empty" $LogFile data attribute value
 * @vol:	ntfs volume whose $LogFile we intend to reset.
 *
 * Fill the value of the $LogFile data attribute, i.e. the contents of
 * the file, with 0xff's, thus marking the journal as empty.
 *
 * FIXME(?): We might need to zero the LSN field of every single mft
 * record as well. (But, first try without doing that and see what
 * happens, since chkdsk might pickup the pieces and do it for us...)
 *
 * On success return 0.
 *
 * On error return -1 with errno set to the error code.
 */
int ntfs_logfile_reset(ntfs_volume *vol)
{
	ntfs_inode *ni;
	ntfs_attr *na;
	int eo;

	if (!vol) {
		errno = EINVAL;
		return -1;
	}

	ni = ntfs_inode_open(vol, FILE_LogFile);
	if (!ni) {
		ntfs_log_perror("Failed to open inode FILE_LogFile");
		return -1;
	}

	na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na) {
		eo = errno;
		ntfs_log_perror("Failed to open $FILE_LogFile/$DATA");
		goto error_exit;
	}

	if (ntfs_empty_logfile(na)) {
		eo = errno;
		ntfs_attr_close(na);
		goto error_exit;
	}

	ntfs_attr_close(na);
	return ntfs_inode_close(ni);

error_exit:
	ntfs_inode_close(ni);
	errno = eo;
	return -1;
}

/**
 * ntfs_volume_write_flags - set the flags of an ntfs volume
 * @vol:	ntfs volume where we set the volume flags
 * @flags:	new flags
 *
 * Set the on-disk volume flags in the mft record of $Volume and
 * on volume @vol to @flags.
 *
 * Return 0 if successful and -1 if not with errno set to the error code.
 */
int ntfs_volume_write_flags(ntfs_volume *vol, const le16 flags)
{
	ATTR_RECORD *a;
	VOLUME_INFORMATION *c;
	ntfs_attr_search_ctx *ctx;
	int (*before)(struct ntfs_device *);
	BOOL was_dirty;
	int ret = -1;	/* failure */

	if (!vol || !vol->vol_ni) {
		errno = EINVAL;
		return -1;
	}
	/*
	 * This write is $Volume itself. When it sets the dirty flag it is the
	 * mark ntfs_pwrite() would make, and when it clears a set flag the
	 * repair is over; either way no mark is made any more. For another
	 * change, no mark is made inside this write, but one stays due.
	 */
	before = vol->dev->d_before_write;
	vol->dev->d_before_write = NULL;
	was_dirty = !!(vol->flags & VOLUME_IS_DIRTY);
	/* Get a pointer to the volume information attribute. */
	ctx = ntfs_attr_get_search_ctx(vol->vol_ni, NULL);
	if (!ctx)
		goto out;

	if (ntfs_attr_lookup(AT_VOLUME_INFORMATION, AT_UNNAMED, 0, 0, 0, NULL,
				0, ctx)) {
		ntfs_log_error("Attribute $VOLUME_INFORMATION was not found "
				"in $Volume!\n");
		goto err_out;
	}
	a = ctx->attr;
	/* Sanity check. */
	if (a->non_resident) {
		ntfs_log_error("Attribute $VOLUME_INFORMATION must be resident "
				"but it isn't.\n");
		errno = EIO;
		goto err_out;
	}
	/* Get a pointer to the value of the attribute. */
	c = (VOLUME_INFORMATION*)(le16_to_cpu(a->value_offset) + (char*)a);
	/* Sanity checks. */
	if ((char*)c + le32_to_cpu(a->value_length) > (char*)ctx->mrec +
			le32_to_cpu(ctx->mrec->bytes_in_use) ||
			le16_to_cpu(a->value_offset) +
			le32_to_cpu(a->value_length) > le32_to_cpu(a->length)) {
		ntfs_log_error("Attribute $VOLUME_INFORMATION in $Volume is "
				"corrupt!\n");
		errno = EIO;
		goto err_out;
	}
	/* Set the volume flags, keeping on-disk bits we do not know about. */
	c->flags = (c->flags & ~VOLUME_FLAGS_MASK) |
		   (flags & VOLUME_FLAGS_MASK);
	vol->flags = c->flags;
	/* Write them to disk. */
	ntfs_inode_mark_dirty(vol->vol_ni);
	if (ntfs_inode_sync(vol->vol_ni))
		goto err_out;

	ret = 0; /* success */
err_out:
	ntfs_attr_put_search_ctx(ctx);
out:
	if (before && !(flags & VOLUME_IS_DIRTY) && !was_dirty)
		vol->dev->d_before_write = before;
	return ret;
}


/*
 *		Feed the counts of free clusters and free mft records
 */

int ntfs_volume_get_free_space(ntfs_volume *vol)
{
	ntfs_attr *na;
	int ret;

	ret = -1; /* default return */
	vol->free_clusters = ntfs_attr_get_free_bits(vol->lcnbmp_na);
	if (vol->free_clusters < 0) {
		ntfs_log_perror("Failed to read NTFS $Bitmap");
	} else {
		na = vol->mftbmp_na;
		vol->free_mft_records = ntfs_attr_get_free_bits(na);

		if (vol->free_mft_records >= 0)
			vol->free_mft_records += (na->allocated_size - na->data_size) << 3;

		if (vol->free_mft_records < 0)
			ntfs_log_perror("Failed to calculate free MFT records");
		else {
			NVolSetFreeSpaceKnown(vol);
			ret = 0;
		}
	}
	return (ret);
}

/**
 * ntfs_volume_rename - change the current label on a volume
 * @vol:	volume to change the label on
 * @label:	the new label
 * @label_len:	the length of @label in ntfschars including the terminating NULL
 *		character, which is mandatory (the value can not exceed 128)
 *
 * Change the label on the volume @vol to @label.
 */
int ntfs_volume_rename(ntfs_volume *vol, const ntfschar *label, int label_len)
{
	ntfs_attr *na;
	char *old_vol_name;
	char *new_vol_name = NULL;
	int new_vol_name_len;
	int err;

	if (NVolReadOnly(vol)) {
		ntfs_log_error("Refusing to change label on read-only mounted "
				"volume.\n");
		errno = EROFS;
		return -1;
	}

	label_len *= sizeof(ntfschar);
	if (label_len > 0x100) {
		ntfs_log_error("New label is too long. Maximum %u characters "
				"allowed.\n",
				(unsigned)(0x100 / sizeof(ntfschar)));
		errno = ERANGE;
		return -1;
	}

	na = ntfs_attr_open(vol->vol_ni, AT_VOLUME_NAME, AT_UNNAMED, 0);
	if (!na) {
		if (errno != ENOENT) {
			err = errno;
			ntfs_log_perror("Lookup of $VOLUME_NAME attribute "
					"failed");
			goto err_out;
		}

		/* The volume name attribute does not exist.  Need to add it. */
		if (ntfs_attr_add(vol->vol_ni, AT_VOLUME_NAME, AT_UNNAMED, 0,
					(const u8*) label, label_len))
		{
			err = errno;
			ntfs_log_perror("Encountered error while adding "
					"$VOLUME_NAME attribute");
			goto err_out;
		}
	}
	else {
		s64 written;

		if (NAttrNonResident(na)) {
			err = errno;
			ntfs_log_error("Error: Attribute $VOLUME_NAME must be "
					"resident.\n");
			goto err_out;
		}

		if (na->data_size != label_len) {
			if (ntfs_attr_truncate(na, label_len)) {
				err = errno;
				ntfs_log_perror("Error resizing resident "
						"attribute");
				goto err_out;
			}
		}

		if (label_len) {
			written = ntfs_attr_pwrite(na, 0, label_len, label);
			if (written == -1) {
				err = errno;
				ntfs_log_perror("Error when writing "
						"$VOLUME_NAME data");
				goto err_out;
			}
			else if (written != label_len) {
				err = EIO;
				ntfs_log_error("Partial write when writing "
						"$VOLUME_NAME data.");
				goto err_out;

			}
		}
	}

	new_vol_name_len =
		ntfs_ucstombs(label, label_len, &new_vol_name, 0);
	if (new_vol_name_len == -1) {
		err = errno;
		ntfs_log_perror("Error while decoding new volume name");
		goto err_out;
	}

	old_vol_name = vol->vol_name;
	vol->vol_name = new_vol_name;
	free(old_vol_name);

	err = 0;
err_out:
	if (na)
		ntfs_attr_close(na);
	if (err)
		errno = err;
	return err ? -1 : 0;
}
