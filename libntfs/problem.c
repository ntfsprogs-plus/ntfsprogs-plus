/* SPDX-License-Identifier : GPL-2.0 */
/* problem.c : manage problem which is found during fsck */

#include <strings.h>
#include "problem.h"

BOOL fsck_step_header_open;

static struct ntfs_problem problem_table[] = {
	/* Pre-scan MFT */
	{ PR_PRE_SCAN_MFT,
		"Scan all mft entries and apply those lcn bitmap to disk.",
		PR_PREEN_NOMSG | PR_NO_NOMSG,
	},
	{ PR_RESET_LOG_FILE,
		"Reset logfile.",
		PR_PREEN_NOMSG | PR_NO_NOMSG,
	},
	{ PR_MFT_FLAG_MISMATCH,
		"Inode(@In:@IN): MFT flag set as directory, but MFT/$FN is not set.",
	},
	{ PR_DIR_NONZERO_SIZE,
		"Directory(@In:@IN) has non-zero length(@Fs:@Is).",
	},
	{ PR_MFT_REPARSE_TAG_MISMATCH,
		"Inode(@In:@IN): Reparse tag is different with IDX/$FN, MFT/$FN.",
	},
	{ PR_MFT_ALLOCATED_SIZE_MISMATCH,
		"Inode(@In): Allocated size is different with IDX/$FN(@Fs), MFT/$DATA(@Is).",
	},
	{ PR_MFT_DATA_SIZE_MISMATCH,
		"Inode(@In): Data size is different with IDX/$FN(@Fd), MFT/$DATA(@Id).",
	},
	{ PR_DIR_FLAG_MISMATCH_IDX_FN,
		"Directory(@In): MFT flag is set to directory, IDX/$FN is not.",
	},
	{ PR_DIR_FLAG_MISMATCH_MFT_FN,
		"Directory(@In): MFT/$FN flag is set to directory, but there's no $IR.",
	},
	{ PR_DIR_IR_NOT_EXIST,
		"Directory(@In): INDEX/$FN flag is set to directory, but there's no $IR.",
	},
	{ PR_MFT_FLAG_MISMATCH_IDX_FN,
		"Inode(@In): MFT/$FN is set to file, but IDX/$FN is set to directory.",
	},
	{ PR_FILE_HAVE_IR,
		"Inode(@In): MFT/$FN is set to file, but there's no $DATA, $IR exist.",
	},
	{ PR_ATTR_LOWEST_VCN_IS_NOT_ZERO,
		"Inode(@In:@At): Attirbute lowest vcn(@av) is not zero.",
	},
	{ PR_ATTR_NON_RESIDENT_SIZES_MISMATCH,
		"Inode(@In:@At): Size of non resident are corrupted.",
	},
	{ PR_ATTR_VALUE_OFFSET_BADLY_ALIGNED,
		"Inode(@In:@At): Value offset badly aligned in attribute.",
	},
	{ PR_ATTR_VALUE_OFFSET_CORRUPTED,
		"Inode(@In:@At): Value offset is corrupted in attribute.",
	},
	{ PR_ATTR_NAME_OFFSET_CORRUPTED,
		"Inode(@In:@At): Name offset is corrupted in attribute.",
	},
	{ PR_ATTR_LENGTH_CORRUPTED,
		"Inode(@In:@At): Attribute length is corrupted in attribute.",
	},
	{ PR_ATTR_FN_FLAG_MISMATCH,
		"Inode(@In:@At): $FN flag's not matched attribute flag.",
	},
	{ PR_IA_MAGIC_CORRUPTED,
		"Directory(@In): Index block(vcn:@av) signature is corrupted.",
	},
	{ PR_MFT_MAGIC_CORRUPTED,
		"Inode(@In): MFT magic signature is corrupted.",
	},
	{ PR_MFT_SIZE_CORRUPTED,
		"Inode(@In:@Is): MFT allocated size is corrupted.",
	},
	{ PR_MFT_ATTR_OFFSET_CORRUPTED,
		"Inode(@In): MFT attribute offset is badly algined.",
	},
	{ PR_MFT_BIU_CORRUPTED,
		"Inode(@In): MFT byte-in-use field is corrupted.",
	},
	{ PR_IE_ZERO_LENGTH,
		"Directory(@In): Index entry length is zero, It should be at least size of IE header.",
	},
	{ PR_BOOT_SECTOR_INVALID,
		"Invalid boot sector,",
	},
	{ PR_MOUNT_LOAD_MFT_FAILURE,
		"Failed to load $MFT(0), recover from $MFTMirr",
	},
	{ PR_MOUNT_LOAD_MFTMIRR_FAILURE,
		"Failed to load $MFTMirr(1), recover from $MFTMirr",
	},
	{ PR_MOUNT_REPAIRED_MFTMIRR_CORRUPTED,
		"$MFT is corrupted, repair $MFT from $MFTMirr",
	},
	{ PR_IE_FLAG_SUB_NODE_CORRUPTED,
		"Directory(@In): Index entry have sub-node, buf flag is not set.",
	},
	{ PR_MOUNT_MFT_MFTMIRR_MISMATCH,
		"$MFT/$MFTMirr records do not match. Repair $MFTMirror",
	},
	{ PR_IE_END_FLAG_CORRUPTED,
		"Directory(@In): Index entry is empty, but did not set end flag.",
	},
	{ PR_IE_RESERVED_NOT_ZERO,
		"Inode(@In): Index entry reserved field is not zero. Clear it.",
	},
	{ PR_LOG_APPLY_RUNLIST_TO_DISK,
		"Inode(@In): Repaired runlist should be applied to disk",
		PR_PREEN_NOMSG,
	},
	{ PR_DIR_HAVE_RESIDENT_IA,
		"Directory(@In) has resident $INDEX_ALLOCATION.",
	},
	{ PR_ATTRLIST_LENGTH_CORRUPTED,
		"Inode(@In:@At): Attribute list length is corrupted.",
	},
	{ PR_ATTRLIST_REBUILD,
		"Inode(@In): Attribute list is corrupted. Rebuild it.",
	},
	{ PR_IDX_ENTRY_CORRUPTED,
		"Inode(@In:@IN): Index entry is corrupted, Remove it from parent(@Pn)",
	},
	{ PR_IDX_BITMAP_SIZE_MISMATCH,
		"Inode(@In): Bitmap of index allocation size are different.",
	},
	{ PR_IDX_BITMAP_MISMATCH,
		"Inode(@In): Checked index bitmap and on disk index bitmap are different.",
	},
	{ PR_CLUSTER_BITMAP_MISMATCH,
		"Inode(@In:@At): Cluster bitmap of fsck and disk are different. Apply to disk",
	},
	{ PR_ORPHANED_MFT_REPAIR,
		"Found an orphaned file(@In), try to add index entry",
	},
	{ PR_ROOT_MISSING_SYSTEM_FILE_ENTRY,
		"System file(@In) is missing from root directory(@Pn).",
	},
	{ PR_INDEX_INITIALIZE,
		"Initialize all index structure of inode(@In).",
	},
	{ PR_DIR_IDX_INITIALIZE,
		"Initialize all index structure of directory(@In).",
	},
	{ PR_BITMAP_MFT_SIZE_MISMATCH,
		"$Bitmap size(@Ad) is smaller than expected(@Sd).",
	},
	{ PR_MFTMIRR_SIZE_MISMATCH,
		"$MFTMirr size(@Ad) differs from expected(@Sd), restore the mirror.",
	},
	{ PR_MFT_SIZE_HIDES_RECORDS,
		"$MFT size(@Ad) hides in-use mft records, expected at least(@Sd).",
	},
	{ PR_MFT_SIZE_EXCEEDS_ALLOCATION,
		"$MFT size(@Ad) reaches past its allocation(@As).",
	},
	{ PR_DIR_EMPTY_IE_LENGTH_CORRUPTED,
		"Directory(@In): Length of empty entry of $INDEX_ROOT is not valid.",
	},
	{ PR_CLUSTER_DUPLICATION_FOUND,
		"Inode(@In:@At): Found cluster duplication.",
	},
	{ PR_EA_CHAIN_CORRUPTED,
		"Inode(@In): $EA chain is corrupted. Remove $EA and $EA_INFORMATION.",
	},
	{ PR_REPARSE_ATTR_CORRUPTED,
		"Inode(@In): $REPARSE_POINT data is corrupted. Remove reparse data and index.",
	},
	{ PR_REPARSE_RECALL_FLAG_MISSING,
		"Inode(@In): WSL special-file reparse point is missing the recall-on-open flag. Restore flag.",
	},
	{ PR_REPARSE_FLAG_MISMATCH,
		"Inode(@In): Reparse flag in $STANDARD_INFORMATION does not match $REPARSE_POINT presence.",
	},
	{ PR_REPARSE_ENTRY_MISSING,
		"Inode(@In): Reparse point is missing from the $Extend/$Reparse index. Add it.",
	},
	{ PR_REPARSE_ENTRY_STALE,
		"Inode(@In): $Extend/$Reparse entry is not backed by a valid reparse point. Remove it.",
	},
	{ PR_CLUSTER_BITMAP_CONSENSUS_FAIL,
		"$Bitmap: MFT scan is too unreliable to free a large number of clusters. Refusing mass-free and marking them in-use instead.",
		PR_NO_NOMSG,
	},
	{ PR_SECURE_SDS_ENTRY_CORRUPTED,
		"Inode(@In): $Secure $SDS entry header is inconsistent.",
		PR_NO_NOMSG,
	},
	{ PR_SECURE_SDS_HASH_MISMATCH,
		"Inode(@In): $Secure $SDS entry hash does not match its security descriptor.",
		PR_NO_NOMSG,
	},
	{ PR_SECURE_SDS_MIRROR_MISMATCH,
		"Inode(@In): $Secure $SDS entry differs from its backup copy.",
		PR_NO_NOMSG,
	},
	{ PR_SECURE_SII_MISMATCH,
		"Inode(@In): $Secure $SII index entry is missing or inconsistent with $SDS.",
		PR_NO_NOMSG,
	},
	{ PR_SECURE_SDH_MISMATCH,
		"Inode(@In): $Secure $SDH index entry is missing or inconsistent with $SDS.",
		PR_NO_NOMSG,
	},
	{ PR_SECURE_SDS_DESCRIPTOR_MALFORMED,
		"Inode(@In): $Secure $SDS security descriptor structure is malformed.",
		PR_NO_NOMSG,
	},
	{ PR_COMPRESSED_UNIT_CORRUPTED,
		"Inode(@In): A compression unit failed to decompress.",
		PR_NO_NOMSG,
	},
	{ PR_COMPRESSED_UNIT_SPARSED,
		"Inode(@In): Replace the corrupted compression unit with a sparse hole to salvage the file?",
	},
	{ PR_ORPHANED_MFT_OPEN_FAILURE,
		"Inode(@In) open failed. Clear MFT bitmap of inode",
		PR_PREEN_NOMSG | PR_NO_NOMSG,
	},
	{ PR_ORPHANED_MFT_CHECK_FAILURE,
		"Inode(@In) check failed. Delete orphaned NFT candidiates",
		PR_PREEN_NOMSG,
	},
	{ PR_UPCASE_CORRUPTED,
		"$UpCase table is corrupted, regenerate the default table",
	},
	{ PR_ATTRDEF_CORRUPTED,
		"$AttrDef table is corrupted, regenerate the default table",
	},
	{ PR_ATTR_INITIALIZED_SIZE_MISMATCH,
		"Inode(@In:@At): Initialized size of non resident attribute is out of range.",
	},
	{ PR_ATTR_EMPTY_DATA_STALE_RUNS,
		"Inode(@In:@At): Empty $DATA still encodes cluster runs, truncate it and make it resident.",
	},
	{ PR_MFT_USA_CORRUPTED,
		"Inode(@In): MFT record fixup header is corrupted, salvage the record.",
	},
	{ PR_MFT_LINK_COUNT_MISMATCH,
		"Inode(@In): Hard link count of MFT record differs from the number of $FILE_NAME(@Sd), fix it.",
	},
	{ PR_MFT_BAAD_RECORD,
		"Inode(@In): MFT record is marked BAAD by a torn multi sector write, salvage what it holds.",
	},
	{ PR_MFT_SEQNO_ZERO,
		"Inode(@In): MFT record has sequence number zero, restore a valid one.",
	},
	{ PR_IDX_SEQNO_ZERO,
		"Inode(@In): Index entry carries sequence number zero, rebind it to the MFT record.",
	},
	{ PR_FN_PARENT_SEQNO_ZERO,
		"Inode(@In): Parent reference of $FILE_NAME carries a stale sequence number, update it.",
	},
	{ PR_MFT_BITMAP_SIZE_MISMATCH,
		"$MFT/$BITMAP size(@Ad) doesn't cover all mft records, expected at least(@Sd). Extend it.",
	},
	{ PR_MFT_BITMAP_MISMATCH,
		"Inode(@In:@At): MFT bitmap of fsck and disk are different. Apply to disk",
	},
	{ PR_ATTR_SI_FLAG_MISMATCH,
		"Inode(@In): $STANDARD_INFORMATION flags disagree with the $DATA attribute flags. Sync them",
	},
	{ PR_ATTR_COMPRESSION_UNIT_CORRUPTED,
		"Inode(@In:@At): Compression unit of compressed attribute is invalid. Reset to standard",
	},
	{ PR_ATTR_COMPRESSED_SIZE_MISMATCH,
		"Inode(@In:@At): Compressed size of attribute doesn't match its runlist. Repair it",
	},
	{ PR_ATTR_DATA_FLAGS_CORRUPTED,
		"Inode(@In): $DATA attribute has an invalid flag combination. Normalize it",
	},
	{ PR_MFT_UNNAMED_DATA_MISSING,
		"Inode(@In): Unnamed $DATA attribute is missing. Add an empty one",
	},
	{ PR_DIR_HAVE_UNNAMED_DATA,
		"Inode(@In): Directory has an unnamed $DATA attribute. Remove it",
	},
	{ PR_MFT_SI_FIELDS_CORRUPTED,
		"Inode(@In): $STANDARD_INFORMATION fields are corrupted. Fix them",
	},
	{ PR_MFT_SI_MISSING,
		"Inode(@In): $STANDARD_INFORMATION is missing or too short. Rebuild it from $FILE_NAME",
	},
	{ PR_MFT_SECURITY_ID_DANGLING,
		"Inode(@In): security_id is not in $Secure's $SII index. Replace it with the parent's or the default one",
	},
	{ PR_MFT_USN_INVALID,
		"Inode(@In): usn points beyond the $UsnJrnl journal. Clear it",
	},
	{ PR_ATTR_FN_CORRUPTED_REMOVE,
		"Inode(@In): a $FILE_NAME attribute is corrupted. Remove it",
	},
	{ PR_ORPHANED_MFT_NO_NAME,
		"Inode(@In): orphaned record has no $FILE_NAME. Recover it to lost+found",
	},
	{ PR_ATTR_FN_NAMESPACE_INVALID,
		"Inode(@In): $FILE_NAME namespace is out of range. Reset it to Win32",
	},
	{ PR_DELETED_ORPHAN_REMOVE,
		"Inode(@In) was left in $Extend/$Deleted by an interrupted delete. Remove it.",
	},
	{ PR_FN_INDEX_ENTRY_MISSING,
		"Inode(@In): $FILE_NAME has no matching entry in its parent directory. Add it.",
		PR_PREEN_NOMSG,
	},
	{ PR_ORPHANED_EXTENT_RECORD,
		"Inode(@In): extent record is not referenced by a valid base $ATTRIBUTE_LIST. Release it.",
		PR_PREEN_NOMSG,
	},
	{ PR_NAMESPACE_WALK_INCOMPLETE,
		"Directory namespace walk was incomplete. Refusing reachability-based deletion.",
		PR_NO_NOMSG,
	},
	{ PR_NAMESPACE_RECORD_UNREACHABLE,
		"Inode(@In): allocated base record is not reachable from the root directory.",
		PR_NO_NOMSG,
	},
	{ PR_NAMESPACE_LINK_COUNT_MISMATCH,
		"Inode(@In): hard link count differs from verified directory links(@Sd). Fix it.",
		PR_PREEN_NOMSG,
	},
	{ PR_BOOT_FILE_CLUSTER_ZERO_MISSING,
		"$Boot $DATA does not map the boot sectors at cluster 0. Rebuild it",
	},
	{ PR_ATTRLIST_ENTRY_SEQNO_MISMATCH,
		"Inode(@In): $ATTRIBUTE_LIST entry has a stale sequence number for its extent record. Correct it",
	},
	{ PR_ATTRLIST_ENTRY_EXTENT_INVALID,
		"Inode(@In): $ATTRIBUTE_LIST entry names an extent record that does not belong to this file. Delete the entry",
	},
	{ PR_ATTR_TYPE_UNKNOWN,
		"Inode(@In:@At): attribute type is not defined in $AttrDef. Delete it",
	},
	{ PR_IDX_BITMAP_WITHOUT_IA,
		"Inode(@In): $I30 $BITMAP exists without $INDEX_ALLOCATION. Remove it",
	},
	{ PR_IDX_BITMAP_MISSING,
		"Inode(@In): $I30 $BITMAP is missing. Recreate it",
	},
	{ PR_IDX_IA_EMPTY,
		"Inode(@In): $I30 $INDEX_ALLOCATION has no clusters. Remove it",
	},
	{ PR_OBJID_ATTR_CORRUPTED,
		"Inode(@In): $OBJECT_ID attribute has an invalid size. Delete it",
	},
	{ PR_OBJID_ENTRY_STALE,
		"Inode(@In): $ObjId index has an entry no object id backs. Delete it",
		PR_PREEN_NOMSG,
	},
	{ PR_OBJID_ENTRY_MISSING,
		"Inode(@In): object id is missing from the $ObjId index. Insert it",
		PR_PREEN_NOMSG,
	},
	{ PR_OBJID_DUPLICATE,
		"Inode(@In): object id is already used by another file. Delete it",
	},
	{ PR_MFT_INSTANCE_DUPLICATE,
		"Inode(@In): two attributes share one instance tag. Renumber them",
	},
	{ PR_USNJRNL_RECORD_CORRUPTED,
		"$UsnJrnl $J has a corrupt change record at offset @Id. Clear the rest of its page",
	},
	{ PR_DIR_HARD_LINK,
		"Inode(@In): directory is linked from a second parent directory. Break that link",
	},
	{ PR_MFTMIRR_BOOT_LCN_MISMATCH,
		"Boot sector $MFTMirr location differs from its data at cluster @Sd. Update the boot sector",
	},
	{ PR_MFTMIRR_DATA_NOT_CONTIGUOUS,
		"$MFTMirr $DATA or the boot sector does not point to a usable mirror. Move the mirror to new clusters",
	},
	{ PR_LOGFILE_DATA_INVALID,
		"$LogFile $DATA is missing, resident or in an attribute list. Recreate it as an empty journal",
	},
	{ PR_VOLUME_INFO_MISSING,
		"$Volume has no volume information attribute. Recreate it as NTFS 3.1",
	},
	{ PR_VOLUME_VERSION_INVALID,
		"$Volume has an invalid NTFS version. Set it to 3.1",
	},
	{ PR_UPCASE_DATA_MISSING,
		"$UpCase has no data attribute. Rebuild the default table",
	},
	{ PR_UPCASE_UNREADABLE,
		"$UpCase table cannot be read. Rebuild the default table",
	},
	{ PR_UPCASE_CONTENT_CORRUPTED,
		"$UpCase table content is not a valid upcase table. Rebuild the default table",
	},
	{ PR_ATTRDEF_UNREADABLE,
		"$AttrDef table cannot be read. Rebuild the default table",
	},
	{ PR_ATTRDEF_LENGTH_INVALID,
		"$AttrDef length is not a multiple of the entry size. Rebuild the default table",
	},
	{ PR_IDX_ENTRY_DUPLICATE,
		"Inode(@In): $I30 index has two entries with the same key. Delete the second one",
	},
	{ PR_IDX_ALLOC_SIZE_NOT_BLOCKS,
		"Inode(@In): $INDEX_ALLOCATION size is not a multiple of the index block size. Truncate it to whole blocks",
	},
	{ PR_IDX_ROOT_SLACK,
		"Inode(@In): index root has unused space after its last entry. Shrink it",
	},
	{ PR_VIEW_IDX_BITMAP_MISMATCH,
		"Inode(@In): view index $BITMAP does not match the index blocks in use. Rewrite it",
	},
	{ PR_FN_DOS_NAME_EXTRA,
		"Inode(@In): has more than one DOS name(@IN). Remove this one",
		PR_PREEN_NOMSG,
	},
	{ PR_FN_DOS_NAME_OTHER_PARENT,
		"Inode(@In): DOS name(@IN) is not in the directory of its Win32 name. Remove it",
		PR_PREEN_NOMSG,
	},
	{ PR_FN_DOS_WIN32_IDENTICAL,
		"Inode(@In): DOS and Win32 names(@IN) are identical. Merge them",
		PR_PREEN_NOMSG,
	},
	{ PR_FN_WIN32_NAME_MISSING,
		"Inode(@In): DOS name(@IN) has no Win32 name. Make it Win32+DOS",
		PR_PREEN_NOMSG,
	},
	{ PR_FN_DOS_NAME_MISSING,
		"Inode(@In): Win32 name(@IN) has no DOS name. Make it POSIX",
		PR_PREEN_NOMSG,
	},
	{ PR_SECURE_SII_REBUILD,
		"Inode(@In): $Secure $SII index is missing or does not match $SDS. Rebuild it from $SDS",
	},
	{ PR_SECURE_SDS_HEADER_RESTORE,
		"Inode(@In): $Secure $SDS entry header does not match $SII. Restore it",
	},
	{ PR_SECURE_SDS_OFFSET_DROP,
		"Inode(@In): $Secure $SDS entry stores a wrong offset and has no valid copy. Remove its $SII and $SDH entries",
	},
	{ PR_SECURE_SDS_MISSING,
		"Inode(@In): $Secure $SDS stream is missing. Recreate it with the default security descriptors",
	},
	{ PR_EXTEND_NOT_DIRECTORY,
		"Inode(@In): $Extend has no directory index. Rebuild it",
	},
	{ PR_EXTEND_FILE_MISSING,
		"$Extend/@IN is missing. Create it",
	},
	{ PR_EXTEND_FILE_EXTRA,
		"Inode(@In): $Extend holds more than one @IN file. Remove the extra name",
	},
	{ PR_EXTEND_FILE_FLAGS,
		"Inode(@In): $Extend/@IN has wrong record flags or file attributes. Fix them",
	},
	{ PR_QUOTA_UNKNOWN_INDEX,
		"Inode(@In): index @IN is not a known quota index. Remove it",
	},
	{ PR_QUOTA_DEFAULTS_MISSING,
		"Inode(@In): $Quota:$Q has no default quota record. Insert it",
	},
	{ PR_QUOTA_OWNER_STALE,
		"Inode(@In): $Quota:$O entry does not match a $Q entry. Delete it",
	},
	{ PR_QUOTA_OWNER_MISSING,
		"Inode(@In): $Quota:$Q entry has no $O entry. Insert it",
	},
	{ PR_MFT_ATTR_BADLY_LINKED,
		"Inode(@In:@At): attribute record has a bad length. Truncate the attribute records from it",
	},
	{ PR_ATTR_NONRES_HEADER_CORRUPTED,
		"Inode(@In:@At): non-resident attribute header is corrupted. Delete it",
	},
	{ PR_ATTR_DUPLICATE,
		"Inode(@In:@At): attribute record is a duplicate of an earlier one. Delete it",
	},
	{ PR_MFT_ATTR_ORDER,
		"Inode(@In:@At): attribute records are out of order. Sort them",
	},
	{ PR_ATTR_NAME_NUL,
		"Inode(@In:@At): attribute name contains a NUL character. Delete the attribute",
	},
	{ PR_MFT_RECORD_NUMBER_MISMATCH,
		"Inode(@In): MFT record stores a wrong record number. Correct it",
	},
	{ PR_EA_INFO_MISMATCH,
		"Inode(@In): $EA_INFORMATION does not match $EA. Recompute it",
	},
	{ PR_SI_SPARSE_FLAG_UNUSED,
		"Inode(@In): $STANDARD_INFORMATION is flagged sparse but no stream is sparse. Clear the flag",
	},
	{ PR_BADCLUS_ADD,
		"@Sd free cluster(s) cannot be read. Add them to the Bad Clusters File",
	},
	{ PR_EXTEND_FILE_INDEX_MISSING,
		"Inode(@In): $Extend/@IN is missing a view index. Add it",
	},
	{ PR_MFTMIRR_DATA_MISPLACED,
		"$MFTMirr $DATA does not describe the mirror at cluster @Sd. Point it there",
	},
	{ PR_FN_NAME_DUPLICATE,
		"Inode(@In): name(@IN) is stored twice. Remove the copy",
		PR_PREEN_NOMSG,
	},
	{ PR_MFT_BITMAP_BIT_CLEAR,
		"Inode(@In): record is in use but its MFT bitmap bit is clear. Set it",
		PR_PREEN_NOMSG,
	},
	{ PR_LOGFILE_V2_RESET,
		"$LogFile uses version 2.0, which Linux drivers cannot read. Reset it",
		PR_PREEN_NOMSG,
	},
	{ PR_MFT_BITMAP_PADDING,
		"$MFT/$BITMAP has bits set past the last MFT record. Clear them",
		PR_PREEN_NOMSG,
	},
	{ PR_LOGFILE_TOO_SMALL,
		"$LogFile is smaller than Windows requires. Adjust its size",
	},
	{ PR_FN_PARENT_MISSING,
		"Inode(@In): a $FILE_NAME points to a directory that does not exist. Remove it",
	},
	{ PR_FN_NAME_CTRL_REMOVE,
		"Inode(@In): a file name contains control characters and the file has another name. Remove it",
	},
	{ PR_FN_NAME_CTRL_RENAME,
		"Inode(@In): its file name contains control characters. Replace them with '_'",
	},
	{ PR_INDEX_ROOT_STRAY,
		"Inode(@In): has an index root not named $I30. Remove it",
	},
	{ PR_EXTEND_MISSING,
		"$Extend is missing. Recreate it",
	},
	{ 0, },
};

static struct ntfs_problem *find_problem(problem_code_t code)
{
	int i;

	for (i = 0; problem_table[i].code; i++) {
		if (problem_table[i].code == code)
			return &problem_table[i];
	}

	return NULL;
}

static void expand_inode_expression(problem_context_t *pctx, char ch)
{
	ntfs_inode *ni = NULL;
	MFT_RECORD *m = NULL;

	if (pctx->ni)
		ni = pctx->ni;
	if (pctx->m)
		m = pctx->m;

	switch (ch) {
		case 'n':	/* inode number */
			fprintf(stderr, "%" PRIu64 "", ni ? ni->mft_no : pctx->inum);
			break;
		case 's':	/* inode allocated size ($FN allocated size) */
			fprintf(stderr, "%" PRIu64 "", ni ? ni->allocated_size :
					m ? le32_to_cpu(m->bytes_allocated) :
					pctx->asize);
			break;
		case 'd':	/* inode data size ($FN data size) */
			fprintf(stderr, "%" PRIu64 "", ni ? ni->data_size : pctx->dsize);
			break;
		case 'N':
			fprintf(stderr, "%s", pctx->filename);
			break;
		default:
			break;
	}
}

static void expand_attr_expression(problem_context_t *pctx, char ch)
{
	ntfs_attr *na = NULL;
	ATTR_RECORD *a = NULL;

	if (!pctx->na && !pctx->a)
		return;

	if (pctx->na)
		na = pctx->na;
	if (pctx->a)
		a = pctx->a;

	switch (ch) {
		case 't':	/* attribute type */
			fprintf(stderr, "%02x", na ? na->type: (int)le32_to_cpu(a->type));
			break;
		case 's':	/* attribute allocated size */
			fprintf(stderr, "%" PRIu64 "",
					na ?
					na->allocated_size :
					sle64_to_cpu(a->allocated_size));
			break;
		case 'd':	/* attribute data size */
			fprintf(stderr, "%" PRIu64 "",
					na ?
					na->data_size :
					sle64_to_cpu(a->data_size));
			break;
		default:
			break;
	}
}

static void expand_fn_expression(problem_context_t *pctx, char ch)
{
	FILE_NAME_ATTR *fn = NULL;

	if (!pctx->fn)
		return;
	fn = pctx->fn;

	switch (ch) {
		case 's':	/* index key ($FN) allocated size */
			fprintf(stderr, "%" PRIu64 "", le64_to_cpu(fn->allocated_size));
			break;
		case 'd':	/* index key ($FN) data size */
			fprintf(stderr, "%" PRIu64 "", le64_to_cpu(fn->data_size));
			break;
		default:
			break;
	}
}

static void expand_pinode_expression(problem_context_t *pctx, char ch)
{
	ntfs_index_context *ictx = NULL;

	if (!pctx->ictx)
		return;
	ictx = pctx->ictx;

	switch (ch) {
		case 'n':	/* parent inode number */
			fprintf(stderr, "%" PRIu64 "", ictx->ni->mft_no);
			break;
		default:
			break;
	}
}

static void expand_ib_expression(problem_context_t *pctx, char ch)
{
	switch (ch) {
		case 'v':	/* index block vcn */
			fprintf(stderr, "%" PRIu64 "", pctx->vcn);
			break;
		default:
			break;
	}
}

static void expand_sp_expression(problem_context_t *pctx, char ch)
{
	switch (ch) {
		case 'd':	/* related data */
			fprintf(stderr, "%" PRIu64 "", pctx->dsize);
			break;
		default:
			break;
	}
}

static void print_param_message(problem_context_t *pctx, const char *param)
{
	const char *cp;
	int i;

	if (!pctx)
		return;

	for (cp = param; *cp; cp++) {
		if (cp[0] != '@') {
			for (i = 1; cp[i]; i++)
				if (cp[i] == '@')
					break;
			fprintf(stderr, "%.*s", i, cp);
			cp += (i - 1);
			continue;
		}

		cp++;
		switch (cp[0]) {
			case 'I':	/* inode */
				cp++;
				expand_inode_expression(pctx, *cp);
				break;
			case 'A':	/* attribute */
				cp++;
				expand_attr_expression(pctx, *cp);
				break;
			case 'F':	/* index key filename */
				cp++;
				expand_fn_expression(pctx, *cp);
				break;
			case 'P':	/* parent inode */
				cp++;
				expand_pinode_expression(pctx, *cp);
				break;
			case 'a':	/* index block */
				cp++;
				expand_ib_expression(pctx, *cp);
				break;
			case 'S':	/* specific data */
				cp++;
				expand_sp_expression(pctx, *cp);
				break;
		}
	}
}

static void print_message(problem_context_t *pctx, const char *message)
{
	if (message && *message)
		print_param_message(pctx, message);
}

static void start_problem_message(void)
{
	if (fsck_step_header_open) {
		fputc('\n', stderr);
		fsck_step_header_open = FALSE;
	}
}

/* Default answer when the prompt cannot be read or is declined. */
#define NTFS_ASK_REPAIR_DEFAULT	FALSE

BOOL ntfs_ask_repair(const ntfs_volume *vol)
{
	char answer[8];

	if (NVolFsNoRepair(vol) || !NVolFsck(vol)) {
		ntfs_log_error("No\n");
		return FALSE;
	}
	if (NVolFsYesRepair(vol) || NVolFsAutoRepair(vol)) {
		ntfs_log_error("Yes\n");
		return TRUE;
	}
	if (NVolFsAskRepair(vol)) {
		do {
			ntfs_log_error(" (y/N) ");
			fflush(stderr);

			if (!fgets(answer, sizeof(answer), stdin))
				return NTFS_ASK_REPAIR_DEFAULT;
			if (strcasecmp(answer, "Y\n") == 0)
				return TRUE;
			if (strcasecmp(answer, "\n") == 0 ||
					strcasecmp(answer, "N\n") == 0)
				return FALSE;
			/* Unrecognized answer: ask again. */
		} while (1);
	}

	return NTFS_ASK_REPAIR_DEFAULT;
}

void ntfs_print_problem(ntfs_volume *vol, problem_code_t code, problem_context_t *pctx)
{
	struct ntfs_problem *p;
	int suppress = 0;
	const char *message;


	p = find_problem(code);
	if (!p) {
		ntfs_log_error("Unhandled error code (0x%x)!\n", code);
		return;
	}

	if ((p->flags & PR_PREEN_NOMSG) &&
			(vol->option_flags & NTFS_MNT_FS_PREEN_REPAIR))
		suppress++;

	if ((p->flags & PR_NO_NOMSG) &&
			(vol->option_flags & NTFS_MNT_FS_NO_REPAIR))
		suppress++;

	if (suppress)
		return;

	message = p->desc;
	start_problem_message();
	print_message(pctx, message);
	fprintf(stderr, "\n");
	fflush(stderr);
}

void ntfs_init_problem_ctx(problem_context_t *pctx, ntfs_inode *ni,
		ntfs_attr *na, ntfs_attr_search_ctx *ctx, ntfs_index_context *ictx,
		MFT_RECORD *m, ATTR_RECORD *a, FILE_NAME_ATTR *fn)
{
	if (!pctx)
		return;

	pctx->ni = ni;
	pctx->na = na;
	pctx->ctx = ctx;
	pctx->ictx = ictx;
	pctx->m = m;
	pctx->a = a;
	pctx->fn = fn;
}

BOOL ntfs_fix_problem(ntfs_volume *vol, problem_code_t code, problem_context_t *pctx)
{
	struct ntfs_problem *p;
	int suppress = 0;
	int repair = FALSE;
	const char *message;

	p = find_problem(code);
	if (!p) {
		ntfs_log_error("Unhandled error code (0x%x)!\n", code);
		return FALSE;
	}

	if ((p->flags & PR_PREEN_NOMSG) &&
			(vol->option_flags & NTFS_MNT_FS_PREEN_REPAIR)) {
		suppress++;
		repair = TRUE;
	}
	if ((p->flags & PR_NO_NOMSG) &&
			(vol->option_flags & NTFS_MNT_FS_NO_REPAIR)) {
		suppress++;
		repair = FALSE;
	}

	if (suppress)
		return repair;

	if (pctx)
		pctx->err_code = code;

	message = p->desc;
	start_problem_message();
	print_message(pctx, message);
	fprintf(stderr, " Fix it? ");
	fflush(stderr);

	/* TODO: add flags and check about all errors */
	return ntfs_ask_repair(vol);
}
