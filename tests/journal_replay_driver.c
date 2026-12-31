// SPDX-License-Identifier: GPL-2.0-or-later
/* Exercise the production recovery engine without running later fsck repairs. */
#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "device_io.h"
#include "device.h"
#include "dir.h"
#include "logging.h"
#include "journal_replay.h"
#include "unistr.h"
#include "object_id.h"
#include "index.h"
#include "bitmap.h"
#include "reparse.h"

static struct ntfs_device_operations *original_ops;
static struct ntfs_device_operations fault_ops;
static unsigned int writes, syncs;

static unsigned long fault_at(const char *name)
{
	const char *value = getenv(name);

	return value ? strtoul(value, NULL, 10) : 0;
}

static BOOL fault_range(const char *name, s64 offset, s64 count)
{
	u64 point = fault_at(name);

	return point && (u64)offset <= point && point - offset < (u64)count;
}

/* Inject read errors after bootstrap, including the durable-tail discovery. */
static s64 fault_pread(struct ntfs_device *dev, void *buf, s64 count, s64 offset)
{
	if (fault_range("NTFSCK_REPLAY_FAIL_READ_AT", offset, count)) {
		errno = fault_at("NTFSCK_REPLAY_READ_ERRNO");
		if (!errno)
			errno = EIO;
		return -1;
	}
	if (fault_range("NTFSCK_REPLAY_SHORT_READ_AT", offset, count))
		return 0;
	return original_ops->pread(dev, buf, count, offset);
}

/* Commit faults start only after the read-only preparation has completed. */
static s64 fault_pwrite(struct ntfs_device *dev, const void *buf, s64 count, s64 offset)
{
	unsigned long fail = fault_at("NTFSCK_REPLAY_FAIL_WRITE");
	unsigned long torn = fault_at("NTFSCK_REPLAY_TORN_WRITE");
	unsigned long crash = fault_at("NTFSCK_REPLAY_CRASH_WRITE");
	BOOL restart_fail = FALSE;
	BOOL torn_target = fault_range("NTFSCK_REPLAY_TORN_TARGET_AT", offset, count);

	writes++;
	if (count >= 64 && !memcmp(buf, "RSTR", 4)) {
		le16 area, flags;

		memcpy(&area, (const u8 *)buf + 24, sizeof(area));
		if (le16_to_cpu(area) + 16 <= count) {
			memcpy(&flags, (const u8 *)buf + le16_to_cpu(area) + 14, sizeof(flags));
			restart_fail = fault_at(le16_to_cpu(flags) & 2 ?
					"NTFSCK_REPLAY_FAIL_CLEAN" : "NTFSCK_REPLAY_FAIL_DIRTY");
		}
	}
	if (crash && writes == crash)
		_exit(75);
	if ((torn && writes == torn) || torn_target)
		original_ops->pwrite(dev, buf, count / 2, offset);
	if ((fail && writes >= fail) || (torn && writes >= torn) || torn_target || restart_fail ||
			fault_range("NTFSCK_REPLAY_FAIL_TARGET_AT", offset, count)) {
		errno = EIO;
		return -1;
	}
	return original_ops->pwrite(dev, buf, count, offset);
}

static int fault_sync(struct ntfs_device *dev)
{
	unsigned long fail = fault_at("NTFSCK_REPLAY_FAIL_SYNC");

	if (fail && ++syncs >= fail) {
		errno = EIO;
		return -1;
	}
	return original_ops->sync(dev);
}

/* Build directory and hard-link fixtures with the normal library writers. */
static int fixture_name(int argc, char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *dir = NULL, *ni = NULL;
	ntfschar *name = NULL;
	int length, ret = -1;
	BOOL create = strcmp(argv[1], "--link");

	if (!vol)
		return 2;
	length = ntfs_mbstoucs(argv[argc - 1], &name);
	if (length < 0)
		goto out;
	dir = ntfs_inode_open(vol, strtoull(argv[create ? 3 : 4], NULL, 10));
	if (!dir)
		goto out;
	if (create) {
		ni = ntfs_create(dir, const_cpu_to_le32(0), name, length,
				strcmp(argv[1], "--mkdir") ? S_IFREG : S_IFDIR);
		if (!ni)
			goto out;
		printf("%"PRIu64"\n", ni->mft_no);
		ret = 0;
	} else {
		ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
		if (ni)
			ret = ntfs_link(ni, dir, name, length);
	}
out:
	free(name);
	if (ntfs_inode_close(ni))
		ret = -1;
	if (ntfs_inode_close(dir))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_files(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *dir = NULL, *ni;
	ntfschar *name = NULL;
	char buf[256];
	int i, length, count = atoi(argv[5]), ret = -1;

	if (!vol)
		return 2;
	dir = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (!dir)
		goto out;
	for (i = 0; i < count; i++) {
		snprintf(buf, sizeof(buf), "%s%03d", argv[4], i);
		length = ntfs_mbstoucs(buf, &name);
		if (length < 0)
			goto out;
		ni = ntfs_create(dir, const_cpu_to_le32(0), name, length, S_IFREG);
		free(name);
		name = NULL;
		if (!ni)
			goto out;
		printf("%"PRIu64"\n", ni->mft_no);
		if (ntfs_inode_close(ni))
			goto out;
	}
	ret = 0;
out:
	if (ntfs_inode_close(dir))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_namespace(int argc, char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *dir = NULL, *ni = NULL;
	ntfs_attr_search_ctx *ctx = NULL;
	ntfs_index_context *ictx = NULL;
	ntfschar *name = NULL, *rename = NULL;
	FILE_NAME_ATTR *fn = NULL;
	int length, ret = -1;
	BOOL indexed;

	if (!vol)
		return 2;
	length = ntfs_mbstoucs(argv[5], &name);
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	dir = ntfs_inode_open(vol, strtoull(argv[4], NULL, 10));
	if (length <= 0 || !ni || !dir)
		goto out;
	if (!strcmp(argv[1], "--delete")) {
		ret = ntfs_delete(vol, NULL, ni, dir, name, length);
		ni = dir = NULL;
		goto out;
	}
	if (argc == 8 && ntfs_mbstoucs(argv[7], &rename) != length)
		goto out;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		goto out;
	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE,
				0, NULL, 0, ctx)) {
		fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));
		if (MREF_LE(fn->parent_directory) == dir->mft_no &&
				fn->file_name_length == length &&
				!memcmp(fn->file_name, name, length * sizeof(ntfschar)))
			break;
		fn = NULL;
	}
	ictx = ntfs_index_ctx_get(dir, NTFS_INDEX_I30, 4);
	if (!fn || !ictx)
		goto out;
	indexed = !ntfs_index_lookup(fn, sizeof(*fn), ictx) &&
		MREF_LE(ictx->entry->indexed_file) == ni->mft_no;
	if (strcmp(argv[1], "--setns")) {
		if (!indexed || ntfs_index_rm(ictx) ||
				(!strcmp(argv[1], "--unname") &&
				 ntfs_attr_record_rm(ctx)))
			goto out;
		ntfs_inode_mark_dirty(dir);
		ret = 0;
		goto out;
	}
	fn->file_name_type = strtoul(argv[6], NULL, 0);
	if (rename)
		memcpy(fn->file_name, rename, length * sizeof(ntfschar));
	if (indexed) {
		ictx->entry->key.file_name.file_name_type = fn->file_name_type;
		if (rename)
			memcpy(ictx->entry->key.file_name.file_name, rename,
					length * sizeof(ntfschar));
		ntfs_index_entry_mark_dirty(ictx);
	}
	ntfs_inode_mark_dirty(ctx->ntfs_ino);
	ret = 0;
out:
	if (ictx)
		ntfs_index_ctx_put(ictx);
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	free(name);
	free(rename);
	if (ntfs_inode_close(ni))
		ret = -1;
	if (ntfs_inode_close(dir))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_unlink(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *dir = NULL, *ni = NULL;
	ntfs_attr_search_ctx *ctx = NULL;
	ntfschar *name = NULL;
	u64 inum;
	int length, ret = -1;

	if (!vol)
		return 2;
	length = ntfs_mbstoucs(argv[4], &name);
	dir = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (length < 0 || !dir)
		goto out;
	inum = ntfs_inode_lookup_by_name(dir, name, length);
	if (inum == (u64)-1)
		goto out;
	ni = ntfs_inode_open(vol, MREF(inum));
	if (!ni)
		goto out;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx || ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0,
			CASE_SENSITIVE, 0, NULL, 0, ctx) ||
			ntfs_index_remove(dir, ni, (u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset),
				le32_to_cpu(ctx->attr->value_length)))
		goto out;
	ni->mrec->flags &= ~MFT_RECORD_IN_USE;
	ntfs_inode_mark_dirty(ni);
	ret = ntfs_bitmap_clear_bit(vol->mftbmp_na, ni->mft_no);
out:
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	free(name);
	if (ntfs_inode_close(ni))
		ret = -1;
	if (ntfs_inode_close(dir))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_extent(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *ni = NULL, *extent;
	ntfs_attr_search_ctx *ctx = NULL;
	ATTR_TYPES type = cpu_to_le32(strtoul(argv[4], NULL, 0));
	const ntfschar *name = type == AT_INDEX_ROOT ? NTFS_INDEX_I30 : AT_UNNAMED;
	u32 name_len = type == AT_INDEX_ROOT ? 4 : 0;
	int ret = -1;

	if (!vol)
		return 2;
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (!ni || (!NInoAttrList(ni) && ntfs_inode_add_attrlist(ni)))
		goto out;
	ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx || ntfs_attr_lookup(type, name, name_len, CASE_SENSITIVE,
			0, NULL, 0, ctx))
		goto out;
	extent = ntfs_mft_record_alloc(vol, ni);
	if (!extent || ntfs_attr_record_move_to(ctx, extent))
		goto out;
	printf("%"PRIu64"\n", extent->mft_no);
	ret = 0;
out:
	if (ctx)
		ntfs_attr_put_search_ctx(ctx);
	if (ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_objid(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *ni = NULL;
	char guid[16];
	int i, ret = -1;

	if (!vol)
		return 2;
	for (i = 0; i < 16; i++)
		sscanf(argv[4] + 2 * i, "%2hhx", (unsigned char *)&guid[i]);
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (ni)
		ret = ntfs_set_ntfs_object_id(ni, guid, sizeof(guid), 0);
	if (ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_reparse(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfschar target[] = { const_cpu_to_le16('t'), const_cpu_to_le16('o') };
	ntfs_inode *ni;
	int ret = -1;

	if (!vol)
		return 2;
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (ni)
		ret = ntfs_reparse_set_wsl_symlink(ni, target, 2);
	if (ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_viewdel(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_index_context *ictx = NULL;
	ntfs_inode *ni;
	ntfschar *name = NULL;
	unsigned char key[64];
	int name_len, key_len, ret = -1;

	if (!vol)
		return 2;
	key_len = strlen(argv[5]) / 2;
	if (key_len > (int)sizeof(key))
		key_len = 0;
	for (int i = 0; i < key_len; i++)
		sscanf(argv[5] + 2 * i, "%2hhx", &key[i]);
	name_len = ntfs_mbstoucs(argv[4], &name);
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (ni && name_len > 0 && key_len)
		ictx = ntfs_index_ctx_get(ni, name, name_len);
	if (ictx) {
		if (!ntfs_index_lookup(key, key_len, ictx))
			ret = ntfs_index_rm(ictx);
		ntfs_index_ctx_put(ictx);
	}
	free(name);
	if (ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_addindex(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	struct {
		INDEX_ROOT ir;
		INDEX_ENTRY_HEADER end;
	} __attribute__((__packed__)) root;
	ntfs_inode *ni;
	ntfschar *name = NULL;
	int name_len, ret = -1;

	if (!vol)
		return 2;
	memset(&root, 0, sizeof(root));
	root.ir.collation_rule = COLLATION_NTOFS_ULONG;
	root.ir.index_block_size = cpu_to_le32(vol->indx_record_size);
	root.ir.clusters_per_index_block = vol->indx_record_size >>
		vol->cluster_size_bits;
	root.ir.index.entries_offset = const_cpu_to_le32(sizeof(INDEX_HEADER));
	root.ir.index.index_length = cpu_to_le32(sizeof(INDEX_HEADER) +
			sizeof(INDEX_ENTRY_HEADER));
	root.ir.index.allocated_size = root.ir.index.index_length;
	root.end.length = const_cpu_to_le16(sizeof(INDEX_ENTRY_HEADER));
	root.end.flags = INDEX_ENTRY_END;
	name_len = ntfs_mbstoucs(argv[4], &name);
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (ni && name_len > 0)
		ret = ntfs_attr_add(ni, AT_INDEX_ROOT, name, name_len,
				(u8 *)&root, sizeof(root));
	free(name);
	if (ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_rmindex(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfs_inode *ni;
	ntfs_attr *na = NULL;
	ntfschar *name = NULL;
	int name_len, ret = -1;

	if (!vol)
		return 2;
	name_len = ntfs_mbstoucs(argv[4], &name);
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (ni && name_len > 0)
		na = ntfs_attr_open(ni, AT_INDEX_ROOT, name, name_len);
	if (na) {
		ret = ntfs_attr_rm(na);
		ntfs_attr_close(na);
	}
	free(name);
	if (ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_usnjrnl(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfschar *name = NULL;
	ntfschar J[2] = { const_cpu_to_le16('$'), const_cpu_to_le16('J') };
	ntfschar MAX[4] = { const_cpu_to_le16('$'), const_cpu_to_le16('M'),
		const_cpu_to_le16('a'), const_cpu_to_le16('x') };
	ntfs_inode *dir = NULL, *ni = NULL;
	ntfs_attr *na = NULL;
	u8 max[32], page[8192];
	int length, i, ret = -1;

	if (!vol)
		return 2;
	length = ntfs_mbstoucs("$UsnJrnl", &name);
	dir = ntfs_inode_open(vol, FILE_Extend);
	if (length < 0 || !dir)
		goto out;
	ni = ntfs_create(dir, const_cpu_to_le32(0), name, length, S_IFREG);
	if (!ni)
		goto out;
	ni->flags |= FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM;
	memset(max, 0, sizeof(max));
	*(le64 *)max = cpu_to_le64(1 << 20);
	*(le64 *)(max + 8) = cpu_to_le64(1 << 16);
	if (ntfs_attr_add(ni, AT_DATA, MAX, 4, max, sizeof(max)))
		goto out;
	if (ntfs_attr_add(ni, AT_DATA, J, 2, NULL, 0))
		goto out;
	na = ntfs_attr_open(ni, AT_DATA, J, 2);
	if (!na || ntfs_attr_force_non_resident(na))
		goto out;
	memset(page, 0, sizeof(page));
	for (i = 0; i < 3; i++) {
		u8 *rec = page + i * 0x50 + (i == 2 ? 4096 - 0xa0 : 0);
		s64 usn = rec - page;

		*(le32 *)rec = cpu_to_le32(0x50);
		*(le16 *)(rec + 4) = cpu_to_le16(2);
		*(le64 *)(rec + 8) = cpu_to_le64(MK_MREF(5, 5));
		*(le64 *)(rec + 0x10) = cpu_to_le64(MK_MREF(5, 5));
		*(sle64 *)(rec + 0x18) = cpu_to_sle64(usn);
		*(le16 *)(rec + 0x38) = cpu_to_le16(8);
		*(le16 *)(rec + 0x3a) = cpu_to_le16(0x3c);
		memcpy(rec + 0x3c, "n\0a\0m\0e\0", 8);
	}
	*(le32 *)(page + 4096) = cpu_to_le32(0x50);
	*(le16 *)(page + 4096 + 4) = cpu_to_le16(2);
	*(sle64 *)(page + 4096 + 0x18) = cpu_to_sle64(4096);
	*(le16 *)(page + 4096 + 0x38) = cpu_to_le16(8);
	*(le16 *)(page + 4096 + 0x3a) = cpu_to_le16(0x3c);
	memcpy(page + 4096 + 0x3c, "n\0a\0m\0e\0", 8);
	if (ntfs_attr_pwrite(na, 0, sizeof(page), page) != sizeof(page))
		goto out;
	printf("%"PRIu64"\n", ni->mft_no);
	ret = 0;
out:
	if (na)
		ntfs_attr_close(na);
	free(name);
	if (ni && ntfs_inode_close(ni))
		ret = -1;
	if (dir && ntfs_inode_close(dir))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

static int fixture_fill_attrlist(char **argv)
{
	ntfs_volume *vol = ntfs_mount(argv[2], 0);
	ntfschar pad[3] = { const_cpu_to_le16('p'), const_cpu_to_le16('a'),
		const_cpu_to_le16('d') };
	ntfs_inode *ni = NULL;
	ntfs_attr *na = NULL;
	u8 *buf = NULL;
	int ret = -1;
	u32 room;

	if (!vol)
		return 2;
	ni = ntfs_inode_open(vol, strtoull(argv[3], NULL, 10));
	if (!ni)
		goto out;
	na = ntfs_attr_open(ni, AT_ATTRIBUTE_LIST, AT_UNNAMED, 0);
	if (!na || ntfs_attr_force_non_resident(na))
		goto out;
	ntfs_attr_close(na);
	na = NULL;
	if (ntfs_inode_sync(ni))
		goto out;
	room = le32_to_cpu(ni->mrec->bytes_allocated) -
		le32_to_cpu(ni->mrec->bytes_in_use);
	if (room < 64)
		goto out;
	room = (room - 40) & ~7;
	buf = calloc(1, room);
	if (!buf || ntfs_attr_add(ni, AT_DATA, pad, 3, buf, room - 8))
		goto out;
	ret = 0;
out:
	free(buf);
	if (na)
		ntfs_attr_close(na);
	if (ni && ntfs_inode_close(ni))
		ret = -1;
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}

int main(int argc, char **argv)
{
	struct ntfs_device *dev;
	struct ntfs_journal_replay *plan = NULL;
	ntfs_volume *vol;
	int ret;

	if ((argc == 5 && (!strcmp(argv[1], "--mkdir") ||
				!strcmp(argv[1], "--mkfile"))) ||
			(argc == 6 && !strcmp(argv[1], "--link")))
		return fixture_name(argc, argv);
	if ((argc == 7 || argc == 8) && !strcmp(argv[1], "--setns"))
		return fixture_namespace(argc, argv);
	if (argc == 6 && (!strcmp(argv[1], "--delete") ||
				!strcmp(argv[1], "--unname") ||
				!strcmp(argv[1], "--unindex")))
		return fixture_namespace(argc, argv);
	if (argc == 6 && !strcmp(argv[1], "--files"))
		return fixture_files(argv);
	if (argc == 5 && !strcmp(argv[1], "--extent"))
		return fixture_extent(argv);
	if (argc == 5 && !strcmp(argv[1], "--objid"))
		return fixture_objid(argv);
	if (argc == 4 && !strcmp(argv[1], "--fillal"))
		return fixture_fill_attrlist(argv);
	if (argc == 5 && !strcmp(argv[1], "--unlink"))
		return fixture_unlink(argv);
	if (argc == 5 && !strcmp(argv[1], "--rmindex"))
		return fixture_rmindex(argv);
	if (argc == 5 && !strcmp(argv[1], "--addindex"))
		return fixture_addindex(argv);
	if (argc == 6 && !strcmp(argv[1], "--viewdel"))
		return fixture_viewdel(argv);
	if (argc == 4 && !strcmp(argv[1], "--reparse"))
		return fixture_reparse(argv);
	if (argc == 3 && !strcmp(argv[1], "--usnjrnl"))
		return fixture_usnjrnl(argv);
	if (argc != 2)
		return 2;
	ntfs_log_set_handler(ntfs_log_handler_outerr);
	dev = ntfs_device_alloc(argv[1], 0, &ntfs_device_default_io_ops, NULL);
	if (!dev)
		return 2;
	vol = ntfs_volume_startup(dev, NTFS_MNT_RDONLY);
	if (!vol) {
		ntfs_device_free(dev);
		return 2;
	}
	original_ops = dev->d_ops;
	fault_ops = *original_ops;
	fault_ops.pread = fault_pread;
	fault_ops.pwrite = fault_pwrite;
	fault_ops.sync = fault_sync;
	dev->d_ops = &fault_ops;
	ret = ntfs_journal_replay_prepare(vol, &plan);
	if (ret == 1) {
		ret = dev->d_ops->close(dev);
		NDevClearReadOnly(dev);
		if (!ret)
			ret = (dev->d_ops->open)(dev, O_RDWR);
		if (!ret) {
			NVolClearReadOnly(vol);
			ret = ntfs_journal_replay_commit(plan);
		}
	}
	dev->d_ops = original_ops;
	ntfs_journal_replay_free(plan);
	errno = 0;
	if (ntfs_umount(vol, FALSE))
		ret = -1;
	return ret ? 1 : 0;
}
