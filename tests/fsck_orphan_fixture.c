/* SPDX-License-Identifier: GPL-2.0 */
/* Remove one directory link while leaving its file record and data intact. */
#include "config.h"
#include <stdio.h>
#include "volume.h"
#include "dir.h"
#include "index.h"

int main(int argc, char **argv)
{
	ntfs_volume *vol;
	ntfs_inode *root, *file;
	ntfs_attr_search_ctx *ctx;
	ATTR_RECORD *attr;
	FILE_NAME_ATTR *name;
	int ret = 1;

	if (argc != 3)
		return 2;
	vol = ntfs_mount(argv[1], NTFS_MNT_NONE);
	if (!vol)
		return 1;
	root = ntfs_inode_open(vol, FILE_root);
	file = ntfs_pathname_to_inode(vol, NULL, argv[2]);
	if (!root || !file)
		goto close_inodes;
	ctx = ntfs_attr_get_search_ctx(file, NULL);
	if (!ctx)
		goto close_inodes;
	if (ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, CASE_SENSITIVE, 0,
				NULL, 0, ctx))
		goto close_context;
	attr = ctx->attr;
	name = (FILE_NAME_ATTR *)((u8 *)attr + le16_to_cpu(attr->value_offset));
	ret = ntfs_index_remove(root, file, name,
			le32_to_cpu(attr->value_length));
close_context:
	ntfs_attr_put_search_ctx(ctx);
close_inodes:
	if (file && ntfs_inode_close(file))
		ret = 1;
	if (root && ntfs_inode_close(root))
		ret = 1;
	if (ntfs_umount(vol, FALSE))
		ret = 1;
	return ret;
}
