// Harness: the ext2 driver (kernel-src/fs/ext2.c). The input is the disk image behind the block
// device. The real ext2 mount runs on it, then the harness walks the tree the way a process
// would (readdir, lookup, getattr, readlink, read every entry it finds) and exercises the write
// side. The kernel services the driver calls are the stand-ins in fs_stubs.c.
#include "../kernel-src/fs/ext2.c"
#include "fs_stubs.h"

extern void kstubs_init_gs(void);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	kstubs_init_gs();
	ext2_init();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > (2u << 20))
		return -1;
	fs_stubs_setup(data, size);

	vfs_t *vfs = NULL;
	if (fs_vfsops->mount(&vfs, NULL, &backing_node, NULL) == 0) {
		vnode_t *root = NULL;
		if (VFS_ROOT(vfs, &root) == 0 && root) {
			fs_visit(root, 0);
			fs_write_probe(root);
		}
		VFS_SYNC(vfs);
	}

	fs_stubs_teardown();
	return 0;
}
