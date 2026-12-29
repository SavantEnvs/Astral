// Harness: the FAT driver (kernel-src/fs/fat/*.c). The input is the disk image behind the block
// device. The real FAT mount runs on it (BPB checks, FAT table, root directory), then the harness
// walks the tree the way a process would (readdir with long file names, lookup, getattr, read
// every file it finds) and exercises the write side. The kernel services the driver calls are
// the stand-ins in fs_stubs.c.
#include "../kernel-src/fs/fat/fatfs.c"
#include "fs_stubs.h"

extern void kstubs_init_gs(void);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	kstubs_init_gs();
	fatfs_init();
	fs_io_limited = 1;
	return 0;
}

// fatfs_mount computes (reserved_sectors + fat_count * fat_size_16) * bytes_per_sector in int
// (fatfs.c:177/181), which overflows for most random boot sectors. That signed-overflow finding is
// already reported (mayhem/known-findings/fuzz_fat/mount-offset-overflow.img reproduces it); the
// harness skips such images so the fuzzer gets past mount instead of stopping there every time.
static int mount_offset_overflows(const uint8_t *d, size_t size) {
	if (size < 24)
		return 0;
	uint64_t bps = d[11] | d[12] << 8, reserved = d[14] | d[15] << 8, fats = d[16];
	uint64_t fat16 = d[22] | d[23] << 8;
	return (reserved + fats * fat16) * bps > 0x7fffffff;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > (2u << 20) || mount_offset_overflows(data, size))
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
