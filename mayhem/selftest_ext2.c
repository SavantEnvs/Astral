// Known-answer test for the ext2 driver on a committed mke2fs image (built with the project's normal flags).
#include "fuzz_ext2.c"
#include "fs_stubs.h"
extern int dprintf(int, const char *, ...); // not stdio.h: it clashes with the kernel printf macro
extern void *fopen(const char *, const char *);
extern size_t fread(void *, size_t, size_t, void *);

static int lookup_path(vnode_t *root, const char *path, vnode_t **out) {
	vnode_t *cur = root;
	VOP_HOLD(cur);
	char comp[256];
	while (*path) {
		size_t n = 0;
		while (path[n] && path[n] != '/')
			n++;
		memcpy(comp, path, n);
		comp[n] = '\0';
		path += n + (path[n] == '/');
		vnode_t *next = NULL;
		int e = VOP_LOOKUP(cur, comp, &next, NULL);
		VOP_RELEASE(cur);
		if (e)
			return e;
		cur = next;
	}
	*out = cur;
	return 0;
}

static int dir_has(vnode_t *dir, const char *name) {
	dent_t dents[16];
	size_t count = 0;
	if (VOP_GETDENTS(dir, dents, 16, 0, &count))
		return 0;
	for (size_t i = 0; i < count; i++)
		if (!strcmp(dents[i].d_name, name))
			return 1;
	return 0;
}

int main(void) {
	int failed = 0, passed = 0;
#define CHECK(c) do { if (c) passed++; else { failed++; dprintf(1, "FAIL: %s\n", #c); } } while (0)

	LLVMFuzzerInitialize(0, 0);
	static uint8_t file[1 << 20];
	void *f = fopen("mayhem/fuzz_ext2/testsuite/small.img", "rb");
	if (!f) {
		dprintf(1, "cannot open small.img\n");
		return 2;
	}
	size_t flen = fread(file, 1, sizeof(file), f);
	fs_stubs_setup(file, flen);
	vfs_t *vfs = NULL;
	CHECK(fs_vfsops->mount(&vfs, NULL, &backing_node, NULL) == 0);
	vnode_t *root = NULL;
	CHECK(vfs && VFS_ROOT(vfs, &root) == 0 && root);
	if (!root) {
		dprintf(1, "SELFTEST ext2 passed=%d failed=%d\n", passed, failed);
		return 1;
	}
	CHECK(root->type == V_TYPE_DIR);
	CHECK(dir_has(root, "etc") && dir_has(root, "usr") && dir_has(root, "big.txt") && dir_has(root, "lost+found"));

	vnode_t *motd = NULL;
	CHECK(lookup_path(root, "etc/motd", &motd) == 0 && motd);
	if (motd) {
		char buf[64] = { 0 };
		size_t rc = 0;
		CHECK(fs_node_read(motd, buf, sizeof(buf), 0, &rc) == 0 && rc == 6 && !memcmp(buf, "hello\n", 6));
		rc = 99;
		CHECK(fs_node_read(motd, buf, 4, 2, &rc) == 0 && rc == 4 && !memcmp(buf, "llo\n", 4));
	}

	vnode_t *link = NULL;
	CHECK(lookup_path(root, "usr/bin/m", &link) == 0 && link && link->type == V_TYPE_LINK);
	if (link) {
		char *target = NULL;
		CHECK(VOP_READLINK(link, &target, NULL) == 0 && target && !strcmp(target, "../etc/motd"));
	}

	vnode_t *big = NULL;
	CHECK(lookup_path(root, "big.txt", &big) == 0 && big);
	if (big) {
		vattr_t attr;
		memset(&attr, 0, sizeof(attr));
		CHECK(VOP_GETATTR(big, &attr, NULL) == 0 && attr.size > 16000 && attr.size < 17000);
		static char buf[20000];
		size_t rc = 0;
		CHECK(fs_node_read(big, buf, sizeof(buf), 0, &rc) == 0 && rc == attr.size);
	}

	vnode_t *missing = NULL;
	CHECK(lookup_path(root, "etc/nope", &missing) != 0);

	fs_free_all();
	dprintf(1, "SELFTEST ext2 passed=%d failed=%d\n", passed, failed);
	return failed != 0;
}
