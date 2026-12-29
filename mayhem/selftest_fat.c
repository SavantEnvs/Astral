// Known-answer test for the FAT driver on a committed mkfs.fat/mcopy image (built with the project's normal flags).
#include "fuzz_fat.c"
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
	void *f = fopen("mayhem/fuzz_fat/testsuite/fat12.img", "rb");
	if (!f) {
		dprintf(1, "cannot open fat12.img\n");
		return 2;
	}
	size_t flen = fread(file, 1, sizeof(file), f);
	fs_stubs_setup(file, flen);

	vfs_t *vfs = NULL;
	CHECK(fs_vfsops->mount(&vfs, NULL, &backing_node, NULL) == 0);
	vnode_t *root = NULL;
	CHECK(vfs && VFS_ROOT(vfs, &root) == 0 && root);
	if (!root) {
		dprintf(1, "SELFTEST fat passed=%d failed=%d\n", passed, failed);
		return 1;
	}
	CHECK(root->type == V_TYPE_DIR);
	CHECK(dir_has(root, "HELLO.TXT") && dir_has(root, "DIR"));

	vnode_t *hello = NULL;
	CHECK(lookup_path(root, "HELLO.TXT", &hello) == 0 && hello && hello->type == V_TYPE_REGULAR);
	if (hello) {
		char buf[64] = { 0 };
		size_t rc = 0;
		CHECK(fs_node_read(hello, buf, sizeof(buf), 0, &rc) == 0 && rc == 6 && !memcmp(buf, "hello\n", 6));
		rc = 99;
		CHECK(fs_node_read(hello, buf, 4, 2, &rc) == 0 && rc == 4 && !memcmp(buf, "llo\n", 4));
	}

	vnode_t *big = NULL;
	CHECK(lookup_path(root, "DIR/BIG.DAT", &big) == 0 && big);
	if (big) {
		vattr_t attr;
		memset(&attr, 0, sizeof(attr));
		CHECK(VOP_GETATTR(big, &attr, NULL) == 0 && attr.size == 6756);
		static char buf[8000];
		size_t rc = 0;
		CHECK(fs_node_read(big, buf, sizeof(buf), 0, &rc) == 0 && rc == 6756);
		CHECK(buf[6755] == '\n' || buf[6754] == '\n');
	}

	vnode_t *missing = NULL;
	CHECK(lookup_path(root, "DIR/NOPE", &missing) != 0);

	fs_free_all();
	dprintf(1, "SELFTEST fat passed=%d failed=%d\n", passed, failed);
	return failed != 0;
}
