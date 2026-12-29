// Host stand-ins for the kernel services the filesystem drivers (ext2, fatfs) link against, plus a
// shared driver that walks a mounted tree. The disk image is the fuzzer input; allocations made
// through the kernel allocator are tracked and released after every input.
#include <kernel/vfs.h>
#include <kernel/abc.h>
#include <kernel/slab.h>
#include <kernel/iovec.h>
#include <kernel/timekeeper.h>
#include <kernel/auth.h>
#include <kernel/mm.h>
#include <kernel/page.h>
#include <kernel/pipefs.h>
#include <kernel/init.h>
#include <util.h>
#include <errno.h>
#include <string.h>
#include "fs_stubs.h"

extern void *malloc(size_t);
extern void mayhem_real_free(void *) __asm__("free");

// ---- tracked allocator (kernel alloc/free/slab) -------------------------------------------
typedef struct hdr { struct hdr *prev, *next; size_t size; } __attribute__((aligned(16))) hdr_t;
static hdr_t head = { &head, &head, 0 };

void *alloc(size_t s) {
	hdr_t *h = malloc(sizeof(hdr_t) + s);
	if (!h)
		return NULL;
	memset(h + 1, 0, s);
	h->size = s;
	h->next = head.next; h->prev = &head;
	head.next->prev = h; head.next = h;
	return h + 1;
}
void mayhem_free(void *p) {
	if (!p)
		return;
	hdr_t *h = (hdr_t *)p - 1;
	h->prev->next = h->next; h->next->prev = h->prev;
	mayhem_real_free(h);
}
void *mayhem_realloc(void *p, size_t s) {
	void *n = alloc(s);
	if (p && n) {
		memcpy(n, p, ((hdr_t *)p - 1)->size < s ? ((hdr_t *)p - 1)->size : s);
		mayhem_free(p);
	}
	return n;
}
void fs_free_all(void) {
	while (head.next != &head)
		mayhem_free(head.next + 1);
}

scache_t *slab_newcache(size_t size, size_t alignment, bool (*ctor)(scache_t *, void *), void (*dtor)(scache_t *, void *)) {
	static scache_t caches[4];
	static int n;
	(void)alignment; (void)ctor; (void)dtor;
	caches[n].size = size;
	return &caches[n++];
}
void *slab_allocate(scache_t *cache) { return alloc(cache->size); }
void slab_free(scache_t *cache, void *addr) { (void)cache; mayhem_free(addr); }

// ---- backing device: the input image ------------------------------------------------------
uint8_t *image;
size_t image_size;

static int stub_nop(vnode_t *v) { (void)v; return 0; }
static int stub_getattr(vnode_t *v, vattr_t *a, cred_t *c) { (void)v; (void)c; memset(a, 0, sizeof(*a)); return 0; }
static vops_t backing_ops = { .lock = stub_nop, .unlock = stub_nop, .getattr = stub_getattr };
vnode_t backing_node;

// The device behaves like a disk of fixed size whose bytes past the end of the input read as zero
// (writes there are dropped): a real block device never returns a short transfer, and the drivers
// assert that it does not (fatfs_rw.c:fatfs_disk_rw_iovec), so a short read here would be a
// harness artifact rather than a driver bug.
int fs_io_limited;
static long fs_io_count;
int fs_io_exhausted(void) {
	return fs_io_limited && ++fs_io_count > FS_IO_LIMIT;
}
static size_t in_image(uintmax_t offset, size_t size) {
	if (offset >= image_size)
		return 0;
	size_t n = image_size - offset;
	return n > size ? size : n;
}
int vfs_read(vnode_t *node, void *buffer, size_t size, uintmax_t offset, size_t *bytesread, int flags) {
	(void)node; (void)flags;
	if (fs_io_exhausted())
		return EIO;
	size_t n = in_image(offset, size);
	memcpy(buffer, image + offset * (n != 0), n);
	memset((uint8_t *)buffer + n, 0, size - n);
	*bytesread = size;
	return 0;
}
int vfs_write(vnode_t *node, void *buffer, size_t size, uintmax_t offset, size_t *written, int flags) {
	(void)node; (void)flags;
	if (fs_io_exhausted())
		return EIO;
	size_t n = in_image(offset, size);
	memcpy(image + offset * (n != 0), buffer, n);
	*written = size;
	return 0;
}
int vfs_read_iovec(vnode_t *node, iovec_iterator_t *it, size_t size, uintmax_t offset, size_t *bytesread, int flags) {
	(void)node; (void)flags;
	if (fs_io_exhausted())
		return EIO;
	size_t n = in_image(offset, size);
	int e = iovec_iterator_copy_from_buffer(it, image + offset * (n != 0), n);
	if (e == 0 && size > n)
		e = iovec_iterator_memset(it, 0, size - n);
	if (e)
		return e;
	*bytesread = size;
	return 0;
}
int vfs_write_iovec(vnode_t *node, iovec_iterator_t *it, size_t size, uintmax_t offset, size_t *written, int flags) {
	(void)node; (void)flags;
	if (fs_io_exhausted())
		return EIO;
	size_t n = in_image(offset, size);
	int e = iovec_iterator_copy_to_buffer(it, image + offset * (n != 0), n);
	if (e)
		return e;
	if (size > n)
		iovec_iterator_skip(it, size - n);
	*written = size;
	return 0;
}

// ---- block cache stand-in: write-through, one buffer per block ----------------------------
typedef struct { abc_block_t **blocks; size_t count; } abc_state_t;

int abc_init(abc_t *abc, vnode_t *vnode, size_t block_size) {
	abc->backing = vnode;
	abc->block_size = block_size;
	abc_state_t *st = alloc(sizeof(*st));
	st->count = image_size / block_size + 1;
	st->blocks = alloc(st->count * sizeof(abc_block_t *));
	abc->writer = (void *)st;
	return 0;
}
int abc_get_block(abc_t *abc, uint64_t block, abc_block_t **ret) {
	abc_state_t *st = (void *)abc->writer;
	if (fs_io_exhausted() || block >= st->count)
		return EIO;
	abc_block_t *b = st->blocks[block];
	if (!b) {
		b = alloc(sizeof(*b));
		b->data = alloc(abc->block_size);
		b->block = block;
		size_t rc;
		vfs_read(abc->backing, b->data, abc->block_size, block * abc->block_size, &rc, 0);
		st->blocks[block] = b;
	}
	b->refcount++;
	*ret = b;
	return 0;
}
void abc_make_dirty(abc_t *abc, abc_block_t *block) { (void)abc; block->flags |= ABC_BLOCK_FLAGS_DIRTY; }
void abc_release_block(abc_t *abc, abc_block_t *block) {
	block->refcount--;
	if (block->flags & ABC_BLOCK_FLAGS_DIRTY) {
		size_t wc;
		vfs_write(abc->backing, block->data, abc->block_size, block->block * abc->block_size, &wc, 0);
		block->flags &= ~ABC_BLOCK_FLAGS_DIRTY;
	}
}
void abc_sync(abc_t *abc) { (void)abc; }

// ---- the rest of the services ext2.c links against ----------------------------------------
int usercopy_touser(void *u, void *k, size_t s) { memcpy(u, k, s); return 0; }
int usercopy_fromuser(void *k, void *u, size_t s) { memcpy(k, u, s); return 0; }
int usercopy_strlen(const char *s, size_t *size) { *size = strlen(s); return 0; }
int usercopy_memset(void *u, uint8_t b, size_t s) { memset(u, b, s); return 0; }

int auth_check(int scope, cred_t *cred, int actions, void *a0, void *a1, void *a2) {
	(void)scope; (void)cred; (void)actions; (void)a0; (void)a1; (void)a2;
	return 0;
}
timespec_t timekeeper_time(void) { timespec_t t = { .s = 1700000000, .ns = 0 }; return t; }
int mm_cache_sync_vnode(vnode_t *v, uintmax_t o, size_t s) { (void)v; (void)o; (void)s; return 0; }
int mm_cache_truncate(vnode_t *v, uintmax_t o) { (void)v; (void)o; return 0; }
void *mm_get_page_address(page_t *p) { (void)p; return NULL; }
int pipefs_getbinding(vnode_t *n, vnode_t **p) { (void)n; (void)p; return EINVAL; }
int vfs_advlock(vnode_t *n, int op, advlock_t *l) { (void)n; (void)op; (void)l; return 0; }
int vfs_pollstub(vnode_t *n, struct polldata *d, int e) { (void)n; (void)d; (void)e; return 0; }
void vfs_inactive(vnode_t *node) { node->ops->inactive(node); }
uint8_t util_zerobuffer[UTIL_ZEROBUFFERSIZE];
void *mm_get_physical_address(void *addr, int flags) { (void)flags; return addr; }
init_routine_t *init_routine_vfs; // the init-order dependency ext2 declares on the vfs

vfsops_t *fs_vfsops;
int vfs_register(vfsops_t *ops, char *name) { (void)name; fs_vfsops = ops; return 0; }

// ---- driver --------------------------------------------------------------------------------
int fs_budget;

int fs_node_read(vnode_t *n, void *buf, size_t size, uintmax_t off, size_t *rc) {
	iovec_t iov = { .addr = buf, .len = size };
	iovec_iterator_t it;
	iovec_iterator_init(&it, &iov, 1);
	return n->ops->read(n, &it, size, off, 0, rc, NULL);
}

void fs_visit(vnode_t *node, int depth) {
	if (fs_budget-- <= 0)
		return;
	vattr_t attr;
	memset(&attr, 0, sizeof(attr));
	VOP_GETATTR(node, &attr, NULL);
	if (node->type == V_TYPE_REGULAR) {
		static char buf[4096];
		size_t rc;
		fs_node_read(node, buf, sizeof(buf), 0, &rc);
		fs_node_read(node, buf, 100, attr.size > 50 ? attr.size - 50 : 0, &rc);
	} else if (node->type == V_TYPE_LINK) {
		char *link = NULL;
		if (VOP_READLINK(node, &link, NULL) == 0 && link)
			(void)strlen(link);
	} else if (node->type == V_TYPE_DIR && depth < 4) {
		dent_t dents[8];
		uintmax_t diroffset = 0;
		for (;;) {
			size_t count = 0;
			if (VOP_GETDENTS(node, dents, 8, diroffset, &count) || count == 0)
				break;
			for (size_t i = 0; i < count && fs_budget > 0; i++) {
				if (!strcmp(dents[i].d_name, ".") || !strcmp(dents[i].d_name, ".."))
					continue;
				vnode_t *child = NULL;
				if (VOP_LOOKUP(node, dents[i].d_name, &child, NULL) == 0 && child) {
					fs_visit(child, depth + 1);
					VOP_RELEASE(child);
				}
			}
			diroffset += count;
			if (fs_budget <= 0)
				break;
		}
	}
}


void fs_stubs_setup(const uint8_t *data, size_t size) {
	image = malloc(size ? size : 1);
	memcpy(image, data, size);
	image_size = size;
	fs_budget = 200;
	fs_io_count = 0;
	backing_node.ops = &backing_ops;
	backing_node.refcount = 1;
}

void fs_stubs_teardown(void) {
	fs_free_all();
	mayhem_real_free(image);
	image = NULL;
}

// the write side: create a file in the root, write to it, shrink it, remove it
void fs_write_probe(vnode_t *root) {
	vattr_t attr;
	memset(&attr, 0, sizeof(attr));
	attr.mode = 0644;
	vnode_t *file = NULL;
	if (VOP_CREATE(root, "mayhem.tmp", &attr, V_TYPE_REGULAR, &file, NULL) == 0 && file) {
		static char wbuf[6000];
		memset(wbuf, 'A', sizeof(wbuf));
		iovec_t iov = { .addr = wbuf, .len = sizeof(wbuf) };
		iovec_iterator_t it;
		iovec_iterator_init(&it, &iov, 1);
		size_t wc;
		file->ops->write(file, &it, sizeof(wbuf), 0, 0, &wc, NULL);
		VOP_RESIZE(file, 100, NULL);
		VOP_UNLINK(root, file, "mayhem.tmp", NULL);
		VOP_RELEASE(file);
	}
}
