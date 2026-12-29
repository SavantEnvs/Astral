// Harness: the initrd (ustar tar) unpacker, kernel-src/fs/initrd.c, with the real
// initrd_unpack() reading the input as the limine "/initrd" module. The vfs calls it makes to
// populate the root filesystem are served by a tiny stand-in that touches the names and data.
#include "../kernel-src/fs/initrd.c"
// (no libc headers: they clash with the kernel's own uid_t/gid_t/timer_t typedefs)
extern void *aligned_alloc(size_t, size_t);
extern void *calloc(size_t, size_t);
extern void free(void *);

void kstubs_init_gs(void);

vnode_t *vfsroot;

static int stub_nop(vnode_t *v) { (void)v; return 0; }
static vops_t stub_ops = { .lock = stub_nop, .unlock = stub_nop };

// What the stand-in vfs was asked to do, in order (used by mayhem/selftest_initrd.c).
struct vfs_record { char op; char name[64]; size_t size; unsigned sum; };
struct vfs_record vfs_log[16];
int vfs_log_count;

static void record(char op, const char *name, size_t size, unsigned sum) {
	if (vfs_log_count < 16) {
		struct vfs_record *r = &vfs_log[vfs_log_count];
		r->op = op;
		strncpy(r->name, name, sizeof(r->name) - 1);
		r->name[sizeof(r->name) - 1] = '\0';
		r->size = size;
		r->sum = sum;
	}
	vfs_log_count++;
}

static void touch_path(const char *p) {
	volatile char sink = 0;
	for (; *p; p++)
		sink ^= *p;
	(void)sink;
}

void vfs_inactive(vnode_t *node) { free(node); }

int vfs_create(vnode_t *ref, char *path, vattr_t *attr, int type, vnode_t **node) {
	(void)ref; (void)attr; (void)type;
	touch_path(path);
	record(type == V_TYPE_DIR ? 'd' : 'f', path, 0, 0);
	if (node) {
		vnode_t *n = calloc(1, sizeof(*n));
		n->ops = &stub_ops;
		n->refcount = 1;
		*node = n;
	}
	return 0;
}

int vfs_write(vnode_t *node, void *buffer, size_t size, uintmax_t offset, size_t *written, int flags) {
	(void)node; (void)offset; (void)flags;
	volatile char sink = 0;
	unsigned sum = 0;
	for (size_t i = 0; i < size; i++) {
		sink ^= ((char *)buffer)[i]; // a real fs copies the data out of the initrd
		sum += (unsigned char)((char *)buffer)[i];
	}
	(void)sink;
	record('w', "", size, sum);
	*written = size;
	return 0;
}

int vfs_link(vnode_t *destref, char *destpath, vnode_t *linkref, char *linkpath, int type, vattr_t *attr) {
	(void)destref; (void)linkref; (void)type; (void)attr;
	touch_path(destpath);
	touch_path(linkpath);
	record(type == V_TYPE_LINK ? 's' : 'h', linkpath, 0, 0);
	return 0;
}

void mm_force_free_page(void *address, size_t count) { (void)address; (void)count; }

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	kstubs_init_gs();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > (1 << 20))
		return -1;
	// the module is page aligned and page padded; a well-formed tar ends in zero blocks
	size_t cap = ROUND_UP(size, PAGE_SIZE) + PAGE_SIZE;
	void *mod = aligned_alloc(PAGE_SIZE, cap);
	memset(mod, 0, cap);
	memcpy(mod, data, size);

	static struct limine_file file;
	static struct limine_file *files[1];
	static struct limine_module_response resp;
	static char path[] = "/initrd";
	file.address = mod;
	file.size = cap;
	file.path = path;
	files[0] = &file;
	resp.module_count = 1;
	resp.modules = files;
	modreq.response = &resp;

	vnode_t root = { .ops = &stub_ops, .refcount = 1 };
	vfsroot = &root;
	vfs_log_count = 0;

	initrd_unpack();
	free(mod);
	return 0;
}
