// Known-answer test for the initrd tar unpacker (built with the project's normal flags).
#include "fuzz_initrd.c"
extern int dprintf(int, const char *, ...); // not stdio.h: it clashes with the kernel printf macro

static unsigned char tar[8192];
static size_t tarlen;

static void put_entry(const char *name, char type, const char *data, size_t size, const char *link) {
	unsigned char *h = tar + tarlen;
	memset(h, 0, 512);
	strcpy((char *)h, name);
	strcpy((char *)h + 100, "0000755");
	strcpy((char *)h + 108, "0000000");
	strcpy((char *)h + 116, "0000000");
	snprintf((char *)h + 124, 12, "%011zo", size);
	strcpy((char *)h + 136, "00000000000");
	h[156] = type;
	if (link)
		strcpy((char *)h + 157, link);
	memcpy(h + 257, "ustar", 6);
	memcpy(h + 263, "00", 2);
	tarlen += 512;
	if (size) {
		memcpy(tar + tarlen, data, size);
		tarlen += (size + 511) / 512 * 512;
	}
}

int main(void) {
	int failed = 0, passed = 0;
	kstubs_init_gs();
#define CHECK(c) do { if (c) passed++; else { failed++; dprintf(1, "FAIL: %s\n", #c); } } while (0)

	put_entry("etc", '5', 0, 0, 0);
	put_entry("etc/motd", '0', "hello\n", 6, 0);
	put_entry("bin/sh", '2', 0, 0, "/usr/bin/dash");
	LLVMFuzzerTestOneInput(tar, tarlen);

	// dir, file, its data, symlink
	CHECK(vfs_log_count == 4);
	CHECK(vfs_log[0].op == 'd' && !strcmp(vfs_log[0].name, "etc"));
	CHECK(vfs_log[1].op == 'f' && !strcmp(vfs_log[1].name, "etc/motd"));
	CHECK(vfs_log[2].op == 'w' && vfs_log[2].size == 6 && vfs_log[2].sum == 'h' + 'e' + 'l' + 'l' + 'o' + '\n');
	CHECK(vfs_log[3].op == 's' && !strcmp(vfs_log[3].name, "bin/sh"));

	// an empty archive creates nothing
	LLVMFuzzerTestOneInput((const uint8_t *)"", 0);
	CHECK(vfs_log_count == 0);

	dprintf(1, "SELFTEST initrd passed=%d failed=%d\n", passed, failed);
	return failed != 0;
}
