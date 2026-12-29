// Known-answer test for the kernel command-line parser (built with the project's normal flags).
#include "fuzz_kernel_args.c"
extern int dprintf(int, const char *, ...); // not stdio.h: it clashes with the kernel printf macro

static int run(const char *cmdline) {
	return LLVMFuzzerTestOneInput((const uint8_t *)cmdline, strlen(cmdline));
}

int main(void) {
	int failed = 0, passed = 0;
#define CHECK(c) do { if (c) passed++; else { failed++; dprintf(1, "FAIL: %s\n", #c); } } while (0)

	run("root=/dev/sda1 loglevel=42 debug other=ignored");
	CHECK(a_str.found && a_str.value_str && !strcmp(a_str.value_str, "/dev/sda1"));
	CHECK(a_int.found && a_int.value_int == 42);
	CHECK(a_bool.found);
	CHECK(!a_str2.found);

	run("init=/bin/sh loglevel=7");
	CHECK(a_str2.found && !strcmp(a_str2.value_str, "/bin/sh"));
	CHECK(a_int.found && a_int.value_int == 7);
	CHECK(!a_str.found);
	CHECK(!a_bool.found);

	run("");
	CHECK(!a_str.found && !a_int.found && !a_bool.found && !a_str2.found);

	run("debug");
	CHECK(a_bool.found && !a_str.found);

	dprintf(1, "SELFTEST kernel_args passed=%d failed=%d\n", passed, failed);
	return failed != 0;
}
