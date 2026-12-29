// Harness: the kernel command-line parser (kernel-src/sys/kernel_args.c), the real
// kernel_arguments_parse() fed an arbitrary command line, exactly as limine hands it over.
// The .c file is included so per-input state (the static `allocated` cursor) can be reset.
#include "../kernel-src/sys/kernel_args.c"

static kernel_argument_t a_str = { .key = "root", .type = KERNEL_ARGUMENT_TYPE_STR };
static kernel_argument_t a_int = { .key = "loglevel", .type = KERNEL_ARGUMENT_TYPE_INT };
static kernel_argument_t a_bool = { .key = "debug", .type = KERNEL_ARGUMENT_TYPE_BOOL };
static kernel_argument_t a_str2 = { .key = "init", .type = KERNEL_ARGUMENT_TYPE_STR };
// Stand-in for the linker-collected `.kernel_arguments` section (start/end symbols).
kernel_argument_t *kernel_arguments[4] = { &a_str, &a_int, &a_bool, &a_str2 };
__asm__(".globl kernel_arguments_end\n.set kernel_arguments_end, kernel_arguments + 32");

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static char cmdline[8192];
	static struct limine_file file;
	static struct limine_executable_file_response resp;
	if (size >= sizeof(cmdline))
		return -1;
	memcpy(cmdline, data, size);
	cmdline[size] = '\0'; // limine hands the kernel a C string
	file.string = cmdline;
	resp.executable_file = &file;
	executable_file_request.response = &resp;

	// reset the per-boot state: one input = one boot
	allocated = 0;
	kernel_argument_t *all[] = { &a_str, &a_int, &a_bool, &a_str2 };
	for (int i = 0; i < 4; i++) {
		all[i]->found = false;
		all[i]->value_int = 0;
	}

	kernel_arguments_parse();
	return 0;
}
