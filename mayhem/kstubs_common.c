// Minimal host stand-ins for the kernel services the parsers under test call into
// (panic, logging, locks, the %gs-relative current-thread pointer).
#include <stdint.h>
#include <kernel/page.h>
#include <pushlock.h>
#include <arch/context.h>

uintptr_t hhdm_base = 0;
pushlock_t printf_mutex = 0;

__attribute__((noreturn)) void _panic(char *msg, context_t *ctx) {
	(void)ctx;
	extern long write(int, const void *, unsigned long);
	extern unsigned long strlen(const char *);
	extern void abort(void);
	write(2, "kernel panic: ", 14);
	if (msg)
		write(2, msg, strlen(msg));
	write(2, "\n", 1);
	abort();
}

int printf_(const char *fmt, ...) {
	(void)fmt;
	return 0;
}

bool pushlock_try_acquire_exclusive(pushlock_t *p) { (void)p; return true; }
void pushlock_acquire_exclusive(pushlock_t *p) { (void)p; }
void pushlock_release_exclusive(pushlock_t *p) { (void)p; }
bool pushlock_try_acquire_shared(pushlock_t *p) { (void)p; return true; }
void pushlock_acquire_shared(pushlock_t *p) { (void)p; }
void pushlock_release_shared(pushlock_t *p) { (void)p; }

// The kernel reads its current thread from %gs:0. Point %gs at a zeroed block so that read is valid.
void kstubs_init_gs(void) {
	static uint64_t gsblock[512];
	extern long syscall(long, ...);
	syscall(158 /* SYS_arch_prctl */, 0x1001 /* ARCH_SET_GS */, (unsigned long)gsblock);
}
