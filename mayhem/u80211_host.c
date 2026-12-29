// Host implementation of the u80211 kernel interface (kernel-src/io/net/u80211/include/u80211/kernel_interface.h).
// Locks are no-ops (the harness is single threaded). Queued work runs when the harness drains the
// queue, which stands in for the kernel's work threads; delays are ignored. Allocations are tracked
// and released after every input.
#include <stddef.h>
#include <stdint.h>
#include <u80211/kernel_interface.h>

extern void *malloc(size_t);
extern void free(void *);
extern void *memset(void *, int, size_t);

typedef struct hdr { struct hdr *prev, *next; } __attribute__((aligned(16))) hdr_t;
static hdr_t head = { &head, &head };

void *u80211_kernel_allocate(size_t size) {
	hdr_t *h = malloc(sizeof(hdr_t) + size);
	if (!h)
		return NULL;
	memset(h + 1, 0, size);
	h->next = head.next; h->prev = &head;
	head.next->prev = h; head.next = h;
	return h + 1;
}

void u80211_kernel_free(void *p) {
	if (!p)
		return;
	hdr_t *h = (hdr_t *)p - 1;
	h->prev->next = h->next; h->next->prev = h->prev;
	free(h);
}

void u80211_host_free_all(void) {
	while (head.next != &head)
		u80211_kernel_free(head.next + 1);
}

void *u80211_kernel_allocate_mutex(void) { return u80211_kernel_allocate(8); }
void u80211_kernel_free_mutex(void *m) { u80211_kernel_free(m); }
void u80211_kernel_acquire_mutex(void *m) { (void)m; }
void u80211_kernel_release_mutex(void *m) { (void)m; }
void *u80211_kernel_allocate_semaphore(unsigned int c) { (void)c; return u80211_kernel_allocate(8); }
void u80211_kernel_free_semaphore(void *s) { u80211_kernel_free(s); }
void u80211_kernel_wait_semaphore(void *s) { (void)s; }
void u80211_kernel_signal_semaphore(void *s) { (void)s; }
void *u80211_kernel_allocate_spinlock(void) { return u80211_kernel_allocate(8); }
void u80211_kernel_free_spinlock(void *s) { u80211_kernel_free(s); }
void u80211_kernel_acquire_spinlock(void *s) { (void)s; }
void u80211_kernel_release_spinlock(void *s) { (void)s; }
void *u80211_kernel_allocate_rwlock(void) { return u80211_kernel_allocate(8); }
void u80211_kernel_free_rwlock(void *l) { u80211_kernel_free(l); }
void u80211_kernel_acquire_rwlock_exclusive(void *l) { (void)l; }
void u80211_kernel_acquire_rwlock_shared(void *l) { (void)l; }
void u80211_kernel_release_rwlock_exclusive(void *l) { (void)l; }
void u80211_kernel_release_rwlock_shared(void *l) { (void)l; }
void *u80211_kernel_allocate_timer(void) { return u80211_kernel_allocate(8); }
void u80211_kernel_free_timer(void *t) { u80211_kernel_free(t); }

typedef struct {
	u80211_kernel_work_fn_t fn;
	void *context;
	int pending;
} work_t;

#define QUEUE_SIZE 256
static work_t *queue[QUEUE_SIZE];
static size_t queue_head, queue_tail;

void *u80211_kernel_allocate_work(void) { return u80211_kernel_allocate(sizeof(work_t)); }

void u80211_kernel_enqueue_work(void *work, u80211_kernel_work_fn_t function, void *context) {
	work_t *w = work;
	if (w->pending || queue_tail - queue_head >= QUEUE_SIZE)
		return;
	w->pending = 1;
	w->fn = function;
	w->context = context;
	queue[queue_tail++ % QUEUE_SIZE] = w;
}

void u80211_kernel_enqueue_delayed_work(void *work, void *timer, u80211_kernel_work_fn_t function, void *context, size_t ms) {
	(void)timer; (void)ms;
	u80211_kernel_enqueue_work(work, function, context);
}

// If work is freed while queued, drop it from the queue (the kernel cancels it).
void u80211_kernel_free_work(void *work) {
	for (size_t i = queue_head; i < queue_tail; i++)
		if (queue[i % QUEUE_SIZE] == work)
			queue[i % QUEUE_SIZE] = NULL;
	u80211_kernel_free(work);
}

// Runs queued work like the kernel's work threads would; returns how many items ran.
size_t u80211_host_run_work(size_t max) {
	size_t ran = 0;
	while (queue_head < queue_tail && ran < max) {
		work_t *w = queue[queue_head++ % QUEUE_SIZE];
		if (!w)
			continue;
		w->pending = 0;
		w->fn(w->context);
		ran++;
	}
	return ran;
}

void u80211_host_reset_work(void) { queue_head = queue_tail = 0; }

void u80211_kernel_receive_callback(u80211_device_t *device, void *buffer, size_t size) {
	(void)device; (void)buffer; (void)size;
}
