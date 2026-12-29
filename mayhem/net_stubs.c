// Host stand-ins for what the network receive path (eth.c, ipv4.c, udp.c, raw.c) links against.
// TCP and ARP are worker-thread driven in the kernel (the receive function only validates and queues
// the packet for a kernel thread), so here they are no-ops.
#include <kernel/net.h>
#include <kernel/eth.h>
#include <kernel/poll.h>
#include <kernel/auth.h>
#include <kernel/interrupt.h>
#include <kernel/init.h>
#include <kernel/raw.h>
#include <kernel/usercopy.h>
#include <ringbuffer.h>

extern void *calloc(size_t, size_t);

void *alloc(size_t s) { return calloc(1, s ? s : 1); }

init_routine_t *init_routine_devfs;

void arp_process(netdev_t *netdev, void *buffer) { (void)netdev; (void)buffer; }
void tcp_process(netdev_t *netdev, void *buffer, ipv4frame_t *ipv4frame) { (void)netdev; (void)buffer; (void)ipv4frame; }
int arp_lookup(netdev_t *netdev, uint32_t ip, mac_t *mac) { (void)netdev; (void)ip; (void)mac; return ENETUNREACH; }
netdev_t *loopback_device() { return NULL; }
netdev_t *netdev_from_minor(uint16_t minor) { (void)minor; return NULL; }

void poll_add(pollheader_t *h, polldata_t *d, int events) { (void)h; (void)d; (void)events; }
void poll_destroydesc(polldesc_t *d) { (void)d; }
int poll_dowait(polldesc_t *d, size_t t) { (void)d; (void)t; return 0; }
void poll_event(pollheader_t *h, int events) { (void)h; (void)events; }
int poll_initdesc(polldesc_t *d, size_t s) { (void)d; (void)s; return 0; }
void poll_leave(polldesc_t *d) { (void)d; }

long interrupt_raiseipl(long ipl) { (void)ipl; return 0; }
long interrupt_loweripl(long ipl) { (void)ipl; return 0; }
bool interrupt_set(bool state) { (void)state; return false; }

int auth_check(int scope, cred_t *cred, int actions, void *a0, void *a1, void *a2) {
	(void)scope; (void)cred; (void)actions; (void)a0; (void)a1; (void)a2;
	return 0;
}
int usercopy_touser(void *u, void *k, size_t s) { memcpy(u, k, s); return 0; }
int usercopy_fromuser(void *k, void *u, size_t s) { memcpy(k, u, s); return 0; }
int usercopy_strlen(const char *s, size_t *size) { *size = strlen(s); return 0; }
int usercopy_memset(void *u, uint8_t b, size_t s) { memset(u, b, s); return 0; }
void *mm_get_physical_address(void *addr, int flags) { (void)flags; return addr; }
