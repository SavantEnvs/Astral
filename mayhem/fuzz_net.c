// Harness: the network receive path. A fuzzed ethernet frame goes into the real eth_process() of a
// NIC with a known MAC and IP, which parses the ethernet and IPv4 headers (checksum, fragments,
// lengths) and hands UDP datagrams to the real UDP receive code with a socket listening on every
// port (and to raw sockets). TCP and ARP are queued to kernel threads in the kernel and are
// no-ops in net_stubs.c. Seeds carry valid MAC/IP checksums; the harness never fixes them up.
#include "../kernel-src/io/net/udp.c"
#include <kernel/eth.h>

extern void *aligned_alloc(size_t, size_t);
extern void *malloc(size_t);
extern void free(void *);
extern void kstubs_init_gs(void);

static netdev_t netdev = {
	.mac = { { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 } },
	.mtu = 1500,
	.ip = 0x0a000002, // 10.0.0.2
	.flags = NETDEV_FLAGS_UP | NETDEV_FLAGS_RUNNING,
};
static udpsocket_t sock;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	kstubs_init_gs();
	// a UDP socket bound to every port, as if a service listened on each
	ringbuffer_init(&sock.ringbuffer, SOCKET_BUFFER);
	for (int i = 0; i < 65536; i++)
		ports[i] = &sock.socket;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > 9000)
		return -1;
	// the NIC driver hands over a buffer of exactly the received length
	uint8_t *frame = malloc(size ? size : 1);
	memcpy(frame, data, size);

	eth_process(&netdev, frame, size);

	// the application drained its socket
	ringbuffer_truncate(&sock.ringbuffer, RINGBUFFER_DATACOUNT(&sock.ringbuffer));
	free(frame);
	return 0;
}
