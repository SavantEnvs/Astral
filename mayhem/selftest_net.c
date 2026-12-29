// Known-answer test for the network receive path on committed frames (built with the project's normal flags).
#include "fuzz_net.c"
extern int dprintf(int, const char *, ...); // not stdio.h: it clashes with the kernel printf macro
extern void *fopen(const char *, const char *);
extern size_t fread(void *, size_t, size_t, void *);

static size_t load(const char *path, uint8_t *buf, size_t cap) {
	void *f = fopen(path, "rb");
	return f ? fread(buf, 1, cap, f) : 0;
}

static size_t queued(void) { return RINGBUFFER_DATACOUNT(&sock.ringbuffer); }

int main(void) {
	int failed = 0, passed = 0;
#define CHECK(c) do { if (c) passed++; else { failed++; dprintf(1, "FAIL: %s\n", #c); } } while (0)

	LLVMFuzzerInitialize(0, 0);
	uint8_t pkt[256];
	size_t n = load("mayhem/fuzz_net/testsuite/udp_unicast", pkt, sizeof(pkt));
	CHECK(n == 14 + 20 + 8 + 12);

	// a valid datagram for our MAC and IP is delivered to the socket on its port
	eth_process(&netdev, pkt, n);
	CHECK(queued() == sizeof(dataheader_t) + 12);
	dataheader_t header;
	char payload[13] = { 0 };
	CHECK(ringbuffer_read(&sock.ringbuffer, &header, sizeof(header)) == sizeof(header));
	CHECK(header.peer == 0x0a000001 && header.srcport == 5000 && header.length == 12);
	CHECK(ringbuffer_read(&sock.ringbuffer, payload, 12) == 12 && !strcmp(payload, "hello, world"));
	CHECK(queued() == 0);

	// bad IPv4 header checksum: dropped
	pkt[14 + 8] ^= 1; // ttl
	eth_process(&netdev, pkt, n);
	CHECK(queued() == 0);
	pkt[14 + 8] ^= 1;

	// not for our MAC: dropped
	pkt[0] ^= 0x10;
	eth_process(&netdev, pkt, n);
	CHECK(queued() == 0);
	pkt[0] ^= 0x10;

	// truncated frame: dropped
	eth_process(&netdev, pkt, 30);
	CHECK(queued() == 0);

	// broadcast frame and broadcast IP address: delivered
	n = load("mayhem/fuzz_net/testsuite/udp_broadcast", pkt, sizeof(pkt));
	eth_process(&netdev, pkt, n);
	CHECK(queued() == sizeof(dataheader_t) + 12);

	// a non-IP, non-ARP ethertype: nothing queued
	ringbuffer_truncate(&sock.ringbuffer, queued());
	n = load("mayhem/fuzz_net/testsuite/ipv6_other", pkt, sizeof(pkt));
	eth_process(&netdev, pkt, n);
	CHECK(queued() == 0);

	dprintf(1, "SELFTEST net passed=%d failed=%d\n", passed, failed);
	return failed != 0;
}
