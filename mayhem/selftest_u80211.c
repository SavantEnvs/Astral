// Known-answer test for the 802.11 receive path on committed frames (built with the project's normal flags).
#include "fuzz_u80211.c"
#include <u80211/bss_cache.h>
extern int dprintf(int, const char *, ...);
extern void *fopen(const char *, const char *);
extern size_t fread(void *, size_t, size_t, void *);
extern size_t strlen(const char *);
extern int strcmp(const char *, const char *);

static size_t load(const char *path, uint8_t *buf, size_t cap) {
	void *f = fopen(path, "rb");
	return f ? fread(buf, 1, cap, f) : 0;
}

// feed the frames of a length-prefixed seed file into a scanning device
static void feed(u80211_device_t *device, const uint8_t *data, size_t size) {
	size_t off = 0;
	while (size - off >= 2) {
		size_t len = data[off] | (data[off + 1] << 8);
		off += 2;
		u80211_process_packet(device, (void *)(data + off), len);
		off += len;
	}
}

int main(void) {
	int failed = 0, passed = 0;
#define CHECK(c) do { if (c) passed++; else { failed++; dprintf(1, "FAIL: %s\n", #c); } } while (0)

	static uint8_t frames[512];
	size_t n = load("mayhem/fuzz_u80211/testsuite/probe_response", frames, sizeof(frames));
	CHECK(n > 40);

	u80211_device_metadata_t metadata = { .mac_address = { { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 } } };
	u80211_device_t *device = NULL;
	CHECK(u80211_register_device(&metadata, &ops, NULL, &device) == 0 && device);
	CHECK(u80211_scan(device) == 0);
	u80211_host_run_work(2);
	CHECK(u80211_get_device_state(device) == U80211_DEVICE_STATE_SCANNING);

	feed(device, frames, n);
	CHECK(u80211_get_packet_count(device) == 1);
	u80211_host_run_work(64); // finish the scan: the probe response is parsed into the BSS cache
	CHECK(u80211_get_device_state(device) == U80211_DEVICE_STATE_DOWN);
	CHECK(u80211_bss_cache_get_count(device) == 1);
	u80211_mac_address_t bssid = { { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 } };
	u80211_ap_t *ap = u80211_bss_cache_find(device, &bssid);
	CHECK(ap != NULL);
	if (ap)
		u80211_ap_release(ap);
	u80211_mac_address_t other = { { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02 } };
	CHECK(u80211_bss_cache_find(device, &other) == NULL);

	// a frame that is too short to hold a header is counted but ignored
	uint8_t shortframe[4] = { 0x80, 0, 0, 0 };
	u80211_process_packet(device, shortframe, sizeof(shortframe));
	CHECK(u80211_get_packet_count(device) == 2);
	CHECK(u80211_bss_cache_get_count(device) == 1);

	u80211_unregister_device(device);
	dprintf(1, "SELFTEST u80211 passed=%d failed=%d\n", passed, failed);
	return failed != 0;
}
