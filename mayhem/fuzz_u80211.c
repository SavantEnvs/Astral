// Harness: the 802.11 stack's receive path (kernel-src/io/net/u80211). The input is a sequence of
// radio frames, each prefixed with its 16-bit little-endian length (the way a NIC driver hands them
// over, one buffer per frame), fed to the real u80211_process_packet() of a device that is
// scanning, so beacons/probe responses, management frames and data frames all reach their parsers.
// Work the stack queues (scan steps, timeouts) runs between frames, standing in for its work thread.
#include <stdint.h>
#include <stddef.h>
#include <u80211/u80211.h>
#include <u80211/kernel_interface.h>

extern void *malloc(size_t);
extern void free(void *);
extern void *memcpy(void *, const void *, size_t);
extern void u80211_host_free_all(void);
extern size_t u80211_host_run_work(size_t max);
extern void u80211_host_reset_work(void);

static int op_alloc_tx(void *drv, size_t size, u80211_tx_buffer_descriptor_t *d) {
	(void)drv;
	d->data = malloc(size);
	d->size = size;
	d->current_offset = size;
	return d->data ? 0 : U80211_STATUS_ENOMEM;
}
static int op_free_tx(void *drv, u80211_tx_buffer_descriptor_t *d) { (void)drv; free(d->data); d->data = NULL; return 0; }
static int op_transmit(void *drv, u80211_tx_buffer_descriptor_t *d, const u80211_transmit_options_t *o) {
	(void)drv; (void)o;
	free(d->data);
	d->data = NULL;
	return 0;
}
static int op_set_channel(void *drv, int channel) { (void)drv; (void)channel; return 0; }
static int op_set_key(void *drv, const u80211_key_t *key) { (void)drv; (void)key; return 0; }
static int op_del_key(void *drv, uint8_t index, const u80211_mac_address_t *peer, uint32_t flags) {
	(void)drv; (void)index; (void)peer; (void)flags;
	return 0;
}

static const u80211_device_ops_t ops = {
	.allocate_tx_buffer = op_alloc_tx,
	.free_tx_buffer = op_free_tx,
	.transmit = op_transmit,
	.set_channel = op_set_channel,
	.set_key = op_set_key,
	.del_key = op_del_key,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > 16384)
		return -1;

	u80211_device_metadata_t metadata = { .mac_address = { { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 } } };
	for (int i = 0; i < 16; i++)
		metadata.rate_bitmap[i] = 0xff;
	u80211_device_t *device = NULL;
	if (u80211_register_device(&metadata, &ops, NULL, &device) != 0)
		return 0;

	u80211_scan(device);
	u80211_host_run_work(2); // start the scan: the device now accepts beacons and probe responses

	size_t off = 0;
	while (size - off >= 2) {
		size_t len = data[off] | (data[off + 1] << 8);
		off += 2;
		if (len > size - off)
			len = size - off;
		// the driver's receive buffer is exactly the frame
		uint8_t *frame = malloc(len ? len : 1);
		memcpy(frame, data + off, len);
		u80211_process_packet(device, frame, len);
		free(frame);
		off += len;
		u80211_host_run_work(4);
	}

	u80211_host_run_work(64); // let the scan finish and be cleaned up
	u80211_unregister_device(device);
	u80211_host_reset_work();
	u80211_host_free_all();
	return 0;
}
