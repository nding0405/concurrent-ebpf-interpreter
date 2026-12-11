// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

volatile __u64 x;
volatile __u64 y;

SEC("xdp")
int store_buffer(struct xdp_md *ctx)
{
	__u8 *data = (void *)(long)ctx->data;
	__u8 *data_end = (void *)(long)ctx->data_end;
	__u64 observed;

	if (data + 2 > data_end)
		return XDP_ABORTED;
	if (data[0] == 0) {
		x = 1;
		observed = y;
	} else {
		y = 1;
		observed = x;
	}
	data[1] = (__u8)observed;
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
