// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

volatile __u64 counter;

SEC("xdp")
int lost_update(struct xdp_md *ctx)
{
	__u8 *data = (void *)(long)ctx->data;
	__u8 *data_end = (void *)(long)ctx->data_end;
	__u64 before;

	if (data + 2 > data_end)
		return XDP_ABORTED;
	before = counter;
	counter = before + 1;
	data[1] = (__u8)before;
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
