// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

volatile __u64 winner;

SEC("xdp")
int elect(struct xdp_md *ctx)
{
	__u8 *data = (void *)(long)ctx->data;
	__u8 *data_end = (void *)(long)ctx->data_end;
	__u64 seen;

	if (data + 3 > data_end)
		return XDP_ABORTED;
	seen = winner;
	if (seen == 0)
		winner = data[0];
	data[1] = (__u8)seen;
	data[2] = (__u8)winner;
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
