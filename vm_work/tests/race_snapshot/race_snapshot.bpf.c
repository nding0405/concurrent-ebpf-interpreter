// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define compiler_barrier() asm volatile("" ::: "memory")

volatile __u64 version;
volatile __u64 payload;

SEC("xdp")
int snapshot(struct xdp_md *ctx)
{
	__u8 *data = (void *)(long)ctx->data;
	__u8 *data_end = (void *)(long)ctx->data_end;
	__u64 first, value, last;
	__u8 id;

	if (data + 4 > data_end)
		return XDP_ABORTED;
	id = data[0];
	if (id & 0x80) {
		first = version;
		compiler_barrier();
		value = payload;
		compiler_barrier();
		last = version;
		data[1] = (__u8)first;
		data[2] = (__u8)value;
		data[3] = (__u8)last;
	} else {
		version = version + 1;
		compiler_barrier();
		payload = id;
		compiler_barrier();
		version = version + 1;
	}
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
