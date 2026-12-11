// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

union shared_word {
	__u64 qword;
	__u32 words[2];
	__u16 halves[4];
	__u8 bytes[8];
};
volatile union shared_word cell;

SEC("xdp")
int mixed_width(struct xdp_md *ctx)
{
	__u8 *data = (void *)(long)ctx->data;
	__u8 *data_end = (void *)(long)ctx->data_end;
	__u64 snapshot;
	__u8 id, role;

	if (data + 16 > data_end)
		return XDP_ABORTED;
	id = data[0];
	role = id & 3;
	if (role == 0)
		cell.qword = 0x0101010101010101ULL * id;
	else if (role == 1)
		cell.bytes[0] = id;
	else if (role == 2)
		cell.halves[1] = ((__u16)id << 8) | id;
	else
		cell.words[1] = ((__u32)id << 24) | 0x005a5a00U | id;
	snapshot = cell.qword;
	data[8] = (__u8)snapshot;
	data[9] = (__u8)(snapshot >> 8);
	data[10] = (__u8)(snapshot >> 16);
	data[11] = (__u8)(snapshot >> 24);
	data[12] = (__u8)(snapshot >> 32);
	data[13] = (__u8)(snapshot >> 40);
	data[14] = (__u8)(snapshot >> 48);
	data[15] = (__u8)(snapshot >> 56);
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
