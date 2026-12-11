// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

volatile __u64 shared_value;

SEC("xdp")
int xdp_write(struct xdp_md *ctx)
{
    unsigned char *data = (void *)(long)ctx->data;
    unsigned char *data_end = (void *)(long)ctx->data_end;
    int action = XDP_ABORTED;

    if (data + 1 <= data_end) {
        data[0] = 42;
        action = XDP_PASS;
    }
    shared_value = 7;
    return action;
}

char _license[] SEC("license") = "GPL";
