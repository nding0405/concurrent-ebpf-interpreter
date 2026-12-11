// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("socket")
int default_program(void)
{
	return 42;
}

char _license[] SEC("license") = "GPL";
