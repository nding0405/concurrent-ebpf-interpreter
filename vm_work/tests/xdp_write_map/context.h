/* A 64-byte test packet and a socket-buffer mark of 42. */
static const struct input packet = {
	.packet = (const unsigned char[64]) { 0 },
	.packet_size = 64,
	.skb = { .mark = 42 },
};
