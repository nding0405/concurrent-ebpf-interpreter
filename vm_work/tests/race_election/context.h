#define INPUT(id) { \
	.packet = (const unsigned char[64]) { id }, \
	.packet_size = 64, \
	.skb = { .mark = 42 }, \
}
static const struct input inputs[] = {
	INPUT(1), INPUT(2), INPUT(3), INPUT(4),
	INPUT(5), INPUT(6), INPUT(7), INPUT(8),
};
#undef INPUT
