#define INPUT(role) { \
	.packet = (const unsigned char[64]) { role }, \
	.packet_size = 64, \
	.skb = { .mark = 42 }, \
}
static const struct input inputs[] = {
	INPUT(0), INPUT(1), INPUT(0), INPUT(1),
	INPUT(0), INPUT(1), INPUT(0), INPUT(1),
};
#undef INPUT
