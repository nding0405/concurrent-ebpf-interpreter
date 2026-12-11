#define RUN(index) { .input = &inputs[index], .program_name = "snapshot" }
static struct invocation invocations[] = {
	RUN(0), RUN(1), RUN(2), RUN(3), RUN(4), RUN(5), RUN(6), RUN(7),
};
#undef RUN
