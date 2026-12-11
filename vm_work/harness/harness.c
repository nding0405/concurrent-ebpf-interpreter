#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <err.h>
#include <linux/if_ether.h>
#include <omp.h>
#include <stdlib.h>
#include <unistd.h>

struct input {
	const unsigned char *packet;
	unsigned int packet_size;
	struct __sk_buff skb;
};
struct invocation {
	const struct input *input;
	const char *program_name;
	struct bpf_program *program;
	size_t program_id;
	struct bpf_test_run_opts test;
	pid_t tid;
};
#include "context.h"
#include "invocation.h"
#define CHECK(expr) do { if (!(expr)) err(1, "%s", #expr); } while (0)

enum { invocation_count = sizeof(invocations) / sizeof(*invocations) };
static const struct input empty_frame = { .packet = (unsigned char[ETH_HLEN]){}, .packet_size = ETH_HLEN };

struct output {
	FILE *text, *raw;
	const char *header_indent, *byte_indent;
};

/* Program dumps supply a separate binary image. Packets and maps use the displayed bytes. */
static void write_bytes(const struct output *out, const unsigned char *data, size_t n, const void *raw_image) {
	if (out->raw) CHECK(fwrite(raw_image ? raw_image : data, 1, n, out->raw) == n);
	for (size_t i = 0; i < n; i++) {
		fprintf(out->text, "%s%02x", i % 16 ? " " : out->byte_indent, data[i]);
		if (i % 16 == 15 || i + 1 == n) fputc('\n', out->text);
	}
}

static void write_maps(const struct output *out, struct bpf_object *obj) {
	struct bpf_map *map;
	bpf_object__for_each_map(map, obj) {
		struct bpf_map_info info = {};
		__u32 len = sizeof(info);
		int fd = bpf_map__fd(map);
		CHECK(!bpf_obj_get_info_by_fd(fd, &info, &len));
		fprintf(out->text, "%sMap %u type=%u key_size=%u value_size=%u max_entries=%u flags=%u\n",
			out->header_indent, info.id, info.type, info.key_size, info.value_size, info.max_entries, info.map_flags);
		unsigned char *value = malloc(info.value_size);
		CHECK(value);
		for (__u32 key = 0; key < info.max_entries; key++) {
			CHECK(!bpf_map_lookup_elem(fd, &key, value));
			write_bytes(out, value, info.value_size, NULL);
		}
		free(value);
	}
}

/* The first query sizes the buffers. The second reads the instructions and referenced map IDs. */
static void write_program(const struct output *out, struct bpf_program *prog) {
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	int fd = bpf_program__fd(prog);
	CHECK(!bpf_obj_get_info_by_fd(fd, &info, &len));
	size_t n = info.xlated_prog_len;
	unsigned char *code = calloc(2, n);
	__u32 count = info.nr_map_ids, *ids = calloc(count, sizeof(*ids));
	CHECK(code && (ids || !count));
	info = (struct bpf_prog_info){ .xlated_prog_len = n, .xlated_prog_insns = (uintptr_t)code,
		.vbpf_raw_insns = (uintptr_t)(code + n), .nr_map_ids = count, .map_ids = (uintptr_t)ids };
	len = sizeof(info);
	CHECK(!bpf_obj_get_info_by_fd(fd, &info, &len));
	if (!n || !info.xlated_prog_insns) errx(1, "Bytecode unavailable for %s", bpf_program__name(prog));
	fprintf(out->text, "%sProgram map IDs", out->header_indent);
	for (__u32 i = 0; i < count; i++) fprintf(out->text, " %u", ids[i]);
	fprintf(out->text, "%s\n%sBytecode (%zu bytes)\n", count ? "" : "  none", out->header_indent, n);
	write_bytes(out, code, n, code + n);
	free(ids);
	free(code);
}

/* Bind suite programs and give each invocation its own packet output buffer. */
static void prepare_invocations(struct bpf_object *suite, const char *suite_path) {
	for (size_t i = 0; i < invocation_count; i++) {
		struct invocation *v = &invocations[i];
		const struct input *input = v->input ? v->input : &empty_frame;
		v->program = bpf_object__find_program_by_name(suite, v->program_name);
		if (!v->program) errx(1, "Program %s missing from %s", v->program_name, suite_path);
		v->test = (struct bpf_test_run_opts){
			.sz = sizeof(v->test),
			.data_in = input->packet, .data_size_in = input->packet_size,
			.data_out = malloc(input->packet_size), .data_size_out = input->packet_size,
		};
		CHECK(v->test.data_out);
		if (v->input && bpf_program__type(v->program) == BPF_PROG_TYPE_SOCKET_FILTER) {
			v->test.ctx_in = &input->skb;
			v->test.ctx_size_in = sizeof(input->skb);
		}
	}
}

static void write_initial_state(struct bpf_object *suite, const char *suite_path,
			       const char *dump_path, const char *raw_path) {
	const struct output out = { fopen(dump_path, "w"), fopen(raw_path, "wb"), "  ", "    " };
	CHECK(out.text && out.raw);
	size_t program_count = 0;
	for (size_t i = 0; i < invocation_count; i++) {
		struct invocation *v = &invocations[i];
		/* Emit bytecode once per program. Later invocations refer back to its first use. */
		size_t first = 0;
		while (first < i && invocations[first].program != v->program) first++;
		v->program_id = first == i ? ++program_count : invocations[first].program_id;
		fprintf(out.text, "%sInvocation %zu\n  Program %zu  %s  %s  %s", i ? "\n" : "", i + 1,
			v->program_id, bpf_program__section_name(v->program), suite_path, v->program_name);
		if (first == i) {
			fputc('\n', out.text);
			write_program(&out, v->program);
		} else {
			fprintf(out.text, "  (see invocation %zu)\n", first + 1);
		}
		fprintf(out.text, "  Packet (%u bytes)\n", v->test.data_size_in);
		write_bytes(&out, v->test.data_in, v->test.data_size_in, NULL);
	}
	fprintf(out.text, "\nShared initial maps%s\n", bpf_object__next_map(suite, NULL) ? "" : ": none");
	write_maps(&out, suite);
	CHECK(!ferror(out.text) && !fclose(out.text) && !fclose(out.raw));
}

static void run_invocations(void) {
	/* run.sh opens the trace marker on fd 3 and matches each exit to its worker TID. */
	CHECK(dprintf(3, "BPF_HARNESS_BEGIN\n") > 0);
	#pragma omp parallel num_threads(invocation_count)
	{
		if (omp_get_num_threads() != invocation_count) errx(1, "Need %d OpenMP workers for this suite", invocation_count);
		struct invocation *v = &invocations[omp_get_thread_num()];
		v->tid = gettid();
		#pragma omp barrier
		CHECK(!bpf_prog_test_run_opts(bpf_program__fd(v->program), &v->test));
	}
}

static void write_final_state(struct bpf_object *suite) {
	const struct output out = { stdout, NULL, "", "  " };
	puts("Final state");
	write_maps(&out, suite);
	for (size_t i = 0; i < invocation_count; i++) {
		const struct invocation *v = &invocations[i];
		printf("Packet %zu tid=%d\n", i + 1, v->tid);
		write_bytes(&out, v->test.data_out, v->test.data_size_out, NULL);
	}
	CHECK(!ferror(stdout) && !fclose(stdout));
}
// arguments: <dump_path> <raw_path> <obj_path>
int main(int, char **argv) {
	const char *obj_path = argv[3];
	struct bpf_object *suite = bpf_object__open_file(obj_path, NULL);
	struct bpf_map *map;
	CHECK(suite);
	bpf_object__for_each_map(map, suite) {
		enum bpf_map_type type = bpf_map__type(map);
		if (type != BPF_MAP_TYPE_ARRAY)
			errx(1, "Map '%s' has unsupported type %u (expected BPF_MAP_TYPE_ARRAY)", bpf_map__name(map), type);
	}
	CHECK(!bpf_object__load(suite));
	prepare_invocations(suite, obj_path);
	write_initial_state(suite, obj_path, argv[1], argv[2]);
	run_invocations();
	write_final_state(suite);
	CHECK(dprintf(3, "BPF_HARNESS_DONE\n") > 0);
	for (size_t i = 0; i < invocation_count; i++) free(invocations[i].test.data_out);
	bpf_object__close(suite);
}
