/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM bpf_interpreter

#ifndef _TRACE_BPF_INTERPRETER_H
#include <linux/trace_seq.h>

struct bpf_interp_record {
	u64 inst;
	u64 before;
	u64 after;
};

static inline const char *bpf_interp_records_seq(struct trace_seq *p,
						 const u8 *records,
						 unsigned int len, int tid)
{
	const char *text = trace_seq_buffer_ptr(p);
	struct bpf_interp_record record;

	for (unsigned int off = 0; off < len; off += sizeof(record)) {
		memcpy(&record, records + off, sizeof(record));
		trace_seq_printf(p, "%sbpf_interp inst=%016llx tid=%d before=%llu after=%llu",
				 off ? "\n" : "", record.inst, tid, record.before, record.after);
	}
	trace_seq_putc(p, 0);
	return text;
}
#endif

#if !defined(_TRACE_BPF_INTERPRETER_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_BPF_INTERPRETER_H

#include <linux/tracepoint.h>
#include <net/xdp.h>
#include <uapi/linux/bpf.h>

/* Test captures use scalar sizes and offsets from the allocation owners. */
TRACE_EVENT(bpf_test_array_layout,
    TP_PROTO(u32 id, unsigned long value_start, u32 stride, u32 value_type),
    TP_ARGS(id, value_start, stride, value_type),
    TP_STRUCT__entry(__field(u32, id) __field(unsigned long, value_start)
                    __field(u32, stride) __field(u32, value_type)),
    TP_fast_assign(__entry->id = id; __entry->value_start = value_start;
                   __entry->stride = stride; __entry->value_type = value_type;),
    TP_printk("id=%u value_start=0x%lx stride=%u value_type=%u",
              __entry->id, __entry->value_start, __entry->stride, __entry->value_type)
);

TRACE_EVENT(bpf_test_packet_segment,
    TP_PROTO(u32 context_size, u32 offset, u32 size),
    TP_ARGS(context_size, offset, size),
    TP_STRUCT__entry(__field(u32, context_size) __field(u32, offset) __field(u32, size)),
    TP_fast_assign(__entry->context_size = context_size; __entry->offset = offset; __entry->size = size;),
    TP_printk("tid=%d context_size=%u offset=%u size=%u", __entry->ent.pid,
              __entry->context_size, __entry->offset, __entry->size)
);

TRACE_EVENT(bpf_interp_insn,

	TP_PROTO(const struct bpf_interp_record *records, unsigned int count),

	TP_ARGS(records, count),

	TP_STRUCT__entry(
		__dynamic_array(u8, records, count * sizeof(*records))
	),

	TP_fast_assign(
		memcpy(__get_dynamic_array(records), records, count * sizeof(*records));
	),

	TP_printk("%s", bpf_interp_records_seq(p, __get_dynamic_array(records),
		  __get_dynamic_array_len(records), __entry->ent.pid))
);

TRACE_EVENT(bpf_interp_shared,

	TP_PROTO(u64 inst, u64 before, u64 after,
		 unsigned long address, u32 size, u64 value, bool write),

	TP_ARGS(inst, before, after, address, size, value, write),

	TP_STRUCT__entry(
		__field(u64, inst)
		__field(u64, before)
		__field(u64, after)
		__field(unsigned long, address)
		__field(u32, size)
		__field(u64, value)
		__field(bool, write)
	),

	TP_fast_assign(
		__entry->inst = inst;
		__entry->before = before;
		__entry->after = after;
		__entry->address = address;
		__entry->size = size;
		__entry->value = value;
		__entry->write = write;
	),

	TP_printk("inst=%016llx tid=%d before=%llu after=%llu address=0x%lx size=%u value=0x%llx write=%d",
		  __entry->inst, __entry->ent.pid, __entry->before,
		  __entry->after, __entry->address,
		  __entry->size, __entry->value, __entry->write)
);

// It prints the stack memory (scratch space) and the registers into
// the trace point.
TRACE_EVENT(bpf_interp_exit,

	TP_PROTO(u64 time, unsigned long pc, const u64 *regs, const void *stack,
		 unsigned int stack_size, const struct xdp_buff *xdp),

	TP_ARGS(time, pc, regs, stack, stack_size, xdp),

	TP_STRUCT__entry(
		__field(u64, time)
		__field(unsigned long, pc)
		__field(unsigned long, stack_start)
		__array(unsigned long, xdp, 3)
		__array(u64, regs, MAX_BPF_REG)
		__dynamic_array(u8, stack, stack_size)
	),

	TP_fast_assign(
		__entry->time = time;
		__entry->pc = pc;
		__entry->stack_start = (unsigned long)stack;
		__entry->xdp[0] = (unsigned long)xdp;
		/* The loaded XDP model reads the first two pointer fields. */
		static_assert(offsetof(struct xdp_buff, data) == 0);
		static_assert(offsetof(struct xdp_buff, data_end) == sizeof(unsigned long));
		if (xdp)
			memcpy(&__entry->xdp[1], xdp, 2 * sizeof(unsigned long));
		else
			memset(&__entry->xdp[1], 0, 2 * sizeof(unsigned long));
		memcpy(__entry->regs, regs, sizeof(__entry->regs));
		memcpy(__get_dynamic_array(stack), stack, stack_size);
	),

	TP_printk("tid=%d time=%llu pc=0x%lx regs=%s stack=%s xdp=0x%lx,0x%lx,0x%lx stack_start=0x%lx stack_end=0x%lx model_context=%s",
		  __entry->ent.pid, __entry->time, __entry->pc,
		  __print_array(__entry->regs, MAX_BPF_REG, sizeof(u64)),
		  __print_hex_str(__get_dynamic_array(stack), __get_dynamic_array_len(stack)),
		  __entry->xdp[0], __entry->xdp[1], __entry->xdp[2],
		  __entry->stack_start, __entry->stack_start + __get_dynamic_array_len(stack),
		  __print_hex_str((const u8 *)&__entry->xdp[1],
		  __entry->xdp[0] ? 2 * sizeof(unsigned long) : 0))
);

#endif

#include <trace/define_trace.h>
