#!/usr/bin/env python3
"""Format one completed concurrent interpreter capture."""
import re
import sys
from pathlib import Path


MAP_BLOCK = re.compile(
    r"^(?P<indent> *)(?P<line>Map (?P<map_id>\d+) "
    r"(?P<params>type=\d+ key_size=\d+ value_size=(?P<value_size>\d+) max_entries=(?P<count>\d+) flags=\d+)\n)"
    r"(?P<values>(?: +[0-9a-f]{2}(?: [0-9a-f]{2})*\n)*)", re.M)


def add_map_starts(text, arrays, compact=False):
    """Place each owner-reported value start directly after its logical bytes."""
    seen = set()

    def annotate(match):
        indent = match["indent"]
        map_id = int(match["map_id"])
        value_size = int(match["value_size"])
        count = int(match["count"])
        if map_id not in arrays or map_id in seen:
            raise ValueError(f"missing or duplicate owner layout for map {map_id}")
        seen.add(map_id)
        start, stride, _ = arrays[map_id]
        values = bytes.fromhex(match["values"])
        if len(values) != value_size * count or stride < value_size:
            raise ValueError(f"map {map_id} layout disagrees with its values")
        if compact:
            header = (indent + f"map_id={map_id} " + match["params"]).rstrip()
        else:
            header = (indent + match["line"]).rstrip()
        if stride != value_size:
            header += f" slot_stride={stride}"
        rows = [header]
        for key in range(count):
            value = values[key * value_size:(key + 1) * value_size]
            rows.extend(indent + "  " + value[i:i + 16].hex(" ") for i in range(0, value_size, 16))
            rows.append(f"{indent}  value_start={start + key * stride:#x} key={key}")
        return "\n".join(rows) + "\n"

    result = MAP_BLOCK.sub(annotate, text)
    if seen != arrays.keys():
        raise ValueError("owner layouts and map snapshots disagree")
    return result


TRACE_EVENT = re.compile(r" (bpf_interp_insn|bpf_interp_shared|bpf_interp_exit|bpf_test_array_layout|bpf_test_packet_segment): ")
WORKER = re.compile(r"^Packet (\d+) tid=(\d+)$", re.M)


PACKET_BLOCK = re.compile(
    r"^(?P<indent> *)(?P<label>Packet (?:\((?P<byte_count>\d+) bytes\)"
    r"|(?P<packet_num>[0-9]+) tid=(?P<tid>[0-9]+)))\n"
    r"(?P<values>(?: +[0-9a-f]{2}(?: [0-9a-f]{2})*\n)*)", re.M)


def add_packet_ranges(text, packets):
    """Use one owner's observation for both packet copies of each XDP invocation."""
    blocks = iter(range(1, len(packets) + 1))

    def annotate(match):
        number = next(blocks, None)
        if number is None:
            raise ValueError("too many packet blocks")
        tid, bounds = packets[number]
        if match["packet_num"] and (int(match["packet_num"]), int(match["tid"])) != (number, tid):
            raise ValueError("packet and exit invocation disagree")
        if bounds is None:
            return match[0]
        start, end = bounds
        size = len(bytes.fromhex(match["values"]))
        if end - start != size or (match["byte_count"] and int(match["byte_count"]) != size):
            raise ValueError("XDP packet range and byte count disagree")
        return match[0] + f"{match['indent']}  packet_range=[{start:#x},{end:#x})\n"

    result = PACKET_BLOCK.sub(annotate, text)
    if next(blocks, None) is not None:
        raise ValueError("missing packet block")
    return result


def events(path):
    with open(path) as f:
        for number, line in enumerate(f):
            parts = TRACE_EVENT.split(line.rstrip(), maxsplit=1)
            if len(parts) == 3:
                _, kind, body = parts
            elif line.startswith("bpf_interp "):
                kind, body = "bpf_interp_insn", line.rstrip()
            else:
                continue
            yield number, kind, body


def fields(body):
    return dict(word.split("=", 1) for word in body.split() if "=" in word)


def instruction_key(data):
    return tuple(data[name] for name in ("tid", "inst", "before", "after"))


def add_shared_effect(body, data, effects):
    matches = effects.get(instruction_key(data), [])
    if not matches:
        return body
    effect = matches.pop(0)
    access = "write" if effect["write"] == "1" else "read"
    return (f"{body} shared={access} address={effect['address']} size={effect['size']}"
            f" value={effect['value']}")


def format_exit(invocation, record, segments):
    stack = bytes.fromhex(record["stack"])
    if "stack_start" not in record:
        raise ValueError("missing owner-reported stack start; boot the updated capture kernel")
    base, top = int(record["stack_start"], 16), int(record["stack_end"], 16)
    if not stack or top - base != len(stack):
        raise ValueError("invalid allocated stack range")
    print(f"\nInvocation {invocation} finished")
    print("bpf_interp_exit:", " ".join(f"{key}={record[key]}" for key in ("tid", "time", "pc")))
    print("  regs=" + record["regs"])
    print("  stack=" + record["stack"])
    print(f"  stack_range=[{base:#x},{top:#x})")
    ctx, start, end = (int(value, 16) for value in record["xdp"].split(","))
    if ctx:
        raw_context = bytes.fromhex(record.get("model_context", ""))
        if len(raw_context) != 16:
            raise ValueError("expected 16 bytes of loaded XDP context; boot the updated capture kernel and record a fresh run")
        print(f"  context_bytes={raw_context.hex()}")
        print(f"  context_address={ctx:#x}")
    else:
        context_size = segments[0][0] if segments else None
        print("  context_address=unrecorded" + (f" context_size={context_size}" if segments else ""))
        print("  packet_start=unrecorded packet_end=unrecorded")
        offset = 0
        for i, (seg_context_size, seg_offset, seg_size) in enumerate(segments or ()):
            if seg_context_size != context_size or seg_offset != offset:
                raise ValueError("inconsistent socket packet segments")
            offset += seg_size
            print(f"  packet_segment={i} byte_offsets=[{seg_offset:#x},{offset:#x})")
    print()
    return (start, end) if ctx else None


def format_log(final_path, events_path, run_dir):
    final = Path(final_path).read_text()
    workers = {int(tid): int(n) for n, tid in WORKER.findall(final)}
    last, arrays, segments, effects = {}, {}, {}, {}
    for number, kind, body in events(events_path):
        if kind == "bpf_interp_insn":
            continue
        data = fields(body)
        if kind == "bpf_interp_shared":
            if int(data["tid"]) in workers:
                effects.setdefault(instruction_key(data), []).append(data)
        elif kind == "bpf_test_array_layout":
            map_id = int(data["id"])
            layout = int(data["value_start"], 16), int(data["stride"]), int(data["value_type"])
            if arrays.setdefault(map_id, layout) != layout:
                raise ValueError(f"inconsistent owner layout for map {map_id}")
        elif kind == "bpf_test_packet_segment":
            segment = tuple(int(data[k]) for k in ("context_size", "offset", "size"))
            segments.setdefault(int(data["tid"]), []).append(segment)
        elif int(data["tid"]) in workers:
            last[int(data["tid"])] = number
    if not workers or workers.keys() != last.keys():
        raise ValueError("worker and exit TIDs disagree")
    last_after, packets = {}, {}
    for number, kind, body in events(events_path):
        if kind not in ("bpf_interp_insn", "bpf_interp_exit"):
            continue
        data = fields(body)
        tid = int(data["tid"])
        if tid not in workers:
            continue
        if kind == "bpf_interp_insn":
            print(add_shared_effect(body, data, effects))
            last_after[tid] = data["after"]
        elif last[tid] == number:
            if last_after.get(tid) != data["time"]:
                raise ValueError("worker exit timestamp differs from the final instruction")
            bounds = format_exit(workers[tid], data, segments.get(tid))
            packets[workers[tid]] = tid, bounds
    if any(matches for matches in effects.values()):
        raise ValueError("shared effect has no matching instruction")
    print(add_map_starts(add_packet_ranges(final, packets), arrays, compact=True), end="")
    if any(bounds for _, bounds in packets.values()):
        dump = Path(run_dir) / ".dump"
        dump.write_text(add_map_starts(add_packet_ranges(dump.read_text(), packets), arrays))


if __name__ == "__main__":
    try:
        format_log(*sys.argv[1:])
    except (KeyError, OSError, ValueError) as exc:
        raise SystemExit(f"format-log: {exc}")
