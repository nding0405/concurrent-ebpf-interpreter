#!/usr/bin/env python3
"""Format one completed concurrent-interpreter capture (fresh XDP only)."""
import re, sys
from pathlib import Path
_HEX = r"(?P<hex>(?: +[0-9a-f]{2}(?: [0-9a-f]{2})*\n)*)"
TRACE_RE = re.compile(r" (bpf_interp_insn|bpf_interp_exit|bpf_test_array_layout): ")
WORKER_RE = re.compile(r"^Packet (\d+) tid=(\d+)$", re.M)
MAP_RE = re.compile(r"^(?P<ws> *)(?P<hdr>Map (?P<id>\d+) (?P<p>type=\d+ key_size=\d+"
    r" value_size=(?P<vs>\d+) max_entries=(?P<n>\d+) flags=\d+)\n)" + _HEX, re.M)
PKT_RE = re.compile(r"^(?P<ws> *)Packet (?:\((?P<sz>\d+) bytes\)"
    r"|(?P<num>\d+) tid=(?P<tid>\d+))\n" + _HEX, re.M)
def events(path):
    with open(path) as f:
        for n, line in enumerate(f):
            parts = TRACE_RE.split(line.rstrip(), maxsplit=1)
            if len(parts) == 3: yield n, parts[1], parts[2]
            elif line.startswith("bpf_interp "): yield n, "bpf_interp_insn", line.rstrip()
def fields(body):
    return dict(w.split("=", 1) for w in body.split() if "=" in w)
def annotate_maps(text, arrays, compact=False):
    seen = set()
    def _sub(m):
        mid, vs, n = int(m["id"]), int(m["vs"]), int(m["n"])
        if mid not in arrays or mid in seen: raise ValueError(f"map {mid}: missing or duplicate")
        seen.add(mid)
        start, stride, _ = arrays[mid]
        blob = bytes.fromhex(m["hex"])
        if len(blob) != vs * n or stride < vs: raise ValueError(f"map {mid} layout mismatch")
        hdr = m["ws"] + (f"map_id={mid} " + m["p"] if compact else m["hdr"].rstrip())
        if stride != vs: hdr += f" slot_stride={stride}"
        rows = [hdr]
        for k in range(n):
            v = blob[k * vs:(k + 1) * vs]
            rows.extend(m["ws"] + "  " + v[i:i+16].hex(" ") for i in range(0, vs, 16))
            rows.append(f"{m['ws']}  value_start={start + k * stride:#x} key={k}")
        return "\n".join(rows) + "\n"
    out = MAP_RE.sub(_sub, text)
    if seen != arrays.keys(): raise ValueError("owner layouts and map snapshots disagree")
    return out
def annotate_packets(text, packets):
    it = iter(range(1, len(packets) + 1))
    def _sub(m):
        num = next(it, None)
        if num is None: raise ValueError("too many packet blocks")
        tid, (lo, hi) = packets[num]
        if m["num"] and (int(m["num"]), int(m["tid"])) != (num, tid):
            raise ValueError("packet/exit invocation mismatch")
        sz = len(bytes.fromhex(m["hex"]))
        if hi - lo != sz or (m["sz"] and int(m["sz"]) != sz):
            raise ValueError("packet range/byte count mismatch")
        return m[0] + f"{m['ws']}  packet_range=[{lo:#x},{hi:#x})\n"
    out = PKT_RE.sub(_sub, text)
    if next(it, None) is not None: raise ValueError("missing packet block")
    return out
def format_exit(inv, r):
    base, top = int(r["stack_start"], 16), int(r["stack_end"], 16)
    if not r["stack"] or top - base != len(bytes.fromhex(r["stack"])): raise ValueError("bad stack")
    ctx, pkt_lo, pkt_hi = (int(v, 16) for v in r["xdp"].split(","))
    raw_ctx = bytes.fromhex(r.get("model_context", ""))
    if not ctx or len(raw_ctx) != 16: raise ValueError(f"bad XDP context: xdp={r['xdp']} bytes={len(raw_ctx)}")
    print(f"\nInvocation {inv} finished")
    print("bpf_interp_exit:", " ".join(f"{k}={r[k]}" for k in ("tid", "time", "pc")))
    for lbl, val in [("regs", r["regs"]), ("stack", r["stack"]),
            ("stack_range", f"[{base:#x},{top:#x})"), ("context_bytes", raw_ctx.hex()),
            ("context_address", f"{ctx:#x}")]:
        print(f"  {lbl}={val}")
    print()
    return pkt_lo, pkt_hi
def format_log(final_path, events_path, run_dir):
    final = Path(final_path).read_text()
    workers = {int(tid): int(n) for n, tid in WORKER_RE.findall(final)}
    last, arrays = {}, {}
    for num, kind, body in events(events_path):
        if kind == "bpf_test_array_layout":
            d = fields(body); mid = int(d["id"])
            lay = (int(d["value_start"], 16), int(d["stride"]), int(d["value_type"]))
            if arrays.setdefault(mid, lay) != lay:
                raise ValueError(f"inconsistent layout for map {mid}")
        elif kind == "bpf_interp_exit":
            tid = int(fields(body)["tid"])
            if tid in workers: last[tid] = num
    if not workers or workers.keys() != last.keys():
        raise ValueError("worker/exit TID mismatch")
    last_after, packets = {}, {}
    for num, kind, body in events(events_path):
        if kind not in ("bpf_interp_insn", "bpf_interp_exit"): continue
        d = fields(body); tid = int(d["tid"])
        if tid not in workers: continue
        if kind == "bpf_interp_insn":
            print(body); last_after[tid] = d["after"]
        elif kind == "bpf_interp_exit" and last[tid] == num:
            if last_after.get(tid) != d["time"]:
                raise ValueError("final insn 'after' != exit time")
            packets[workers[tid]] = (tid, format_exit(workers[tid], d))
    print(annotate_maps(annotate_packets(final, packets), arrays, compact=True), end="")
    dp = Path(run_dir) / ".dump"
    dp.write_text(annotate_maps(annotate_packets(dp.read_text(), packets), arrays))
if __name__ == "__main__":
    try: format_log(*sys.argv[1:])
    except (KeyError, OSError, ValueError) as e: raise SystemExit(f"format-log: {e}")
