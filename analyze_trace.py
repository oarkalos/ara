import re
import sys
from collections import Counter

# Match disassembly lines in llvm-objdump output
fn_re = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:")
insn_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+[0-9a-fA-F]+\s+(\S+)")

NON_UNIT_RE = re.compile(r"^(vlse|vsse|vlseg|vsseg|vluxei|vsuxei|vloxei|vsoxei)")
UNIT_RE = re.compile(r"^(vle|vse)\d+")

def classify(mnem):
    if mnem.startswith(("vlseg", "vsseg")):
        return "Segment"
    if mnem.startswith(("vlse", "vsse")):
        return "Strided"
    if mnem.startswith(("vluxei", "vsuxei", "vloxei", "vsoxei")):
        return "Indexed"
    if UNIT_RE.match(mnem):
        return "Unit-Stride"
    return None

def analyze(dumpFileName, traceFileName):
    pc_info = {}
    curr_fn = "unknown"
    with open(dumpFileName) as f:
        for line in f:
            m_fn = fn_re.match(line)
            if m_fn:
                curr_fn = m_fn.group(1)
                continue
            m_in = insn_re.match(line)
            if m_in:
                pc = int(m_in.group(1), 16)
                mnem = m_in.group(2)
                cat = classify(mnem)
                if cat:
                    pc_info[pc] = (mnem, cat, curr_fn)

    trace_re = re.compile(r"^\s*(\d+)\s+0x([0-9a-fA-F]+)\s+([MUS])\s+\(0x[0-9a-fA-F]+\)")

    records = []
    with open(traceFileName) as f:
        for line in f:
            m = trace_re.match(line)
            if m:
                records.append((int(m.group(1)), int(m.group(2), 16), m.group(3)))

    if not records:
        print("No trace lines matched. Check trace_hart_0.dasm format.")
        sys.exit(1)

    first_cycle = records[0][0]
    last_cycle = records[-1][0]
    total_cycles = max(1, last_cycle - first_cycle)
    total_insns = len(records)
    u_insns = sum(1 for _, _, p in records if p == "U")

    cat_counts = Counter()
    mnem_counts = Counter()

    fn_counts = Counter()
    for idx, (cyc, pc, priv) in enumerate(records):
        if pc in pc_info:
            mnem, cat, fn = pc_info[pc]
            cat_counts[cat] += 1
            mnem_counts[(cat, mnem)] += 1
            if cat != "Unit-Stride":
                fn_counts[(fn, cat, mnem)] += 1

    print(f"Total Simulation Cycles : {total_cycles:,} (cycle {first_cycle:,} -> {last_cycle:,})")
    print(f"Total Retired Insns     : {total_insns:,} (User-mode: {u_insns:,}, Machine-mode: {total_insns - u_insns:,})\n")

    print("=== Summary by Memory Access Category ===")
    print(f"{'Category':<14} {'Dyn Insns':>10} {'% Insns':>9}")
    print("-" * 45)
    for cat in ["Strided", "Segment", "Indexed", "Unit-Stride"]:
        cnt = cat_counts[cat]
        if cnt == 0:
            continue
        insn_pct = 100.0 * cnt / total_insns
        print(f"{cat:<14} {cnt:>10,} {insn_pct:>8.3f}%")

    print("\n=== Detailed Non-Unit-Stride Instruction Breakdown ===")
    print(f"{'Category':<10} {'Instruction':<16} {'Dyn Insns':>10} {'% Insns':>9} {'Function':>25}")
    print("-" * 75)
    for (cat, mnem), cnt in sorted(mnem_counts.items(), key=lambda x: -x[1]):
        if cat == "Unit-Stride":
            continue
        insn_pct = 100.0 * cnt / total_insns
        print(f"{cat:<10} {mnem:<16} {cnt:>10,} {insn_pct:>8.3f}%  {fn:>25}")

if __name__ == '__main__':
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <app.dump> <trace_hart_0.dasm>")
        sys.exit(1)

    analyze(sys.argv[1], sys.argv[2])