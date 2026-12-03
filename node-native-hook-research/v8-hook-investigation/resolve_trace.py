#!/usr/bin/env python3
"""
Converts callback addresses into readable native function names

Usage:
    python3 resolve_trace.py trace.tsv <path-to-d8> -> trace taken at v8_api_boundary_hook
    python3 resolve_trace.py trace.tsv <path-to-d8> names.tsv -> trace taken at v8_api_boundary_hook2
"""
import bisect
import subprocess
import sys
from collections import Counter

if len(sys.argv) not in (3, 4):
    sys.exit(__doc__)

trace, binary = sys.argv[1:3]
names_file = sys.argv[3] if len(sys.argv) == 4 else None
anchor_name = "v8_api_boundary_hook2" if names_file else "v8_api_boundary_hook"
syms = []
anchor = None

# list symbols contained in executable
for line in subprocess.check_output(["nm", "-C", binary], text=True).splitlines():
    f = line.split(None, 2)
    if len(f) == 3 and f[1] in "TtWw":
        a = int(f[0], 16)
        # save address, function name
        syms.append((a, f[2]))
        # original executable address of hook
        if f[2].split("(")[0] == anchor_name:
            anchor = a

if anchor is None:
    sys.exit(f"{anchor_name} not found")

# sort symbols by address
syms.sort()
addys = [a for a, _ in syms]

"""Finds the function name based on the address"""
def name(addy):
    i = bisect.bisect_right(addys, addy) - 1
    if i < 0:
        return "?"
    # how far address is from beginning of identified function
    off = addy - syms[i][0]
    # return function name, + offset if inside function
    return syms[i][1] + (f"+{off:#x}" if off else "")

ids = {}
if names_file:
    for line in open(names_file):
        p = line.rstrip("\n").split("\t", 2)
        if len(p) == 3:
            ids[int(p[1])] = p[2]

counts = Counter()
print("time_ns\ttid\tcallback" + ("\tscript\tline\tcol\tfunction" if names_file else ""))

for line in open(trace):
    parts = line.split()
    if len(parts) != 9 or not parts[3].startswith("0x"):
        continue
    t, pid, tid, ip, rdi, rsi, rdx, rcx, r8 = parts
    # calculate callback's original address and look up name
    cb = name(anchor + (int(rdi, 16) - int(ip, 16)))
    counts[cb] += 1
    row = f"{t}\t{tid}\t{cb}"
    if names_file:
        row += f"\t{ids.get(int(rsi), '?') if int(rsi) else '-'}\t{rdx}\t{rcx}\t{ids.get(int(r8), '?') if int(r8) else '-'}"
    print(row)

print("\nhits per callback:", file=sys.stderr)
for n, c in counts.most_common():
    print(f"  {c:6d}  {n}", file=sys.stderr)
