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

show_all = "--all" in sys.argv
sys.argv = [a for a in sys.argv if a != "--all"]
if len(sys.argv) not in (3, 4):
    sys.exit(__doc__)

trace, binary = sys.argv[1:3]
names_file = sys.argv[3] if len(sys.argv) == 4 else None
anchor_name = "v8_api_boundary_hook2" if names_file else "v8_api_boundary_hook"
syms = []
anchor, exit_anchor = None, None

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
        if f[2].split("(")[0] == "v8_api_boundary_exit":
            exit_anchor = a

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

rows = []
for line in open(trace):
    p = line.split()
    if len(p) == 9 and p[3].startswith("0x"):
        rows.append(p)

# find which probe fired
kind_of_ip = {}
if exit_anchor is not None:
    distinct = sorted({int(r[3], 16) for r in rows})
    bases = {ip - a for ip in distinct for a in (anchor, exit_anchor) if (ip - a) % 4096 == 0}
    good = [b for b in bases if all(ip in (b + anchor, b + exit_anchor) for ip in distinct)]
    if len(good) == 1:
        for ip in distinct:
            kind_of_ip[ip] = "enter" if ip == good[0] + anchor else "exit"
    elif len(distinct) > 1:
        print("warning: could not tell entry rows from exit rows, treating all as entries", file=sys.stderr)
has_exit = "exit" in kind_of_ip.values()

counts = Counter()
dropped = 0
print("time_ns\tevent\ttid\tcallback\tscript\tline\tcol\tfunction")

for line in open(trace):
    parts = line.split()

    if len(parts) == 9:
        # Original tracer format
        event_type = "ENTRY"
        t, pid, tid, ip, rdi, rsi, rdx, rcx, r8 = parts

    elif len(parts) == 10 and parts[1] in ("ENTRY", "EXIT"):
        # New dual-probe format
        t, event_type, pid, tid, ip, rdi, rsi, rdx, rcx, r8 = parts

    else:
        continue

    if not ip.startswith("0x"):
        continue

    if event_type == "EXIT":
        print(f"{t}\tEXIT\t{tid}\t{rdi}")
        continue

    # Existing ENTRY resolution continues below.
    cb = name(anchor + (int(rdi, 16) - int(ip, 16)))
    # don't print non-api callback vals (i think they are stack/heap vals in rdi)
    if not show_all and (cb == "?" or cb.startswith("data_start")):
        dropped += 1
        continue
    counts[cb] += 1
    row = f"{t}\tENTRY\t{tid}\t{cb}"
    if names_file:
        row += (f"\t{ids.get(int(rsi, 0), '?') if int(rsi, 0) else '-'}\t{rdx}\t{rcx}"
                f"\t{ids.get(int(r8, 0), '?') if int(r8, 0) else '-'}")
    print(row)

print(f"\ndropped {dropped} non-callback hits, use '--all' to keep them", file=sys.stderr)
print("\nhits per callback:", file=sys.stderr)
for n, c in counts.most_common():
    label = f"{n[0]:5s} {n[1]}" if has_exit else n
    print(f"  {c:6d}  {label}", file=sys.stderr)
