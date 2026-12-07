#!/usr/bin/env python3
"""Replay a resolved tracer log against the DFA by JS LOCATION (script, line, column).

Usage:
  python3 dfa_match_loc.py callsites.json resolved.tsv [--col-base N] [--verbose]

  callsites.json   from the DFA pipeline (policy files are found through its policy_path,
                   relative to the folder containing callsites.json)
  resolved.tsv     output of resolve_trace.py with a names file (time tid callback script line col fn)
  --script NAME    treat the trace's script NAME as the file callsites.json was built from
                   (use when the trace ran toy5.js but the DFA was built from toy5_plain.js)
  --col-base N     column numbering of callsites.json (default 0, as JS parsers use);
                   V8 reports columns starting at 1, so a V8 column c becomes c-1 for base 0.

How a hit is matched
  1. The hit's script must match callsites.json "source" (compared by file name).
  2. The hit's (line, column) is looked up in every call site's exact_call_expression_location.
     V8 reports the call position, which can sit anywhere inside the call expression, so the
     test is "inside the range", not "equals the start". If several ranges contain it, the
     smallest (innermost) wins.
  3. The call site gives the exact state: function_id, state_id, local_state.
  4. Per thread AND per function, the matcher keeps the state it was last in. The new state must be
     reachable from it in that function's policy (zero or more transitions; tracer-invisible
     states may be skipped). Otherwise: VIOLATION. A function's first hit is checked against
     its initial state. Calls between functions are not modelled (the policy files are per function).
  5. If the call site lists native bindings, the hit's callback name is compared to them; a
     mismatch is reported as 'binding?' (name matching is approximate, see --alias).
  Hits that fall in no call site are 'no_callsite' (new or unexpected call = worth a look).
"""
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

args = sys.argv[1:]
col_base, verbose, aliases, script_override = 0, False, [], None
if "--verbose" in args:
    verbose = True
    args.remove("--verbose")
if "--col-base" in args:
    i = args.index("--col-base")
    col_base = int(args[i + 1])
    del args[i:i + 2]
if "--script" in args:
    i = args.index("--script")
    script_override = args[i + 1]
    del args[i:i + 2]
while "--alias" in args:
    i = args.index("--alias")
    part, _, b = args[i + 1].partition("=")
    n, _, m = b.partition("@")
    aliases.append((part, (m.lower(), n.lower())))
    del args[i:i + 2]
if len(args) != 2:
    sys.exit(__doc__)
cs_path, trace_path = args
cs = json.load(open(cs_path))

# Load the global state-to-bitmap index


base_dir = os.path.dirname(os.path.abspath(cs_path))

bitmap_index_path = os.path.join(base_dir, "bitmap_index.json")

with open(bitmap_index_path) as f:
    bitmap_index = json.load(f)

bitmap_lookup = {
    state["state_id"]: state 
    for state in bitmap_index["states"]
}

source_name = os.path.basename(cs.get("source", ""))

fn_by_id = {f["function_id"]: f for f in cs["functions"]}
state_by_id = {s["state_id"]: s for s in cs["states"]}
policies, reach = {}, {}

def policy_of(fid):
    if fid not in policies:
        p = os.path.join(base_dir, fn_by_id[fid]["policy_path"])
        pol = json.load(open(p))
        succ = defaultdict(set)
        for t in pol["transitions"]:
            succ[t["from"]].add(t["to"])
        r = {}
        for s in pol["states"]:
            seen, todo = {s}, [s]
            while todo:
                for n in succ[todo.pop()]:
                    if n not in seen:
                        seen.add(n)
                        todo.append(n)
            r[s] = seen
        policies[fid], reach[fid] = pol, r
    return policies[fid], reach[fid]

def ge(a, b):   # (line, col) tuples
    return a >= b

sites = []
for c in cs["callsites"]:
    loc = c.get("exact_call_expression_location")
    if not loc:
        continue
    s = (loc["start"]["line"], loc["start"]["column"] - col_base)
    e = (loc["end"]["line"], loc["end"]["column"] - col_base)
    sites.append((s, e, c))

def find_site(line, col):
    hit = [(s, e, c) for s, e, c in sites if s <= (line, col) <= e]
    if not hit:
        return None
    # innermost: latest start, then earliest end
    hit.sort(key=lambda t: (t[0], tuple(-x for x in t[1])), reverse=True)
    return hit[0][2]

def callback_key(sym):
    for part, b in aliases:
        if part in sym.split("(")[0]:
            return b
    m = re.match(r'(?:.*::)?(\w+)::(\w+)\(', sym)
    return (m.group(1).lower(), m.group(2).lower()) if m else None

def site_bindings(c):
    pol, _ = policy_of(c["function_id"])
    st = pol["states"].get(c["local_state"], {})
    out = set()
    for res in st.get("api_resolutions", {}).values():
        for k in res.get("native_bindings", {}):
            n, _, m = k.partition("@")
            out.add((m.lower(), n.lower()))
    return out

cur = {}   # (tid, function_id) -> local state
print("tid\tscript:line:col\tcallsite\tfunction\tstate\tglobal_state\tbitmap\tresult")
viol = unmatched = 0
header = True
for line in open(trace_path):
    p = line.rstrip("\n").split("\t")
    if header:
        header = False
        if p[0] == "time_ns":
            continue
    if len(p) < 6 or not p[0].isdigit():
        continue
    tid, sym, script = p[1], p[2], p[3]
    try:
        ln, col = int(p[4], 0), int(p[5], 0) - 1      # V8 columns are 1-based
    except ValueError:
        continue
    where = f"{script}:{ln}:{col + 1}"
    if os.path.basename(script) != (script_override or source_name):
        print(f"{tid}\t{where}\t-\t-\t-\tother_script")
        continue
    c = find_site(ln, col)
    if c is None:
        unmatched += 1
        print(f"{tid}\t{where}\t-\t-\t-\tno_callsite")
        continue
    fid = c["function_id"]
    pol, rch = policy_of(fid)
    new = c["local_state"]

    # retrieve the globally unique dfa state id
    global_state_id = c["state_id"]

    # Find the bitmap associated with this global dfa state 
    bitmap_info = bitmap_lookup.get(global_state_id)

    if bitmap_info is None: 
        bitmap_status = "unknown_state"
    elif bitmap_info["bitmap_available"]:
       bitmap_status = bitmap_info["bitmap_path"]
    else: 
       bitmap_status = "unavailable" 

    
    old = cur.get((tid, fid), pol["initial_state"])
    fname = fn_by_id[fid]["function_name"]
    res = "ok"
    if new not in rch[old]:
        viol += 1
        res = f"VIOLATION (from {old}, {new} not reachable)"
    else:
        cur[(tid, fid)] = new
    b = site_bindings(c)
    if b and callback_key(sym) not in b:
        res += "  binding?"
    
    print(
        f"{tid}\t{where}\t#{c['callsite_id']}\t"
        f"{fname}\t{old}->{new}\t{global_state_id}\t"
        f"{bitmap_status}\t{res}"
    )

print(f"\nviolations: {viol}, hits in no call site: {unmatched}", file=sys.stderr)