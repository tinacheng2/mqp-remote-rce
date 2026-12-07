#!/usr/bin/env python3
"""
Converts the location of the SystemTap SDT probe inside the compiled V8 executable into the file offset that Linux's
uprobe interface requires

Usage:
    python3 systap_offset.py <binary> <provider> <name>
"""
import re
import subprocess
import sys

if len(sys.argv) !=4:
    sys.exit("Usage: systap_offset.py <binary> <provider> <name>")
path, provider, name = sys.argv[1:4]

# read SDT metadata
notes = subprocess.check_output(
    ["readelf", "-n", path],
    text=True
)

# find correct SDT probe
found = None
for block in re.split(r"\n(?=\s*stapsdt\s)", notes):
    # provider
    p = re.search(r"Provider:\s*(\S+)", block)
    # name
    n = re.search(r"Name:\s*(\S+)", block)
    if not (p and n and p.group(1) == provider and n.group(1) == name):
        continue
    # location -> addy of SDT probe instruction in executable's addy space
    # base -> base address recorded in SDT note
    loc = re.search(r"Location:\s*(0x[0-9a-fA-F]+),\s*Base:\s*(0x[0-9a-fA-F]+)", block)
    # arguments
    args = re.search(r"Arguments:\s*(.*)", block)
    # probe found
    if loc:
        found = (
            int(loc.group(1), 16),
            int(loc.group(2), 16),
            args.group(1).strip() if args else ""
        )
        break
if not found:
    sys.exit(f"probe {provider}:{name} not found in the ELF notes. Check that the binary is built with the SDT probe: "
             "readelf -n <binary> | grep -A4 stapsdt")

addy, base, args = found

# find .stapsdt.base section
sections = subprocess.check_output(
    ["readelf", "-SW", path],
    text=True
)
# search section header output for .stapsdt.base
m = re.search(r"\.stapsdt\.base\s+\S+\s+([0-9a-fA-F]+)", sections)
# apply SDT base adjustment
if m:
    addy += int(m.group(1), 16) - base

# process LOAD segments
offset = None
for line in subprocess.check_output(
    ["readelf", "-lW", path],
    text=True
).splitlines():
    f = line.split()
    if f and f[0] == "LOAD":
        off, va, file_size = (
            int(f[1], 16), # segment's starting file offset
            int(f[2], 16), # segment's starting virtual addy
            int(f[4], 16) # number of file-backed bytes in that segment
        )
        # find which segment contains probe
        if va <= addy < va + file_size:
            # convert virtual addy into offset
            offset = addy - va + off
            break

if offset is None:
    sys.exit("could not map the probe address to a file offset")

sys.stderr.write(f"arguments recorder in the note: {args}\n")
print(hex(offset))
