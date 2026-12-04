#
"""
Adds a SystemTap Statically Defined Tracing (SDT) probe inside v8_api_boundary_hook()

Usage:
    python3 add_systemtap_probe.py ~/v8build/v8

Needs the host header from the systemtap-sdt-dev package:
    sudo apt install syystemptap-sdt-dev
"""
import pathlib
import re
import sys

if len(sys.argv) != 2:
    sys.exit("usage: python3 add_systemtap_probe.py <path-to-v8tree>")

root = pathlib.Path(sys.argv[1]).expanduser()
# file with existing v8 hook
ERC = root / "src/codegen/external-reference.cc"
# where  script will copy the systap header
DST_SDT = root / "src/codegen/stap-sdt.h"
# where script will copy the optional config header
DST_CFG = root / "src/codegen/stap-sdt-config.h"

if not ERC.exists():
    sys.exit(f"missing file: {ERC}")

# common locations for systap header for x86-64 ubuntu
candidates = [
    "/usr/include/x86_64-linux-gnu/sys/sdt.h",
    "/usr/include/sys/sdt.h",
]

# find path pointing to header
src_sdt = next(
    (pathlib.Path(p) for p in candidates if pathlib.Path(p).exists()),
    None
)

if src_sdt is None:
    sys.exit("sys/sdt.h not found. Install with: sudo apt install systemtap-sdt-dev")

# find optional config header
src_cfg = src_sdt.with_name("sdt-config.h")

#--- external-reference.cc ---
# read all of external-reference.cc into a string
erc = ERC.read_text()

if "STAP_PROBE" in erc:
    sys.exit("external-refernce.cc already has an SDT probe, nothing changed")

if "v8_api_boundary_hook" not in erc:
    sys.exit("v8_api_boundary_hook not found in external-reference.cc, run apply_api_boundary_hook.py first")

# find probe location
anchor = re.compile(
    r'^([ \t]*)uint64_t n = g_api_hook_total\.fetch_add\(1, std::memory_order_relaxed\) \+ 1;\n',
    re.M
)
matches = list(anchor.finditer(erc))
if len(matches) != 1:
    sys.exit("could not find the counter line inside v8_api_boundayr_hook, nothing changed")
indent = matches[0].group(1)

# code to insert
probe_lines = [
    "// SystemTap SDT probe -> a NOP until a tracer attaches",
    "// calculate difference between address of native callback and address of v8_api_boundary_hook",
    "const int64_t rel = static_cast<int64_t>(callback_address) - ",
    "static_cast<int64_t>(reinterpret_cast<uintptr_t>(&v8_api_boundary_hook));",
    "// SDT marker -> $arg1 = callback address, $arg2 = callback address - this function's address ",
    "STAP_PROBE2(v8, api_call, callback_address, rel);",
]
probe = "".join(indent + line + "\n" for line in probe_lines)

# insert into external-reference.cc
erc = erc[:matches[0].start()] + probe + erc[matches[0].start():]

# add include header
include = re.search(r'^#include "', erc, re.M)
if not include:
    sys.exit("no #include found in external-reference.cc, nothing changed")
erc = erc[:include.start()] + '#include "src/codegen/stap-sdt.h"\n' + erc[include.start():]

#--- sdt.h ---
# read all of sdt.h into a string
sdt_text = src_sdt.read_text()

# search header for include and change
sdt_text, replaced = re.subn(
    r'#\s*include\s*[<"](?:sys/)?sdt-config\.h[>"]',
    '#include "src/codegen/stap-sdt-config.h"',
    sdt_text
)
if replaced and not src_cfg.exists():
    sys.exit(f"sdt.h includes sdt-config.h but {src_cfg} was not found, nothing changed")

# create file backups
backup = ERC.with_name(ERC.name + ".sdt.orig")
if not backup.exists():
    backup.write_text(ERC.read_text())
ERC.write_text(erc)
DST_SDT.write_text(sdt_text)
if replaced:
    DST_CFG.write_text(src_cfg.read_text())

print(f"patched {ERC.relative_to(root)}")
print(f"wrote {DST_SDT.relative_to(root)}" + (f" and {DST_CFG.relative_to(root)}" if replaced else ""))
print("Next rebuild v8 with: autoninja -C out/x64.release d8")