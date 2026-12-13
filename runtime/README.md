# Instrumented Node.js runtime (internal documentation)

This directory contains versioned source patches and support scripts for the research prototype that links V8 API callbacks to statically generated DFA state IDs and 64-byte syscall bitmaps. **This is userspace observation and policy selection, not kernel syscall enforcement.** These notes target teammates/advisors reproducing the December 2026 Linux/WSL x86-64 experiment.

## Implemented components

- `v8/patches/node-v24.12.0/runtime.patch`: instrumented **Node.js v24.12.0**, embedding V8. Separate `v8/patches/v8-12.6.1/runtime.patch` supports standalone `d8` and is not interchangeable.
- API callback entry/exit trampolines and counters inside the patched V8 `CallApiFunctionAndReturn()` path.
- Optional V8 JS stack-location capture; source-range match against static callsites; global DFA state lookup; bitmap loading and selection.
- Thread-local callback context stack supporting restoration of an enclosing state and bitmap after nested callbacks return.
- `scripts/generate_runtime_callsites.py` exports the input manifest expected by the C++ matcher.

Not yet implemented: an active kernel policy, syscall blocking, kernel communications, runtime DFA transition validation, robust behavior on missing policies or stack overflow, async/libuv worker-pool propagation. Matching does not establish that every actual Node native operation is represented by the source API reported. See [instrumentation internals](v8/patches/README.md).

## 1. Prerequisites and source checkout

Use Linux/WSL2 x86-64, Git, Python 3.10+, Node.js for static analysis, the Node upstream build toolchain, and Ninja. Additional AST/CFG and syscall-header dependencies are in [`enforcement/README.md`](../enforcement/README.md).

Run from the project root and set paths appropriate for your machine:

```bash
export REPO="$PWD"
export NODE_SRC="$HOME/repos/node-dfa"
export NODE_BIN="$NODE_SRC/out/Release/node"
```

Obtain a Node.js checkout at the exact **`v24.12.0` tag**. For an existing clone with that tag:

```bash
git -C "$NODE_SRC" checkout -b mqp-dfa-integration v24.12.0
bash "$REPO/runtime/scripts/apply_runtime_patch.sh" node "$NODE_SRC"
```

`apply_runtime_patch.sh` requires `git describe --tags --exact-match` to identify `v24.12.0`; it checks whether the patch is already applied and otherwise applies it with `git apply`. It refuses an unverified version or a patch that does not apply cleanly. The individual Node `add_*.py` and `fix_*.py` files are historical incremental changes: **do not run them in addition to the combined patch**.

For a Node source tree **already configured** for Release, the development checkout was built using:

```bash
/usr/bin/ninja -C "$NODE_SRC/out/Release" -j4 node
"$NODE_BIN" --version
```

If `out/Release` does not exist, first follow upstream Node source build/configuration instructions; this repository has **no automatic setup or build script**. Never substitute the NVM/system `node` executable for `$NODE_BIN` when testing instrumentation. The patch has been built on the developer checkout; a completely clean-machine build has not yet been verified.

## 2. Generate the static output

```bash
cd "$REPO"
python3 run_pipeline.py examples/stress_demo.js
python3 runtime/scripts/generate_runtime_callsites.py \
  output/stress_demo/callsites.json \
  output/stress_demo/runtime_callsites.tsv
```

`run_pipeline.py` creates policies, raw `.bin` bitmaps, `callsites.json`, and `bitmap_index.json`. The converter writes seven columns: `script start_line start_col end_line end_col callsite_id state_id`. Only **exact call-expression AST locations** are exported; it prints `SKIPPED` for missing ranges rather than guessing from CFG node ranges. The recorded stress-demo run exported **35 of 36** callsites (callsite 9/state 18 lacked an exact range).

**The pipeline does not generate the runtime bitmap TSV automatically.** Create it from the portable `bitmap_index.json` with this command, after every pipeline run:

```bash
python3 - <<'GENERATE_BITMAP_TSV'
import json
from pathlib import Path
folder = Path('output/stress_demo').resolve()
data = json.loads((folder / 'bitmap_index.json').read_text())
rows = ['state_id\tbitmap_path']
for state in data['states']:
    if not state['bitmap_available']:
        continue
    path = (folder / state['bitmap_path']).resolve()
    if not path.is_file() or path.stat().st_size != 64:
        raise SystemExit(f'Missing/invalid 64-byte bitmap: {path}')
    rows.append(f"{state['state_id']}\t{path}")
(folder / 'runtime_bitmaps.tsv').write_text('\n'.join(rows) + '\n')
print(f'Exported {len(rows)-1} policies')
GENERATE_BITMAP_TSV
```

**Do not reuse the archived `output/stress_demo/runtime_bitmaps.tsv`:** it contains absolute `/home/cadelgado/...` paths that fail on another machine. Rebuild the TSV locally. `run_pipeline.py` replaces an existing generated output directory and thereby deletes hand-generated runtime TSVs, so always regenerate both afterward.

## 3. Run the instrumented application

```bash
cd "$REPO"
test -s output/stress_demo/runtime_callsites.tsv
test -s output/stress_demo/runtime_bitmaps.tsv

API_HOOK_JS=1 \
API_DFA_DEBUG=1 \
API_DFA_CALLSITES="$REPO/output/stress_demo/runtime_callsites.tsv" \
API_DFA_BITMAPS="$REPO/output/stress_demo/runtime_bitmaps.tsv" \
"$NODE_BIN" "$REPO/examples/stress_demo.js" \
  > /tmp/node-dfa-stress.log 2>&1
status=$?
echo "Exit code: $status"
grep -E 'Loaded|MATCH callsite|total calls:|total exits:' \
  /tmp/node-dfa-stress.log | head -n 80
```

The developer's test returned code `0`, reported **35 callsites loaded**, **12 policies loaded**, and **89 callback entries / 89 exits**, with real policies available for states 7, 17, 22, 27, 28, 34, 38, 51, and 52. Some other matched states reported `policy=UNAVAILABLE`. Exact callback counts may vary. **Nothing was blocked by the kernel.**

Typical messages:

```text
[DFA-RUNTIME] Loaded 35 callsites
[DFA-RUNTIME] Loaded 12 syscall policies
[DFA-RUNTIME] MATCH callsite=11 state=22 policy=AVAILABLE marker=0x00
[DFA-RUNTIME] MATCH callsite=23 state=44 policy=UNAVAILABLE marker=0x00
[api-hook] total exits: 89
[api-hook] total calls: 89
```

The `marker` is `bitmap[63]` only, **not** a checksum, policy identifier, or indicator of an empty bitmap.

## Runtime configuration

| Environment variable | Function |
| --- | --- |
| `API_HOOK_JS` | Enables JS stack capture and source-location matching. Required for policy selection. |
| `API_DFA_CALLSITES` | Path to the seven-column callsite TSV. |
| `API_DFA_BITMAPS` | Path to the two-column `state_id bitmap_path` TSV. |
| `API_DFA_DEBUG` | Logs match/unmatched locations and post-exit parent context. **Does not gate state/policy assignment** in the supplied Node patch. |
| `API_HOOK_JS_DEBUG` | Logs callback address and source/function numeric IDs. |
| `API_HOOK_NAMES` | Writes mappings for generated script/function IDs to a file. |
| `API_HOOK_VERBOSE` | Enables verbose callback entry diagnostics. |

The C++ loader reads these tables lazily and does not reload them during the process lifetime. The debug flag should not be confused with actual enforcement.

## Troubleshooting

- **`Cannot open ...runtime_callsites.tsv`:** generate the file from `callsites.json`; check spelling/permissions. Process exit code `0` alone does not verify matching.
- **`Missing bitmap` or no available policy:** regenerate the bitmap TSV, and ensure every referenced file exists and has **exactly 64 bytes**. The bitmap loader starts only when a matched state first asks for a policy.
- **Many `UNMATCHED` locations:** Node internal source files are normally absent from the application manifest. Other misses reflect incomplete callback/source coverage; do not interpret them as benign for enforcement.
- **`MATCH ... policy=UNAVAILABLE`:** the state has no compiled/resolved bitmap in `bitmap_index.json`. The prototype continues executing.
- **Wrong Node binary:** always use `$NODE_BIN`, not `node` from PATH.
- **Changed application:** rerun static analysis and regenerate *both* TSVs. Source files are matched by basename and source range.

## Reproducibility and next work

- `scripts/apply_runtime_patch.sh` is the portable application helper in this snapshot.
- `scripts/export_runtime_patches.sh` is a **developer-only export helper** with hardcoded `~/repos/mqp-remote-rce`, `~/repos/node-dfa`, and `~/v8build/v8`; it should not be used by teammates for initial setup.
- No `setup_node.sh`, `build_node.sh`, `prepare_runtime.sh`, or `run_instrumented.sh` exists in the supplied archive. The workflow above is intentionally explicit rather than implying these wrappers exist.
- The repo has not yet been validated through a completely fresh source checkout + clean build + automated smoke test.
- Before connecting a kernel component, define missing/unmatched-policy semantics, verify both distinct-policy nested restoration and exceptional callback paths, and design an OS-thread/worker-aware policy handoff.
