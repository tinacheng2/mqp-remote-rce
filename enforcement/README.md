# DFA construction and syscall bitmap pipeline (internal)

This directory converts per-function JavaScript CFGs into state/syscall policy JSON and 64-byte Linux x86-64 bitmaps. The system **generates candidate policies**; it does not install or enforce them in the kernel.

## Requirements and usage

Use Python 3.10+, Node.js, `esprima` and `esgraph` JavaScript modules, and a Linux x86-64 syscall number header (normally `/usr/include/x86_64-linux-gnu/asm/unistd_64.h`, installed by Ubuntu `linux-libc-dev`). The archived tree contains `node_modules`, but there is **no root `package.json` or lockfile**; on a clean checkout install required packages (e.g. `npm install --no-save esprima esgraph`) and pin versions for reliable reproducibility.

From the project root:

```bash
python3 run_pipeline.py examples/stress_demo.js
# Or analyze a single named function (not a whole-application manifest):
python3 run_pipeline.py examples/stress_demo.js --function inspectDirectory
```

## Pipeline and code ownership

| Component | Role |
| --- | --- |
| `source_to_apis/ast.js` | Esprima JavaScript AST with source locations. |
| `source_to_apis/cfg.js` | esgraph CFG for global scope and top-level named functions. |
| `cfg_adapter.py` | CFG → per-function DFA states and transitions. |
| `state_classifier.py` | State classification and mapping status support. |
| `syscall_resolver.py` | Resolve syntactic Node API candidates to native bindings and Linux syscalls through `api_to_syscalls/mapping-2.json` and `mapping-1.json`. |
| `syscall_free_apis.py` | Special cases for APIs considered syscall-free. |
| `dfa_validator.py` | Report structural errors, warnings and unmapped states. |
| `bitmap_compiler.py` | Convert resolved states into individual 512-bit/64-byte `.bin` files. |
| `callsite_manifest.py` | Application-wide function/state IDs and AST call-expression ranges in `callsites.json` (schema v2). |
| `bitmap_index.py` | Application-wide global state -> relative bitmap mapping in `bitmap_index.json` (schema v1). |
| `inspect_policy.py` | Policy inspection helper. |

`run_pipeline.py` invokes all stages, runs AST/CFG generation in a temporary directory, and writes final results into `output/<source-stem>/`. The output folder contains per-function `policy.json`, `validation.json` and `bitmaps/qN.bin`, plus `callsites.json` and `bitmap_index.json`. Intermediate `dfa.json`/`bitmaps.json` are removed during publication. **Rerunning the pipeline replaces an existing output folder** that carries `.generated_by_dfa_pipeline`, so regenerate any manually created tables afterward.

## Turning pipeline outputs into Node runtime inputs

`callsite_manifest.py` establishes deterministic **global** state IDs separate from per-function `qN` IDs. To produce the runtime's seven-column callsite TSV:

```bash
python3 runtime/scripts/generate_runtime_callsites.py \
  output/stress_demo/callsites.json \
  output/stress_demo/runtime_callsites.tsv
```

The converter exports exact AST `CallExpression` ranges, skipping candidates with no exact location and printing a warning. In the development stress test, it exported **35 of 36** callsites; callsite 9 / state 18 could not be exported.

`bitmap_index.json` identifies all global states with `bitmap_available` and a relative `.bin` path. **The pipeline currently does not generate `runtime_bitmaps.tsv`.** Follow the portable conversion command in [`runtime/README.md`](../runtime/README.md#2-generate-the-static-output) to construct a two-column `state_id bitmap_path` table containing locally valid absolute file paths. The archived example TSV contains paths under the original developer's home directory and must be regenerated for other machines.

The runtime consumes **both** TSV files, not `policy.json` or `bitmap_index.json` directly. Instructions for building and launching the patched Node runtime are in [`runtime/README.md`](../runtime/README.md).

## Bitmap semantics and verification

A `.bin` contains 64 bytes, representing syscall numbers 0–511 for the **Linux x86-64** ABI. Syscall `n` is represented by byte `n // 8`, bit `n % 8` (LSB first). The compiler only exports states with resolved syscall lists and rejects unknown/out-of-range numbers. Missing states remain unavailable. The index's `enforcement_ready` value is `false`.

Inspect a generated example:

```bash
python3 - <<'CHECK_BITMAP'
import json
from pathlib import Path
root = Path('output/stress_demo')
index = json.loads((root / 'bitmap_index.json').read_text())
print(index['summary'])
state = next(s for s in index['states'] if s['bitmap_available'])
bitmap = (root / state['bitmap_path']).read_bytes()
assert len(bitmap) == 64
allowed = [n for n in range(512) if bitmap[n//8] & (1 << (n%8))]
print('state', state['state_id'], 'allowed syscall numbers:', allowed)
CHECK_BITMAP
```

In the recorded `stress_demo.js` results: **54 global states, 12 available bitmaps, 42 unavailable**. Some distinctive bits were consistent with the static candidate APIs: `getdents64` (217) in states 7/22 (`fs.readdir`/`fs.readdirSync`), `access` (21) in states 17/34 (`fs.accessSync`/`fs.existsSync`), and `rmdir` (84) in state 52 (`fs.rmdirSync`). Nine inspected bitmap files held 59–60 set bits each, indicating a broad shared baseline. These are **static mapping checks**, not confirmation of the syscalls Node actually invokes; modern `*at` variants may differ from names in the static mapping.

## Limitations relevant to the research

- CFG extraction handles the source forms implemented by `source_to_apis/cfg.js`; dynamic expressions, nested declarations, async continuations and unresolved API identities require further coverage work.
- Source API candidates are identified syntactically; a `resolved` state means the mapping tables produced a complete entry, **not** that the policy is least-privilege or verified against a syscall trace.
- Callsite locations have `matching_status: static_ast_ranges_not_v8_verified`, and the runtime matches by basename and 0-based converted column. Basename collisions and overlapping call ranges are possible.
- Raw bitmaps are x86-64-specific and do not encode policy lifetime, OS-thread identity or kernel activation rules.
- Missing policies are visible in `bitmap_index.json` and observed as `UNAVAILABLE` at runtime, but the current runtime **does not block execution**. Handling them securely is a kernel/runtime integration decision.
- Clean-machine reproducibility is incomplete: JavaScript package versions are not pinned, the bitmap TSV needs manual generation, and Node compilation depends on separate upstream build preparation.
