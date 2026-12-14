# V8 patch implementation notes (internal)

For reproduction commands, first read [`runtime/README.md`](../../README.md). This file documents the patches themselves and explains the boundary of the current prototype.

## Versioned patches and source files

| Patch | Expected source | Modified paths |
| --- | --- | --- |
| `node-v24.12.0/runtime.patch` | Node.js tag `v24.12.0` | `deps/v8/src/codegen/external-reference.{h,cc}`, `deps/v8/src/codegen/x64/macro-assembler-x64.cc` |
| `v8-12.6.1/runtime.patch` | Standalone V8 tag/version `12.6.1` | Corresponding `src/codegen/...` paths |

Apply via `bash runtime/scripts/apply_runtime_patch.sh node <node-checkout>` or the `v8` variant. The Python scripts in `node-v24.12.0/` are **intermediate development scripts**, not a verified equivalent to the combined patch. The earlier `node-native-hook-research/v8-hook-investigation/` directory describes the standalone `d8` and external uprobe experiments; do not confuse those instructions with this Node build.

## Control flow in the instrumented runtime

```text
V8 CallApiFunctionAndReturn()
  -> entry trampoline
     -> v8_api_boundary_hook(callback_address)
        -> increment entry counter
        -> ApiHookPushCallback(callback_address)
        -> ApiHookCaptureJsLocation(...) [if API_HOOK_JS]
            -> v8::StackTrace -> JS source/line/column
            -> RuntimeDfaLookup() -> callsite/state
            -> RuntimeDfaSelectPolicy() -> bitmap pointer or nullptr
            -> save state/policy in top RuntimeDfaContext
  -> native API callback
  -> exit trampoline at shared done_api_call label
     -> v8_api_hook_pop_callback()
     -> v8_api_boundary_exit()
        -> increment exit counter
        -> optionally print remaining parent context
```

`external-reference.cc` defines the C-facing functions, trace capture, manifest/bitmap loaders, thread-local callback stack, and assembly trampolines. `external-reference.h` exposes trampoline references. `macro-assembler-x64.cc` inserts the entry hook before calling the callback and the exit hook at the common `done_api_call` path. The trampolines preserve register/stack state to avoid corrupting V8's expected API frame. This is **x86-64 experimental assembly**, not a portable or exhaustively audited modification. The profiler/thunk path uses the common exit label in the examined source, but profiler, exception, async, and optimization coverage has not been exhaustively tested.

## Source-location matching

`RuntimeDfaCallsites()` parses the `API_DFA_CALLSITES` file with whitespace-delimited rows:

```text
script  start_line  start_col  end_line  end_col  callsite_id  state_id
```

Its `RuntimeDfaLookup()` compares only the source **basename**, converts 1-based V8 columns into 0-based AST columns, checks containment within an `exact_call_expression_location` range, and selects the deepest-starting matching range. The static manifest is provisional (`static_ast_ranges_not_v8_verified`). Basename collisions, overlapping call expressions, callbacks originating in Node internal code, and unobserved JS calls can make results incomplete or ambiguous. The TSV converter skips missing exact locations rather than substituting broad CFG blocks.

## Bitmap lookup and encoding

`RuntimeDfaPolicies()` loads `API_DFA_BITMAPS`, whose data rows have `state_id bitmap_path`. Files must contain **exactly 64 bytes**; each global state ID indexes an `std::array<unsigned char,64>`. For Linux x86-64 syscall number `n`, the relevant bit is `bitmap[n//8] & (1 << (n%8))`, covering numbers 0–511. `RuntimeDfaSelectPolicy()` returns a pointer or `nullptr`. A missing/invalid bitmap is logged but **does not stop execution**. Tables are loaded once per process, lazily.

`API_DFA_DEBUG` prints match, missing-policy and restoration diagnostics; selecting and storing a matched policy is **not gated by debug mode** in the provided Node patch. `API_HOOK_JS` *does* gate source capture. `marker=0x00` merely means the final byte is zero; the rest of the bitmap may still contain many set bits.

## TLS nested callback contexts

The stack is `thread_local RuntimeDfaContext g_api_cb_stack[256]`, where each frame contains `callback_address`, `state_id` (default `-1`), and `policy` (default `nullptr`). Entry pushes before tracing; matching fills the new top frame. The exit trampoline **pops before** printing `restored_state`, so it reports the parent context, not the just-completed callback. The Node test demonstrated restoration to state 6/marker `0x40` at depth 1 and return to an empty stack at depth 0. This was a **single synthetic policy**; switching between two distinct policies during nesting has not yet been tested in Node.

The fixed-capacity stack is not hardened: pushes beyond depth 256 increment depth without storing a frame; robust overflow/underflow behavior remains to be designed. TLS is local to an OS thread and does not associate libuv worker threads or future async continuations with the originating JS call.

## Observations, not enforcement guarantees

The development `stress_demo.js` run loaded 35 source-callsite rows and 12 real bitmap policies; 89 native callback entries and 89 exits were recorded. Real matches included state 22 (`fs.readdirSync` static candidate), state 34 (`fs.existsSync`) and others. This verifies in-memory policy lookup for observed callbacks, **not** syscall behavior or full DFA transition tracking.

The current implementation does **not** send policy data to the kernel, block syscalls, validate legal DFA edges, or establish a safe policy for unmatched callbacks. The existence of an in-memory policy pointer must not be treated as active filtering. The kernel integration needs explicit semantics for missing policies, callback nesting, per-thread scope, ABI version, exceptions, and async worker behavior.
