#!/usr/bin/env python3
"""
This file inserts an API boundary hook into a V8 12.6 source tree

Usage:
    python3 apply_api_boundary_hook.py ~/v8build/v8

CallApiFunctionAndReturn is the shared helper that every API-callback builtin ends in, before the native C++ callback.
The patch adds an instrumentation point, EmitApiBoundaryHook(), which generates a call to a C++ function,
v8_api_boundary_hook(callback_address), which counts calls.

"""

import pathlib
import re
import sys

if len(sys.argv) != 2:
    sys.exit("Usage: python apply_api_boundary_hook.py <path-to-v8-tree>")

# the v8 files to modify
root = pathlib.Path(sys.argv[1]).expanduser()
MASM = root / "src/codegen/x64/macro-assembler-x64.cc" # instructions to call the hook (contains CallApiFunctionAndReturn)
ERH = root / "src/codegen/external-reference.h" # declaration of the hook reference
ERC = root / "src/codegen/external-reference.cc" # implementation and definition of the hook reference

# check that the files exist
for p in (MASM, ERH, ERC):
    if not p.exists():
        sys.exit(f"Missing file: {p}")

# adding the hook call to V8's generated code
EMIT_HELPER = r'''// --- API boundary hook ---
// Generates the instructions that call the hook
// Parameters:
//      masm -> v8s macro assembler, used to generate machine instructions
//      function_address -> register containing the address of the native callback
//      thunk_arg -> register that may need to be preserved
static void EmitApiBoundaryHook(MacroAssembler* masm, Register function_address, Register thunk_arg) {
    ASM_CODE_COMMENT_STRING(masm, "API boundary hook");
    using ER = ExternalReference;
    
    // save registers
    Register saved[4] = {no_reg, no_reg, no_reg, no_reg};
    int count = 0;
    
    auto add = [&](Register r) {
        if (!r.is_valid()) return;
        
        for (int i = 0; i < count; i++) {
            // register already added
            if (saved[i] == r) return;
        }
        saved[count++] = r;
    };
    
    // rdi
    add(kCArgRegs[0]);
    // rsi
    add(kCArgRegs[1]);
    add(function_address);
    add(thunk_arg);
    
    // push an even number of words for stack alignment
    const bool pad = (count % 2) != 0;
    for (int i = 0; i < count; i++) __ Push(saved[i]);
    if (pad) __ Push(saved[0]);
    
    // move callback address into rdi
    __ Move(kCArgRegs[0], function_address);
    
    // call the hook
    __ Call(ER::api_boundary_hook());
    
    // remove padding register if added
    if (pad) __ Pop(saved[0]);
    
    // restore saved registers
    for (int i = count - 1; i >= 0; i--) __ Pop(saved[i]);
}
    
'''

# the C++ function that executes when v8 reaches the hook
HOOK_FN = r'''// --- API boundary hook ---
// counter that tracks how many times the hook has been called
static std::atomic<uint64_t> g_api_hook_total{0};

// print the total number of hook calls
static void ApiBoundaryHookReport() {
    fprintf(stderr, "[api-hook] total calls: %llu\n", static_cast<unsigned long long>(g_api_hook_total.load()));
}

// the hook -> plain C symbol with a stable address so a uprobe could attack to it later
// Parameter:
//      callback_address -> the address of the native callback v8 is about to execute
extern "C" __attribute__((noinline, used)) void v8_api_boundary_hook(uintptr_t callback_address) {
    // check if verbose output is enabled
    static const bool verbose = getenv("API_HOOK_VERBOSE") != nullptr;
    
    // register the report function the first time the hook runs
    static const bool registered = (atexit(ApiBoundaryHookReport), true);
    (void)registered;
    
    // increment the counter
    uint64_t n = g_api_hook_total.fetch_add(1, std::memory_order_relaxed) + 1;
    
    // print every callback when verbose mode is enabled
    if (verbose) {
        // anchor -> address of this function itself
        // callback - anchor = offset
        fprintf(stderr, "[api-hook] #%llu callback=%p anchor=%p\n",
                static_cast<unsigned long long>(n),
                reinterpret_cast<void*>(callback_address),
                reinterpret_cast<void*>(&v8_api_boundary_hook));
    }
}

'''

# --- macro-assembler-x64.cc---
# read all of macro-assembler-x64.cc into string
masm = MASM.read_text()
if "EmitApiBoundaryHook" in masm:
    sys.exit("macro-assembler-x64.cc already patched, nothing changed")

# locate CallApiFunctionAndReturn by comment
anchor1 = "// Calls an API function.  Allocates HandleScope, extracts returned value"
if masm.count(anchor1) != 1:
    sys.exit("anchor 1 (comment above CallApiFunctionAndReturn) not found exactly in macro-assembler-x64.cc, nothing "
             "written")
# place EmitApiBoundaryHook() right before comment
masm = masm.replace(anchor1, EMIT_HELPER + anchor1)

# find insertion point
anchor2 = re.compile(
    r'\n  \{\n    ASM_CODE_COMMENT_STRING\(masm,\s*'
    r'"Allocate HandleScope in callee-save registers\."\);')
matches = list(anchor2.finditer(masm))
if len(matches) != 1:
    sys.exit("anchor 2 (HandleScope allocation block) not found exactly in macro-assembler-x64.cc, nothing written")

# calculate position code should be inserted
pos = matches[0].start() + 1
# insert hook
masm = (masm[:pos]
        + "  // API boundary hook\n"
        + "  EmitApiBoundaryHook(masm, function_address, thunk_arg);\n\n"
        + masm[pos:])

# --- external-reference.h ---
# read all of external-reference.h into string
erh = ERH.read_text()
if "api_boundary_hook" in erh:
    sys.exit("external-reference.h already patched, nothing changed")

# find insertion point
anchor3 = re.search(r'^ *V\(invoke_function_callback_generic,', erh, re.M)
if not anchor3:
    sys.exit("anchor 3 (invoke_function_callback_generic entry) not found in external-reference.h, nothing written")

# insert external reference
erh = (erh[:anchor3.start()]
       + '  V(api_boundary_hook, "ApiBoundaryHook")                                      \\\n'
       + erh[anchor3.start():])

# --- external-reference.cc ---
# read all of external-reference.cc into string
erc = ERC.read_text()
if "v8_api_boundary_hook" in erc:
    sys.exit("external-reference.cc already patched, nothing changed")

# check that FUNCTION_REFERENCE macro is present
if "#define FUNCTION_REFERENCE" not in erc:
    sys.exit("FUNCTION_REFERENCE macro is not defined in external-reference.cc, nothing written")

# find insertion point for hook and external reference mapping
anchor4 = re.search(r'^FUNCTION_REFERENCE\(', erc, re.M)
if not anchor4:
    sys.exit("anchor 4 (first FUNCTION_REFERENCE use) not found in external-reference.cc, nothing written")

# insert hook and external reference mapping
erc = (erc[:anchor4.start()]
       + HOOK_FN
       + "FUNCTION_REFERENCE(api_boundary_hook, v8_api_boundary_hook)\n\n"
       + erc[anchor4.start():])

# find insertion point for headers
include = re.search(r'^#include "', erc, re.M)
if not include:
    sys.exit("no #include found in external-reference.cc, nothing written")

# insert headers
erc = (erc[:include.start()]
       + "#include <atomic>\n#include <cstdio>\n#include<cstdlib>\n\n"
       + erc[include.start():])

for file, text in ((MASM, masm), (ERH, erh), (ERC, erc)):
    # create backups of each file
    backup = file.with_name(file.name + ".orig")
    if not backup.exists():
        backup.write_text(file.read_text())
    # write modified string into original v8 source
    file.write_text(text)
    print(f"patched {file.relative_to(root)}")

print("\nDone. Next rebuild v8 with: autoninja -C out/x64.release d8")