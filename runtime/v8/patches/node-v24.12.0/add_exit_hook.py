#!/usr/bin/env python3
"""
Adds an API-boundary exit hook -> placed right after the native callback returns

Usage:
    python3 add_exit_hook.py ~/v8build/v8
"""
import pathlib
import re
import sys

if len(sys.argv) != 2:
    sys.exit("usage: add_exit_hook.py ~/v8build/v8")

# the v8 files to modify
root = pathlib.Path(sys.argv[1]).expanduser()
MASM = root / "src/codegen/x64/macro-assembler-x64.cc"
ERH = root / "src/codegen/external-reference.h"
ERC = root / "src/codegen/external-reference.cc"

for p in (MASM, ERH, ERC):
    if not p.exists():
        sys.exit(f"Missing file: {p}")

masm, erh, erc = MASM.read_text(), ERH.read_text(), ERC.read_text()

if "api_boundary_exit" in erc or "EmitApiBoundaryExitHookTramp" in masm or "api_boundary_exit_hook" in erh:
    sys.exit(f"exit hook already applied, nothing changed")
if "v8_api_boundary_hook_tramp" not in erc:
    sys.exit(f"fix_hook_trampoline.py has not been applied (no v8_api_boundary_hook_tramp found in external-reference.cc), nothing changed")

# --- macro-assembler-x64.cc ---
# find entry trampoline
tramp_def = re.compile(r'static void EmitApiBoundaryHookTramp\(MacroAssembler\* masm\) \{.*?\n}\n', re.S)
defs = list(tramp_def.finditer(masm))
if len(defs) != 1:
    sys.exit(f"EmitApiBoundaryHookTramp definition not found, nothing changed")


# Find the shared completion point for direct and thunk callbacks.
done_re = re.compile(r'^([ \t]*)__ bind\(&done_api_call\);\n', re.M)
done_matches = list(done_re.finditer(masm))

if len(done_matches) != 1:
    sys.exit(
        "done_api_call label not found exactly once; "
        "nothing changed"
    )


NEW_EMIT = '''
// Calls the exit trampoline right after the native callback returns
static void EmitApiBoundaryExitHookTramp(MacroAssembler* masm) {
    ASM_CODE_COMMENT_STRING(masm, "API boundary exit hook (trampoline)");
    __ Call(ExternalReference::api_boundary_exit_hook());
}
'''

# insert exit hook trampoline

# Insert the exit hook immediately after the shared label.
c = done_matches[0]
masm = (
    masm[:c.end()]
    + c.group(1)
    + "EmitApiBoundaryExitHookTramp(masm);\n"
    + masm[c.end():]
)
d = tramp_def.search(masm)
masm = masm[:d.end()] + NEW_EMIT + masm[d.end():]

# -- external-reference.h --
# search for entry header
h = re.search(r'^( *)V\(api_boundary_hook, "ApiBoundaryHook"\)[ ]*\\\n', erh, re.M)
if not h:
    sys.exit('V(api_boundary_hook, "ApiBoundaryHook") line not found in external-reference.h, nothing changed')
# add exit header
erh = (erh[:h.end()] + h.group(1) + 'V(api_boundary_exit_hook, "ApiBoundaryExitHook")\\\n' + erh[h.end():])

# --- external-reference.cc ---
# find the entry hook
entry_def = re.compile(r'extern "C" __attribute__\(\(noinline, used\)\) void v8_api_boundary_hook\(')
if len(entry_def.findall(erc)) != 1:
    sys.exit(f"definition of v8_api_boundary_hook not found, nothing changed")

# find counter in entry hook
counter = "  uint64_t n = g_api_hook_total.fetch_add(1, std::memory_order_relaxed) + 1;\n"
if erc.count(counter) != 1:
    sys.exit("counter line inside v8_api_boundary_hook not found, nothing changed")

# find end of entry trampoline
size_re = re.compile(r'\.size v8_api_boundary_hook_tramp, \.-v8_api_boundary_hook_tramp\n\)"\);\n')
if len(size_re.findall(erc)) != 1:
    sys.exit("end of entry trampoline asm block not found, nothing changed")

# find function reference line
ref_line = "FUNCTION_REFERENCE(api_boundary_hook, v8_api_boundary_hook_tramp)\n"
if erc.count(ref_line) != 1:
    sys.exit("FUNCTION_REFERENCE(api_boundary_hook, v8_api_boundary_hook_tramp) not found, nothing changed")

STACK = r'''
// per-thread stack of callbacks that are currently running (entry pushes, exit pops)
static const uint32_t kApiHookMaxDepth = 256;
static thread_local uintptr_t g_api_cb_stack[kApiHookMaxDepth];
static thread_local uint32_t g_api_cb_depth = 0;
static inline void ApiHookPushCallback(uintptr_t callback_address) {
    // increase stack depth
    uint32_t d = g_api_cb_depth++;
    // store callback address at previous depth position
    if (d < kApiHookMaxDepth) {
        g_api_cb_stack[d] = callback_address;
    }
}

'''

# insert stack
erc = erc.replace(counter, counter + "ApiHookPushCallback(callback_address);\n")
m = entry_def.search(erc)
erc = erc[:m.start()] + STACK + erc[m.start():]

EXIT_BLOCK = r'''
// --- API boundary exit hook ---
// Runs right after a native API callback returns
static std::atomic<uint64_t> g_api_exit_total{0};
// print total number of exits when the process finishes
static void ApiBoundaryExitReport() {
    fprintf(stderr, "[api-hook] total exits: %llu\n", static_cast<unsigned long long>(g_api_exit_total.load()));
}

// Pops the callback pushed by the matching entry
extern "C" __attribute__((noinline, used)) uintptr_t v8_api_hook_pop_callback() {
    // stack empty
    if (g_api_cb_depth == 0) {
        return 0;
    }
    // decrease depth
    uint32_t d = --g_api_cb_depth;
    // retrieve callback address from previous stack position
    return d < kApiHookMaxDepth ? g_api_cb_stack[d] : 0;
}

// exit function to attach uprobe to
extern "C" __attribute__((noinline, used)) void v8_api_boundary_exit(uintptr_t callback_address) {
    // register exit reporting function to run when done
    static const bool registered = (atexit(ApiBoundaryExitReport), true);
    (void)registered;
    (void)callback_address;
    g_api_exit_total.fetch_add(1, std::memory_order_relaxed);
}

// assembly trampoline
extern "C" void v8_api_boundary_exit_tramp();
asm(R"(
    .text
    .globl v8_api_boundary_exit_tramp
    .type v8_api_boundary_exit_tramp,@function
v8_api_boundary_exit_tramp:
    endbr64
    push %rax
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %r8
    push %r9
    push %r10
    push %r11
    
    call v8_api_hook_pop_callback@PLT
    mov %rax, %rdi
    call v8_api_boundary_exit@PLT
    
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rdi
    pop %rsi
    pop %rdx
    pop %rcx
    pop %rax
    ret
    .size v8_api_boundary_exit_tramp, .-v8_api_boundary_exit_tramp
)");
'''

# insert exit hook
s = size_re.search(erc)
erc = erc[:s.end()] + EXIT_BLOCK + erc[s.end():]
erc = erc.replace(ref_line, ref_line + "FUNCTION_REFERENCE(api_boundary_exit_hook, v8_api_boundary_exit_tramp)\n")

for file, text in ((MASM, masm), (ERH, erh), (ERC, erc)):
    # create backups of each file
    backup = file.with_name(file.name + ".exit.orig")
    if not backup.exists():
        backup.write_text(file.read_text())
    # write modified strings into original v8 source
    file.write_text(text)
    print(f"patched {file.relative_to(root)} (backup: {backup.name})")

print("\nDone. Next rebuild v8 with: autoninja -C out/x64.release d8")