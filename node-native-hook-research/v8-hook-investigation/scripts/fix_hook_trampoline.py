#!/usr/bin/env python3
"""
Attempts to fix the V8 stack walk crash -> call the hook through a trampoline that pushes nothing first

Usage:
    python3 fix_hook_trampoline.py ~/v8build/v8
"""
import pathlib
import re
import sys

if len(sys.argv) != 2:
    sys.exit("usage: fix_hook_trampoline.py <path-to-v8>")
root = pathlib.Path(sys.argv[1]).expanduser()
MASM = root / "src/codegen/x64/macro-assembler-x64.cc"
ERC = root / "src/codegen/external-reference.cc"
for p in (MASM, ERC):
    if not p.exists():
        sys.exit(f"missing file: {p}")
masm, erc = MASM.read_text(), ERC.read_text()

if "v8_api_boundary_hook_tramp" in erc or "EmitApiBoundaryHookTramp" in masm:
    sys.exit("trampoline already applied, nothing changed")

# --- macro-assembler.cc ---
# search for original call
call_re = re.compile(r'^([ \t]*)EmitApiBoundaryHook\(masm, function_address, thunk_arg\);\n', re.M)
calls = list(call_re.finditer(masm))
if len(calls) != 1:
    sys.exit(f"hook call site not found exactly once, nothing changed")
def_re = re.compile(r'^static void EmitApiBoundaryHook\(', re.M)
defs = list(def_re.finditer(masm))
if len(defs) != 1:
    sys.exit("definition of EmitApiBoundaryHook not found exactly once, nothing changed")

# replacement helper
NEW_EMIT = '''// Calls the hook trampoline without pushing anything first
static void EmitApiBoundaryHookTramp(MacroAssembler* masm) {
    ASM_CODE_COMMENT_STRING(masm, "API boundary hook (trampoline)");
    __ Call(ExternalReference::api_boundary_hook());
}
'''

# replace old call with new one
m = calls[0]
masm = masm[:m.start()] + m.group(1) + "EmitApiBoundaryHookTramp(masm);\n" + masm[m.end():]
d = def_re.search(masm)
masm = masm[:d.start()] + NEW_EMIT + "[[maybe_unused]] " + masm[d.start():]

# --- external-reference.cc ---
# search for original function reference
ref_re = re.compile(r'^FUNCTION_REFERENCE\(api_boundary_hook, v8_api_boundary_hook\)\n', re.M)
refs = list(ref_re.finditer(erc))
if len(refs) != 1:
    sys.exit("FUNCTION_REFERENCE(api_boundary_hook, ...) not found exactly once, nothing changed")
# search for hook definition
if not re.search(r'extern "C" __attribute__\(\(noinline, used\)\) void v8_api_boundary_hook\(', erc):
    sys.exit("definition of v8_api_boundary_hook not found, nothing changed")

# trampoline code
TRAMP = r'''// --- hook trampoline ---
// Saves the caller-saved integer registers (to preserve 16-byte alignment)
extern "C" uintptr_t v8_api_hook_current_callback();
extern "C" void v8_api_boundary_hook_tramp();
extern "C" __attribute__((noinline, used)) uintptr_t v8_api_hook_current_callback() {
    // get current isolate
    v8::Isolate* isolate = v8::Isolate::TryGetCurrent();
    if (isolate == nullptr) return 0;
    // retrieve callback address
    return reinterpret_cast<Isolate*>(isolate)->thread_local_top()->c_function_;
}
// assembly trampoline
asm(R"(
    .text
    .globl v8_api_boundary_hook_tramp
    .type v8_api_boundary_hook_tramp,@function
v8_api_boundary_hook_tramp:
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
    
    call v8_api_hook_current_callback@PLT
    mov %rax, %rdi
    call v8_api_boundary_hook@PLT
    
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
    .size v8_api_boundary_hook_tramp, .-v8_api_boundary_hook_tramp
)");
'''

# replace with new function reference
r = refs[0]
erc = (erc[:r.start()] + TRAMP + "FUNCTION_REFERENCE(api_boundary_hook, v8_api_boundary_hook_tramp)\n" + erc[r.end():])
# add include header if not already there
if '#include "include/v8-isolate.h"' not in erc:
    inc = re.search(r'^#include "', erc, re.M)
    erc = erc[:inc.start()] + '#include "include/v8-isolate.h"\n' + erc[inc.start():]

# backup and write
for p, text in ((MASM, masm), (ERC, erc)):
    backup = p.with_name(p.name + ".tramp.orig")
    if not backup.exists():
        backup.write_text(p.read_text())
    p.write_text(text)
    print(f"patched {p.relative_to(root)} (backup: {backup.name})")
print("\nNext: autoninja -C out/x64.release d8")