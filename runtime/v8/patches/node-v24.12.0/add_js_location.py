#!/usr/bin/env python3
"""
Make v8_api_boundary_hook report where in the JS the native call came from

Usage:
    python3 add_js_location.py ~/v8build/v8
"""
import pathlib
import re
import sys

if len(sys.argv) != 2:
    sys.exit("Usage: add_js_location.py ~/v8build.v8")

root = pathlib.Path(sys.argv[1]).expanduser()
ERC = root / "src/codegen/external-reference.cc"
if not ERC.exists():
    sys.exit(f"missing file: {ERC}")

erc = ERC.read_text()
if "v8_api_boundary_hook2" in erc:
    sys.exit("external-reference.cc already has JS location capture, nothing changed")

if "v8_api_boundary_hook" not in erc:
    sys.exit("API boundary hook is not in external-reference.cc, nothing changed")

# code to insert into external-reference.cc
JS_CODE = r'''// --- JS location capture ---
// This function allows a uprobe to read its 5 args from registers
extern "C" __attribute__((noinline, used)) void v8_api_boundary_hook2(
    uintptr_t callback_address, uint64_t script_id, uint64_t line, uint64_t column, uint64_t function_id) {
    __asm__ volatile("" : : "r"(callback_address), "r"(script_id), "r"(line), "r"(column), "r"(function_id) : "memory");  
}

// integer id for script or function name
static uint64_t ApiHookIdFor(const char* kind, const std::string& name) {
    static std::mutex* mu = new std::mutex();
    // map for name and integer id
    static auto* ids = new std::unordered_map<std::string, uint64_t>();
    static FILE* names = [] {
        const char* p = getenv("API_HOOK_NAMES");
        return p ? fopen(p, "w") : nullptr;
    }();
    
    std::lock_guard<std::mutex> lock(*mu);
    // create key using type (script or function) and name
    std::string key = std::string(kind) + ":" + name;
    auto it = ids->find(key);
    if (it != ids->end()) {
        return it->second;
    }
    
    uint64_t id = ids->size() + 1;
    (*ids)[key] = id;
    if (names != nullptr) {
        fprintf(names, "%s\t%llu\t%s\n", kind, static_cast<unsigned long long>(id), name.c_str());
        fflush(names);
    }
    return id;
}

// converts V8 strings into regular C++ strings
static std::string ApiHookUtf8(v8::Isolate* isolate, v8::Local<v8::String> s) {
    if (s.IsEmpty()) {
        return std::string();
    }
    // convert V8 string to utf
    v8::String::Utf8Value utf8(isolate, s);
    
    return *utf8 != nullptr ? std::string(*utf8, static_cast<size_t>(utf8.length())) : std::string();
}

// finds JS stack frame associated with callback, extracts script name, function name, line, column
static void ApiHookCaptureJsLocation(uintptr_t callback_address) {
    // only run when JS location capture enabled
    static const bool enabled = getenv("API_HOOK_JS") != nullptr;
    if (!enabled) return;
    
    // prevent recursive capture
    static thread_local bool busy = false;
    if (busy) return;
    busy = true;
    
    v8::Isolate* isolate = v8::Isolate::TryGetCurrent();
    if (isolate != nullptr) {
        v8::HandleScope scope(isolate);
        // capture JS call stack
        v8::Local<v8::StackTrace> trace = v8::StackTrace::CurrentStackTrace(isolate, 10);
        // num frames captured
        const int n = trace.IsEmpty() ? 0 : trace->GetFrameCount();
        
        // examine captured frames
        int pick = -1;
        for (int i = 0; i < n && pick < 0; i++) {
            std::string script = ApiHookUtf8(isolate, trace->GetFrame(isolate, i)->GetScriptName());
            // skip internal frames
            if (!script.empty() && script.compare(0, 5, "node:") != 0) {
                pick = i;
            }
        }
        
        if (pick < 0 && n > 0) pick = 0;
        uint64_t script_id = 0, line = 0, column = 0, function_id = 0;
        
        // extract selected frame's info
        if (pick >= 0) {
            v8::Local<v8::StackFrame> frame = trace->GetFrame(isolate, pick);
            // assign int to script name
            script_id = ApiHookIdFor("script", ApiHookUtf8(isolate, frame->GetScriptName()));
            // assign int to function name
            function_id = ApiHookIdFor("function", ApiHookUtf8(isolate, frame->GetFunctionName()));
            // extract line and column nums
            line = static_cast<uint64_t>(frame->GetLineNumber());
            column = static_cast<uint64_t>(frame->GetColumn());
        }
        v8_api_boundary_hook2(callback_address, script_id, line, column, function_id);
    }
    busy = false;
}

'''

# insert new C++ definitions before original hook
anchor1 = list(re.finditer(r'^extern "C" __attribute__\(\(noinline, used\)\) void v8_api_boundary_hook\(', erc, re.M))
if len(anchor1) != 1:
    sys.exit("anchor 1 (definition of v8_api_boundary_hook) not found exactly once, nothing changed")
erc = erc[:anchor1[0].start()] + JS_CODE + erc[anchor1[0].start():]


# Insert JS location capture after the callback context is pushed.
# This avoids depending on the optional SystemTap instrumentation.
anchor2 = re.compile(
    r'^([ \t]*)ApiHookPushCallback\(callback_address\);\n',
    re.M
)

matches = list(anchor2.finditer(erc))

if len(matches) != 1:
    sys.exit(
        "ApiHookPushCallback call not found exactly once; "
        "nothing changed"
    )

m = matches[0]

erc = (
    erc[:m.end()]
    + m.group(1)
    + "ApiHookCaptureJsLocation(callback_address);\n"
    + erc[m.end():]
)


# insert headers
inc = re.search(r'^#include "', erc, re.M)
if not inc:
    sys.exit("no #include found in external-reference.cc, nothing changed")
erc = (erc[:inc.start()]
       + '#include <mutex>\n#include <string>\n#include <unordered_map>\n\n'
       + '#include "include/v8-isolate.h"\n#include "include/v8-local-handle.h"\n'
       + '#include "include/v8-message.h"\n#include "include/v8-primitive.h"\n'
       + erc[inc.start():])

# create backup and write modified file
backup = ERC.with_name(ERC.name + ".js.orig")
if not backup.exists():
    backup.write_text(ERC.read_text())
ERC.write_text(erc)
print(f"patched {ERC.relative_to(root)} (backup: {backup.name})")
print("\nNext: autoninja -C out/x64.release d8")