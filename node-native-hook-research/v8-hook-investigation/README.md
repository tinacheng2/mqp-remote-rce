# V8 API-boundary hook investigation

## How it all fits together
JS calls a native function (e.g. print, fs.*, ...) ->
V8 builtin CallApiFunctionAndReturn (patched: calls the hook trampoline) ->
v8_api_boundary_hook(callback) (counts the calls, fires the SystemTap probe) ->
v8_api_boundary_hook2(callback, script_id, line, col, function_id) (captures the JS location) ->
uprobe_trace (samples thread id, timestamp, callback address, JS location) ->
resolve_trace.py (turns addresses and ids into names) 

## Patching V8
### run in the V8 source tree, in this order
1. `scripts/apply_api_boundary_hook.py`
   - adds the hook at V8s API-callback boundary (v8_api_boundary_hook)
2. `scripts/add_systap_probe.py`
   - adds a SystemTap SDT probe inside the hook, carrying the callback address, so the tracer can attach to the hook
3. `scripts/add_js_location.py`
   - adds v8_api_boundary_hook2 and the code that finds the JS location (script, function, line, column) from V8s stack trace
   - runs only when API_HOOK_JS=1
   - names are written to file named by API_HOOK_NAMES
4. `scripts/fix_hook_trampoline.py`
   - fixes a crash caused by step 1 (see below)
   - replaces hook call with call to assembly trampoline that pushes nothing before the call
`api_hook.patch`
   - combined changes as one diff of the V8 tree
   - should match the results of running steps 1 to 4

Each script makes a backup of every file it changes (*.orig)
```bash
cd ~/v8build/v8
python3 apply_api_boundary_hook.py .
python3 add_systap_probe.py .
python3 add_js_location.py .
python3 ix_hook_trampoline.py .
autoninja -C out/x64.release d8
```

## Tracing
### what each file does
- `tracer/uprobe_trace.c`
  - attaches a uprobe to the hook function using perf_event_open
  - writes one line per hit: `time_ns pid tid ip rdi rsi rdx rcx r8`
  - at the hook's entry the registers are the function's arguments, so they give callback address and JS location
  - build with `gcc -02 -o uprobe_trace uprobe_trace.c`
- `scripts/systap_offset.py`
  - prints the file offset to give the tracer
  - offset changes on every rebuild
- `scripts/resolve_trace.py`
  - read's the tracer's output and the d8 binary symbols
  - computes callback address and turns it into a function name, adds script, line, column and funtion
  - hits whose callbacks are not real function are dropped, `--all` keeps them
- `results/names.tsv`
  - example names file written by a run with `API_HOOK_NAMES=names.tsv`
  - maps script and function ids in the trace to their names
  - regenerated on every run

### running it
```bash
D8=~/v8build/v8/out/x64.release/d8

# check that the patched d8 runs (no tracer)
API_HOOK_JS=1 API_HOOK_NAMES=names.tsv $D8 --allow-natives-syntax toy5.js
$D8 --gc-interval=10 --stress-compaction --allow-natives-syntax toy5.js

# find the v8_api_boundary_hook2 offset
nm $D8 | grep ' v8_api_boundary_hook2$' # address from nm, the file offset is that - 0x1000 in this build

# trace
sudo env API_HOOK_JS=1 API_HOOK_NAMES=names.tsv ./uprobe_trace $D8 0x<hook2 file offset> -- \ $D8 --allow-natives-syntax toy5.js > trace.tsv

# resolve
python3 resolve_trace.py trace.tsv $D8 names.tsv > resolved.tsv
```

Example result for the 6 print calls in `tests/toy5.js` (line and columns are hex, columns start at index 1) can be 
found in `results/resolved.tsv`
- V8 reports the position of the call, which can be anywhere inside the call expression
- Matching against static call sites must therefore test inside the range, not equal to the start

## The crash and the fix
The first version of the hook pushed registers before calling the C++ callback, and d8 crashed when V8 walked the stack 
through the API call frame.
Cause: for API callback frames, V8 finds the return address saved at saved_sp - 8 and assumes the next instruction is a 
bare call to the C function with nothing pushed in between. The hook pushed the wrong value at that spot.
Fix: fix_hook_trampoline.py makes a call to an assembly trampoline which saves and restores the caller-saved registers,
reads the callback address from the isolate, and calls the original hook, so nothing gets pushed before V8s call

## Matching against the DFA
`dfa_match_loc.py` takes the output of `resolve_trace.py` and checks it against the static DFA built by `run_pipeline.py`.
Each hit is joined to a call site by script, line, and column, and the matcher then checks that the DFA state it belongs
to can follow the thread's previous state.

### files
- `dfa_match_loc.py`
  - takes `callsite.json` and the resolved trace and, for each hit, finds the call site whose range contains the hit's
    line and column number, takes the DFA state from that call site, and checks that this state is reachable from the
    thread's previous state in the same function
  - a state that isn't reachable is reported as a violation
  - a hit inside no call site is no_callsite
- `tests/toy5.js`
  - test script for d8
  - the % lines are V8 natives syntax that force the function to be optimized
- `tests/toy5_plain.js`
  - the same script with the % lines as comments
  - line and column positions are unchanged so the static analysis lines up with the trace
- `results/resolved.tsv`
  - example output of `resolve_trace.py` for `toy5.js`

### running it
```bash
# build the dfa for the plain copy of the script
python3 run_pipeline.py node-native-hook-research/v8-hook-investigation/tests/toy5_plain.js

# build the call-site list (script, line, column of each call, and its dfa state)
node source_to_apis/ast.js node-native-hook-research/v8-hook-investigation/tests/toy5_plain.js
python3 -m enforcement.callsite_manifest --policies output/toy5_plain \ 
  --source $PWD/node-native-hook-research/v8-hook-investigation/tests/toy5_plain.js \ 
  --ast ast.json --output output/toy5_plain/callsites.json
```

Results for the 6 print calls in toy5.js:
tid     script:line:col callsite        function        state   result
25386   toy5.js:1:23    #0              f               q0->q1  ok
25386   toy5.js:1:23    #0              f               q1->q1  ok
25386   toy5.js:4:1     -               -               -       no_callsite
25386   toy5.js:1:23    #0              f               q1->q1  ok
25386   toy5.js:1:23    #0              f               q1->q1  ok
25386   toy5.js:7:1     -               -               -       no_callsite

violations: 0, hits in no call site: 2

The 4 calls inside f match call site #0 and the dfa moves q0 -> q1 -> q1 -> q1 -> q1 with no violation
Lines 4 and 7 are top-level code and the pipeline only analyzes names functions, so those two hits have no call site

### what this shows
A hit captured at runtime (thread id, time, callback, script, line, column) can be joined to the exact call site and
DFA state of the static analysis, and that state order can be checked

### what still needs to be done
The hook needs to be ported to the V8 inside Node 24/26. print is a d8 function, not a node API, so the states here have
no native bindings. A real test needs a Node script that, for example, calls fs