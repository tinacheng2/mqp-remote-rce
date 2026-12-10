# Running the prebuilt d8

Needs: Linux or WSL2 (Ubuntu 22.04)

## 1. get the files
- download `d8-hook-ee5109b.tar.gz` from the Releases page on GitHub
- clone the repo
- unpack d8
```bash
mkdir -p ~/v8build/out && cd ~/v8build/out 
tar xzf <path-to>/d8-hook-ee5109b.tar.gz 
ls          # should show: d8  snapshot_blob.bin
```

## 2. set up the variables
run these in the same terminal you use for the next steps
```bash
export D8=~/v8build/out/d8
export REPO=<path-to>/mqp-remote-rce/node-native-hook-research/v8-hook-investigation
```

## 3. check that d8 works
```bash
cd $REPO/tests
API_HOOK_JS=1 API_HOOK_NAMES=names.tsv $D8 --allow-natives-syntax toy5.js
```
Expected output:
```
1
2
--- optimized ---
3
4
--- done ---
[api-hook] total calls: 6
```

## 4. build the tracer
```bash
cd $REPO
gcc -O2 -o ~/uprobe_trace uprobe_trace.c
```

## 5. trace and resolve
```bash
cd $REPO/tests
sudo env API_HOOK_JS=1 API_HOOK_NAMES=names.tsv ~/uprobe_trace $D8 0x5fdcc0 -- \
     $D8 --allow-natives-syntax toy5.js > trace.tsv
python3 $REPO/resolve_trace.py trace.tsv $D8 names.tsv > resolved.tsv
cat resolved.tsv
```
`0x5fdcc0` is the file offset of the hook for this exact d8. It can be recomputed with:
```bash
nm $D8 | grep ' v8_api_boundary_hook2$'
#   e.g.  00000000005fecc0 t v8_api_boundary_hook2
#   file offset = that address minus 0x1000 -> 0x5fdcc0
```
Expected: 6 rows, all `v8::Shell::Print(...)`, script `toy5.js`, e.g. line 0x1 col 0x17 function `f`,
and top-level calls at line 0x4 and 0x7. The tracer also prints `events = 103` (extra non-callback
hits, which the resolver drops)

If the tracer reports `events = 0` you are not in the folder with `toy5.js`, or the offset is missing `0x`

## 6. matching against the dfa
Follow the "Matching against the DFA" section in README.md
