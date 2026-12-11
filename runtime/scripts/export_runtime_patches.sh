#!/usr/bin/env bash
set -euo pipefail

REPO="$HOME/repos/mqp-remote-rce"
V8="$HOME/v8build/v8"
NODE="$HOME/repos/node-dfa"

V8_PATCH="$REPO/runtime/v8/patches/v8-12.6.1/runtime.patch"
NODE_PATCH="$REPO/runtime/v8/patches/node-v24.12.0/runtime.patch"

echo "=== Exporting standalone V8 changes ==="

git -C "$V8" diff -- \
    src/codegen/external-reference.cc \
    src/codegen/external-reference.h \
    src/codegen/x64/macro-assembler-x64.cc \
    > "$V8_PATCH"

echo "Standalone V8 patch:"
wc -l "$V8_PATCH"

echo
echo "=== Exporting Node.js changes ==="

git -C "$NODE" diff -- \
    deps/v8/src/codegen/external-reference.cc \
    deps/v8/src/codegen/external-reference.h \
    deps/v8/src/codegen/x64/macro-assembler-x64.cc \
    > "$NODE_PATCH"

echo "Node.js patch:"
wc -l "$NODE_PATCH"

echo
echo "=== Export complete ==="
echo "$V8_PATCH"
echo "$NODE_PATCH"
