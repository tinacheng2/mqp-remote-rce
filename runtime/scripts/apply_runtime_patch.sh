
#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <v8|node> <source-directory>"
    exit 1
fi

TARGET="$1"
SOURCE="$(realpath "$2")"

case "$TARGET" in
    v8)
        PATCH="$REPO/runtime/v8/patches/v8-12.6.1/runtime.patch"
        EXPECTED_VERSION="12.6.1"
        VERSION="$(git -C "$SOURCE" describe --tags --exact-match 2>/dev/null || true)"
        ;;
    node)
        PATCH="$REPO/runtime/v8/patches/node-v24.12.0/runtime.patch"
        EXPECTED_VERSION="v24.12.0"
        VERSION="$(git -C "$SOURCE" describe --tags --exact-match 2>/dev/null || true)"
        ;;
    *)
        echo "Unknown target: $TARGET"
        exit 1
        ;;
esac

if [[ ! -f "$PATCH" || ! -s "$PATCH" ]]; then
    echo "ERROR: Patch file missing or empty: $PATCH"
    exit 1
fi

if [[ "$VERSION" != "$EXPECTED_VERSION" ]]; then
    echo "WARNING: Expected $EXPECTED_VERSION, found ${VERSION:-unknown}"
    echo "Refusing to patch an unverified source version."
    exit 1
fi

echo "Target: $TARGET"
echo "Source: $SOURCE"
echo "Patch:  $PATCH"

if git -C "$SOURCE" apply --reverse --check "$PATCH" 2>/dev/null; then
    echo "Patch already applied. Nothing to do."
    exit 0
fi

if ! git -C "$SOURCE" apply --check "$PATCH"; then
    echo "ERROR: Patch cannot be applied cleanly."
    exit 1
fi

git -C "$SOURCE" apply "$PATCH"

echo "Patch applied successfully."
