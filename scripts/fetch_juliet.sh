#!/usr/bin/env bash
# Скачивает Juliet Test Suite for C/C++ 1.3 (NIST SARD, общественное достояние)
# из зеркала с системой сборки для Unix, закреплённого на коммите.
set -euo pipefail
DEST="${1:-third_party/juliet}"
REPO="https://github.com/arichardson/juliet-test-suite-c"
COMMIT="${JULIET_COMMIT:-f88433e3443648a17671398797a04ea1f8e1a274}"
if [ -d "$DEST/testcases" ]; then echo "Juliet уже есть в $DEST"; exit 0; fi
mkdir -p "$(dirname "$DEST")"
git clone -q --depth 1 "$REPO" "$DEST"
if [ -n "$COMMIT" ]; then git -C "$DEST" fetch -q --depth 1 origin "$COMMIT" && git -C "$DEST" checkout -q "$COMMIT"; fi
echo "Juliet: $(git -C "$DEST" rev-parse HEAD) в $DEST"
