#!/usr/bin/env bash
# Готовит libpng из Magma v1.2: исходники на закреплённом коммите, настройка Magma и все
# внесённые ошибки PNG001-PNG007 (без исправлений). Канарейки Magma оставлены: макрос MAGMA_LOG
# определяет alarm_witness/data/aw_canary.h, он сообщает о срабатывании известной ошибки в stderr.
set -euo pipefail
DEST="${1:-third_party/magma-libpng}"
MAGMA_REPO="https://github.com/HexHive/magma"
MAGMA_COMMIT="${MAGMA_COMMIT:-75d1ae7b180443a778b8830c79176ca5f93642ac}"
LIBPNG_COMMIT="a37d4836519517bdce6cb9d956092321eca3e73b"
if [ -f "$DEST/repo/.aw-ready" ]; then echo "libpng уже подготовлен в $DEST"; exit 0; fi
mkdir -p "$DEST"
[ -d "$DEST/magma" ] || git clone -q --depth 1 "$MAGMA_REPO" "$DEST/magma"
if [ -n "$MAGMA_COMMIT" ]; then git -C "$DEST/magma" fetch -q --depth 1 origin "$MAGMA_COMMIT" && git -C "$DEST/magma" checkout -q "$MAGMA_COMMIT"; fi
rm -rf "$DEST/repo"
git clone -q --no-checkout https://github.com/glennrp/libpng.git "$DEST/repo"
git -C "$DEST/repo" checkout -q "$LIBPNG_COMMIT"
T="$DEST/magma/targets/libpng/patches"
for p in "$T"/setup/*.patch; do patch -s -p1 -d "$DEST/repo" < "$p"; done
for p in "$T"/bugs/*.patch; do
  id="$(basename "$p" .patch)"
  sed "s/%MAGMA_BUG%/$id/g" "$p" | patch -s -p1 -d "$DEST/repo"
done
( cd "$DEST/repo" && autoreconf -f -i >/dev/null 2>&1 && ./configure -q --with-libpng-prefix=MAGMA_ --disable-shared >/dev/null && make -s pnglibconf.h pngprefix.h >/dev/null )
echo "magma $(git -C "$DEST/magma" rev-parse HEAD)" > "$DEST/VERSIONS"
echo "libpng $LIBPNG_COMMIT" >> "$DEST/VERSIONS"
touch "$DEST/repo/.aw-ready"
cat "$DEST/VERSIONS"
