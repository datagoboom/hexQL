#!/bin/bash
# Build Magma's vulnerable libpng as a -g shared lib for binocular analysis.
set -euo pipefail
ROOT=${MAGMA_WORK}
MAGMA=$ROOT/magma
REF=a37d4836519517bdce6cb9d956092321eca3e73b
SRC=$ROOT/libpng-src
OUT=$ROOT/out
mkdir -p "$OUT"

if [ ! -d "$SRC/.git" ]; then
  git clone --quiet --no-checkout https://github.com/glennrp/libpng.git "$SRC"
  git -C "$SRC" checkout --quiet "$REF"
fi
cd "$SRC"
git checkout --quiet -- . ; git clean -fdxq

# Apply Magma setup + all bug patches (canary/fix macros left UNDEFINED => vulnerable code,
# MAGMA_LOG lines are #ifdef'd out, so no magma runtime is needed to compile).
git apply --whitespace=nowarn "$MAGMA/targets/libpng/patches/setup/libpng16.patch" || \
  patch -p1 < "$MAGMA/targets/libpng/patches/setup/libpng16.patch" || echo "WARN: setup patch partial"
for p in "$MAGMA"/targets/libpng/patches/bugs/*.patch; do
  git apply --whitespace=nowarn "$p" || patch -p1 < "$p" || echo "WARN: $(basename $p) partial"
done

export CFLAGS="-g -O1 -fno-omit-frame-pointer"
autoreconf -f -i >/tmp/arlog 2>&1
./configure --enable-shared --disable-static --with-libpng-prefix=MAGMA_ >/tmp/cfglog 2>&1
make -j"$(nproc)" clean >/dev/null 2>&1 || true
make -j"$(nproc)" libpng16.la >/tmp/makelog 2>&1

SO=$(find "$SRC/.libs" -name 'libpng16.so.*' -type f | head -1)
cp "$SO" "$OUT/libpng16.so"
echo "BUILT: $OUT/libpng16.so"
file "$OUT/libpng16.so"
echo "=== buggy functions present? ==="
for fn in png_check_chunk_length png_safe_execute png_handle_PLTE png_combine_row png_free_data png_read_transform_info; do
  printf "%-28s " "$fn"; nm -D --defined-only "$OUT/libpng16.so" 2>/dev/null | grep -qw "$fn" && echo "DYN" || (nm "$OUT/libpng16.so" 2>/dev/null | grep -qw "$fn" && echo "local-sym" || echo "MISSING")
done
echo "=== DWARF present? ==="; readelf -S "$OUT/libpng16.so" | grep -c debug || true
