#!/bin/bash
# Build Magma's libtiff at the pinned ref as a -g shared lib + emit truth CSV.
set -euo pipefail
ROOT=${MAGMA_WORK}
REF=c145a6c14978f73bb484c955eb9f84203efcb12e
SRC=$ROOT/libtiff-src
OUT=$ROOT/out
mkdir -p "$OUT"

if [ ! -d "$SRC/.git" ]; then
  git clone --quiet --no-checkout https://gitlab.com/libtiff/libtiff.git "$SRC"
  git -C "$SRC" checkout --quiet "$REF"
fi
cd "$SRC"
git checkout --quiet -- . 2>/dev/null || true; git clean -fdxq
export CFLAGS="-g -O1 -fno-omit-frame-pointer"
( ./autogen.sh || autoreconf -fi ) >/tmp/tiff_ar 2>&1
./configure --enable-shared --disable-static >/tmp/tiff_cfg 2>&1
make -j"$(nproc)" >/tmp/tiff_make 2>&1

SO=$(find "$SRC" -name 'libtiff.so.*' -type f ! -name '*.la' | head -1)
cp "$SO" "$OUT/libtiff.so"
echo "BUILT $OUT/libtiff.so"; file "$OUT/libtiff.so" | cut -d, -f1-3

# truth: bug id -> canary function (TIF007 and TIF014 share ChopUpSingleUncompressedStrip)
declare -A BUG=(
 [TIF001]=PredictorEncodeTile [TIF002]=PixarLogDecode [TIF003]=TIFFReadEncodedStripGetStripSize
 [TIF004]=OJPEGDecode [TIF005]=LogLuvClose [TIF006]=PixarLogClose
 [TIF007]=ChopUpSingleUncompressedStrip [TIF008]=NeXTDecode
 [TIF009]=TIFFWriteDirectoryTagTransferfunction [TIF010]=LZWDecodeCompat
 [TIF011]=TIFFPrintDirectory [TIF012]=_TIFFVSetField [TIF013]=JBIGDecode
 [TIF014]=ChopUpSingleUncompressedStrip )
echo "bug_id,function,magma_symbol,addr" > "$OUT/truth_libtiff.csv"
present=0
for id in "${!BUG[@]}"; do
  fn=${BUG[$id]}
  line=$(nm "$OUT/libtiff.so" 2>/dev/null | grep -w "$fn" | head -1)
  addr=$(echo "$line" | awk '{print $1}')
  if [ -n "$addr" ]; then present=$((present+1)); else addr=MISSING; fi
  echo "$id,$fn,$fn,0x${addr}" >> "$OUT/truth_libtiff.csv"
done | sort
echo "truth functions present: $present / ${#BUG[@]}"
sort "$OUT/truth_libtiff.csv"
