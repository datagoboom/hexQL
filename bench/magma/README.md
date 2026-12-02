# Magma reproduction

Real-CVE recall evaluation. See `docs/MAGMA.md` for methodology and results.

```bash
# 1. build the vulnerable library (host; needs autotools + zlib)
export MAGMA_WORK=/path/to/work                 # scratch dir
git clone --depth 1 https://github.com/HexHive/magma "$MAGMA_WORK/magma"
bash build_libpng.sh                            # -> $MAGMA_WORK/out/libpng16.so

# 2. analyze + score inside the binocular container (Ghidra adapter)
docker run --rm \
  -v "$PWD/../../src:/app/src:ro" \
  -v "$MAGMA_WORK/out:/data" \
  -v "$PWD/eval_magma.py:/eval_magma.py:ro" \
  -e BINOCULAR_ADAPTER=ghidra binocular:latest \
  python3 /eval_magma.py /data/libpng16.so /data/truth_libpng.csv
```

`truth_libpng.csv` maps each Magma bug id to the function its `%MAGMA_BUG%` canary sits in
(derived from `targets/libpng/patches/bugs/*.patch`). Truth and recall are at **function**
granularity — the unit binocular directs an analyst to. `eval_magma.py` reports modeled vs.
unmodeled (the honesty bucket) alongside recall@k.
