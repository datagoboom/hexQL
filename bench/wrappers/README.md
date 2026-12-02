# Wrapper-recognition validation (independent of Magma)

Guards against overfitting the wrapper heuristics to libpng. `wrapstress.c` is independent
code with KNOWN wrapper ground truth across conventions binocular must handle:

| function      | role                              | expected recognition |
|---------------|-----------------------------------|----------------------|
| `xmalloc(n)`  | classic allocator, no context arg | MEM_ALLOC, aoi 1 (no shift) |
| `ctx_alloc(c,n)` | context-prefixed, 2-hop -> xmalloc -> malloc | MEM_ALLOC, aoi 2 (+1 shift) |
| `xfree(p)`    | deallocator                       | MEM_FREE, aoi 1 |
| `xmemcpy(d,s,n)` | copy wrapper                   | MEM_COPY, aoi 3 |
| `build_record`, `main` | consumers that call the wrappers | NOT promoted |

```bash
gcc -g -O0 -no-pie -o wrapstress wrapstress.c
docker run --rm -v "$PWD/../../src:/app/src:ro" -v "$PWD:/data" \
  -e BINOCULAR_ADAPTER=ghidra binocular:latest \
  bash -c 'rm -rf /data/*_ghidra /data/store; python3 /data/check.py'
```

Result (2026-12-02): ALL CORRECT. Recognition generalizes past libpng, the arg-remap handles
both the no-shift and +1-shift conventions through a multi-hop chain, and the fan-in/thin
gates correctly exclude the consumer functions.
