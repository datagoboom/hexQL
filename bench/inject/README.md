# Taint-assist ranking demo (T*)

A minimal injection binary with paired tainted/const sinks — proves the taint-assist
ranking mechanism lifts the real bug when the attacker→sink flow is intraprocedurally
traceable (the case Magma's libpng bugs are NOT, see `docs/MAGMA.md`).

```bash
gcc -g -O0 -no-pie -o inject inject.c
docker run --rm -v "$PWD/../../src:/app/src:ro" -v "$PWD:/data" \
  -e BINOCULAR_ADAPTER=ghidra binocular:latest \
  bash -c 'rm -rf /data/*_ghidra /data/store; python3 /data/demo.py'
```

`inject.c` pairs each sink: `getenv()->system()` vs `system("/bin/ls")`, and
`getenv()->strcpy()` vs a literal copy.

Result: under the default structural ranking the two `system()` calls are an indistinct
tie (both score 98, `tainted=undetermined`). Under `escalate=True`, `rank_with_taint`
resolves each via pcode_slice and re-scores — the tainted sinks rise to 100, the
provably-const siblings drop to 73/68:

```
score=100  CMD_EXEC  system  tainted      getenv->system   (bug)
score=100  MEM_COPY  strcpy  tainted      getenv->strcpy   (bug)
score= 73  CMD_EXEC  system  untainted    system("/bin/ls")
score= 68  FORMAT    printf  untainted    safe
```

So taint-assist ranks the real bug first exactly when the flow is traceable, and stays
`undetermined` (structural score untouched, no false confidence) when it isn't.
