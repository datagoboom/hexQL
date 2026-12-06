# hexQL

A query language for binaries. hexQL runs a Ghidra analysis of a binary and serves the
results over HTTP: query the facts (functions, calls, strings, xrefs, sections, variables,
dangerous-API sinks), read disassembly or decompilation at any address a query returns, and
annotate addresses with findings.

## The loop

```
query  ->  read(addr)  ->  annotate(addr)  ->  query(annotation ...)
```

- `query`: a typed DSL over structural facts (`function`, `call`, `string`, `section`, ...)
  and analysis entities (`sink`, `source`, `guard`, `coverage`, `annotation`). Sinks are a
  dangerous-API dictionary joined with xrefs, with library-wrapper recognition (resolves
  `png_malloc`/`xmalloc`, not just libc `malloc`) and an exported-API source model. Each
  sink carries method, confidence, bias, and a triage score.
- `read`: `bytes`, `asm`, `pcode`, or `decomp` at an address. The analyzed program stays
  warm, so reads after the first are instant.
- `annotate`: address-keyed notes (`finding`, `cleared`, `hypothesis`, ...) with tags,
  author, and confidence, stored apart from the facts. Feeds the triage frontier
  (`sink not reviewed`) and coverage (`coverage.reviewed`).

Sink order is a heuristic prior: filter with the DSL and read the sites rather than trusting
the ranking, and check `coverage` for what has not been reviewed.

## Run it (Docker + Ghidra)

```bash
docker compose up --build            # builds the image, serves on 127.0.0.1:8000
mkdir -p inbox && cp /path/to/target inbox/

SHA=...                              # from /status below
curl -s localhost:8000/health
# analyze (async, returns a job id), then poll /status until {"state":"ready","sha256":...}
curl -s -XPOST localhost:8000/analyze -d '{"filename":"target"}' -H 'content-type: application/json'
curl -s localhost:8000/status/<job_id>

# triage: ranked sinks. escalate runs taint-assist (resolves attacker->arg flow where it can)
curl -s -XPOST localhost:8000/query -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"q\":\"sink\",\"escalate\":true}"
# read the site (bytes|asm|pcode|decomp)
curl -s -XPOST localhost:8000/read  -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"addr\":<addr>,\"level\":\"decomp\"}"
# record a finding, then see what is left to review
curl -s -XPOST localhost:8000/annotate -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"addr\":<addr>,\"text\":\"...\",\"kind\":\"finding\",\"confidence\":\"high\"}"
curl -s -XPOST localhost:8000/query -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"q\":\"not sink.function.annotations\"}"
```

Endpoints: `/health` `/analyze` `/status/{job}` `/binaries` `/query` `/explain` `/read`
`/annotate` `/annotations/{sha}` (GET/PATCH/DELETE). Analysis runs in isolated worker
subprocesses, so a bad binary takes down a worker, not the service.

If the image build fails at the Ghidra download, pass a current public `.zip` URL from
<https://github.com/NationalSecurityAgency/ghidra/releases> via `--build-arg GHIDRA_URL=<url>`.

### Query examples

```
function.name:main                         sink.category:MEM_COPY source_reachable
sink                                        # all sinks, default = triage-score order
sink.api ~ "alloc"                          annotation.text ~ "overflow"
chain (source) -> (sink) maxhops 6          not sink.function.annotations     # the frontier
sink ignore annotations                     # facts only, drop the inference layer
```

## Develop locally (mock backend, no JVM)

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pytest -q                                   # full suite on the deterministic mock backend
HEXQL_ADAPTER=mock HEXQL_INBOX=./inbox HEXQL_STORE=./store \
  uvicorn hexql.api.app:create_app --factory --port 8000
```

`bench/` holds reproducible evaluations: `magma/` (real-CVE recall on libpng and libtiff),
`inject/` (taint-assist ranking demo), `wrappers/` (wrapper-recognition validation).

## Layout

```
src/hexql/
  spine/      SpineAdapter seam: ghidra.py (extract), ghidra_slicer.py + angr_taint.py (T2),
              warm.py (shared warm-program cache), mock.py
  store/      DuckDB fact store (duck.py) + writable annotation store (anno.py)
  query/      Lark DSL: grammar.lark, ast.py, evaluator.py, context.py, chain.py, schema.py
  vr/         dictionary.py (dangerous APIs), enrich.py (sinks/sources/coverage/wrappers),
              ranking.py (triage score + taint-assist), slicer.py
  readback.py tiered read-back ladder (bytes/asm/pcode/decomp)
  api/        FastAPI app (app.py) + async job manager (jobs.py)
```
