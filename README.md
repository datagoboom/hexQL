# binocular

A query language for binaries — progressive-disclosure vulnerability-research tooling.
The disassembly isn't hidden; you just don't read it until a query points you at an address
and says why. Facts come from Ghidra; the query is the index into the disassembly; you (or
an agent) supply the reasoning. binocular is **inference-free** at the fact layer — it tells
you what's there and directs you, it doesn't guess what's a bug.

Design: [`docs/DESIGN_V2.md`](docs/DESIGN_V2.md) · build log: [`docs/PLAN.md`](docs/PLAN.md) ·
real-CVE evaluation and honest limits: [`docs/MAGMA.md`](docs/MAGMA.md).

## The loop

Two tools on one address space — **`query`** (the index) and **`read`** (directed
disclosure) — plus an **annotation** layer that accumulates your findings:

```
query  →  read(addr)  →  reason  →  annotate(addr)  →  query(annotation …)
```

- **query** — a typed DSL over structural facts (functions, calls, strings, xrefs, vars,
  sections …) and VR entities (`sink`, `source`, `coverage`, `annotation`). Sinks are a
  dangerous-API dictionary joined with xrefs, extended with **library-wrapper recognition**
  (it sees `png_malloc`/`xmalloc`, not just libc `malloc`) and an **exported-API source**
  model. Every sink carries method/confidence/bias and a triage **score**.
- **read** — a tiered ladder at any address: `bytes` · `asm` · `pcode` · `decomp` (the
  analyzed program is held warm, so reads after the first are instant).
- **annotate** — address-keyed notes (finding / cleared / hypothesis / …) with tags, author,
  confidence; a separate, durable layer that never contaminates the facts. Powers the
  **triage frontier** (`sink not reviewed`) and **analysis coverage** (`coverage.reviewed`).

**Honest positioning:** binocular is a triage *workbench*, not an autonomous bug-ranker. Its
score is a prior; the default order surfaces injection-style bugs well (traceable taint) and
does **not** reliably rank memory-corruption parser bugs to the top (their taint is
interprocedural-through-memory) — see `docs/MAGMA.md`. The product is the honest, navigable
inventory + directed reads + accumulating judgment, with coverage that says what it *can't*
see rather than implying a clean binary is safe.

## Run it (Docker + Ghidra)

```bash
docker compose up --build            # builds the image, serves on 127.0.0.1:8000
mkdir -p inbox && cp /path/to/target inbox/

SHA=...                              # from /status below
curl -s localhost:8000/health
# analyze (async → job id), then poll /status until {"state":"ready","sha256":...}
curl -s -XPOST localhost:8000/analyze -d '{"filename":"target"}' -H 'content-type: application/json'
curl -s localhost:8000/status/<job_id>

# triage: ranked sinks, with taint-assist (escalate resolves attacker→arg flow where it can)
curl -s -XPOST localhost:8000/query -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"q\":\"sink\",\"escalate\":true}"
# read the directed site (bytes|asm|pcode|decomp)
curl -s -XPOST localhost:8000/read  -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"addr\":<addr>,\"level\":\"decomp\"}"
# record a finding, then see what's left to review
curl -s -XPOST localhost:8000/annotate -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"addr\":<addr>,\"text\":\"...\",\"kind\":\"finding\",\"confidence\":\"high\"}"
curl -s -XPOST localhost:8000/query -H 'content-type: application/json' \
     -d "{\"binary\":\"$SHA\",\"q\":\"not sink.function.annotations\"}"
```

Endpoints: `/health` `/analyze` `/status/{job}` `/binaries` `/query` `/explain` `/read`
`/annotate` `/annotations/{sha}` (GET/PATCH/DELETE). Analysis runs in isolated worker
subprocesses — a bad binary takes down a worker, not the service.

If the image build fails at the Ghidra download, pass a current public `.zip` URL from
<https://github.com/NationalSecurityAgency/ghidra/releases> via `--build-arg GHIDRA_URL=<url>`.

### Query examples

```
function.name:main                         sink.category:MEM_COPY source_reachable
sink                                        # all sinks, default = triage-score order
sink.api ~ "alloc"                          annotation.text ~ "overflow"
chain (source) -> (sink) maxhops 6          not sink.function.annotations     # the frontier
sink ignore annotations                     # facts-only: drop the inference layer
```

## Develop locally (mock backend, no JVM)

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pytest -q                                   # full suite on the deterministic mock backend
BINOCULAR_ADAPTER=mock BINOCULAR_INBOX=./inbox BINOCULAR_STORE=./store \
  uvicorn binocular.api.app:create_app --factory --port 8000
```

`bench/` holds reproducible evaluations: `magma/` (real-CVE recall on libpng + libtiff),
`inject/` (taint-assist ranking demo), `wrappers/` (wrapper-recognition validation).

## Layout

```
src/binocular/
  spine/      SpineAdapter seam — ghidra.py (extract), ghidra_slicer.py + angr_taint.py (T2),
              warm.py (shared warm-program cache), mock.py
  store/      DuckDB fact store (duck.py) + writable annotation store (anno.py)
  query/      Lark DSL: grammar.lark, ast.py, evaluator.py, context.py, chain.py, schema.py
  vr/         dictionary.py (dangerous APIs), enrich.py (sinks/sources/coverage/wrappers),
              ranking.py (triage score + taint-assist), slicer.py
  readback.py tiered read-back ladder (bytes/asm/pcode/decomp)
  api/        FastAPI app (app.py) + async job manager (jobs.py)
```

## Security posture

Single-user, **localhost-only**, loose threat model, no auth. Analyzed binaries are untrusted
data. Going networked requires a bearer token, per-job resource caps, and byte-upload
ingestion — see DESIGN_V2 §3.3.
