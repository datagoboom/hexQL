# binocular

A query language for binaries — progressive-disclosure vulnerability-research tooling.
The disassembly isn't hidden; you just don't read it until a query points you at an
address and says why. Facts come from Ghidra; the query is the index into the disassembly.

See [`docs/DESIGN_V2.md`](docs/DESIGN_V2.md) for the design and [`docs/PLAN.md`](docs/PLAN.md)
for the phased build. **This is Phase 0** — the walking skeleton: one binary, end-to-end,
through the `SpineAdapter` seam.

## What works today (Phase 0)

- Single-container service: `/analyze` (async) · `/status` · `/binaries` · `/query` · `/read`.
- DuckDB fact store, one file per binary, content-hash keyed.
- Analysis runs in isolated worker subprocesses (a bad binary can't take down the API).
- Two backends behind one seam: **`ghidra`** (real, in the container) and **`mock`**
  (deterministic fake facts, so the whole pipe runs/tests without a JVM).
- Query is a Phase-0 stand-in: `function.name:<glob>`, `function.addr:0x..`, bare `function`.
  The real DSL (Lark grammar) lands in Phase 2 with the same result contract.

## Run it (Docker + Ghidra)

```bash
docker compose up --build         # builds the image, binds 127.0.0.1:8000
mkdir -p inbox && cp /bin/ls inbox/

curl -s localhost:8000/health
# analyze (async → job id)
curl -s -XPOST localhost:8000/analyze -H 'content-type: application/json' -d '{"filename":"ls"}'
curl -s localhost:8000/status/<job_id>      # poll until {"state":"ready", "sha256": "..."}
curl -s localhost:8000/binaries
# query, then read-back at a returned address
curl -s -XPOST localhost:8000/query -H 'content-type: application/json' \
     -d '{"binary":"<sha256>","q":"function.name:main"}'
curl -s -XPOST localhost:8000/read  -H 'content-type: application/json' \
     -d '{"binary":"<sha256>","addr":<addr>}'
```

If the image build fails at the Ghidra download, grab the current PUBLIC `.zip` URL from
<https://github.com/NationalSecurityAgency/ghidra/releases> and pass
`--build-arg GHIDRA_URL=<url>` (or set it under `build.args` in `docker-compose.yml`).

## Develop locally (mock backend, no JVM)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q                                   # end-to-end pipeline test (mock backend)

# or run the live service with the mock backend:
BINOCULAR_ADAPTER=mock BINOCULAR_INBOX=./inbox BINOCULAR_STORE=./store \
  uvicorn binocular.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

## Layout

```
src/binocular/
  spine/      SpineAdapter seam — adapter.py (interface+records), ghidra.py, mock.py
  store/      DuckDB fact store (duck.py)
  query/      Phase-0 query engine (engine.py) — Lark DSL replaces this in Phase 2
  api/        FastAPI app (app.py) + async job manager (jobs.py)
  readback.py read-back (asm level; tiered ladder in Phase 7)
```

## Security posture

Single-user, **localhost-only**, loose threat model. No auth. Going networked requires a
bearer token, enforced per-job resource caps, and byte-upload ingestion — see DESIGN_V2 §3.3.
