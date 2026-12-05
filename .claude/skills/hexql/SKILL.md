---
name: hexQL
description: >-
  Drive the hexQL binary-analysis service to do vulnerability-research triage on a
  compiled binary: enumerate dangerous sinks with honest coverage, query structural facts,
  read directed disassembly/decompilation at an address, and record findings as annotations.
  Use this whenever analyzing or reverse-engineering a binary / executable / shared library
  for vulnerabilities, triaging attack surface, hunting memory-corruption or injection bugs,
  mapping call graphs or dangerous API usage, or whenever hexQL, its query DSL, or the
  query→read→annotate loop comes up — even if the user only says "analyze this binary",
  "where are the dangerous calls", or "find the bug in this ELF".
---

# hexQL

hexQL is **progressive disclosure for binaries**. You don't read disassembly linearly —
you *query* for facts, the query points you at an address and says why, and you `read` only
that spot. Facts come from Ghidra and are **inference-free**: hexQL tells you what's there
and directs you; **you** do the vulnerability reasoning. Findings accumulate as address-keyed
**annotations** so your knowledge compounds across a session.

**It is a triage workbench, not an autonomous bug-finder.** The sink `score` is a *prior*.
Default order surfaces injection-style bugs well (their taint is traceable); it does **not**
reliably float memory-corruption parser bugs to the top (that taint is interprocedural through
struct fields). So **filter and read** — don't trust top-k — and lean on `coverage` to know
what hasn't been looked at instead of assuming a quiet result means safe.

## The loop

```
query  →  read(addr)  →  reason  →  annotate(addr)  →  query(annotation / frontier)
```

Everything shares one address space (Ghidra vaddrs): an address a query returns drops straight
into `read` and `annotate` with no translation.

## Using the service (HTTP API)

The service runs in a container (Ghidra needs the JVM). Base URL is `localhost:8000` unless
told otherwise. All bodies are JSON; analysis is async (a worker pool), queries/reads are sync.

```bash
B=localhost:8000

# 0. is it up, and which backend?
curl -s $B/health                       # {"ok":true,"adapter":"ghidra"}

# 1. analyze a binary dropped in the service's /inbox (bare filename, no path)
curl -s -XPOST $B/analyze -H 'content-type: application/json' -d '{"filename":"target"}'
#   -> {"job_id":"..."}  ; poll until ready:
curl -s $B/status/<job_id>              # {"state":"ready","sha256":"<SHA>","result":{...}}
# use <SHA> for everything below. GET /binaries lists already-analyzed ones.

# 2. triage: ranked sinks. escalate=true runs taint-assist (resolves attacker->arg flow
#    where it can; proven-tainted sinks rise, provably-const ones sink).
curl -s -XPOST $B/query -H 'content-type: application/json' \
     -d '{"binary":"<SHA>","q":"sink","escalate":true}'

# 3. read the directed site. level = bytes | asm | pcode | decomp (first read analyzes,
#    then the program is held warm, so later reads are instant).
#    asm/pcode = a WINDOWED line-slice around addr (snaps to the containing instruction and
#    reports `snapped_from` if your addr wasn't a boundary) — not whole-function, so don't
#    conclude "no CALL here" from one window. decomp = WHOLE function. Result keys:
#    decomp -> `decomp`, asm -> `lines`, pcode -> `pcode`, bytes -> `bytes` (not `text`).
curl -s -XPOST $B/read -H 'content-type: application/json' \
     -d '{"binary":"<SHA>","addr":<addr>,"level":"decomp"}'

# 4. record a finding (kind = finding|cleared|hypothesis|label|question|ref)
curl -s -XPOST $B/annotate -H 'content-type: application/json' \
     -d '{"binary":"<SHA>","addr":<addr>,"text":"getenv flows into system","kind":"finding","confidence":"high","tags":["cmd-injection"]}'

# 5. what is left to review? (the triage frontier) + how much have we covered?
curl -s -XPOST $B/query -H 'content-type: application/json' \
     -d '{"binary":"<SHA>","q":"not sink.function.annotations"}'
#    coverage.reviewed is on every query result: reviewed_sinks / sink_total.

# annotations: GET /annotations/<SHA> ; PATCH|DELETE /annotations/<SHA>/<id>
# /explain takes the same body as /query and shows the plan (T1 pushdown, T2 fan-out).

# 6. patch diffing (n-day): diff two analyzed versions, then query the `delta` root in
#    diff context (name a `base` on /query; `binary` is the newer/target side).
curl -s -XPOST $B/diff -H 'content-type: application/json' \
     -d '{"base":"<SHA_v1>","target":"<SHA_v2>"}'        # -> {diff_coverage:{...}}
curl -s -XPOST $B/query -H 'content-type: application/json' \
     -d '{"binary":"<SHA_v2>","base":"<SHA_v1>","q":"delta.change_kind:modified delta.function.sinks.category:MEM_COPY order_by delta.churn desc"}'

# lineage (full history): POST /lineage {name, releases:[{binary,release}]} (ordered oldest->
# newest) -> per-function introduced_in/last_seen_in/changed_in (bug bisection). GET /lineage/<name>.

# 7. stripped names back (so sinks/guards reappear): add `ref:<symboled sha>` to recover from a
#    sibling, or build a reusable FID db and add `fid:"<name>"`:
curl -s -XPOST $B/fid/build -H 'content-type: application/json' \
     -d '{"name":"glibc","references":["<SYMBOLED_SHA>"]}'   # -> {signatures, added}
curl -s -XPOST $B/query -H 'content-type: application/json' \
     -d '{"binary":"<STRIPPED_SHA>","fid":"glibc","q":"sink order_by score desc"}'  # names_recovered reported
```

Every `/query` result also carries a `coverage` object — read it. `overall` is
`full|partial|low`; `low` means "couldn't see" (stripped/static/packed), **not** "clean".

## Writing queries

The query string is a typed DSL over structural facts and VR entities. Spot-check with a
cheap query (`function.name:main`) before a big one. The full grammar — every entity, field,
operator, chain queries, and the `sink.arg[N]` T2 fields — is in
[`references/dsl.md`](references/dsl.md). Read it before composing anything beyond the
one-liners below; it's the part that isn't in your training data.

Enough to start:

```
sink                                   # all sinks, default = triage-score order
sink.category:MEM_COPY source_reachable  # space = AND
sink.api ~ "alloc"                      # ~ = case-insensitive regex
function.name:png_* complexity > 20     # glob + numeric compare
import.dangerous order_by import.callsites desc limit 5
not sink.function.annotations           # the frontier: sinks in un-reviewed functions
chain (source) -> (sink) maxhops 6      # a call path from an input source to a sink
string.class:secret                     # hardcoded API keys / tokens / creds
guard.kind:authz                        # recognized auth checks (the "check" half)
chain (function.is_handler) -> (sink.category:CMD_EXEC) avoiding (guard.kind:authz)  # unguarded handler→exec
annotation.text ~ "overflow"            # recall a past finding by content
```

Beyond single-binary facts, hexQL also does **access-control absence** (`avoiding`), **secret
detection** (`string.class:secret`), and **cross-version patch diffing** (the `delta` root +
lineage — the n-day workflow). See `references/dsl.md` for all of these.

## How to actually hunt

1. **Scope the surface.** `coverage` first (is the inventory trustworthy?), then
   `sink source_reachable` or `sink.category:<X>` to narrow. On a big parser there may be
   hundreds of sinks — *filter*, don't scroll.
2. **Escalate selectively.** `escalate:true` on a sink query resolves taint for the top
   candidates. A `tainted` sink is a strong lead; `untainted` is likely safe; `undetermined`
   means T2 couldn't prove it intraprocedurally — read it yourself.
3. **Read, don't guess.** `read(addr, "decomp")` (or `asm`/`pcode`/`bytes`) at the site. This
   is where *you* decide if it's a bug — hexQL won't.
4. **Annotate as you go** — `finding` for real, `cleared` for reviewed-safe (prunes the
   frontier and is auditable), `hypothesis` for leads. Future queries recall them.
5. **Track the frontier.** `not sink.function.annotations` and `coverage.reviewed` tell you
   what's still dark. Finish the frontier before you call a binary clean.

## Running the service yourself

If no service is up: `docker compose up --build` in the hexQL repo (binds
`127.0.0.1:8000`, `HEXQL_ADAPTER=ghidra`), drop the target in `./inbox/`. For a
JVM-free smoke test, `HEXQL_ADAPTER=mock` serves deterministic fake facts. See the repo
README for build details (the Ghidra download build-arg, etc.).
