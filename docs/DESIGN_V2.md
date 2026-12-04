# hexQL — a query language for binaries

**Status:** draft / design · **Version:** 2 · **Date:** 2026-12-01 · **Backend:** Ghidra headless (PyGhidra) single spine; angr/VEX on-demand T2 escalation · **Mission:** vulnerability research (VR)

---

## 0. Changes from v1

v2 folds in a prior-art pass. The thesis and architecture are unchanged in spirit; what changed:

- **§1** now leads with the measured failure mode hexQL actually defeats — agent tool-overload — instead of the abstract "assembly is big" argument.
- **New §1.5 (prior art)** places hexQL against BNQL, QueryX, BinQuery, Joern, and CodeQL. hexQL is *not* the first query language over binaries; its novelty is the cost-tiered evaluator, the sink/confidence model, coverage reporting, and `chain`.
- **§2.1** softens the "inference-free" claim to **inference-*frozen***: the dictionary is a curated human prior, and even "algorithm"-tier dataflow is shot through with undocumented heuristic approximations. The honesty model (§2.3) now extends *into* the algorithms, not just sink identification.
- **§2.3 / §4.4** make every derived field carry a **failure-mode** tag and an **over/under-approximation bias**, and make `tainted` **tri-state**. This is now backed by a benchmark, not just principle.
- **§4.4 / §6** add **barriers/sanitizers** (from CodeQL) and let the dictionary name **multiple args-of-interest per API**.
- **New §4.7** specifies the **query planner**: predicate pushdown (T1 before T2) and a cost/fan-out guard, so a cheap-looking filter can't silently trigger thousands of T2 slices.
- **§4.5 `chain`** now returns **existence + a shortest witness path**, never the full (exponential) path set.
- **§7 read-back** is promoted from a stub to a **tiered-IL zoom ladder** (BNIL-style) with annotations attached GTIRB-AuxData-style, and gains a **partial-path** mode.
- **New §8.5** reframes hexQL as **ranked retrieval** with a **recall@k eval harness** (Magma).
- **New §8.6** commits to a **warm fact store**, **named result sets** (agent external memory), and staleness reporting.
- **§3** resolves the backend (2026-12-01): a **single Ghidra headless spine** (one identity model) with angr/VEX as an **on-demand, per-sink T2 escalation** — not a parallel backend. Supersedes v2's r2-T0/T1 + angr-T2 split; r2 is dropped from the core. The schema stays backend-neutral behind the `method` tag.
- **References** section added.

---

## 1. Thesis

Binary analysis is hard for an agent because the primary artifact — disassembly — is
enormous, low-level, and undifferentiated. An agent that reads assembly linearly burns
its context on noise before it finds the one function that matters.

That is not only a token-budget problem; it is the well-documented failure mode of giving
an agent a large, undifferentiated capability surface. The existing agent-facing RE tools
expose a disassembler's imperative API directly: the most popular Ghidra MCP server ships
on the order of **110 tools**. Tool-selection accuracy is measured to collapse well before
that — one study reports selection accuracy falling from ~43% to under 14% as the catalogue
grows, with the knee around **40 tools** on frontier models, and platform hard caps already
sit near 80–128. A pile of 110 RE tools is past the cliff before the agent reads the binary.

hexQL inverts both problems at once. It is a **query layer over the facts Ghidra can
extract from a binary**, presented to the agent as essentially **two tools — `query` and `read_back`** —
with one organizing rule:

> **The disassembly is never hidden from the agent — it just doesn't need to be read
> until a query directs the agent to a specific address and says why.** The query *is
> the index into the disassembly.*

The agent asks declarative questions ("reachable memcpy-class sinks in functions with no
stack canary"), gets back a typed, addressed result set, and only *then* reads the asm —
at the handful of addresses the query surfaced, with a reason already attached.

This is progressive disclosure for reverse engineering, and it keeps the *tool* surface flat
while the *capability* surface grows: new analyses arrive as new **fields and cost tiers**,
not as new tools that erode the agent's selection accuracy. That property — capability
growth without tool-count growth — is the core architectural bet, and §8 is built to protect it.

---

## 1.5 Prior art and positioning

hexQL is **not the first query language over binaries**, and the doc should stop implying
it. The honest framing is a cost-tiered, VR-specialized evaluator with a sink/confidence model,
sitting in a populated field:

| System | Shape | Relationship to hexQL |
|---|---|---|
| **BNQL** (Binary Ninja Query Language, ships under *Sidekick*, BN's AI assistant) | path-oriented object-graph query (`/rel::type[pred]`), ordered result sets, `and`/`or`/`not`/`in`/regex | **Closest prior art, and it already targets agents.** Its own docs state hexQL's thesis: queries locate, you then read the decompiled code, then decide what to query next. hexQL's deltas: **cost tiers, the dangerous-API/sink dictionary, per-fact confidence & bias, coverage reporting, and `chain`.** |
| **QueryX** (KAIST, S&P 2023) | extensible static checker querying binaries via decompiled code; supports symbolic analysis | Validates "query language over binary." Their caution matters: lifting to decompiled C and running a C analyzer (Joern's route) is *not precise enough* because it ignores the peculiarities of decompiled code — a warning against leaning on decompilation for structural facts. |
| **Joern / CPG** | code property graph (AST∪CFG∪PDG) with a Scala/Gremlin traversal DSL; supports binary frontends | Confirms the "merge several layers into one queryable graph" model. But the Scala DSL is expert-facing and verbose — a cautionary tale for keeping hexQL's grammar *boring* and low-token. |
| **CodeQL** | Datalog-ish query over an extracted DB; explicit dataflow vs. taint-tracking libraries, with sanitizers/barriers | The reference model for the **sink/sanitizer/partial-path** design (§4.4, §6, §7). Borrow heavily. |
| **BinQuery** (ISSTA 2025) / embedding search (e.g. ChromaDB in pyghidra-mcp) | natural-language / embedding retrieval of functions (recall@1 +42.55% on ViC, 4× on Magma) | The **fuzzy** alternative hexQL deliberately rejects. Positioning: deterministic, auditable retrieval whose misses are *reported* (§6.4), vs. learned retrieval whose misses are silent. Same eval harness, opposite epistemics (§8.5). |
| **repology** query language | `field:value` qualifiers, dot-path traversal, boolean logic, trailing clauses, lazy fields | The surface-syntax lineage only. Useful shape; not the competitive frame. |

The architectural lineage (declarative facts + tiered IR) is also where the field is heading
independently: **ddisasm** implements disassembly as deterministic Datalog; **Dr. Disassembler**
builds on an incremental/differential Datalog engine; **Manifold** (2026) is a declarative RE
framework with a declarative spec language, multi-level IR, and a nano-pass architecture.
hexQL's declarative-facts + lazy-tier design is in good company.

---

## 2. Core principles

### 2.1 hexQL is inference-*frozen*, not inference-free

Every piece of the system falls into one of three buckets:

| Bucket | Definition | Property |
|---|---|---|
| **Algorithm** | deterministic computation over the binary | reproducible, auditable to a primitive — *but see the caveat below* |
| **Heuristic** | deterministic code encoding fuzzy judgment (patterns, thresholds) | reproducible, confidence-scored, can be wrong |
| **Inference** | needs a learned model to reason about *meaning* | non-deterministic, token-cost |

**hexQL performs zero model inference at query time.** It never calls an LLM. All
semantic inference — "what does this function do," "is this flow actually exploitable,"
"which sink is worth a human's time" — is deliberately left to the *consuming agent*, which
performs it on real disassembly *at the address hexQL points to*.

Two honesty corrections to v1's "0% inference, ~75% algorithm" claim:

1. **The dictionary is a frozen human prior, not an algorithm.** The xref *join* is
   algorithmic; the *membership* of `memcpy` in the dictionary and the judgment that "arg 3
   is the dangerous one" is concentrated human semantic inference, done offline and frozen
   into a curated artifact (§6.2). This is a strength — it is auditable and versioned — but
   the data model must separate the two facts a high-confidence sink currently fuses:
   - **Existence/location** — "there is a CALL to memcpy at 0x…" — ground truth.
   - **Salience/categorization** — "memcpy with non-constant size is a MEM_COPY hazard" —
     an inherited prior that can be wrong or incomplete.
   The agent is told to trust `confidence:high`; it must know the *existence* is ground truth
   while the *danger* is a curated prior.

2. **"Algorithm" ≠ "accurate."** Static binary dataflow engines are nominally algorithmic
   yet empirically poor (see §2.3 and the benchmark in References): their accuracy is low
   precisely because of *undocumented heuristic approximations* inside the "algorithm"
   (aliasing, cross-call handling, address concretization). So the algo/heuristic line is not
   a trust line. **Trust is carried by per-field provenance (§2.3), not by the bucket.**

The division of labor is otherwise unchanged:

```
hexQL  =  deterministic facts  +  confidence-tagged heuristics      (zero model calls)
     │ query narrows the field, points at an address, attaches a reason + a confidence + a bias
     ▼
the agent  =  all semantic inference, performed on real disassembly at that address
```

> "Uncertain" ≠ "inference." Taint analysis, value slicing, even symbolic execution are
> *algorithms* — they can answer "I can't prove it," and that is a determinate fact about
> the analysis, not a model hedge. The algo/heuristic line is *deterministic vs. learned*,
> not *certain vs. uncertain*.

### 2.2 Cost tier is a property of resolution, not syntax

The grammar parses the entire vocabulary — structural and value fields alike. The
*evaluator* tags each field with a cost tier and resolves it accordingly:

- **T0** — free / instant, from the Ghidra loader before full analysis (headers, imports,
  exports, symbols, sections, strings, hardening flags).
- **T1** — one Ghidra auto-analysis pass, then indexed (functions, blocks, xrefs, call graph,
  stack vars, p-code op types).
- **T2** — lazy / expensive, computed per-query on first reference and cached: `pcode_slice`
  (Ghidra high-p-code value provenance, in-spine) and `taint_vex` (angr/VEX interprocedural
  taint, per-sink escalation), plus decompilation.

A query that only touches T1 fields never triggers emulation. The moment it names
`sink.arg[3].const`, *that one sink's* argument is sliced — nothing else. **New analysis
rungs slot in as lazy fields with no language change** — this is the property that keeps the
tool surface flat (§1).

The catch v1 missed: laziness is per-field, but total cost is `field_tier × result_cardinality`.
A filter that *looks* cheap can fan out to thousands of T2 slices. That is the job of the
query planner (§4.7), which is now a required component, not an optimization.

### 2.3 Honesty is a first-class output — and it reaches into the analyses

A silently-incomplete result is the most dangerous thing a VR tool can emit. hexQL
reports what it could and could not see (§6.4), and **every derived fact that could be wrong
carries three things**:

- **`method`** — how it was derived (`import_xref`, `signature`, `vtable`, `taint_vex`, …).
- **`confidence`** — `high | med | low`.
- **`bias`** — the *direction* of unsoundness: `over_approx` (errs toward false positives /
  noise) or `under_approx` (errs toward false negatives / silence), or `exact`.

The `bias` field is new in v2 and is load-bearing, because different analyses lie in opposite
directions and the agent cannot calibrate without knowing which:

- **Reachability, value-set / points-to indirect-call resolution** → `over_approx`. A reported
  edge may be spurious; an *absent* edge is meaningful.
- **Taint / dataflow** → `under_approx`. A reported flow is meaningful; an *absent* flow
  (`tainted:untainted`) may simply be unproven.

Consequently, **any field whose negative could be a false negative is tri-state, not boolean.**
`tainted ∈ {tainted, untainted, undetermined}`, mirroring `arg[N].origin`'s existing `unknown`.
This was a v1 recommendation on principle; §8.5's benchmark makes it mandatory (recall on the
best stock engine is ~0.39 — a boolean `tainted:false` would be wrong most of the time it matters).

---

## 3. Architecture

Mirrors repology's stack — **Lark grammar → AST → evaluator over an assembled Context** —
over a **single Ghidra spine with one on-demand escalation**.

**Backend resolved (2026-12-01):** a single Ghidra headless (PyGhidra) spine owns identity
and answers everything structural plus the default value provenance; angr/VEX is a per-sink
T2 escalation, not a parallel backend. r2 is dropped from the core.

```
                        ┌─────────────────────────────────────────┐
  binary ──► Ghidra ─────►  fact store  (one identity model)       │
            (headless)   │   T0: headers/imports/strings/sections  │  ← Ghidra loader
                         │   T1: functions/blocks/xrefs/call graph │  ← Ghidra analysis
                         │   T2a: value provenance (pcode_slice)   │  ← Ghidra high p-code (in-spine)
                         │   T2b: interproc. taint (taint_vex)     │  ← angr/VEX (per-sink escalate)
                         └──────────────┬─────────────────────────┘
                                        │   (method tag names the provider; angr maps
                                        │    ONE sink addr on escalation — no whole-CFG reconcile)
   query text ──► Lark parse ──► AST ──► planner ──► evaluator ──► typed result set
                                        │   (§4.7)                    (items carry addresses)
                                        ▼
                             agent reads disasm/IL at refs (§7)
```

- **One spine, one identity model.** Ghidra analyzes the binary once and owns the address
  space, function/block boundaries, symbols, xrefs, call graph, and the p-code IL ladder.
  Everything structural (T0/T1) *and* the default value provenance (T2a) are answered from that
  single model, so there is **no cross-engine reconciliation in the common path** — the failure
  mode that sank the v2 split.
- **T2 has two providers, both lazy, both per-sink:**
  - **`pcode_slice`** (default) — within-function value provenance from Ghidra's high p-code /
    decompiler (`arg[N].const/value/origin`, local taint). In-spine, no reconciliation.
  - **`taint_vex`** (escalation) — angr/VEX interprocedural taint with the recall-recovery
    extensions (§8.5), run only when the agent escalates a *specific* sink for high assurance.
    angr receives one function (or a bounded slice) + the single sink address to map, so
    reconciliation is **per-address-on-escalation**, never whole-binary.
- **Why Ghidra over r2/BN.** Open and redistributable (unlike Binary Ninja); a real tiered IL +
  strong decompiler (unlike r2), which serves as *both* the read-back ladder (§7.2) and the
  T2-default provider. The schema stays backend-neutral behind the `method` tag, so the `taint_vex`
  provider can be swapped (BAP, or BN later) without a grammar change.
- **Fact store** is assembled from Ghidra's analysis, normalized into typed entities. T0/T1 are
  computed up front and indexed; T2 fields are resolved on demand and memoized. The store is
  **warm across a session** (§8.6).
- **Evaluator** resolves dotted paths through attributes, single-hop traversals, and
  collections (with `.count`).
- **API surface:** `POST /query { "q": "…" }`, `POST /explain { "q": "…" }` (dry-run cost, §4.7),
  and `POST /read { "ref": …, "level": … }` (the read-back half, §7).

### 3.1 Deferred cutover to Binary Ninja

Ghidra is the right spine *now* (open, redistributable, zero license cost). Binary Ninja is
the stronger spine on the merits — LLIL/MLIL/HLIL + SSA are cleaner to query programmatically
than p-code, and its built-in VSA/dataflow could shrink or remove the angr escalation — but the
headless license (~$1,800) is not justified at this stage. This section records the plan so a
later cutover is a bounded re-implementation, not a rewrite.

**The one seam we keep clean now (and the only abstraction we pre-build):** a `SpineAdapter`
interface that is the *sole* producer of normalized entities (§4.4) from a backend. Ghidra is
its first implementation. Everything above it — grammar, planner, evaluator, result contract,
read-back API — depends on the normalized schema, **never on Ghidra directly**. We do *not*
build a general multi-backend framework (that is the part-count trap, §3 intro); we keep exactly
one seam swappable. Concretely, nothing outside the adapter may import a Ghidra type or assume a
p-code-shaped fact.

**What the cutover changes, and what it doesn't:**

| Layer | Ghidra (now) | Binary Ninja (later) | Changes? |
|---|---|---|---|
| Identity model | Ghidra address/function/block | BN's | adapter-internal only |
| T2 default provider | `pcode_slice` (high p-code) | `mlil_slice` (MLIL-SSA + VSA) | new `method` tag; schema unchanged |
| T2 escalation | `taint_vex` (angr) | possibly unneeded if BN dataflow suffices — **measure** (§8.5) | fewer escalations, same field |
| Read-back ladder (§7.2) | asm → raw/high p-code → decomp | asm → LLIL/MLIL/HLIL → decomp | `/read` `level` enum stays; lifter swaps |
| Grammar / planner / evaluator / results | — | — | **none** |

**Trigger criteria — spend the license when a measured bottleneck says so, not on vibes:**
1. The harness (§8.5) shows `pcode_slice` + `taint_vex` provenance recall is the dominant triage
   miss, *and* BN's MLIL dataflow is projected to close it; **or**
2. per-function angr escalation latency dominates real sessions (the reconciliation/lift cost
   outweighs its accuracy gain); **or**
3. hexQL is run at a scale where BN's headless throughput and IL ergonomics pay back the
   license across seats.

Until one of those fires, Ghidra + angr is the committed stack. The `SpineAdapter` seam is the
insurance that makes the decision reversible.

### 3.2 Fact store & persistence

The "fact store" is **DuckDB, embedded, one file per binary, content-hash keyed** — plus an
in-memory Context for the warm session. Critically, **the database is storage + indices + a memo
cache, not the query engine**: the Lark→AST→evaluator (§3, §4) does the querying; the DSL never
compiles to SQL. So DuckDB is chosen for fast filtered scans, aggregation, and durable caching —
not for a query language.

```
on disk   →  <binary_hash>.ddb            # skip re-analysis if the hash is already present
             ├── T0/T1 entity tables: functions, blocks(skeleton), xrefs, call_edges, imports,
             │     exports, symbols, strings, consts, vars, sinks, sources
             │     + indices on addr / name / category
             └── t2_cache(binary_hash, entity_addr, field, value, method, confidence, bias,
                          analysis_ver)     # memoized pcode_slice / taint_vex results
in memory →  the warm Context (materialized on first open, held while the binary is active)
             ├── entity indices the evaluator filters over
             └── a call-graph projection → BFS/Dijkstra for reaches / reached_by / chain
```

Design consequences:

- **Two access patterns, split deliberately.** Relational filter/aggregate (`group_by`,
  `order_by`, scalar predicates) runs in DuckDB — columnar scans are its strength. Graph
  traversal and shortest-path (`reaches`, `reached_by`, `chain`) run **in memory** over the
  call-graph projection; a single binary's call graph is small (thousands of nodes), so an
  embedded graph DB would solve a problem we don't have.
- **Persist the skeleton, not every instruction.** Function/block skeletons and structural facts
  are stored; instruction-level detail for read-back (§7.2) is fetched **lazily from the Ghidra
  lifter through the `SpineAdapter`**, never bulk-stored (10⁶+ cold rows). Keeps the file lean and
  read-back always fresh.
- **Content-hash keying = free cold-start avoidance.** Re-opening a seen binary skips the entire
  Ghidra pass. `analysis_ver` on cached facts is the staleness/invalidation hook feeding
  `coverage.freshness` (§6.4).
- **Why DuckDB over the alternatives.** Embedded/in-process (no server), MIT-licensed and
  redistributable (keeps the whole stack open, like Ghidra), columnar scans win on hexQL's
  aggregate-heavy queries, and Parquet interop helps the eval corpora (§8.5). **SQLite** is the
  conservative fallback (repology precedent) but weaker on large `group_by`/`order_by`. **kuzu**
  (embedded graph DB) was considered and declined: the call graph is small enough to hold in
  memory, and DuckDB is the stronger half for the queries actually run most.

### 3.3 Deployment & runtime

**Target (v1): a single Docker container, single-user, localhost-only.** The threat model is
loose — one trusted operator on their own workstation — so v1 carries no auth and only light
resource governance. The networked posture is documented as a step-up (below), not built.

```
┌─ container ───────────────────────────────────────────────────────┐
│                                                                    │
│  127.0.0.1:8000 ─► API service (FastAPI/uvicorn)  — single owner   │
│                     owns the DuckDB store + warm Context           │
│                     /analyze /status /binaries /query /explain /read│
│                          │ spawns, supervises                       │
│                          ▼                                          │
│                 analysis worker(s)  (isolated subprocess)          │
│                     Ghidra headless → normalize → write <hash>.ddb │
│                     angr escalation on demand                      │
│                                                                    │
│  /inbox   (mounted volume — binaries land here, read-only)         │
│  /store   (mounted volume — persistent: <hash>.ddb + Ghidra projs) │
└────────────────────────────────────────────────────────────────────┘
```

- **One container, but not one process.** A single long-lived **API service** owns the DuckDB
  store and the in-memory Context (which sidesteps DuckDB's single-writer model — one process
  writes). Analysis runs as **isolated subprocess workers**. The split is chosen for *async* and
  *crash isolation* (a malformed binary that hangs or crashes Ghidra/angr takes down a worker,
  not the API and its warm store); under the loose threat model the security benefit is a bonus,
  not the driver.
- **`/analyze` is an async job.** `POST /analyze {filename}` → `{job_id}`; `GET /status/{job_id}`
  → `queued | analyzing | ready | failed` + coverage (§6.4). Queries against a not-yet-ready
  binary serve T0-only or 409. v1 uses polling; SSE/websocket progress is a later nicety.
- **Library of binaries.** `/store` holds many `<hash>.ddb`, content-hash keyed (§3.2); every
  query names its target. Analyze once, query across the shelf forever. `GET /binaries` lists the
  analyzed set with names + coverage.
- **Two volumes.** `/inbox` (inputs; the API constrains the requested filename to this dir — no
  `../` escape, the one guard kept even under a loose model because it is free) and `/store`
  (persistent fact store + Ghidra project dirs, survives container restarts so re-analysis is
  skipped).
- **Light resource governance.** Per-job wall-clock and memory ceilings on worker subprocesses —
  the container-level twin of the planner's T2 fan-out guard (§4.7). Purpose here is runaway-
  analysis safety (a pathological binary OOMing the box), not adversarial defense.
- **Image.** One image carries the JVM (Ghidra), Python (angr + the query engine/API), and
  DuckDB. It is large; a multi-stage build keeps the runtime layer lean. Acknowledged cost of the
  all-in-one-container choice.

**API surface (consolidated):** `POST /analyze` · `GET /status/{job_id}` · `GET /binaries` ·
`POST /query {binary, q}` · `POST /explain {binary, q}` (dry-run cost, §4.7) ·
`POST /read {binary, ref, level}` (read-back, §7).

**Networked step-up (documented, deferred).** The day this binds beyond `127.0.0.1` it becomes
an unauthenticated service running a heavyweight analyzer on supplied binaries — so going
networked means, together: a bearer token, enforced per-job time/memory caps, and byte-upload
ingestion (`POST /analyze` with the binary in the body) replacing or supplementing volume-drop.
None of that is v1; it is the known cost of relaxing the localhost assumption.

---

## 4. The query language

### 4.1 Shape

```
<qualifier> ...  [order_by <path> [asc|desc]]  [limit N]  [group_by <path>]
chain (<selector>) -> (<selector>)  [maxhops N] [order_by …] [limit N]
```

- **qualifier** — `path:value` (match/glob), `path op value` (compare), `path in {…}` /
  `path in A..B` (set/range), or bare `path` (boolean flag). Space = AND; also
  `and`/`or`/`not` and parens.
- **path** — `root.seg.seg` with optional `[N]` index segments (1-based). The **return
  type is the path root.** A bare field binds to the default entity.
- **chain** — a call-graph path query returning a witness, not a set (§4.5).

### 4.2 Grammar (validated against Lark 2026-12-01)

```lark
start: chain_query | filter_query

filter_query: expr? clause*

?expr: or_expr
or_expr:  and_expr (_OR and_expr)*     -> or_
and_expr: term (_AND? term)*           -> and_      // space = AND
?term: _NOT term                       -> not_
     | "(" expr ")"
     | qualifier

qualifier: path matcher?                            // bare path = boolean flag

matcher: ":" OP? value                 -> colon     // match / glob (+ optional compare op)
       | OP value                      -> op        // ~ =~ = != > >= < <=
       | _IN set                       -> in_set    // mnemonic in {call,jmp}
       | _IN RANGE                     -> in_range  // addr in 0x401000..0x402000

set: "{" value ("," value)* "}"

path: ROOT seg*                        -> rooted    // return type = ROOT
    | NAME seg*                        -> bare      // binds to default entity
seg: "." NAME                          -> field
   | "[" INT "]"                       -> index     // 1-based arg/collection index

clause: ORDERBY path ORDER?            -> order_by
      | LIMITKW INT                    -> limit
      | GROUPBY path                   -> group_by

chain_query: CHAIN selector ARROW selector cclause*
selector: "(" expr ")"                              // each side is a full sub-selector
cclause: MAXHOPS INT  -> maxhops
       | LIMITKW INT  -> limit
       | ORDERBY path ORDER? -> order_by

value: ESCAPED_STRING -> dstr | SINGLE -> sstr
     | HEX -> hexval | INT -> intval | BAREWORD -> bare_val

_AND.7:"and"|"AND"  _OR.7:"or"|"OR"  _NOT.7:"not"|"NOT"  _IN.7:"in"|"IN"
CHAIN.8:"chain"  ARROW.8:"->"  MAXHOPS.7:"maxhops"
ORDERBY.7:"order_by"  LIMITKW.7:"limit"  GROUPBY.7:"group_by"  ORDER.6:"asc"|"desc"
ROOT.5: "binary"|"section"|"segment"|"import"|"export"|"symbol"|"string"|"const"
      | "function"|"func"|"block"|"instruction"|"insn"|"xref"|"call"|"var"
      | "source"|"sink"|"flow"|"barrier"|"type"|"struct"      // (+ plurals)
OP.4: "!="|">="|"<="|"=~"|"="|"~"|">"|"<"
HEX.3: /0x[0-9a-fA-F]+/
RANGE.3: /(0x[0-9a-fA-F]+|\d+)\.\.(0x[0-9a-fA-F]+|\d+)/
INT.2: /\d+/
NAME.1: /[a-z_][a-z0-9_]*/
BAREWORD.0: /[A-Za-z0-9_.*?\/@+-]+/
SINGLE: /'[^']*'/
%import common.ESCAPED_STRING
%import common.WS
%ignore WS
```

(`barrier` added to `ROOT` — see §4.4 / §6.5.)

> **Validation (2026-12-01).** The canonical grammar lives at
> `src/hexql/query/grammar.lark` and all §4.3/§4.5/§5 examples parse against it
> (`tests/test_grammar.py`). Two findings the block above elides for readability:
> **(1)** each terminal must be on its own line — the compressed multi-per-line form does
> not compile in Lark. **(2)** The engine parses with **LALR + the contextual lexer**, not
> Earley. Under Earley's dynamic lexer the grammar is ambiguous for hex values:
> `function.addr:0x401000` silently splits into `INT('0')` + a bare qualifier `x401000`.
> LALR's longest-match contextual lexer resolves it to `HEX('0x401000')`, and is faster and
> deterministic — the right choice for a query language. The LALR build is conflict-free.

### 4.3 Operators & value types

- `:` match (glob `*`/`?`, else case-insensitive substring) · `~` / `=~` regex · `=` `!=`
  `>` `>=` `<` `<=` · `in {…}` set membership · `in A..B` range.
- Values: bareword, `"double"`/`'single'` quoted, glob, **hex address (`0x…`)**, integer,
  **byte-size compares** (`function.stackframe > 512`), **enum** (`section.perms:rwx`),
  **tri-state** (`sink.arg[3].tainted:undetermined`).

### 4.4 Entity roots & schema

`**bold**` = default field for a bare root. **⚡ = lazy T2** (parses now, backed later).
Derived fields additionally carry `method` / `confidence` / `bias` metadata (§2.3), surfaced
in the result item's `fields` and filterable (`sink.bias:under_approx`).

| Root | Tier | T1 structural fields | Traversals | ⚡ Lazy value fields |
|---|---|---|---|---|
| `binary` | T0 | `**format**` arch bits endian stripped static pic nx canary relro fortify signed entropy imphash has_overlay sink_coverage | `sections imports exports` | — |
| `section` | T0 | `**name**` perms size vsize entropy is_code is_rwx | — | — |
| `import` | T0 | `**name**` lib ordinal dangerous callsites | `xrefs callsites` | — |
| `export`/`symbol` | T0 | `**name**` addr type binding demangled | — | — |
| `string` | T0 | `**value**` len encoding section xrefs class | `xrefs` | — |
| `const` | T1 | `**value**` width class func | — | — |
| `function` | T1 | `**name**` addr size nargs nlocals nblocks edges complexity stackframe maxbuf indirect_calls variadic recursive has_loop canary is_entry reachable entry_distance | `callers callees blocks vars calls strings consts sinks sources reaches reached_by` | ⚡`maxbuf` (value-recovered) |
| `block` | T1 | `**addr**` size ninsn in_loop is_loop_header | `succ pred dominates` | — |
| `instruction` | T1 | `**mnemonic**` addr type size is_indirect has_imm refs_string refs_addr section | — | ⚡`operand_value` |
| `xref` | T1 | `**to**` from type | — | — |
| `call` | T1 | `**callee**` caller site indirect | — | ⚡`arg[N]` |
| `var` | T1 | `**name**` kind type size offset is_array is_buffer is_ptr | — | — |
| `source` | T1 | `**category**` api site function | `function` | — |
| `sink` | T1 | `**category**` api subtype site function method confidence bias reachable tainted | `function arg[N] barriers` | ⚡`arg[N].const` `arg[N].value` `arg[N].origin` `arg[N].tainted` |
| `barrier` | T1/⚡ | `**kind**` site function guards | `function` | ⚡`guards` (what value it constrains) |
| `flow` | T2 | — | — | ⚡ entire entity |

Notes:
- `sink.reachable` at the **structural** level is **T1** (pure call-graph). The per-argument
  `arg[N].tainted` is the **T2** refinement, is **tri-state**, and carries `bias:under_approx`.
- `sink.tainted` (sink-level) is also tri-state: `tainted` / `untainted` / `undetermined`.
- `arg[N].origin ∈ {const, stack, global, param, retval, unknown}`. `unknown` is a
  determinate answer, not a hedge.
- **`barrier`** is new (§6.5): a sanitizer / bounds-check / length-clamp on the path between a
  source and a sink, modelled on CodeQL's barriers. `sink.arg[N].tainted:tainted` with a
  `barrier` on the path is a different (lower-priority) finding than one without.
- `type`/`struct` exist only with DWARF/PDB; T0 when present.

### 4.5 `chain` — the call-path query

Both sides are full parenthesized sub-selectors (reusing the whole qualifier engine); the
chain engine searches call-graph paths from any entity in set A to any in set B. `maxhops`
bounds the search.

```
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5
```

**What it returns (v2 correction).** Path enumeration A→B is exponential; "return the ordered
path" was underspecified and explosive. `chain` returns:

- **existence** — is there any path within `maxhops`? (cheap, T1, `bias:over_approx` on the
  call graph), and
- **a shortest witness path** (`order_by hops`), optionally the **k shortest** via `limit k`.

It never returns the full path set. Pure call-graph chaining is T1. A feasibility-respecting
chain (pruning infeasible paths) is T2 and is explicitly a **research rung** — it is
interprocedural symbolic reasoning in a query costume, with all the soundness caveats of §8.5.

### 4.6 Default entity for bare fields

**`function`** (so a bare `canary:false` or `reachable` reads as "functions where…").
Confirmed.

### 4.7 The query planner (new, required)

Because total cost is `field_tier × cardinality` (§2.2), the evaluator is a planner, not a
left-to-right filter:

1. **Predicate pushdown.** Evaluate selective T0/T1 predicates *first* to shrink the candidate
   set before any T2 field is touched. `sink.category:MEM_COPY sink.reachable sink.arg[3].tainted`
   must slice taint only for reachable memcpy sinks, not all sinks. This is a correctness-of-cost
   guarantee, not an optimization — it changes query cost by orders of magnitude.
2. **Cost surfacing / dry run.** `POST /explain` returns `{candidates_after_T1, t2_slices_required,
   est_cost}` without running the T2 work, so the agent (or the server) can decide.
3. **Fan-out guard.** An unbounded query that would trigger more than `MAX_T2_FANOUT` slices is
   refused with the `explain` payload and a request to add a `limit` or a tighter T1 filter.
   "This would slice 814 sinks" is itself a useful answer.

---

## 5. Example queries

```
# ── structural, T0/T1: ship first ───────────────────────────────────────────
import.dangerous order_by import.callsites desc            # dangerous-API inventory, hottest first
section.is_rwx                                             # W^X violations
sink.category:MEM_COPY sink.reachable                       # reachable memcpy-class sinks
sink.category:MEM_COPY sink.function.reached_by:*recv*       # memcpy in a fn reachable from a net read
function.canary:false function.maxbuf>256 function.calls:recv  # big stack buf, reads net, no canary
function.indirect_calls>0 function.reachable order_by function.complexity desc  # control-flow-hijack surface
const.class:syscall_no                                      # raw syscalls
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5  # net-input → memcpy (existence + witness)
sink group_by sink.category                                 # capability inventory
sink.confidence:high                                        # trust-as-ground-truth sinks only

# ── value-level, T2 ⚡: parse identically today, light up with the slicer ─────
sink.category:CMD_EXEC sink.arg[1].const:false              # system() with a non-constant command
sink.category:MEM_COPY sink.arg[3].origin:param             # memcpy size comes from a caller argument
sink.category:MEM_COPY sink.arg[3].tainted:tainted          # memcpy size derived from an untrusted source (proven)
sink.category:MEM_COPY sink.arg[3].tainted:undetermined     # ... slicer gave up — candidates for manual read-back
sink.category:MEM_COPY sink.arg[3].tainted:tainted not sink.barriers  # tainted AND no sanitizer on the path
```

---

## 6. Sink identification

Sink enumeration is the backbone of VR triage. At its core it is one join:
**dangerous-API dictionary ⋈ cross-references.**

### 6.1 The 80% case — xrefs to known symbols (algorithm)

A sink is a *call site*. After `aa`/`aaa`:

```
imports = program.getSymbolTable()  # external / imported symbols
for api in imports where api.name in DICTIONARY:
    for ref in getReferencesTo(api.address):     # PLT/IAT thunk resolves to the API symbol
        if ref.type == CALL:
            for (argno, meaning, cat) in DICTIONARY[api].args_of_interest:   # may be >1
                emit Sink(site=ref.fromAddr, function=getFunctionContaining(ref.fromAddr),
                          category=cat, api=api.name, arg_of_interest=argno, meaning=meaning,
                          method="import_xref", confidence="high", bias="exact")
```

`import.dangerous` and `sink` are **two projections of the same join**. The xref record
already carries the call instruction, the containing function (the `sink.function` hop, free),
and the opcode. Sinks are fully populated at T1 with no emulation. Note `confidence:high`
attaches to **existence** (there is a call here), not to salience (§2.1).

### 6.2 The dictionary — the real domain artifact

Maps each dangerous API to one or more **(arg, meaning, category)** triples. v1 allowed a
single arg-of-interest; that loses APIs that are dangerous in two ways at once — `sprintf` is
simultaneously an unbounded write (dest) and a format-string sink (fmt). CodeQL models sinks
with multiple *kinds* for exactly this reason.

```yaml
memcpy:   {args: [{n: 3, meaning: size, category: MEM_COPY}]}
strcpy:   {args: [{n: 2, meaning: src,  category: MEM_COPY, unbounded: true}]}
sprintf:  {args: [{n: 1, meaning: dest, category: MEM_COPY, unbounded: true},
                  {n: 2, meaning: fmt,  category: FORMAT_STRING}]}
system:   {args: [{n: 1, meaning: command, category: CMD_EXEC}]}
printf:   {args: [{n: 1, meaning: fmt,  category: FORMAT_STRING}]}
malloc:   {args: [{n: 1, meaning: size, category: MEM_ALLOC}]}
mprotect: {args: [{n: 3, meaning: prot, category: CODE_EXEC}]}   # watch RWX
```

A call site is *always* catalogued as a sink; whether it is an actual bug
(`arg[1].const:false`) is the T2 refinement, not part of enumeration.

**Categories:** `MEM_COPY MEM_ALLOC FORMAT_STRING CMD_EXEC CODE_EXEC DESERIALIZE
INT_ARITH PATH RAW_SYSCALL CRYPTO_WEAK`.

### 6.3 Recovering the other 20% — the escalation ladder

Each recovery technique records its own `method`, bucket, `confidence`, and `bias`:

| Miss | Technique | Bucket | `method` / confidence / bias |
|---|---|---|---|
| **Static, not stripped** | same xref method on `sym.*` | algo | `symbol_xref` / high / exact |
| **Direct syscalls** | scan `syscall`/`int 0x80`/`svc`, resolve number via Ghidra's syscall table | algo | `syscall_scan` / high / exact |
| **Static + stripped** | **signatures** (Ghidra FunctionID / FID databases; structural sigs) re-label fns, then xref | **heuristic** | `signature` / med / under_approx |
| **Dynamically resolved** | slice name arg of `dlsym`/`GetProcAddress` → string → dictionary | algo | `dlsym_resolved` / med / under_approx |
| **Indirect call** | VSA / block-based points-to (strided intervals; cf. BPA-X on VEX) + const/GOT backward-slice | algo | `vtable`/`vsa` → med / **over_approx**; else `indirect_unresolved` → site-only |
| **Inlined / intrinsic** | idiom detection (`rep movs`, loop-with-store) | **heuristic** | `idiom` / low / under_approx |

**Every sink carries `method`, `confidence`, and `bias`.** These encode the algo/heuristic
boundary (§2.1) *and its direction* (§2.3) inside the data model. Note the two directions of
error coexist on this ladder: **indirect-call resolution over-approximates** (it may invent
callees — a spurious edge is the failure), while **signatures, dlsym slicing, and idioms
under-approximate** (they may miss sinks — a missing sink is the failure). The agent filters
on these (`sink.confidence:high` for conservative triage; `sink.bias:over_approx` when it needs
to discount possible noise). hexQL never presents a heuristic as a fact.

Indirect resolution and dlsym slicing share the **same T2 value-slicer** built for value fields,
so they arrive once that exists.

### 6.4 Sink-coverage reporting (built-in)

`binary.sink_coverage` is computed from which methods actually ran, so a `no sinks found`
result is never ambiguous between "clean" and "couldn't see":

```
binary.sink_coverage = {
  overall:        full | partial | low,
  linkage:        dynamic | static,
  symbols:        present | stripped,
  signatures:     "libc-2.31 applied" | none | failed,
  indirect_calls: { total: 42, resolved: 31 },     # 11 unknown callees
  inlined_scan:   on | off,
  packed:         false,
  freshness:      { pass: "ghidra-analysis@t0", warm: true, stale_fields: [] },   # §8.6
  reasons:        ["11 indirect calls unresolved", "idiom scan off"],
}
```

Degrades predictably: **packed → `low`**; **stripped + no sig match → `partial`**;
**dynamic + symbols + sigs applied → `full`**. Queryable
(`binary.sink_coverage.overall:partial`) so an agent can gate its own confidence. This is the
deterministic counterpart to the silent misses of embedding-based retrieval (§1.5, §8.5).

### 6.5 Barriers / sanitizers (new)

Borrowed from CodeQL's dataflow model, where taint tracking is dataflow plus non-value-preserving
steps, *minus* barriers. A `barrier` is a sanitizer, bounds-check, or length-clamp between a
source and a sink. hexQL enumerates candidate barriers structurally (a compare against the
tainted value, a `strncpy`/`snprintf` length arg, a clamp) at T1, and confirms the value
constrained at T2 (`barrier.guards`). The headline use is triage ordering: a tainted sink
*without* a barrier on the path (`sink.arg[N].tainted:tainted not sink.barriers`) outranks one
*with* a barrier. Because barrier detection under-approximates (it can miss a custom check),
its absence carries `bias:under_approx` — "no barrier found," not "no barrier exists."

---

## 7. Results contract & read-back

### 7.1 Result set

Typed result set, repology-shaped but with addresses as the payload:

```
{ type, count, returned, coverage, cost, items: [ { addr, size, kind, label, fields, refs } ] }
```

- Each derived field in `fields` carries `{value, method, confidence, bias}`.
- `cost` echoes the planner's accounting (§4.7): `{t1_candidates, t2_slices, cached, ms}`.
- `group_by` returns `{ type: "aggregate", rows: [{label, count}] }`.
- `chain` returns `{ type: "path", exists: bool, witness: [ {addr, function, callee}, … ],
  k_shortest?: [...] }` (§4.5).

### 7.2 Read-back — the other half of the system (promoted from a stub)

The context thesis dies at the last step if read-back is a flat disassembly dump: that just
reintroduces the noise problem at zoom level 1. Read-back is therefore a **tiered-IL zoom
ladder with annotations**, modelled on tiered ILs (Ghidra's raw → high p-code → decompiled C;
cf. Binary Ninja's LLIL/MLIL/HLIL). `POST /read { ref, level }` where `level ∈`:

| Level | Returns | Use |
|---|---|---|
| `signature` | name, prototype, stackframe, hardening, sink/source summary | orient |
| `outline` | basic-block / CFG skeleton, loop headers, dominators | locate within a function |
| `pcode` | lifted p-code (raw → high p-code) for a block or function | read semantics without raw-asm noise |
| `asm` | real disassembly bytes + mnemonics | ground truth when the IL is doubted |
| `decomp` | decompilation, if a decompiler backend is attached | last resort; carries the QueryX caveat (§1.5) |

Two requirements:

- **Annotated, not raw.** The read-back carries the query's reason inline: the tainted operand
  is marked, the sink arg highlighted, the xref that mattered flagged, the barrier (if any)
  pointed to. The query points; the read-back hands back *the slice with the reasoning
  attached*. Provenance/annotations are attached to addresses in the GTIRB-AuxData style (a
  per-offset side table), so they travel with the bytes without mutating them.
- **Partial-path mode.** For a `tainted:undetermined` result, `read_back` can return the
  **partial flow path up to where resolution stopped** — CodeQL's single most useful debugging
  affordance is seeing where taint stops propagating. That dead-end address becomes the agent's
  next read target, closing the progressive-disclosure loop instead of leaving a bare "unknown."

The query language and the read-back fetch are two coupled halves, designed together, and are
the **two tools** the agent sees (§1).

---

## 8. Cost, evaluation, and session model

### 8.1–8.4 Cost tiers (summary)

| Tier | Trigger | Examples |
|---|---|---|
| **T0** | load only | arch, imports, exports, strings, sections, hardening flags |
| **T1** | one Ghidra analysis pass, indexed | functions, blocks, xrefs, call graph, reachability, stack vars, p-code op types, sinks/sources (structural), barriers (structural), `chain` existence + witness |
| **T2** | lazy, per-query, memoized | `sink.arg[N].*` (`pcode_slice`→`taint_vex`), `flow`, `barrier.guards`, feasibility-pruned chains, decompilation, indirect/dlsym resolution |

### 8.5 hexQL is ranked retrieval — evaluate it as such (new)

hexQL is, structurally, an information-retrieval system: a query returns a ranked set of
candidates. Two consequences:

- **Ranking is the product, not a `order_by` afterthought.** The agent consumes top-k, so the
  *default* sink order is where triage intelligence lives. Define a documented, tunable default
  score composing the inputs hexQL already computes — reachability, confidence, source
  proximity (`entry_distance` / `chain` length), buffer characteristics (`maxbuf`, `is_buffer`),
  hardening absence (`canary:false`, `is_rwx`), and barrier absence. This score is a named,
  versioned artifact on par with the dictionary.
- **Adopt a recall@k eval harness.** The fuzzy competitors publish on labeled bug corpora —
  **Magma** is the common one (BinQuery reports recall@1 there). hexQL should run the same
  harness. It turns "is the ranking good" and "does the T2 slicer actually improve triage" into
  measured numbers, and gives an apples-to-apples comparison against learned retrieval on the
  axis hexQL claims to win: not raw recall, but recall *with* honest coverage (§6.4) and
  zero silent misses.

**Why the T2 tier must be treated with suspicion.** The strongest justification for the
tri-state/bias design is the measured accuracy of stock binary dataflow engines on real
binaries (see References — "Data Flows in You"): the best stock engines score around
F1 0.19 (angr), 0.03 (Ghidra), 0.33 (Miasm), with recall as low as 0.39. The causes are
structural (undecidable aliasing, intra-procedural blindness to callees, address
concretization). The same work shows targeted extensions — calling-convention awareness,
artificial stack-frame preservation across calls, and constant-offset field disunion — lift
recall to ~0.99 — but precision only to ~0.32, so even the improved analysis stays noisy
(`bias:over_approx`), which is exactly why T2 hits still require agent verification. **The T2
default is Ghidra high-p-code (`pcode_slice`), measured on Magma first; the interprocedural
escalation (`taint_vex`) is angr/VEX with these extensions.** The harness's first job is to
quantify `pcode_slice`; if it scores badly on interprocedural cases, that measurement is the
trigger to reach for the angr escalation. Until measured, T2 fields ship
`confidence:low`/`med` with an explicit `bias`, and the agent is told to verify at the
address, which is the whole point.

### 8.6 Session model: warm store, named sets, staleness (new)

An agent runs dozens of queries per session. The fact store is therefore **warm**: T0/T1
computed once and indexed, T2 memoized. Two additions:

- **Named result sets as agent external memory.** `@recv_sinks = sink.category:MEM_COPY
  sink.function.reached_by:*recv*`, then later `@recv_sinks sink.arg[3].tainted:tainted`. The
  agent refines within a prior result instead of re-deriving and re-paging it — the single
  biggest context saving in a real session, and the feature repology-style qualifiers lack.
- **Staleness honesty.** Like BNQL — whose results come from a coverage pass that can trail
  recent activity — hexQL's `coverage.freshness` (§6.4) reports which pass backs a result
  and whether any referenced field is stale relative to the latest T2 work, so a long session
  never silently answers from an outdated slice. Incremental re-analysis follows the
  differential-Datalog precedent (Dr. Disassembler) if/when invalidation is needed.

---

## 9. Open decisions

1. **Default bare-field entity** — `function`. **Confirmed.**
2. **`reached_by` / `reaches` value syntax** — simple name glob (`reached_by:*recv*`) for v1;
   set-to-set reachability stays in `chain`. The planner (§4.7) must treat `reached_by` as a
   T1 call-graph predicate for pushdown. **Confirmed (glob for v1).**
3. **Dataflow ladder** — v1 = structural (tier a), value fields present but lazily backed.
   T2 default is **Ghidra high-p-code value slicing (`pcode_slice`, in-spine)**; the
   interprocedural escalation is **angr/VEX with the recall-recovery extensions (§8.5,
   `taint_vex`)**, reached only when `pcode_slice` is insufficient (measured). Symbolic (angr
   full / feasibility chains) is a deferred research rung. **Updated for Ghidra spine.**
4. **v1 sink scope** — xref + syscall-scan + signatures (high/med coverage, loud reporting on
   the rest); indirect-call (VSA) and dlsym resolution ride in with the T2 slicer; idiom
   detection opt-in / off by default. **Confirmed.**
5. **Barriers in v1?** — structural barrier detection (bounds-checks, `strn*`/`snprintf` length
   args) is cheap T1 and materially improves ranking; value-confirmed barriers are T2.
   **Proposed: structural barriers in v1, value-confirmed deferred.** *(New — confirm.)*
6. **Backend** — **RESOLVED (2026-12-01): single Ghidra headless (PyGhidra) spine** owning one
   identity model for T0/T1 + default T2 (`pcode_slice`); angr/VEX as a per-sink T2 escalation
   (`taint_vex`), reconciling one address at a time, never the whole CFG. r2 dropped from the
   core. Chosen for an open/redistributable platform with a native tiered IL. Ghidra remains the
   measured fallback-free baseline; BN considered and declined on licensing (~$1,800) at this
   stage — a deferred cutover plan with trigger criteria and the preserved `SpineAdapter` seam is
   in §3.1. See §3.
7. **Eval harness** — adopt Magma + recall@k as the standing benchmark. *(New — confirm.)*
8. **Multi-binary scope** — the service holds a **library** of independently-analyzed binaries
   (file-per-binary, content-hash keyed; each query names its target). *Cross*-binary analysis
   (bindiff / binary-vs-libs) was deferred in v2. **Being picked up (2026-12-03):** patch diffing
   between two versions of the same target is specified in **§11** as a *correspondence fact-layer*
   over two intact single-binary spines — additive, not a change to the single-binary core. Scope is
   version-pair diffing (v1.0.0 vs v1.1.0); binary-vs-libs and N-way version trees remain deferred.
9. **Fact store** — **RESOLVED: DuckDB, embedded, file-per-binary** (T0/T1 tables + `t2_cache`),
   with the call graph projected into memory for traversal/`chain`; the DB is storage + cache,
   not the query engine. SQLite is the fallback; kuzu declined. See §3.2.
10. **Deployment** — **RESOLVED (v1): single Docker container, single-user, localhost-only**,
    loose threat model. One API service process owns the store + Context; analysis runs as
    isolated subprocess workers; async job model; `/inbox` + `/store` volumes; no auth, light
    per-job resource caps. Networked posture (token + enforced caps + byte-upload) documented as
    a deferred step-up. See §3.3.

---

## 10. Non-goals

- Not a decompiler or a disassembler — it sits *on top of* Ghidra (and angr for the T2
  escalation) and points *into* their output.
- No LLM / model inference inside hexQL at query time (§2.1). The dictionary and ranking
  score are frozen human priors, versioned and auditable — not runtime inference.
- Not a soundness-guaranteed static analyzer — it is a **triage prioritizer**: presence and
  reachability are leads, not proofs, and every derived fact says which way it might be wrong
  (§2.3).
- Not an exploit generator — reachability ≠ exploitability; that judgment is the agent's.
- Not a fuzzy/semantic retriever — retrieval is deterministic and its misses are reported, not
  silent (§1.5, §8.5).
- Not a standalone binary differ or a diffing GUI (§11) — patch diffing is folded into the same
  fact / honesty / tier / read-back model as everything else; it is not a parallel product.

---

## 11. Patch diffing (cross-version bindiff)

This section picks up open-decision #8. Patch diffing compares two versions of the **same** target
(e.g. `v1.0.0` vs `v1.1.0`) and surfaces *what changed* as queryable facts. It is a core VR
workflow — n-day analysis, silent-fix hunting, "diff the patch to find the bug" — so it sits
squarely inside the triage-prioritizer mission (§10), not beside it.

The design rule is the same one that governs the rest of hexQL: **diff is a new fact-layer, not a
new mode.** Nothing in the single-binary path changes; patch diffing is purely additive.

### 11.1 Prior art and positioning

| System | Shape | Relationship to hexQL |
|---|---|---|
| **BinDiff** (zynamics → Google, now open) | call-graph + flow-graph structural matching; many matchers run in sequence, each emitting a confidence; results drive manual review | **The reference model.** hexQL borrows the *ladder of matchers, each with its own confidence* (§11.3) directly. Delta: hexQL's matches carry an explicit **`bias`** and its misses are reported as **`diff_coverage`** (§11.7), where BinDiff's "unmatched" is a silent gap. |
| **Diaphora** (open-source, IDA) | many weak heuristics (fuzzy hashes, small-prime products, mnemonic histograms, call-graph), SQLite-backed, ranked matches | Confirms the "many weak signals, ranked, kept auditable" approach and the SQLite/embedded-store lineage (we use DuckDB, §3.2). Its heuristic catalogue is the menu §11.3 draws from. |
| **BinExport / function fingerprints** | export CFG + call-graph features for matching | The fingerprint layer §11.3 needs — net-new for us (`hashing.py` is whole-file only today). |
| **Dr. Disassembler** (differential Datalog, already cited §1.5) | incremental/differential recompute of binary facts | Precedent for *incremental* re-analysis; not required for v1 diffing (we diff two finished analyses), but the invalidation hook (§6.4 `freshness`) is where it would attach. |

hexQL is **not a new differ**; it is the BinDiff/Diaphora *signal set* folded into hexQL's fact
model — so a diff result is queryable with the same engine, carries the same honesty metadata, and
reads back through the same tiered-IL ladder as every other fact.

### 11.2 The one new concept: a correspondence layer over two intact spines

hexQL rests on **one identity model per binary** (§3). Patch diffing spans two address spaces, and
the trap to avoid is fusing them into a shared model — the cross-engine reconciliation failure that
sank the v2 backend split. We do not fuse.

- **Both versions are analyzed independently, exactly as today.** `v1.0.0` and `v1.1.0` each get
  their own Ghidra spine, their own `<hash>.ddb`, their own warm Context. Neither is aware of the
  other.
- **The diff is a third artifact: a *correspondence*** — a function (and, lazily, block) matching
  between the two, plus a per-entity change classification. It sits *above* two intact identity
  models; it does not merge them. This is the single genuinely new concept in the system: a
  relation between two address spaces, as opposed to a fact about one.
- **Keyed by the ordered pair `(sha_base, sha_target)`** and memoized in a pair-keyed sidecar
  (`<base>__<target>.diff.json`), mirroring the `t2.json` memo cache (§3.2). A seen pair skips
  re-matching, just as a seen binary skips re-analysis.

```
   v1.0.0 ──► Ghidra ──► <hash_a>.ddb   (intact spine, §3)        ┐
                                                                  ├─►  matcher (§11.3)  ──►  <a>__<b>.diff.json
   v1.1.0 ──► Ghidra ──► <hash_b>.ddb   (intact spine, §3)        ┘     correspondence + change class   (pair-keyed memo)
                                                                             │
                                               query names the pair ──►  `delta` root + cross-version read-back
```

### 11.3 The matcher — the real domain artifact

As the dangerous-API dictionary (§6.2) is the domain artifact for sink enumeration, the **matcher
ladder** is the domain artifact for diffing: a sequence of signals, cheap→expensive, each recording
its own `method` / `confidence` / `bias`. Anchors run first and pin down the easy matches; the
expensive structural pass only has to resolve what the anchors left over.

| Signal | Technique | Tier | `method` / confidence / bias |
|---|---|---|---|
| **Byte-identical function** | hash of length-normalized instruction bytes (relocation/addr operands masked) | T1 | `exact` / high / **exact** |
| **Symbol-name anchor** (not stripped) | equal demangled name ⇒ candidate pair | T1 | `symbol_name` / high / exact |
| **CFG fingerprint** | (block count, edge count, loop headers, call-out degree, mnemonic histogram) | T1 | `cfg_hash` / med / under_approx |
| **Call-graph propagation** | iterate: two functions match if enough of their already-matched callers/callees agree (BinDiff's propagation) — fixpoint | T2 | `callgraph` / med / under_approx |
| **Fuzzy instruction** | mnemonic n-gram / small-prime-product similarity on the remainder | T2 | `fuzzy` / low / **over_approx** (invents false pairings) |

**Unmatched is tri-state, like `tainted` (§2.3).** A function with no match is `unmatched` carrying
`bias:under_approx` — "no counterpart *found*," never "no counterpart *exists*." This is load-bearing:
an apparently-`added` function may simply be one the matcher failed to align, and the agent must be
able to tell "genuinely new code" from "matcher gave up." The two directions of error coexist on the
ladder exactly as they do on the sink ladder (§6.3): fuzzy matching over-approximates (false pairs),
while cfg/propagation under-approximate (missed pairs).

**Change classification** (per matched pair, and per unmatched function):

- `identical` — exact match, zero instruction churn.
- `modified` — matched, but the bodies differ; carries a `similarity` score (0–100) and a `churn`
  (changed-instruction count). This is the triage-rich bucket.
- `added` — in target, unmatched in base (`bias:under_approx`: possibly a miss).
- `removed` — in base, unmatched in target.

### 11.4 DSL surface — the `delta` root

Diffing adds **one entity root, `delta`**, registered in `schema.py` exactly like `sink` (a
computed projection, not an adapter table). No grammar change: `delta` reuses the whole qualifier /
traversal / `order_by` / `group_by` engine. Each `delta` row is a matched-or-unmatched function
pair, carrying addresses into **both** address spaces for read-back.

| Root | Tier | Fields | Traversals |
|---|---|---|---|
| `delta` | T1/⚡ | `**change_kind**` (identical\|modified\|added\|removed) · `similarity` · `churn` · `match_method` · `confidence` · `bias` · `base_addr` · `target_addr` | `function` (→ the **target**-side function, so all of §4.4's function fields/sinks compose) · `base` (read-back ref into the **base** version) |

A query is put in **diff context** by naming a base: `POST /query { binary: <target>, base: <base>, q }`.
When `base` is present, `delta` (and `delta.function.*`) resolve against the cached pair. Without a
`base`, every existing single-binary query behaves exactly as before.

```
# ── what changed, and where the risk moved ──────────────────────────────────
delta.change_kind:modified                                   # the churn set, base vs target
delta.change_kind:added                                      # new functions — prime n-day surface
delta.change_kind:modified order_by delta.similarity asc     # most-rewritten functions first
delta.change_kind:modified delta.function.sinks.category:MEM_COPY   # changed fns that touch a memcpy-class sink
delta.change_kind:added delta.function.indirect_calls>0            # new control-flow-hijack surface
delta.change_kind:modified delta.function.canary:false delta.function.maxbuf>256  # changed, big stack buf, no canary
delta.confidence:low                                         # matcher was unsure — manual-review candidates
delta group_by delta.change_kind                             # patch shape at a glance
```

The payoff: **the diff composes with the sink/taint/hardening facts hexQL already computes.** "Which
*changed* function sits on a barrier-free path to a tainted memcpy" is one query over the existing
machinery — that *is* the silently-patched-bug finder.

### 11.5 Read-back — side-by-side

`/read` gains a `side` and an optional `base`: `POST /read { binary: <target>, base: <base>, addr,
level, side }` with `side ∈ {base, target, both}`. For `both`, read-back returns the two bodies at
the matched addresses with the **changed instructions annotated** — the same GTIRB-AuxData side-table
mechanism (§7.2) that already marks tainted operands, now marking the churn. The query points at the
changed function near the sink; read-back hands back *the delta with the reasoning attached*.
Partial-path mode (§7.2) carries over: for a `fuzzy`/low-confidence match, read-back can show the
block alignment up to where the matcher stopped trusting itself.

### 11.6 Cost tiers & the pair cache

- **T0/T1 matchers** (`exact`, `symbol_name`, `cfg_hash`) run eagerly when `/diff` is called and are
  memoized; they resolve the bulk of a typical point-release where most functions are untouched.
- **T2 matchers** (`callgraph` propagation, `fuzzy`) run only on the unmatched remainder, and the
  fan-out guard (§4.7) has a direct analogue: refuse an unanchored all-pairs fuzzy match (O(n²)
  across two large binaries) and report it, the same way an unbounded T2 slice query is refused.
- **Pair-keyed memo.** `<base>__<target>.diff.json` stores the correspondence + classification +
  per-match provenance, versioned by `analysis_ver` of *both* sides (if either binary is
  re-analyzed, the diff is stale — feeds `diff_coverage.freshness`).

`POST /diff { base, target }` → `{ pair_id, diff_coverage }`, async/memoized like `/analyze`.

### 11.7 `diff_coverage` (built-in honesty)

So "no interesting changes" is never ambiguous between *clean patch* and *the matcher couldn't align
the versions*:

```
diff_coverage = {
  overall:       full | partial | low,
  base: { sha, functions: N },  target: { sha, functions: M },
  matched:       { exact: .., symbol_name: .., cfg_hash: .., callgraph: .., fuzzy: .. },
  unmatched:     { base: r, target: s },         # r "removed?", s "added?" — both under_approx
  match_rate:    0.0–1.0,                         # matched / max(N, M)
  freshness:     { base_ver, target_ver, stale: false },
  reasons:       ["7 target functions unmatched (stripped, no cfg anchor)"],
}
```

Degrades predictably: **both sides symbol-rich → `full`**; **stripped + heavy inlining differences →
`partial`**; **packed/obfuscated either side → `low`**. Queryable (`diff_coverage.overall:partial`).
This is the deterministic counterpart to a learned binary-similarity model whose misses are silent.

### 11.8 Ranking

Patch diffing extends the ranked-retrieval model (§8.5) with one documented term: a **changed**
function that **introduces or newly sits adjacent to** a dangerous sink, **barrier-free**, is the top
triage lead. `added`/`modified` lift the default sink score; `identical`/`removed` demote it. The
score stays a named, versioned artifact — the diff adds an input, not a parallel ranker.

### 11.9 What stays deferred (behind measurement)

Consistent with the BN-cutover discipline (§3.1): **per-root change-awareness** — pair-scoped queries
where *every* root (`function.changed`, `sink.in:added_code`) is diff-aware, requiring a Context that
spans two stores — is **not** v1. v1 is the `delta` root over two intact Contexts (above). Deep
integration is spent only if the matcher's measured match-rate on real version pairs proves good
enough that the facts are trustworthy to build on. Block-level diffing, N-way version trees, and
binary-vs-shared-lib provenance remain out of scope.

---

## References

- **Data Flows in You: Benchmarking and Improving Static Data-flow Analysis on Binary
  Executables** — Weideman et al., 2025. arXiv:2506.00313. (angr/Ghidra/Miasm dataflow accuracy;
  calling-convention / stack-frame / field-disunion extensions to recall ~0.99.)
- **BNQL — Binary Ninja Query Language** (Sidekick docs). Path-oriented object-graph query;
  "queries locate, you then read the decompiled code." docs.sidekick.binary.ninja
- **QueryX** — Han et al., IEEE S&P 2023. Extensible static checking on binaries via decompiled
  code with symbolic support; comparison of CodeQL/Sys/Joern/angr/BAP.
- **BinQuery: Natural Language-Based Binary Code Retrieval** — Zhang et al., ISSTA 2025.
  (Embedding/NL retrieval; recall@k on ViC and Magma — the fuzzy alternative.)
- **CodeQL dataflow & taint-tracking libraries** — sources/sinks/sanitizers/barriers, partial
  path graphs. codeql.github.com
- **Code Property Graphs / Joern** — Yamaguchi et al.; joern.io. AST∪CFG∪PDG merged graph,
  Scala/Gremlin DSL.
- **Value-Set Analysis** — Balakrishnan & Reps, CC 2004 (strided intervals; indirect-jump
  resolution). **BPA-X** — NDSS BAR 2026 (block-based points-to on VEX for indirect calls;
  precision/efficiency over soundness).
- **Modern Binary Analysis with ILs / BNIL** — Binary Ninja (tiered LLIL/MLIL/HLIL + SSA).
- **GTIRB** — Schulte et al., 2019 (IR for binaries; AuxData side tables). **Datalog
  Disassembly / ddisasm** — Flores-Montoya & Schulte, 2019/2020. **Dr. Disassembler** (Trail of
  Bits; incremental/differential Datalog). **Manifold**, 2026 (declarative RE, multi-level IR).
- **BinDiff** (zynamics → Google, open-sourced 2023) — structural call-graph/flow-graph matching with
  a sequence of confidence-scored matchers. **Diaphora** — open-source program diffing (fuzzy hashes,
  small-prime products, mnemonic histograms, call-graph), SQLite-backed. **BinExport** — CFG/call-graph
  feature export for matching. The signal set hexQL folds into its fact model (§11).
- **MCP tool-overload** — RAG-MCP and 2026 measurements: tool-selection accuracy ~43% → <14% as
  catalogue grows; degradation knee ~40 tools; platform caps ~80–128; GhidraMCP exposes ~110
  tools.
- **repology query language** — `docs/QUERY.md` (surface-syntax lineage).
