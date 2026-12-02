# binocular — phased development plan

**Status:** actionable · **Date:** 2026-12-01 · Companion to `DESIGN_V2.md` (section refs below).

## Ghidra path validated on real binaries (2026-12-01)

All 8 phases built against the mock; the **real Ghidra backend is validated end-to-end** in
the container (Ghidra 12.2, JDK 25) against three binaries:

- **`/bin/ls`** — 292 funcs, 42 sinks (38 reachable), 17 ENV sources, coverage `full`.
- **`wget`** (513 funcs) — a real DSL-driven RE session: narrowed 513 funcs → 1 HTTP handler
  (`FUN_00126c80`) → 2 exact plain-`memcpy` sites in `Set-Cookie` parsing; read ~10 decompiled
  lines (never asm) and **cleared both** as guarded by an inline `if (len < 0x400)` bound. The
  scary `sprintf`/`strcpy` cluster in `FUN_0012f0f0` was correctly **de-prioritized** (a float
  formatter, `reach=False`, no source chain). Demonstrates the whole thesis.
- **`vuln_static`** (static+stripped, inlined `strcpy`/`system`) — closes the coverage-honesty
  gap: 0 sinks now reports `overall:low, linkage:static, symbols:stripped` + reason *"inlined
  libc sinks are not visible"*, instead of the dangerous false-clean `full/dynamic/present`.

**89 mock tests still green.** Issues surfaced only by running it (none in the design or core
logic), all fixed:

1. Build sandbox can't reach the GitHub CDN → **vendor `vendor/ghidra.zip`** and `COPY` it in.
2. Ghidra 12.2 requires **JDK 25** (`application.java.min=25`), not 21 → bumped the base image.
3. Ghidra iterator APIs reject a `None` `TaskMonitor` → **`TaskMonitor.DUMMY`** in all extractors.
4. `DefinedDataIterator.definedStrings` absent → **listing + `Data.hasStringValue()`** for strings.
5. Negative Ghidra offsets (non-memory spaces) vs `UBIGINT` → **`_u64()` mask** on every offset.
6. **PLT/thunk indirection** — call sites target the stub, not the external symbol → key imports
   on the **thunk entry**. (The big one: without it the sink join was *silently empty* under a
   `full` coverage verdict — the exact failure mode §6.4 exists to prevent.)
7. Reachability seeded only from `_start` (which doesn't statically call `main`) → seed from
   **entries ∪ exports ∪ call-graph roots**; 2/292 → 291/292 reachable.
8. `static`/`stripped` never detected → static-binary false-clean → detect **static = no
   imports**, **stripped = majority auto-named**, and treat **static linkage as a coverage
   gap** (inlined libc sinks invisible).

**`pcode_slice` is now REAL (2026-12-01).** `sink.arg[N].const/value/origin/tainted` are
answered by Ghidra high-p-code varnode backtracking (`spine/ghidra_slicer.py`), not the mock.
Verified on `ls` via the DSL+planner: 3 constant-size `malloc`s proven `untainted`, 22
computed-size; `memcpy` sizes backtracked to `retval`/`stack`; `/explain` shows T1 pushdown
(25 candidates → 25 slices). The program is held warm in the API process (open once, decompile
per-function on demand, memoized). `tainted` is honest tri-state — `undetermined` when the
intraprocedural slice can't reach a source (`bias:under_approx`). Two bugs found doing it:
Ghidra packages can't be imported before `pyghidra.start()` (reordered); `getPcodeOps(addr)`
missed the CALL op → match by sequence-number target instead.

**`taint_vex` (angr) is now REAL (2026-12-01).** The interprocedural escalation
(`spine/angr_taint.py`, angr 10): hooks dictionary source APIs to return symbolic (tainted)
buffers, symbolically executes to the sink (bounded, per-sink), and checks taint at the right
granularity — pointed-to bytes for pointer args (`system(buf)`), the register value for scalar
args (`memcpy` size). **Proven**: on a `getenv → handle() → strcpy → system()` binary,
`pcode_slice` says `undetermined` (command is a param — can't cross `main→handle`) while
`taint_vex` resolves **`tainted`** (follows `getenv`'s symbolic data through `strcpy` into
`system`). `bias:over_approx` (§8.5). angr addresses assume non-PIE == Ghidra addrs; PIE needs
rebasing (TODO). Bugs found: JVM-before-ghidra-import; `getPcodeOps(addr)` miss (seqnum match);
register API (`st.regs.<r>`); `simgr.found` accessed before the stash exists.

**Punch list — closed (2026-12-01):**
- ✅ **PIE rebasing for `taint_vex`** — store `binary.baddr` (Ghidra image base); the angr
  provider translates the site into angr's load space (`site - ghidra_base + mapped_base`).
  Verified: PIE `getenv→strcpy→system` resolves `tainted` after rebasing (`baddr=0x100000`).
- ✅ **Inline bounds-check barriers** — `sink.arg[N].guarded` (`ghidra_slicer._guarded`): a
  compare-against-constant on a value the arg depends on, feeding a CBRANCH before the sink
  (conservative domination proxy). Verified: `if (n<64) memcpy(...,n)` → `guarded:true`, the
  unguarded copy → `guarded:false`. Enables `...tainted:tainted and not sink.arg[N].guarded`.
- ✅ **Durable `t2_cache`** — per-binary sidecar JSON (`<hash>.t2.json`, versioned; avoids the
  DuckDB single-writer conflict), write-through from `Context.sink_arg`. Verified: 7.1s cold →
  **0.3s after a container restart** (served without re-warming Ghidra), same result.
- ✅ **`recall@k` on a real Magma target (libpng, 7 CVEs)** — full pipeline: vulnerable build
  at Magma's pinned ref → canary→function ground truth → Ghidra analysis → recall@k at
  function granularity (`bench/magma/`, write-up in `docs/MAGMA.md`). Drove two real backend
  improvements (below). Modeled 1/7 → **3/7**; the honest sink-based ceiling on this target is
  ~4/7 (3 bugs are integer/logic/control-flow with no dangerous call).

**Backend improvements driven by Magma (2026-12-02):**
- ✅ **Library-wrapper recognition** (`enrich._build_danger`) — C libraries wrap the dangerous
  primitives (`png_malloc→png_malloc_base→malloc`, `png_free→free`); libc-keyed enumeration is
  blind to them. Two-phase: propagate categories up through thin forwarders (no reuse gate, so
  a private intermediate doesn't break the chain), then enumerate callsites only of *widely
  reused* wrappers (fan-in gate for precision). Name-space (unifies PLT thunk + body aliases;
  degrades to imports-only when stripped). Wrapper sinks are tagged `wrapper_xref`/med/over_approx.
- ✅ **Exported-API input boundary** (`enrich`, §6.3) — callback-driven parsers call no libc
  read, leaving `source_reachable` inert; exported functions are now untrusted entries.
- ✅ **Dictionary**: added `free`/`calloc`/`reallocarray` + `MEM_FREE` category (a double-free
  can't be a sink if `free` isn't a primitive). `DICT_VERSION`/`RANKING_VERSION` → 2026-12-02.

**Still open (next, in priority order):**
- **T2 taint in the default ranking** — Magma's decisive result: in a reachable-everywhere
  library, *structural* signals can't separate the vulnerable `memcpy`/`malloc` from benign
  siblings (all tie on score); only value-taint does. Apply/approximate `pcode_slice` taint in
  ranking so modeled bugs rise into top-k (currently rank 7/24/40 of 66). See `docs/MAGMA.md`.
- **Magma corpus at scale** — remaining 8 targets (~110 bugs; mixed autotools/cmake/Configure
  builds) through the same `bench/magma/` pipeline for corpus-wide recall@k.
- **Input-read sink category** — would model PNG003-style in-loop overreads via `png_crc_read`.
- **`pic` flag** misreports PIE as False (weak heuristic) — cosmetic; `baddr` is correct.

Each phase ships a **demonstrable, runnable increment**. Build order respects dependencies and
front-loads integration risk (PyGhidra-in-Docker, DuckDB, async API) before any domain logic.
Each phase has a **Done when** that is a concrete demo, not a vibe.

## Principles

- **Walking skeleton first.** Prove the whole pipe end-to-end on one trivial fact before
  thickening any layer.
- **The `SpineAdapter` seam (§3.1) exists from Phase 0.** Nothing above it imports a Ghidra type.
- **Measure before building the expensive rung.** The eval harness (Phase 5) lands *before* the
  angr escalation (Phase 8), so T2's cost is justified by numbers, not hope.
- **Every phase is independently demo-able and leaves `main` shippable.**

---

## Phase 0 — Walking skeleton (integration de-risk)

**Goal:** one binary, end-to-end, thinnest possible slice. De-risk the stack, not the features.

**Build**
- Dockerfile: JDK + Ghidra + Python (PyGhidra, duckdb, fastapi, uvicorn, lark) in one image.
- `SpineAdapter` interface (stub) + Ghidra implementation extracting **only** functions
  (name, entry addr, size) via PyGhidra headless.
- DuckDB `<hash>.ddb` with a `functions` table; content-hash keying.
- FastAPI service: `POST /analyze {filename}` (async job → id), `GET /status/{id}`,
  `POST /query` (hardcoded `function.name:<x>` filter), `POST /read {addr}` (Ghidra listing dump).
- Volumes `/inbox`, `/store`; bind `127.0.0.1:8000`.

**Done when:** `docker run`, drop `/bin/ls` into `/inbox`, `POST /analyze` → ready,
`POST /query {"q":"function.name:main"}` → an address, `POST /read` → its disassembly.

**Risk:** PyGhidra headless + JVM in a container; async job plumbing. This phase is *about* that risk.

---

## Phase 1 — Full structural fact store (T0/T1) · §3.2, §4.4 — ✅ DONE (2026-12-01)

**Goal:** every structural entity extracted, normalized, stored, and warm.

**Shipped:** normalized records + extractors for `binary` (incl. hardening flags),
`section`, `import`, `export`, `symbol`, `string`, `function` (full metrics), `block`,
`var`, `xref`, `call` — through mock (tested here) and Ghidra (coded, container-only).
DuckDB schema is table-driven; reserved-word columns handled (`binary`→`bininfo`,
`imports`/`exports`→`imports_`/`exports_`, `vars`→`fvars`, `variadic`→`is_variadic`,
xref `to`→`dst`). Warm Context loads every table and computes `reachable`/`entry_distance`
from the in-memory call graph. All registered in `schema.py` with cross-entity traversal
(`function.vars.is_buffer`, `function.blocks.count`). 57 tests green.

**Deferred (faithful to §3.2):** per-instruction table NOT stored (`instruction` is lazy,
Phase 7 read-back); `const` (instruction scan → Phase 3); hardening flags beyond
canary/fortify/pic need an ELF-header pass; `reaches`/`reached_by` graph predicates → Phase
3/4. The Ghidra extractors are coded but unvalidated against a live JVM (container-only).

**Build**
- Flesh out `SpineAdapter`: extractors for `binary` (arch/format/hardening: NX/PIE/RELRO/canary),
  `section`, `import`/`export`/`symbol`, `string`, `function` (full attrs — nargs, nblocks, edges,
  complexity, stackframe, maxbuf, canary, indirect_calls, variadic, recursive, has_loop),
  `block`, `xref`, `call`, `var`, `const`.
- DuckDB schema + bulk load + indices (addr/name/category).
- Warm Context loader; **in-memory call-graph projection** (networkx or hand-rolled).
- Skip re-analysis when `<hash>.ddb` already exists.

**Done when:** every entity in the §4.4 schema is present in the store and retrievable by id/addr
for a handful of test binaries (one stripped, one dynamic, one PE).

**Risk:** hardening-flag and stack-var extraction fidelity across ELF/PE; call-graph completeness.

---

## Phase 2 — Query language core · §4.1–4.4, §7.1 — ✅ DONE (2026-12-01)

**Goal:** the real DSL over the Phase 1 store.

**Shipped:** `grammar.lark` (LALR, validated) → `ast.py` (AST + transformer) →
`schema.py` (declarative entity registry) → `context.py` (warm Context + in-memory call
graph) → `evaluator.py` → `engine.py`, wired into the API (replaces the Phase 0 stub).
Supports scalar predicates, booleans/parens, dot-path traversal, collections + `.count`,
existential matching, `order_by`/`limit`/`group_by`, default entity, and the typed result
contract. A disciplined slice of Phase 1 (functions + call graph) is online to exercise it;
remaining entities register in `schema.py` with no evaluator change. `chain` parses but
is deferred to Phase 4. 50 tests green.

**Build**
- Lark grammar from §4.2 — **validate it against the §5 examples first** (the draft is unproven;
  `RANGE`/`BAREWORD`/`HEX` lexer priorities are the likely leak).
- AST + evaluator: path resolution (attributes, single-hop traversal, collections + `.count`),
  matchers (`:` glob / `~` regex / compares / `in {…}` / `in A..B`), boolean logic + parens,
  clauses (`order_by`/`limit`/`group_by`), default entity = `function`.
- Typed result contract `{type,count,returned,items:[{addr,size,kind,label,fields,refs}]}`.
- `POST /read` basic tiers: `asm` + `decomp` at an address (the agent needs read-back as soon as
  queries emit addresses; the annotated ladder comes in Phase 7).

**Done when:** every **structural** query in §5 (the T0/T1 block) parses and returns correct
results; `group_by`/`order_by`/`limit` work.

**Risk:** grammar ambiguity; traversal semantics for empty/collection paths.

---

## Phase 3 — VR core: sinks, sources, coverage · §6 — ✅ DONE (2026-12-01)

**Goal:** it becomes a *vulnerability-research* tool, not a generic binary query.

**Shipped:** the dangerous-API **dictionary** (`vr/dictionary.py`, versioned, multi
args-of-interest); **sink/source enumeration** as the xref ⋈ dictionary join (`vr/enrich.py`),
with site→function attribution; `method`/`confidence`/`bias` on every sink and **tri-state
`tainted`** (stays `undetermined` — structural phase proves no value taint); `sink`/`source`/
`coverage` registered as query roots; `sink.function` hop and `function.sinks`/`sources`
traversal; `import.dangerous` + `import.callsites` (powers the §5 headline); **`sink_coverage`
reporting** attached to every result and queryable via `binary.sink_coverage.overall`,
degrading full→partial→low. 66 tests green.

**Deferred:** syscall scan + FunctionID signatures are coded paths in the Ghidra adapter
(container-only, not in the mock); `coverage.signatures` reports `none` until FID runs.
indirect-call resolution and `sink.arg[N].*` value fields are Phase 6 (the T2 slicer).

**Build**
- **Dictionary** artifact (YAML): categories + multi `args_of_interest` (§6.2).
- Sink enumeration (import-xref join), source enumeration, **syscall scan**.
- **Signatures for stripped** binaries (Ghidra FunctionID / FID) → re-label → re-enumerate.
- `method` / `confidence` / `bias` on every derived fact (§2.3).
- **`sink_coverage`** reporting (§6.4), degrading predictably (packed/stripped/dynamic).
- Structural `reachable` / `reached_by` (call-graph); catalogue `indirect_unresolved`.

**Done when:** the VR example queries in §5 run; `sink_coverage` correctly reads `full` on a
dynamic+symbols binary and `partial` on a stripped one; dangerous-import inventory + reachable-sink
queries return sane results on a known-vulnerable test binary.

**Risk:** dictionary completeness; FID signature hit-rate.

---

## Phase 4 — Graph queries + `chain` · §4.5 — ✅ DONE (2026-12-01)

**Goal:** the headline VR query — call-path from input to danger.

**Shipped:** `chain (A) -> (B) [maxhops N] [limit k]` (`query/chain.py`) over the in-memory
call graph. Both selectors are full sub-selectors (reusing the evaluator) resolved to
function sets; sink/source endpoints hop to their containing function. BFS yields paths in
nondecreasing length, returning **existence + shortest witness** (k-shortest via `limit k`),
never the full set. `maxhops` bounds depth; an explore cap guards blowup. 72 tests green.

**Deferred:** feasibility-pruned chains (respecting value constraints) are the T2 research
rung (§4.5); `order_by` in a chain is accepted but shortest-first is implicit.

**Build**
- `chain` grammar + path engine over the in-memory call graph: **existence** (BFS within
  `maxhops`) + **shortest witness** (BFS/Dijkstra), `limit k` → k-shortest. Never the full set.
- `reaches`/`reached_by` wired as pushdown-friendly T1 predicates.

**Done when:** `chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5` returns
existence + a witness path on a binary where the path is known.

**Risk:** path blow-up control; call-graph soundness (`bias:over_approx`).

---

## Phase 5 — Eval harness + ranking v1 · §8.5 — ✅ DONE (2026-12-01)

**Goal:** make quality measurable *before* investing in T2.

**Shipped:** a documented, tunable default sink-ranking **score** (`vr/ranking.py`, versioned
`WEIGHTS` + category priors, no learned model) composing reachability, source-reachability
(structural taint reach, computed in Context), unbounded/confidence, and function signals
(no-canary, big-buffer, entry-proximity). Sinks carry `score` + `source_reachable`; the
**default sink order is score-descending** (§8.5). A **recall@k harness** (`bench/harness.py`)
decoupled from the backend: `recall_at_k`, `evaluate_case`, `run_corpus`, each result carrying
its coverage verdict. 77 tests green.

**Finding (recorded):** live, function-level signals (no-canary + big-buffer + entry-proximity
≈ up to +25) can outweigh the 5-pt category prior, so a FORMAT_STRING sink in a weak function
can outrank a CMD_EXEC sink in a hardened one. That's a weight-tuning question — exactly what
the harness is for. v1 weights are a starting point; tune against a real corpus and bump
`RANKING_VERSION`.

**Deferred (needs the container, not the mock):** the real recall@k numbers require Ghidra
analysis of a labeled corpus (**Magma**) and mapping source-level labels to sink sites. The
harness math and ranking are proven here; the corpus run is a container task.

**Build**
- Ingest a labeled corpus (**Magma** or equivalent); ground-truth bug locations.
- `recall@k` harness; a **documented, tunable default sink ranking score** (reachability,
  confidence, source proximity, buffer chars, hardening/barrier absence).
- Baseline numbers on Phase 3/4 structural output.

**Done when:** we can print `recall@k` on labeled bugs and show the default ranking beats naive
ordering. This is the yardstick every later phase is measured against.

**Risk:** corpus setup; mapping source-level labels to binary addresses.

---

## Phase 6 — T2 value provenance (`pcode_slice`) + planner · §2.2, §4.4, §4.7 — ✅ DONE (2026-12-01)

**Goal:** light up the ⚡ value fields, cheaply and in-spine.

**Shipped:** lazy `sink.arg[N].const/value/origin/tainted` resolved on first reference and
memoized (`vr/slicer.py` + `Context.sink_arg`); **tri-state `tainted`** (`enum` field kind so
`tainted:tainted` no longer substring-matches `untainted` — a real bug caught and fixed); the
**planner** (`evaluator._plan_rows`): T1 predicate pushdown before any T2 slice, a **fan-out
guard** refusing unbounded T2 with an explain payload, and `POST /explain` dry-run cost.
`escalate` plumbed. 89 tests green.

**Note:** memoization is in-process (warm session); durable cross-session `t2_cache` in the
.ddb is a minor deferral (read-only Context conn). Real `pcode_slice` is the Ghidra provider
(container-only); the mock provider makes the mechanism testable.

**Build**
- `pcode_slice`: Ghidra high-p-code backward slice on `arg_of_interest` →
  `arg[N].const/value/origin`, local taint. **Tri-state `tainted`**.
- **Planner:** predicate pushdown (T1 before T2), `POST /explain` dry-run cost, **fan-out guard**
  (refuse unbounded T2 with the explain payload).
- `t2_cache` persistence keyed by `(hash, entity, field, analysis_ver)`.

**Done when:** the ⚡ queries in §5 run; `/explain` reports slice counts; an unbounded T2 query is
refused with a reason; **measured recall lift over Phase 3 on the Phase 5 harness**.

**Risk:** p-code slice accuracy (unquantified until measured — that's the point of Phase 5 first).

---

## Phase 7 — Tiered annotated read-back · §7.2 — ✅ DONE (2026-12-01)

**Goal:** close the progressive-disclosure loop; read-back is the second of the two tools.

**Shipped:** `/read` full ladder — `signature` / `outline` / `pcode` / `asm` / `decomp`
(`readback.py`), lazy via the adapter; **annotations** (the sinks in the function are marked
with api/category/arg-of-interest/origin/tainted); **partial-path mode** — an undetermined
tainted result returns the source→function flow up to where resolution stopped, as the agent's
next read target. Ghidra lifter + decompiler coded (container-only); mock synthesizes levels.
89 tests green.

**Build**
- `/read` full ladder: `signature` / `outline` / `pcode` / `asm` / `decomp`, lazy via the adapter.
- **Annotations** (GTIRB-AuxData-style side table): mark the tainted operand, sink arg, the xref
  that mattered, the barrier.
- **Partial-path mode** for `tainted:undetermined` — return the flow up to where resolution
  stopped; that dead-end becomes the agent's next read target.

**Done when:** a sink query → `/read` returns the slice with the reason annotated inline; an
undetermined taint result returns a partial path ending at a concrete address.

**Risk:** annotation plumbing across tiers.

---

## Phase 8 — T2 escalation (`taint_vex` / angr) + barriers · §3, §6.5, §8.5 — ✅ DONE (mechanism) (2026-12-01)

**Goal:** interprocedural taint, **only if Phase 5/6 numbers prove `pcode_slice` insufficient.**

**Shipped:** the escalation **mechanism** behind the same arg interface — `escalate=true`
selects the `taint_vex` provider (`vr/slicer.py`), which resolves source-reachable
non-constant args that `pcode_slice` left `undetermined`, tagged `bias:over_approx`
(recall-not-precision — §8.5); per-sink, never whole-binary. **Structural barriers** (§6.5):
`sink.barriers`/`has_barrier` from length-bounded calls on the path (`vr/enrich.py`), enabling
`...tainted:tainted and not sink.barriers`. 89 tests green.

**Gate still stands:** the real angr `taint_vex` provider and value-confirmed barriers are
coded/stubbed for the container and remain **gated on Phase 5 corpus numbers** — the mechanism
is proven here with the mock provider; whether to wire real angr is a measured decision, not
assumed.

**Build (only if justified)**
- angr provider behind the adapter boundary: per-sink escalation, **one-address reconciliation**
  (never whole-CFG); the recall-recovery extensions (calling-convention, stack-frame preservation,
  field disunion) from §8.5.
- Value-confirmed barriers (`barrier.guards`).

**Done when:** a measured recall improvement on the Phase 5 harness **justifies** the latency/
complexity — and if it doesn't, we don't ship it. The gate is a number.

**Risk:** angr latency; the one-address reconciliation across engines; precision stays ~0.32
(`bias:over_approx`) even with the extensions.

---

## Backlog (slot in opportunistically, not phase-gated)

- **Named result sets** (`@recv_sinks = …`) — agent external memory (§8.6); needs grammar support.
- **Staleness/freshness invalidation** (§8.6) — incremental re-analysis when `analysis_ver` moves.
- **SSE/websocket analysis progress** (nicer than polling `/status`).
- **Structural barriers** (§6.5) — cheap T1, improves ranking; fold into Phase 3 or 5 when ranking
  is tuned. *(Resolves open decision §9.5.)*
- **Networked step-up** — bearer token + enforced caps + byte-upload ingestion (§3.3).
- **BN cutover** — if a §3.1 trigger fires.

## Open decisions this plan resolves by scheduling

- §9.5 **barriers**: structural barriers → Phase 3/5 backlog; value-confirmed → Phase 8.
- §9.7 **eval harness**: Phase 5, and it gates Phases 6 and 8.

## Critical path

`0 → 1 → 2 → 3 → 4 → 5`, then `6` and `7` in parallel, then `8` only if gated-in. Phases 0–5 are
the committed build; 6–7 are the value-field payoff; 8 is earned, not assumed.
