# Phase 9 — Annotations + `read` (the RE workbench loop)

Turns binocular from a query engine into a stateful workbench. Two additions on the one
coordinate system (the binary's vaddr space) binocular already uses:

- **`read(addr, len, rung)`** — directed disclosure of the bytes/disasm/decomp at an address
  (the §7.2 read-back ladder, finally in the loop).
- **annotations** — the agent's (or a human's) judgments, keyed to an address range, durable
  and queryable. A *third layer* above raw bytes (ground truth) and derived facts (algorithm):
  accumulated **inference**, kept strictly separate so it never contaminates the fact store.

The loop these close: **query → read(addr) → reason → annotate(addr, …) → query(annotation …)**.

## Data model

```
annotation
  id          text (uuid)            stable handle for update/supersede/delete
  addr        uint                   START vaddr — SAME space as sink.site / function.addr
  length      uint                   0 = point; >0 = a range ("this table", "this loop")
  kind        enum                   finding | cleared | hypothesis | label | question | ref
  text        text                   the note body (full-text searchable via `~`)
  tags        list<text>             structured filter axis, distinct from free text
  author      text                   "agent:<session>" | "human:<name>"
  confidence  enum                   low | med | high
  evidence    text?                  the query/reasoning that produced it (provenance)
  created     int (epoch)
  updated     int (epoch)
  supersedes  text?                  prior id this revises (history, not destruction)
```

Design commitments:
- **Claims, not facts.** Every annotation carries `author` + `confidence` + `evidence`. Facts
  are *derived* and immutable; annotations are *asserted* and mutable. The grammar can filter
  the layer (`annotation where author ~ "human"`) or exclude it entirely (`ignore annotations`,
  Phase 9e), so you can always fall back to pure ground truth. An annotation must never
  override a fact.
- **One coordinate.** `addr` is a vaddr in the fact space (so `sink.site` and `read()` line up
  with zero translation — this is why PIE rebasing matters). File offsets are derivable, not
  stored.

## Storage — a separate, writable store

The fact `.ddb` is immutable/read-only; annotations grow. Sibling store, same content-hash key:

```
store/<hash>.ddb        facts        (read-only, unchanged)
store/<hash>.t2.json    T2 cache     (unchanged)
store/<hash>.anno.ddb   annotations  (read-write)   ← new, binocular.store.AnnotationStore
```

Same hash ⇒ annotations auto-bind to their binary and survive re-analysis of identical bytes;
a different build is a different hash and starts clean (offsets wouldn't mean the same thing).
`tags` as DuckDB `LIST(VARCHAR)`; v1 does text match Python-side over loaded rows (counts are
small), DuckDB FTS later.

## Query integration

`annotation` is a first-class entity (`schema.ENTITIES`), loaded into the warm `Context` from
`AnnotationStore` and indexed by a sorted-by-`addr` + `bisect` interval index (the `_containing`
pattern). Relations wired at load, mirroring `sink.function`:

- `annotation.function` — the containing function
- `function.annotations`, `sink.annotations`, `block.annotations` — annotations overlapping the
  function / the sink's site / the block

**No new grammar needed for v1** — the existing operators carry it:

```
annotation text ~ "double free"                 # full-text  (~ = case-insensitive regex, exists)
annotation where tags:overflow                  # tag membership (list-kind `:` — evaluator add)
annotation where kind:cleared and confidence:high
annotation.addr in 0x18000..0x19000             # spatial (in_range, exists)
function.annotations                            # traverse
sink where not function.annotations             # THE TRIAGE FRONTIER — unreviewed sinks
chain from source to sink where not sink.function.annotations
```

Later grammar sugar (Phase 9e): `annotation at <addr>` (length-aware covering), `tags has "x"`,
`ignore annotations`.

## `read` endpoint

```
read(sha, addr, len, rung = bytes | disasm | decomp)
```
- `bytes`  — hex slice of the section containing `addr` (floor: data/tables/overlays/misclassified).
- `disasm` — instructions at `addr` for `len` (default rung for a code address).
- `decomp` — decompiled C of the containing function (Phase 9d).

Shares the vaddr coordinate with facts and annotations; untrusted bytes are *data*, not
instructions (existing threat model).

## Capabilities that fall out

- **Coverage of the analysis itself**: `reviewed = |sinks with ≥1 annotation| / |sinks|`;
  `sink where not function.annotations` is the dark frontier. The honest complement to the
  false-clean story — show what hasn't been looked at instead of claiming clean.
- **`cleared` as a first-class result**: a negative annotation prunes the search space and is
  auditable (`annotation where kind:cleared and author ~ "agent"`).

## Dev phases (each ships something runnable)

- **9a — Store + model.** `binocular.store.AnnotationStore` (`<hash>.anno.ddb`): add / get /
  list / query / update / delete / supersede. Unit tests. *No query or API yet.*
- **9b — Query integration (read path).** Register `annotation` entity; `Context` loads it from
  `AnnotationStore`; interval index + the `.annotations` / `annotation.function` relations;
  evaluator `list` kind for `tags`. Tests: text `~`, `tags:`, `in_range`, the frontier query.
- **9c — Write path.** API `POST /annotate`, `PATCH`, `DELETE`; thread `AnnotationStore` through
  the app + engine `_ctx`; a thin client so an agent can annotate. TestClient tests.
- **9d — `read` endpoint.** `readback.read(addr, len, rung)` with `bytes` + `disasm`; API
  `GET /read`. Tests (bytes on any binary; disasm behind the ghidra adapter). `decomp` optional.
- **9e — Honesty + coverage. ✅ (minus `at`)** Shipped: `sink.reviewed` / `sink.cleared`
  derived fields (so the frontier is the friendlier `sink not reviewed`); the analysis-coverage
  metric on `coverage` (`reviewed` fraction + `reviewed_sinks` / `sink_total`); the
  `ignore annotations` facts-only switch (suppresses the whole inference layer — entity,
  relations, and the reviewed/cleared derivations); and the `has` operator (`tags has "x"`).
  **Deferred:** `at <addr>` (length-aware point covering) — needs a row-level predicate that
  doesn't fit the scalar-matcher model; `annotation.addr in a..b` plus the `.annotations`
  relations cover spatial lookup for now.

**Done when:** an agent can `read` a directed address, write an annotation there, and later
`sink where not function.annotations` to see exactly what it has and hasn't reviewed — across
sessions, on the same content-hash store.

Order front-loads the loop: 9a+9b make annotations queryable (written via tests), 9c lets the
agent write them, 9d adds directed reads. 9a→9d is the minimum viable workbench.
