# hexQL — a query language for binaries

**Status:** living design + roadmap · **Updated:** 2026-12-05 · **Backend:** Ghidra headless (PyGhidra)
single spine; angr/VEX on-demand T2 escalation · **Mission:** vulnerability research (VR) on real
binaries — stripped, PE/Windows, and across version lineages (n-day).

This is the single source of truth. It supersedes the earlier `DESIGN.md` (v1), `DESIGN_V2.md`, and the
`PLAN*.md` plans. Focused reference docs that remain current: `MAGMA.md` (eval harness) and
`ANNOTATIONS.md` (annotation API).

---

## 1. Thesis

Binary analysis is hard for an agent because the primary artifact — disassembly — is enormous,
low-level, and undifferentiated. An agent that reads assembly linearly burns its context on noise
before it finds the one function that matters. That is also the well-documented failure mode of
handing an agent a large, undifferentiated tool surface: the popular Ghidra MCP servers ship ~110
tools, and tool-selection accuracy collapses well before that (measured ~43% → <14% as a catalogue
grows, knee around 40 tools).

hexQL inverts both problems. It is a **query layer over the facts Ghidra extracts from a binary**,
presented as essentially **two tools — `query` and `read_back`** — with one organizing rule:

> **The disassembly is never hidden from the agent — it just doesn't need to be read until a query
> directs the agent to a specific address and says why. The query *is* the index into the disassembly.**

The agent asks declarative questions ("reachable memcpy-class sinks in functions with no stack
canary"), gets a typed, addressed result set, and only *then* reads the asm — at the handful of
addresses the query surfaced, with a reason already attached. New analyses arrive as new **fields and
cost tiers**, not new tools, so the capability surface grows while the tool surface stays flat. That
property is the core architectural bet.

### 1.1 Positioning

hexQL is **not the first query language over binaries** (BNQL, QueryX, Joern/CPG, CodeQL, BinQuery all
precede it). Its deltas are the **cost-tiered evaluator**, the **sink/guard/secret dictionaries with a
per-fact confidence & bias model**, **honest coverage reporting**, **`chain`/`avoiding` composition**,
and **cross-version patch diffing**. It deliberately rejects fuzzy/embedding retrieval: retrieval here
is deterministic and its misses are *reported*, not silent.

---

## 2. Core principles

### 2.1 Inference-frozen, not inference-free

hexQL performs **zero model inference at query time** — it never calls an LLM. All semantic inference
("what does this function do," "is this exploitable," "which lead is worth a human's time") is left to
the *consuming agent*, performed on real disassembly *at the address hexQL points to*. Every piece of
the system is one of:

| Bucket | Definition | Property |
|---|---|---|
| **Algorithm** | deterministic computation over the binary | reproducible, auditable — *but not automatically accurate* |
| **Heuristic** | deterministic code encoding fuzzy judgment (patterns, thresholds) | reproducible, confidence-scored, can be wrong |
| **Inference** | needs a learned model to reason about meaning | not used inside hexQL |

Two honesty corrections that run through the whole system:
- **Dictionaries are frozen human priors, not algorithms.** The xref *join* is algorithmic; the
  *membership* of `memcpy` in the sink dictionary (and "arg 3 is the dangerous one") is concentrated
  human judgment, done offline and versioned. So a high-confidence sink separates two facts:
  *existence/location* ("there is a CALL to memcpy at 0x…") is ground truth, while
  *salience/categorization* ("memcpy with non-constant size is a hazard") is an inherited prior.
- **"Algorithm" ≠ "accurate."** Static binary dataflow engines are nominally algorithmic yet
  empirically poor, because of undocumented heuristic approximations inside (aliasing, cross-call
  handling, address concretization). Trust is carried by **per-field provenance**, not by the bucket.

### 2.2 Honesty is a first-class output

A silently-incomplete result is the most dangerous thing a VR tool can emit. Every derived fact that
could be wrong carries three things:

- **`method`** — how it was derived (`import_xref`, `wrapper_xref`, `signature`, `name_heuristic`,
  `taint_vex`, …).
- **`confidence`** — `high | med | low`.
- **`bias`** — the *direction* of unsoundness: `over_approx` (errs toward false positives / noise),
  `under_approx` (errs toward false negatives / silence), or `exact`.

`bias` is load-bearing because different analyses lie in opposite directions:
- **Reachability, indirect-call/points-to resolution** → `over_approx` (a reported edge may be
  spurious; an *absent* edge is meaningful).
- **Taint / dataflow** → `under_approx` (a reported flow is meaningful; an *absent* flow may simply be
  unproven).

Consequently **any field whose negative could be a false negative is tri-state, not boolean**:
`tainted ∈ {tainted, untainted, undetermined}`, `arg[N].origin` includes `unknown`. "Uncertain" ≠
"inference" — a value analysis answering "I can't prove it" is a determinate fact about the analysis,
not a model hedge.

### 2.3 Cost tier is a property of resolution, not syntax

The grammar parses the whole vocabulary; the *evaluator* tags each field with a cost tier and resolves
it accordingly:

- **T0** — free, from the Ghidra loader before analysis (headers, imports, exports, symbols, sections,
  strings, hardening flags).
- **T1** — one Ghidra analysis pass, then indexed (functions, blocks, xrefs, call graph, reachability,
  stack vars, sinks/sources/**guards** (structural), **secret classification**, structural barriers,
  `chain` existence + witness).
- **T2** — lazy / per-query / memoized: `pcode_slice` (Ghidra high-p-code value provenance, in-spine)
  and `taint_vex` (angr/VEX interprocedural taint, per-sink escalation), plus decompilation.

A query touching only T1 fields never triggers emulation. Total cost is `field_tier × cardinality`, so
the evaluator is a **planner** (predicate pushdown of selective T0/T1 filters before any T2 field, a
`/explain` dry-run, and a fan-out guard that refuses an unbounded query that would slice thousands of
sinks).

---

## 3. Architecture

A **single Ghidra headless (PyGhidra) spine** owns one identity model — address space, function/block
boundaries, symbols, xrefs, call graph, the p-code IL ladder, and the default value provenance (T2a).
angr/VEX is a **per-sink T2 escalation** (`taint_vex`), not a parallel backend: it receives one
function/slice + one sink address, so reconciliation is per-address-on-escalation, never whole-binary.

```
  binary ──► Ghidra ─────►  fact store (one identity model)        ← Ghidra loader + analysis
            (headless)   │   T0: headers/imports/strings/sections
                         │   T1: functions/blocks/xrefs/call graph
                         │        sinks/sources/guards/secrets (structural)
                         │   T2a: value provenance (pcode_slice, in-spine)
                         │   T2b: interproc. taint (taint_vex, angr, per-sink escalate)
                         └──────────────┬──────────────────────────
   query text ──► Lark parse ──► AST ──► planner ──► evaluator ──► typed result set (items carry addrs)
                                                     └► agent reads disasm/IL at refs (read-back)
```

### 3.1 No proprietary backends

hexQL fills analysis gaps **in-house on the Ghidra spine, or with permissively-licensed open-source
behind the `SpineAdapter` seam**. Proprietary/paid backends (Binary Ninja) are **off the table on
principle**, not on cost — this also preserves the whole-stack-open, redistributable property the
Docker deployment depends on. The `SpineAdapter` is the *sole* producer of normalized entities from a
backend; everything above it (grammar, planner, evaluator, result contract, read-back) depends only on
the normalized schema, never on a Ghidra type. The seam stays swappable for an *open* backend if one
ever wins on the merits; nothing outside the adapter may import a backend type.

**Build-vs-borrow discipline.** Any borrowed component must either *become* the single identity model,
or emit normalized facts at Ghidra's addresses behind the adapter, or be an offline artifact. If it
would add a second agent-facing tool or a second identity model, it fails the §1 bet regardless of
quality. Borrow **techniques from papers and data from permissively-licensed lists**; run copyleft
tools only as offline oracles, never port their code (see §7 license discipline).

### 3.2 Fact store & deployment

- **DuckDB, embedded, one file per binary, content-hash keyed** (`<sha>.ddb`) + an in-memory warm
  Context per active binary. Relational filter/aggregate runs in DuckDB; **graph traversal / shortest
  path / `chain` run in memory** over a call-graph projection (a single binary's call graph is small).
  The DB is storage + indices + a T2 memo cache, **not** the query engine — the DSL never compiles to
  SQL. Skeletons and structural facts are stored; instruction detail is fetched lazily from the lifter
  for read-back. Re-opening a seen hash skips the whole Ghidra pass.
- **Deployment (v1):** a single Docker container, single-user, localhost-only. One long-lived API
  service owns the store + warm Context; analysis runs as isolated subprocess workers (crash isolation
  — a malformed binary that hangs Ghidra/angr takes a worker, not the service). `/inbox` (inputs, path
  constrained — no `../` escape) and `/store` (persistent) volumes. Light per-job time/memory caps.
  A networked step-up (bearer token, enforced caps, byte-upload ingestion) is documented but deferred.

**API surface:** `POST /analyze` · `GET /status/{job}` · `GET /binaries` · `POST /query {binary, q}` ·
`POST /explain {binary, q}` · `POST /read {binary, addr, level}` · annotation CRUD. Patch-diff and
lineage add `POST /diff` and `POST /lineage` (§6).

---

## 4. The query language

### 4.1 Shape

```
<qualifier> ...  [order_by <path> [asc|desc]]  [limit N]  [group_by <path>]
chain (<selector>) -> (<selector>)  [avoiding (<selector>)] [maxhops N] [limit N] [order_by …]
```

- **qualifier** — `path:value` (match/glob), `path op value` (compare), `path in {…}` / `path in A..B`,
  or a bare `path` (boolean flag). Space = AND; also `and`/`or`/`not` and parens.
- **path** — `root.seg.seg` with optional `[N]` index segments (1-based). **Return type = the path
  root.** A bare field binds to the default entity, **`function`**.
- **chain** — a call-graph path query. Both sides are full sub-selectors; it returns **existence + a
  shortest witness** (k-shortest via `limit k`), never the exponential path set. `avoiding (<selector>)`
  treats the functions a selector pins as **walls** — no returned path may cross one (§5.1 C1).

Parsing is **LALR + contextual lexer** (not Earley: under a dynamic lexer `function.addr:0x401000`
splits ambiguously; LALR's longest-match contextual lexer resolves `HEX`). The canonical grammar lives
at `src/hexql/query/grammar.lark`; all examples here parse against it.

### 4.2 Entity roots & schema

`**bold**` = default field for a bare root. **⚡ = lazy T2**. Derived fields additionally carry
`method`/`confidence`/`bias`, surfaced in the result and filterable.

| Root | Tier | Fields (selected) | Traversals |
|---|---|---|---|
| `binary` | T0 | `**format**` arch bits endian stripped static pic nx canary relro fortify signed cfg version entropy baddr | `sections imports exports sink_coverage` |
| `section` | T0 | `**name**` perms size vsize entropy is_code is_rwx | — |
| `import` | T0 | `**name**` lib ordinal dangerous callsites | — |
| `export`/`symbol` | T0 | `**name**` addr type binding demangled | — |
| `string` | T0/T1 | `**value**` len encoding section **class** (incl. `secret`/`high_entropy`/url/path/fmt/cmd) **entropy** **secret_kind** | — |
| `function` | T1 | `**name**` addr size nargs nlocals nblocks edges complexity stackframe maxbuf **indirect_calls** indirect_resolved variadic recursive has_loop canary is_entry reachable entry_distance **is_handler** | `callers callees blocks vars sinks sources guards annotations` |
| `block` | T1 | `**addr**` size ninsn in_loop is_loop_header | `succ pred dominates` |
| `call` | T1 | `**callee**` caller site **indirect** resolved_by | — |
| `var` | T1 | `**name**` kind type size is_array is_buffer is_ptr | — |
| `source` | T1 | `**category**` api site function reachable | `function` |
| `sink` | T1 | `**category**` api subtype site function method confidence bias reachable tainted unbounded arg_of_interest source_reachable score barriers has_barrier via_wrapper · ⚡ dest_kind dest_size stack_oob_risk len_bound size_arith int_overflow_risk freed_origin use_after_free double_free · reviewed cleared | `function arg[N] annotations` |
| `guard` | T1 | `**kind**` (authn/authz/lock/path_check/ct_compare/privilege) api site function method confidence bias reachable | `function` |
| `coverage` | T1 | `**overall**` linkage symbols signatures indirect_total indirect_resolved packed secret_rules secrets_found guards_identified reviewed | — |
| `annotation` | side | `**text**` addr length kind tags author confidence created id | `function` |

Notes: `sink.reachable` (structural) is T1 pure call-graph; `arg[N].tainted` is the T2 refinement,
tri-state, `bias:under_approx`. `arg[N].origin ∈ {const, stack, global, param, retval, unknown}`.
Structural barriers (`strn*`/`snprintf` length args) are T1; value-confirmed barriers are T2.

### 4.3 Example queries

```
import.dangerous order_by import.callsites desc              # dangerous-API inventory, hottest first
sink.category:MEM_COPY sink.reachable                         # reachable memcpy-class sinks
function.canary:false function.maxbuf>256 function.calls:recv # big stack buf, reads net, no canary
sink.category:MEM_COPY sink.arg[3].tainted:tainted not sink.has_barrier  # tainted size, no sanitizer (T2)
sink.category:CMD_EXEC sink.arg[1].const:false               # system() with a non-constant command
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5   # net-input → memcpy
string.class:secret                                          # format-matched hardcoded secrets
string.class:secret string.xrefs.function.reachable           # ... used by reachable code (planned xref)
guard.kind:authz                                             # recognized auth checks
chain (function.is_handler) -> (sink.category:CMD_EXEC) avoiding (guard.kind:authz)  # unguarded handler→exec (C1)
sink group_by sink.category                                   # capability inventory
```

---

## 5. VR capabilities

### 5.1 Sinks, guards, and structural composition (Tier C)

Sink enumeration is one join — **dangerous-API dictionary ⋈ cross-references** — fully populated at T1
with no emulation; `confidence:high` attaches to *existence*, not salience (§2.1). Library wrappers
(`png_malloc → malloc`) are recognized by propagating categories through thin, widely-reused forwarders
and remapping the forwarded arg (tagged `wrapper_xref`/med/over_approx). Structural barriers and the
buffer/lifetime/overflow primitives (`dest_kind`, `len_bound`, `size_arith`, `int_overflow_risk`,
`freed_origin`, `use_after_free`, `double_free`) refine a sink; the value-level ones light up on T2.

**Guards are the check half of the same model** — a `guard` is a recognized auth/lock/path/ct-compare
call site (dictionary ⋈ call-xref), symmetric with sinks. Dictionary guards (lock/path_check/
ct_compare/privilege) are `import_xref`/high/exact; authz/authn is recognized by a *conservative*
function-name heuristic (`name_heuristic`/med/over_approx — over-recognizing a guard hides a bug, the
dangerous direction, so it stays specific).

This unlocks **absence detection, which taint cannot do**. The access-control query (C1) is:

```
chain (function.is_handler) -> (sink.category:CMD_EXEC) avoiding (guard.kind:authz)
```

"a request handler that reaches a dangerous sink on a path crossing no authz check." `avoiding` treats
guard-containing functions as walls; the residual error is *inline/custom* checks we can't model, so
the finding is `over_approx` — a ranked lead the agent verifies. `function.is_handler` = exported ∪
name-matched handlers (over_approx; pointer-registered handlers need T2, a later rung). *Validated on
civetweb: surfaced `handle_file_based_request → send_ssi_file`, an unguarded handler→exec path.*

Planned Tier C rungs (§8): **C2 TOCTOU** (a `path_check` guard dominating a path-use sink on a shared
operand) and **C3 side-channel** (a non-constant-time compare on secret-adjacent data where a
`ct_compare` was called for). Static race detection is parked (noisy, low yield).

### 5.2 Sensitive-data detection

The signature-shaped half of VR triage — API keys, tokens, key material — are string/const signatures,
not a dataflow problem. The **secret-format dictionary is a vendored copy of the gitleaks default
ruleset** (MIT, pinned `v8.30.1`): keyword-gated + entropy-gated regex matching, with a high-entropy
fallback for unknown blobs (C++ mangled names excluded — the dominant false positive). `string.class`
upgrades to `secret` (format match) or `high_entropy`, plus `string.entropy` and `string.secret_kind`;
all `over_approx` leads. Coverage reports `secret_rules` loaded/total (221/222 under Python `re`) so a
clean result is never ambiguous between "no secrets" and "rules failed to load". The differentiator is
*composition* — a secret xref'd from reachable code or an auth path, not a loose string — which no
string scanner gives you.

### 5.3 Coverage honesty

`binary.sink_coverage` is computed from which methods actually ran, so `no sinks found` is never
ambiguous between "clean" and "couldn't see". It degrades predictably (packed → `low`; stripped + no
signatures → `partial/low`) and is queryable. **`overall:full` requires `indirect_total ==
indirect_resolved`** — an unresolved indirect call is a missing call-graph edge, so reachability
under-approximates (the dangerous "false not-reachable"); until indirect resolution fully lands, most
real binaries honestly read `partial`. Indirect sites are surfaced (computed-call scan →
`function.indirect_calls`, `call.indirect`); **P8a (§8) now binds the subset Ghidra already computed**
(`call.resolved_by:"ghidra_ref"` → real edges; `coverage.indirect_resolved`, `function.indirect_resolved`),
so `indirect_total − indirect_resolved` is the honest remaining blindness that P8b/P8c attack.

### 5.4 Read-back

The context thesis dies at the last step if read-back is a flat disassembly dump. `POST /read {ref,
level}` is a **tiered-IL zoom ladder with annotations**: `signature` → `outline` (CFG skeleton, loops,
dominators) → `pcode` → `asm` → `decomp`, plus a `bytes` rung. Read-back is **annotated, not raw** —
the tainted operand, the sink arg, the barrier, the changed instruction (for diffs) are marked in a
GTIRB-AuxData-style side table — and supports a **partial-path mode** (for an `undetermined` result,
return the flow up to where resolution stopped: the agent's next read target).

---

## 6. Patch diffing & lineage

Patch diffing is a core VR workflow (n-day, silent-fix hunting) and the apex of the stripped/PE/n-day
mission. It is a **correspondence fact-layer over intact single-binary spines**, not a new identity
model: each version is analyzed independently and keeps its own `<sha>.ddb`; the diff is a third
artifact above them.

### 6.1 Pairwise `delta`

A **matcher ladder** (the domain artifact, like the dictionary) establishes a function correspondence,
cheap→expensive, each rung carrying `method`/`confidence`/`bias`:

| Signal | Technique | `method` / confidence / bias |
|---|---|---|
| Byte-identical | hash of length-normalized instruction bytes (relocation/addr operands masked via the lifter) | `exact` / high / exact |
| Symbol anchor | equal demangled name | `symbol_name` / high / exact |
| CFG fingerprint | (block count, edges, loop headers, call-degree, mnemonic histogram), unique 1:1 bucket | `cfg_hash` / med / under_approx |
| Call-graph propagation | match if enough already-matched neighbours agree (fixpoint) | `callgraph` / med / under_approx |
| Fuzzy | mnemonic/feature similarity on the remainder, mutual-NN + margin gate | `fuzzy` / low / over_approx |

**Unmatched is tri-state** (`bias:under_approx`) — an apparent `added` may be a matcher miss, not new
code. Change classification: `identical` / `modified` (with `similarity` + `churn`) / `added` /
`removed`. The DSL adds **one entity, `delta`** (symmetric with `sink`): `change_kind`, `similarity`,
`churn`, `match_method`/`confidence`/`bias`, `base_addr`/`target_addr`; `delta.function` resolves on the
target side, so all of §4.2's function/sink/guard vocabulary composes. Read-back gains a side-by-side
mode marking the churn. `POST /diff {base, target}` → correspondence + `diff_coverage` (match rate by
method; `low` on template-heavy C++).

> **Prototype evidence (2026-12-04).** The ladder was validated on real pairs. The `cfg_hash` anchor is
> ~100% precise; a mutual-NN + margin gate takes overall precision to ~0.86 by refusing to guess
> (ambiguous matches land in the honest `added`/`missed` bucket). **Byte-exact normalization must use
> the lifter** — crude rel32 masking misses PIE data-ref churn *and* can fabricate false "exact"
> matches, breaking `bias:exact`. **Version distance dominates** — adjacent releases match far better
> than far ones. On **civetweb CVE-2025-55763**, the sink layer *missed* the real bug (GCC inlined the
> vulnerable `strcat`) while `delta` flagged `handle_request` MODIFIED and showed the introduced
> `strncat` — the diff recovered a bug single-binary analysis cannot see. This motivates both patch
> diffing and inlined-sink detection (§8).

### 6.2 Lineage (full-history diffing)

Beyond a pair: ingest an **ordered sequence of major releases** and thread function identity across all
of them. Lineage is built *on* pairwise `delta`, one level up — you compose the **adjacent** diffs
(v1↔v2↔…↔vN), never a direct far-diff, which both avoids far-pair drift and yields a **more accurate**
v1↔vN mapping than a direct diff could. The one new primitive is a **transitive lineage-id**: a stable
cross-version identity for each logical function, re-pinned at every hop by the byte-exact anchor (so
error accumulates only for churn-heavy functions, which are flagged anyway; lineage-id carries its own
`confidence`/`bias`).

The payoff is **bug lifespan / bisection** — every fact gets a timeline:

```
sink lineage.introduced_in:v3 lineage.fixed_in:v10     # vulnerable window = v3–v9 (everything ≤v9 in the wild is exposed)
delta.security_fix order_by release                    # every bounds-check/auth/strcat→strncat transition across all history
function.lineage.churn > 5                              # hotspots rewritten release after release
function.lineage.stable_since:v1                        # fossils — untouched corners
```

**Versioning mechanism (declared, extracted, verified — never inferred).** The agent/operator declares
the version at ingest: `POST /analyze {filename, lineage, release}` — the caller knows the provenance,
so the version is an *input fact* like the filename. hexQL **extracts a second opinion** and flags
disagreement: PE `VS_VERSIONINFO` is a *structured* signal (Ghidra reads it); ELF/firmware version
strings / build-id are heuristic (`method`/`confidence`-tagged). A mismatch ("labeled 2.5, VERSIONINFO
says 2.4.1") is itself a VR finding — repackaged/backdoored/mislabeled binaries. **Identity split:** the
content hash stays the binary's identity; `(lineage, release)` is *membership* metadata, never baked
into the hash, so a `sha` can sit in a lineage at a declared release without contaminating its `.ddb`.
Ordering is operator-declared-authoritative; hexQL proposes a semver/natural-sort + build-date order and
flags contradictions. **Scope:** a *linear* release sequence; branch/LTS lines (a DAG) and
auto-placement of an unlabeled binary are parked.

### 6.3 Stripped-name recovery (so sinks/guards reappear)

Stripping removes `.symtab`, not the code. Since the sink/guard/`is_handler` layers key on function
*names*, a stripped binary looks clean not because it is, but because `strcpy` is now `FUN_00401a20`.
hexQL puts names back **before** enrichment, by matching the stripped code against *named* code — and
only ever through rungs precise enough that a wrong match cannot invent a false sink:

- **Sibling transfer** (`ref=<symboled sha>`) — transfer names from one symboled reference (an
  un-stripped release, or a debug sibling build) via the matcher's exact/CFG rungs (§6.1 reused).
- **FID database** (`fid=<name>`) — the no-sibling case: a reusable `{exact-byte-hash → name}` database
  accumulated from *many* symboled references (several glibc / msvcrt / openssl builds), so a standalone
  stripped binary with no specific sibling still recovers its library functions. Built in-house on the
  existing byte reader + hashing — **not** Ghidra's FunctionID subsystem (no bundled DBs, intricate
  ingest) and no proprietary dependency, per §3.1. Exact un-normalized byte hash only: a hit is
  byte-identical code, so the name is correct by construction (high precision, no fabricated sink);
  structural/fuzzy fingerprints (robust to recompilation) are a later rung. `fid` fills only functions
  still anonymous after a sibling transfer (a specific reference outranks a shared-library signature).

Honesty is preserved: recovery never rewrites a real symbol, the response reports `names_recovered`, and
coverage keeps `symbols:stripped` (the binary *is* stripped) while `overall` may rise `low→partial` as
identity returns. Validated: a glibc FID DB (1083 sigs from one symboled binary) took its stripped twin
from **0 → 663 sinks** (91% of the symboled ground truth).

---

## 7. Evaluation, sourcing, and session model

- **Ranked retrieval.** hexQL is an IR system: a query returns a ranked candidate set, and the *default
  sink order* is where triage intelligence lives (a documented, tunable, versioned score composing
  reachability, confidence, source proximity, buffer characteristics, hardening absence, barrier
  absence, and change-status). The standing benchmark is **Magma recall@k** (`MAGMA.md`); it turns "is
  the ranking good" and "does T2 improve triage" into measured numbers, on the axis hexQL claims to win:
  recall *with honest coverage and zero silent misses*.
- **Why T2 is treated with suspicion.** Stock binary dataflow is empirically poor (best engines ~F1
  0.19 angr / 0.03 Ghidra, recall ~0.39); even recall-recovery extensions lift precision only to ~0.32.
  So T2 fields ship confidence `low`/`med` with an explicit `bias`, and the agent verifies at the
  address. Our own CVE result showed composition (`delta`) *routing around* weak taint — the
  architecture is built not to depend on dataflow accuracy.
- **Sourcing & license discipline.** "Adopt, don't invent": vendor permissively-licensed data lists as
  versioned curated priors (the gitleaks secret ruleset is MIT, pinned). Copyleft tools (trufflehog
  AGPL, Diaphora GPL) are **oracles we run offline**, never code we port; BinDiff (Apache-2.0) may be a
  reference *and* a matcher oracle. YARA is parked for a future binary-signature primitive (crypto
  constants / packers), not secret strings. Borrow **techniques from papers** (VSA; the dataflow
  recall-recovery extensions) freely.
- **Warm session.** T0/T1 computed once and indexed, T2 memoized (durably, so a restart serves cached
  slices without re-warming Ghidra/angr). Planned: **named result sets** (`@recv_sinks = …` as agent
  external memory) + staleness reporting.

---

## 8. Roadmap

Legend: ✅ done · ⬜ planned · ⏸ parked · ❌ built & measured, removed (didn't pay). Re-prioritized for the mission profile: **stripped real-world
binaries, n-day / patch analysis, PE/Windows**.

**Done**
- ✅ **P1** Indirect-call surfacing + honest coverage grade (`full` requires indirect resolved).
- ✅ **P2** Sensitive-data: vendored gitleaks secret dictionary + string classification.
- ✅ **P3** `guard` entity + guard dictionary.
- ✅ **P4** `chain … avoiding` + `function.is_handler` → C1 access-control.

**Forward (in priority order)**
- ✅ **P5 Pairwise `delta` (n-day).** Matcher as a real component (fingerprint ladder: byte_exact →
  cfg_hash → callgraph → fuzzy, lifter-normalized), `POST /diff`, the `delta` root, side-by-side
  read-back, `diff_coverage`. Validated on real pairs (civetweb, the CVE pair).
- ✅ **P5b Lineage.** Transitive lineage-id over an ordered release list (compose adjacent diffs),
  declared-and-verified versioning (`version_check`: declared label vs extracted PE version, mismatch
  flagged), bug-lifespan/bisection queries. Linear sequences only.
- 🔶 **P6 Stripped-binary sink recovery.** DONE: name recovery by cross-binary transfer (`ref=`, precise
  rungs only) **and** the in-house **FID** database (`fiddb` — reusable `{exact-hash → name}` across many
  symboled references; `fid=`). Validated: 0 → 663 sinks on a stripped static binary, coverage stays
  honest. REMAINING: inlined/idiom sink detection (the CVE blind spot), syscall-scan, structural/fuzzy
  FID fingerprints (exact-hash only today).
- ✅ **P7 PE/Windows support.** UTF-16 / wide-char extraction + honest `string.encoding` (utf-16/utf-32)
  + `coverage.strings_by_encoding`; PE-native facts: DEP/ASLR (`nx`/`pic`), CFG, Authenticode (`signed`),
  version (`binary.version` from VS_FIXEDFILEINFO). Imports come via the Ghidra loader (IAT); pure-ordinal
  import naming is the remaining gap.
- 🔶 **P8 Indirect-call resolution.** Resolve P1's unresolved indirect edges, complete the call graph,
  earn binaries back toward `full` coverage.
  - ✅ **P8a reference harvest (exact).** Ghidra's switch/const-propagation analyzers already compute
    many computed-call targets but never surface them (`getCalledFunctions()` returns only static
    bindings). The adapter harvests `COMPUTED_CALL` references at every indirect site → real
    call-graph edges (`call.resolved_by:"ghidra_ref"`, `indirect:true`), feeding reachability / `chain`
    and `coverage.indirect_resolved` (per-function `function.indirect_resolved`). No emulation; a
    resolved target is one Ghidra computed (in-program entry only; EXTERNAL/PLT stubs excluded), so
    each edge is exact; a multi-target site over-approximates (safe). Sites with no computed ref keep
    the `callee=0` sentinel — honestly unresolved. *Measured: expat 3/335, crow 7/503 sites bound.*
  - ❌ **P8b/P8c value-set slice (built, measured, removed).** A backward constant-fold + memory-read
    slice over the `CALLIND` target varnode (immediate / `*[const]` global function pointer /
    `*[*[const]+const]` constant-addressed vtable) was implemented and run on expat, civetweb and
    crow. It resolved **zero** sites beyond P8a on all three. Reason, now understood: Ghidra's own
    constant propagation *already* resolves exactly those constant/global cases and emits them as the
    refs P8a harvests for free; the slice can only win where Ghidra's propagation fails yet a trivial
    const chain exists (near-empty in practice), and its vtable rung needs a *constant-addressed*
    object (rare — most are heap/stack). Shipping a per-function decompile pass (minutes on C++) for
    no gain fails the build-vs-borrow discipline (§3.1), so it was removed, not kept as dead/gated
    code. The capability is recoverable from git if a counter-example binary ever appears.
  - ⬜ **P8 residual — flow-sensitive heap points-to.** The real remaining blindness, and the actual
    dominant pattern on these binaries: a function pointer in a *heap* struct field set at runtime
    (Expat's mem-suite `malloc_fcn`/`free_fcn`, sourced from a caller parameter; civetweb/GoAhead
    handler tables) or a polymorphic C++ vtable through a heap object. The call base is a runtime
    value, so no constant fold exists; proving the field's value needs interprocedural, flow-sensitive
    points-to (VSA; BPA-X). *Hard; Tier 2.* This is exactly the Expat-hunt blind spot (335 indirect,
    16 sinks) — and it stays honest: unresolved, counted, never guessed.
- ⬜ **P9 Block/dominator-level `avoiding`.** Today `avoiding` walls off whole functions, so a guard and a
  sink co-resident in one function can't be told apart — hexQL honestly surfaces that as `guard_coresident`
  (domination undetermined) rather than crediting it. The resolution is a per-function CFG with basic-block
  dominators (needs block-successor edges from the adapter) so `avoiding` can require the guard to *dominate*
  the sink's block. *Surfaced by multi-pass agent triage — the real limit once the memcpy surface is clean.*

**Parked (recorded with rationale; revisitable)**
- ⏸ Dataflow recall extensions — the architecture routes around weak taint (composition wins).
- ⏸ Static race detection — noisy, low yield. ⏸ Side-channel compare, const key-material scan — narrow.
- ⏸ Named result sets — ergonomics, not capability. ⏸ Branch/LTS lineage (DAG) + lineage auto-placement.

**Cross-cutting infra debt:** add a dependency lockfile (an unpinned FastAPI rebuild drifted to a broken
0.165, now pinned `<0.120`); keep the live container rebuilt to current. The validation corpus must
shift toward the mission profile — **stripped, PE, and real n-day pairs** (civetweb/crow are ELF,
non-stripped, source-built).

---

## 9. Non-goals

- Not a decompiler or disassembler — it sits on top of Ghidra and points into its output.
- No LLM / model inference inside hexQL at query time (§2.1). Dictionaries and the ranking score are
  frozen human priors, versioned and auditable.
- Not a soundness-guaranteed static analyzer — it is a **triage prioritizer**: presence and reachability
  are leads, not proofs, and every derived fact says which way it might be wrong (§2.2).
- Not an exploit generator — reachability ≠ exploitability; that judgment is the agent's.
- Not a fuzzy/semantic retriever — retrieval is deterministic and its misses are reported, not silent.
- Not a standalone binary differ / diffing GUI — patch diffing is folded into the same fact / honesty /
  tier / read-back model, not a parallel product.

---

## References

- **Data Flows in You** — Weideman et al., 2025 (arXiv:2506.00313): binary dataflow accuracy; the
  calling-convention / stack-frame / field-disunion recall extensions.
- **BNQL** (Binary Ninja Sidekick), **QueryX** (KAIST S&P 2023), **Joern / CPG**, **CodeQL**
  (sources/sinks/sanitizers/barriers), **BinQuery** (ISSTA 2025) — the query-over-binaries field.
- **BinDiff** (zynamics → Google, Apache-2.0) + Dullien & Rolles 2005; **Diaphora** (GPL); **BinExport**
  — patch-diff matching signal set (§6).
- **gitleaks** (MIT), **detect-secrets** (Apache-2.0), **trufflehog** (AGPL) — secret-detection sourcing.
- **Value-Set Analysis** — Balakrishnan & Reps 2004; **BPA-X** (NDSS BAR 2026) — indirect-call resolution.
- **GTIRB** (AuxData side tables); **ddisasm** / **Dr. Disassembler** (differential Datalog); **Manifold**
  (2026) — declarative-facts + tiered-IR lineage.
- **MCP tool-overload** — RAG-MCP and 2026 tool-selection measurements.
