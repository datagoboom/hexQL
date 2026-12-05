# hexQL query DSL reference

The query is the index into the disassembly. One query returns one **entity type** (its
*return root*) as a list of items; each item has `addr`, `label`, `kind`, `fields` (the
scalars), and `refs` (at least `addr`, for `read`/`annotate`). Every result also carries a
`coverage` object. (Response keys: a normal query puts its list under **`items`**; a
`group_by` aggregate puts its buckets under **`rows`**; `chain` uses `witness`/`paths`.)

## Contents
- [Shape of a query](#shape-of-a-query)
- [Operators](#operators)
- [Entities and fields](#entities-and-fields)
- [Relations (traversal)](#relations-traversal)
- [Sinks, guards, sources, coverage](#sinks-guards-sources-coverage)
- [Secrets & sensitive data](#secrets--sensitive-data)
- [T2 argument provenance: `sink.arg[N]`](#t2-argument-provenance-sinkargn)
- [Annotations](#annotations)
- [Chain queries & `avoiding` (access-control)](#chain-queries--avoiding-access-control)
- [Patch diffing: `delta` & lineage](#patch-diffing-delta--lineage)
- [Clauses](#clauses)
- [Gotchas](#gotchas)

## Shape of a query

```
<return-root> [predicate ...] [clause ...]
```

- The **return root** is the entity you get back (`sink`, `function`, `import`, …). A bare
  root (`sink`) returns all of them.
- **Predicates** are space-separated and AND together: `sink reachable source_reachable`.
  Combine with `or` / `not` / parentheses: `sink.category:MEM_COPY or sink.category:CMD_EXEC`.
- A **bare field** binds to the return root: in a `sink` query, `reachable` means
  `sink.reachable`. A `path.like.this` traverses relations (see below).
- A predicate with **no operator** is a boolean flag: `sink unbounded`, `function has_loop`.

```
sink                                        all sinks (default order = score desc)
sink source_reachable not has_barrier       AND of two flags
function.name:main                          field match
import.dangerous order_by import.callsites desc limit 5
```

## Operators

| Form | Meaning | Example |
|------|---------|---------|
| `field:value` | match: exact for enum/bool/int, **substring/glob** for str | `function.name:png_*`, `sink.category:MEM_COPY` |
| `field ~ "re"` | case-insensitive **regex** | `sink.api ~ "alloc"`, `annotation.text ~ "uaf"` |
| `field > n` `>= <= <` | numeric compare | `function.complexity > 20`, `string.len >= 8` |
| `field = v` / `field != v` | exact equality / inequality | `xref.type = call` |
| `field in {a,b,c}` | set membership | `xref.type in {call,jmp}` |
| `field in A..B` | int range (hex or dec) | `function.addr in 0x401000..0x402000` |
| `list_field has "x"` | membership in a list field | `annotation.tags has "overflow"` |
| `field` (alone) | boolean flag is true | `function reachable`, `sink unbounded` |
| `not`, `or`, `(` `)` | logic; space = AND | `not sink.cleared`, `(a or b) c` |

`:` on a string does glob if the value has `*`/`?`, else substring; on an enum it's exact
(so `sink.tainted:tainted` won't match `untainted`).

## Entities and fields

Aliases: `func`/`funcs`/`functions`→`function`, `calls`→`call`, `imports`→`import`,
`exports`→`export`, `note`/`notes`/`annotations`→`annotation`, etc. Bare fields default to
`function`.

**binary** — one row. `format arch bits endian stripped static pic nx canary relro fortify
signed cfg version entropy has_overlay baddr`. Relation: `sink_coverage`. Hardening is parsed
from the container format directly (not Ghidra's summary): on ELF `pic`=ET_DYN (shared obj/PIE),
`nx`=non-executable PT_GNU_STACK, `relro`∈`none|partial|full` (PT_GNU_RELRO, +DT_BIND_NOW⇒full),
`canary`=`__stack_chk` present, `fortify`=`*_chk` imports. On PE, `nx`=DEP, `pic`=ASLR,
`cfg`=Control Flow Guard, `signed`=Authenticode, `version`=VS_FIXEDFILEINFO (e.g. `1.1.4.0`).

**function** — `name addr size nargs nlocals nblocks edges complexity stackframe maxbuf
indirect_calls indirect_resolved variadic recursive has_loop canary is_entry reachable entry_distance is_handler`.
`indirect_calls` = computed-call sites in the function; `indirect_resolved` = how many of them
now have ≥1 bound target (P8). `indirect_calls − indirect_resolved` is this function's residual
call-graph blindness.
`reachable`/`entry_distance` are computed from the call graph (reachable from entry ∪ exports
∪ roots). `is_handler` = exported ∪ name-matched handler/callback (the attack-surface entry
set for `avoiding`, over_approx). Relations: `callees callers blocks vars sinks sources guards
annotations`.

**call** — `caller callee site indirect resolved_by` (`indirect`=true for computed calls —
`call rax`, vtable dispatch). P8a resolves the tractable ones to real edges with a bound `callee`
(indirect stays true) and `resolved_by:"ghidra_ref"` — a computed-call target Ghidra already
determined, exact by construction (in-program entry only; PLT/import stubs excluded). A site with
several targets (jump table) emits one edge each (over_approx). A still-unresolved site keeps
`callee`=0 with empty `resolved_by` — a missing edge, honestly so (the runtime heap-struct-field /
polymorphic-heap dispatch residual, which needs flow-sensitive points-to, not yet built). Query
bound indirect edges with `call.resolved_by:ghidra_ref`; the blind remainder is
`call.indirect:true call.callee:0`.
**section** — `name perms size vsize entropy is_code is_rwx`.
**import** — `name addr lib ordinal dangerous callsites` (`dangerous`/`callsites` computed).
**export** — `name addr`.
**symbol** — `name addr type binding demangled`.
**string** — `value len encoding section class entropy secret_kind`. `encoding` ∈
`ascii/utf-16/utf-32` (wide strings are common on PE/Windows — filter `string.encoding:utf-16`);
`class` ∈ `path/fmt/url/cmd/ascii` + `secret` (format-matched key/token) + `high_entropy`
(unknown blob); `entropy` = Shannon bits/char; `secret_kind` = matched rule id. See
[Secrets](#secrets--sensitive-data).
**var** — `name kind type size is_array is_buffer is_ptr` (function-local vars).
**block** — `addr size ninsn in_loop is_loop_header`.
**xref** — `src dst type` (`type` ∈ call/data/jmp/…).

## Relations (traversal)

A dotted path walks relations, rooted at the return type. Because `function` is also a root
keyword, you must root the path on the return type: in a `sink` query write
`sink.function.annotations`, not `function.annotations` (the latter re-roots to `function`
and errors with "multiple return types").

```
function.callees.name:system          functions that call something named system
sink.function.name:png_handle_PLTE    sinks inside a named function
function.sinks.category:CMD_EXEC      functions containing a CMD_EXEC sink
not sink.function.annotations         sinks whose function has NO annotation (the frontier)
```
A path ending in a collection matches **existentially** (true if non-empty). `.count` turns a
collection into an int: `function.sinks.count > 3`.

## Sinks, guards, sources, coverage

A **sink** is a dangerous-API callsite (dictionary ⋈ xref), extended with library-wrapper
recognition (`png_malloc`, `xmalloc`, not just libc `malloc`). Fields:

- `category` ∈ `CMD_EXEC CODE_EXEC FORMAT_STRING MEM_COPY MEM_ALLOC MEM_FREE`
- `api` (callee name — the wrapper's name if via a wrapper), `subtype` (arg meaning),
  `site` (callsite addr), `arg_of_interest` (1-based dangerous arg, remapped through wrappers)
- `method` ∈ `import_xref | wrapper_xref`, `confidence` ∈ `high|med|low`,
  `bias` ∈ `exact|over_approx` (wrapper sinks are `wrapper_xref`/med/over_approx)
- `reachable` (from entry surface), `source_reachable` (from an input source),
  `unbounded` (no size arg, e.g. strcpy), `via_wrapper`
- `tainted` ∈ `tainted|untainted|undetermined` (resolved by T2 / escalate; sticky once computed)
- `barriers` / `has_barrier` (a bounds check seen in the function), `score` (0–100 triage prior)
- `reviewed` / `cleared` (derived: has an annotation on the callsite or in the function;
  `cleared` if a `cleared`-kind annotation). Relations: `function`, `arg[N]`, `annotations`.
- **T2 primitives** (folded on escalate / `arg[N]` resolution): `dest_kind` `dest_size`
  `stack_oob_risk` (fixed-stack-buffer overflow), `len_bound` `size_arith` `int_overflow_risk`
  (integer-overflow-in-size), `freed_origin` `use_after_free` `double_free` (lifetime, MEM_FREE).
- `t2_resolved` — **honesty flag**: did a T2 slice actually examine this sink? On `escalate`,
  taint is resolved for the top-K by score, and the *structural* facts (`size_arith`/
  `int_overflow_risk`/`dest_kind`) for **every** size-bearing sink. `t2_resolved:false` means the
  T2 fields above are untouched DEFAULTS, not determinations — so `int_overflow_risk:false` on an
  un-resolved sink is "not examined", not "safe". `size_arith`/`int_overflow_risk` need `escalate`.

A **guard** is the *check* half of the model — a recognized auth/lock/path/ct-compare callsite
(dictionary ⋈ xref), symmetric with `sink`. Use it to find *missing* checks via `avoiding`
(below). Fields: `kind` ∈ `authn authz lock path_check ct_compare privilege`, `api site method
confidence bias reachable`; relation `function`. Dictionary guards (lock/path_check/ct_compare/
privilege) are `import_xref`/high/exact; `authz` is a conservative function-name heuristic
(`name_heuristic`/med/over_approx — a match may misidentify). `function.guards` lists a
function's checks.

```
guard.kind:authz                            recognized auth checks
guard.kind:lock not guard.reachable          dead lock acquisitions
function.guards.kind:path_check              functions that stat/access a path (TOCTOU candidates)
```

A **source** is an untrusted input: `category` ∈ `NETWORK FILE ENV STDIN` (libc input calls)
plus `API_ENTRY` (every exported function — a library's attacker boundary). Fields
`category api site reachable`; relation `function`.

**coverage** (on every result, also `binary.sink_coverage`): `overall` ∈ `full|partial|low`,
`linkage`, `symbols`, `signatures`, `packed`, `indirect_total/resolved`, `guards_identified`,
`secret_rules` (loaded/total) / `secrets_found` / `high_entropy_strings`, and the analysis-
coverage metric `reviewed` (fraction) / `reviewed_sinks` / `sink_total`. **`low` means the
inventory is unreliable (stripped/static/packed) — not that the binary is clean.** `overall`
is capped at `partial` whenever `indirect_total > indirect_resolved` — unresolved indirect
calls are *missing call-graph edges*, so `reachable` under-approximates (a false "not reachable").
P8a raises `indirect_resolved` by binding the computed calls Ghidra already resolved
(`call.resolved_by:ghidra_ref`); the gap `indirect_total − indirect_resolved` is the honest
remaining blindness. Most real binaries still read `partial` until deeper resolution lands
(heap struct-field / vtable dispatch); `reasons` lists why.

## Secrets & sensitive data

Hardcoded API keys, tokens, and credentials are string signatures (a vendored gitleaks ruleset
+ entropy), not a dataflow problem. `string.class` upgrades to `secret` (format-matched — the
rule id is in `secret_kind`) or `high_entropy` (a tokenish blob with no format match, lower
confidence). All `over_approx` leads — verify. The value is *composition* with reachability /
call paths, which a plain string scanner can't do.

```
string.class:secret                          format-matched secrets (AWS/GitHub/PEM/…)
string.class:secret string.secret_kind:aws*  by kind
string.class:high_entropy string.entropy>5   high-entropy candidates
```
`coverage.secret_rules` reports how many rules loaded (so "no secrets" ≠ "rules failed").
Note: UTF-16/wide strings are under-captured today (a known gap on PE/Windows targets).

## T2 argument provenance: `sink.arg[N]`

`sink.arg[N].<field>` triggers an on-demand value slice of the Nth argument (bounded, cached).
Fields: `const` (bool), `value` (int, if const), `origin` ∈ `const|param|global|stack|retval|
unknown`, `tainted` ∈ `tainted|untainted|undetermined`, `guarded` (bool — a bounds check
dominates the site). Example:

```
sink.category:MEM_COPY sink.arg[3].tainted:tainted and not sink.arg[3].guarded
```

This is the expensive tier — the planner caps fan-out; add a `limit` or a tighter filter if
it refuses. `pcode_slice` (default) is intraprocedural; `escalate:true` on `/query` also runs
the taint-assist that folds `tainted`/`guarded` into `score`.

## Annotations

The inference layer — your judgments, address-keyed, durable, queryable. Fields: `addr length
kind text tags author confidence created id`; relation `function`. `kind` ∈ `finding cleared
hypothesis label question ref`; `confidence` ∈ `high | med | low` (note: `med`, **not**
`medium` — other values 400). Write via `POST /annotate`; query like any entity:

```
annotation                                 all notes
annotation.kind:finding                    just findings
annotation.text ~ "double free"            full-text
annotation.tags has "attacker-controlled"
annotation.function.name:png_read_start_row
sink ignore annotations                    facts-only: suppress the whole inference layer
```

## Chain queries & `avoiding` (access-control)

Find a call path between two endpoint sets. Syntax (no `from`/`to` keywords):

```
chain (<src-selector>) -> (<dst-selector>) [avoiding (<selector>)] [maxhops N] [limit K] [order_by ...]
```
Each selector is a parenthesized predicate resolving to functions (endpoints must be
`function`, `sink`, `source`, or `guard`). Returns existence + a shortest witness (k via
`limit`).

```
chain (source) -> (sink) maxhops 6
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 8 limit 3
```

**`avoiding (<selector>)`** treats the functions a selector pins as **walls** — no returned
path may cross one. This is **absence detection** (what taint can't do): a handler that reaches
a dangerous sink on a path crossing *no* authz check is a potential missing-access-control bug.
The residual error is inline/custom checks hexQL can't model, so the finding is `over_approx` —
a ranked lead. The result carries `avoided` (how many functions were walled off).

```
chain (function.is_handler) -> (sink.category:CMD_EXEC) avoiding (guard.kind:authz)
chain (source.category:NETWORK) -> (sink.category:MEM_FREE) avoiding (guard.kind:lock)
```

**Granularity — read this.** `avoiding` walls off whole *functions*. When a sink-function also
*contains* an avoided guard, hexQL cannot prove (at call-graph granularity) that the guard
**dominates** the sink — the guard may gate a different path in that function. So `exists`/`paths`
report only the **provably-unguarded** reaches, and any reach to a guard-co-resident sink is
surfaced separately under **`guard_coresident`** (`{functions, witness, paths, count}`, domination
undetermined — read the function to confirm). Do not read `exists:false` as "safe" when
`guard_coresident` is present; those are leads to verify. (A block/dominator-level `avoiding` is
roadmap.) Also note `avoided:0` is vacuous when the selector matches nothing — e.g.
`avoiding (guard.kind:authz)` on a binary with no authz guards walls off nothing, so every path
"survives"; that is *absence of a guard class*, not *absence of a needed check*.

## Patch diffing: `delta` & lineage

Cross-version diffing is the n-day workflow. First compute a pairwise diff, then query the
`delta` root **in diff context** — a `/query` that names a `base` (the older sha; the query's
`binary` is the newer/target):

```bash
# compute + cache the correspondence (older -> newer)
curl -s -XPOST $B/diff -H 'content-type: application/json' \
     -d '{"base":"<SHA_v1>","target":"<SHA_v2>"}'      # -> {diff_coverage:{...}}

# query it: delta.function resolves on the TARGET side, so the whole fact model composes
curl -s -XPOST $B/query -H 'content-type: application/json' \
     -d '{"binary":"<SHA_v2>","base":"<SHA_v1>","q":"delta.change_kind:modified delta.function.sinks.category:MEM_COPY order_by delta.churn desc"}'
```

A **delta** is one correspondence row. Fields: `change_kind` ∈ `identical|modified|added|
removed`, `similarity` (0–100), `churn`, `match_method` ∈ `byte_exact|cfg_hash|callgraph|fuzzy|
none`, `confidence`, `bias`, `target_addr` `base_addr` `name` `base_name`; relation `function`
(target side). `delta` is empty with no `base`. Unmatched functions are `added`/`removed` with
`bias:under_approx` — an apparent `added` may be a matcher miss, not new code.

```
delta.change_kind:modified                        the churn set between the two versions
delta.change_kind:added                           new functions — fresh attack surface
delta.change_kind:modified delta.function.guards.kind:authz   a patch that touched an auth path
delta.change_kind:modified delta.function.sinks.category:MEM_COPY order_by delta.churn desc  # n-day leads
```

**Lineage** (full history): `POST /lineage {name, releases:[{binary, release}]}` (ordered
oldest→newest, declared version labels) threads each function across all releases and returns
per-function lifespan: `introduced_in`, `last_seen_in`, `present_in`, `changed_in`, `stable` —
i.e. bug-bisection ("this function first appears / was last seen / changed in release X").
`GET /lineage/{name}` recomputes a saved one. The result also carries `version_check`: the
declared label vs the version extracted from each binary (PE VERSIONINFO), with `mismatch:true`
flagging a repackaged / mislabeled release.

## Recovering stripped names (so sinks/guards reappear)

Stripping removes `.symtab`, not code bytes. Two ways to put names back on `FUN_*` functions
**before** enrichment, so name-space facts (sinks, guards, `is_handler`) reappear. Both rename
only via precise, byte/structure-exact matching, so a recovered name can never invent a false
sink. The response reports `names_recovered`.

- **Sibling transfer** — `/query {binary:<stripped>, ref:<symboled sha>, q:...}`. Transfers names
  from one symboled reference (an un-stripped release or sibling build) by exact/CFG match.
- **FID database** — a reusable `{exact-byte-hash → name}` DB accumulated from many symboled
  references (several glibc/msvcrt/openssl builds), for a stripped binary with *no* specific
  sibling. Build/extend: `POST /fid/build {name, references:[sha,…]}` → `{signatures, added}`.
  Inspect: `GET /fid/{name}`. Use: `/query {binary:<stripped>, fid:"<name>", q:...}`. Exact-hash
  only (byte-identical ⇒ correct name); fills functions still anonymous after a sibling transfer.
  Coverage stays honest — `symbols` remains `stripped`, `overall` may rise `low→partial`.

## Clauses

- `order_by <path> [asc|desc]` — default sink order is `score` desc; override with e.g.
  `order_by function.complexity desc`.
- `limit N`.
- `group_by <path>` — bucket counts: `sink group_by sink.category`.
- `ignore annotations` — facts-only mode: drops the annotation entity, `.annotations`
  relations, and the `reviewed`/`cleared` derivations, so you can re-derive from ground truth.

## Gotchas

- **One return type per query.** Every rooted path must share the return root; `sink` +
  `function.annotations` errors. Use `sink.function.annotations`.
- **`tainted:` is exact** (enum) — `undetermined` is the default until T2 runs, and it is not
  a bug signal, just "unproven." Read the site.
- **Addresses are Ghidra vaddrs** (image-base-rebased), the same space `read`/`annotate` use —
  don't paste `nm`/`objdump` file offsets.
- **Score is a prior, not a verdict.** On large parsers many sinks tie; filter by category /
  `source_reachable` / `arg[N].tainted` and read, rather than trusting the top of the list.
- **Substring name match bites.** `function.name:http_parser` also matches `http_parser_free`
  (substring, per the operator table). `group_by function.name` to see what actually matched, or
  anchor with a glob (`name:http_parser` vs a distinct prefix) — a "phantom sink in function X"
  is usually two functions sharing a name prefix.
- **`not sink.function.annotations` ≠ unreviewed, exactly.** A sink whose owning function is
  unknown (`function:null` — an orphan/cold fragment) can be annotated at its callsite (counting
  toward reviewed) yet never leaves this frontier query, since it has no function relation to
  carry the note. The two metrics diverge for such sinks; don't chase them as a live frontier.
