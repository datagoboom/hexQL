# binocular query DSL reference

The query is the index into the disassembly. One query returns one **entity type** (its
*return root*) as a list of items; each item has `addr`, `label`, `kind`, `fields` (the
scalars), and `refs` (at least `addr`, for `read`/`annotate`). Every result also carries a
`coverage` object.

## Contents
- [Shape of a query](#shape-of-a-query)
- [Operators](#operators)
- [Entities and fields](#entities-and-fields)
- [Relations (traversal)](#relations-traversal)
- [Sinks, sources, coverage](#sinks-sources-coverage)
- [T2 argument provenance: `sink.arg[N]`](#t2-argument-provenance-sinkargn)
- [Annotations](#annotations)
- [Chain queries](#chain-queries)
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
signed entropy has_overlay baddr`. Relation: `sink_coverage`.

**function** — `name addr size nargs nlocals nblocks edges complexity stackframe maxbuf
indirect_calls variadic recursive has_loop canary is_entry reachable entry_distance`.
`reachable`/`entry_distance` are computed from the call graph (reachable from entry ∪ exports
∪ roots). Relations: `callees callers blocks vars sinks sources annotations`.

**call** — `caller callee site indirect` (addresses).
**section** — `name perms size vsize entropy is_code is_rwx`.
**import** — `name addr lib ordinal dangerous callsites` (`dangerous`/`callsites` computed).
**export** — `name addr`.
**symbol** — `name addr type binding demangled`.
**string** — `value len encoding section class` (`class` ∈ path/fmt/url/ascii/…).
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

## Sinks, sources, coverage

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
  `cleared` if a `cleared`-kind annotation). Relations: `function`, `annotations`.

A **source** is an untrusted input: `category` ∈ `NETWORK FILE ENV STDIN` (libc input calls)
plus `API_ENTRY` (every exported function — a library's attacker boundary). Fields
`category api site reachable`; relation `function`.

**coverage** (on every result, also `binary.sink_coverage`): `overall` ∈ `full|partial|low`,
`linkage`, `symbols`, `signatures`, `packed`, `indirect_total/resolved`, and the analysis-
coverage metric `reviewed` (fraction) / `reviewed_sinks` / `sink_total`. **`low` means the
inventory is unreliable (stripped/static/packed) — not that the binary is clean.**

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
hypothesis label question ref`. Write via `POST /annotate`; query like any entity:

```
annotation                                 all notes
annotation.kind:finding                    just findings
annotation.text ~ "double free"            full-text
annotation.tags has "attacker-controlled"
annotation.function.name:png_read_start_row
sink ignore annotations                    facts-only: suppress the whole inference layer
```

## Chain queries

Find a call path between two endpoint sets. Syntax (no `from`/`to` keywords):

```
chain (<src-selector>) -> (<dst-selector>) [maxhops N] [limit K] [order_by ...]
```
Each selector is a parenthesized predicate resolving to functions (endpoints must be
`function`, `sink`, or `source`). Returns the path(s).

```
chain (source) -> (sink) maxhops 6
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 8 limit 3
```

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
