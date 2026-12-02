# binocular — a query language for binaries

**Status:** draft / design · **Date:** 2026-12-01 · **Backend:** radare2 (r2pipe) · **Mission:** vulnerability research (VR)

---

## 1. Thesis

Binary analysis is hard for an agent because the primary artifact — disassembly — is
enormous, low-level, and undifferentiated. An agent that reads assembly linearly burns
its context on noise before it finds the one function that matters.

binocular inverts that. It is a **query layer over the facts r2 can extract from a
binary**, with one organizing rule:

> **The disassembly is never hidden from the agent — it just doesn't need to be read
> until a query directs the agent to a specific address and says why.** The query *is
> the index into the disassembly.*

The agent asks declarative questions ("reachable memcpy-class sinks in functions with no
stack canary"), gets back a typed, addressed result set, and only *then* reads the asm —
at the handful of addresses the query surfaced, with a reason already attached.

This is progressive disclosure for reverse engineering. The lineage is repology's
"Wiz for your repo" query language (`docs/QUERY.md` in that project): `field:value`
qualifiers, dot-path traversal, boolean logic, trailing `order_by`/`limit`/`group_by`,
and a typed result set whose refs point back into something expensive. binocular keeps
that shape and retargets it from source trees to binaries.

---

## 2. Core principles

### 2.1 binocular is inference-free by design

Every piece of the system falls into one of three buckets:

| Bucket | Definition | Property |
|---|---|---|
| **Algorithm** | deterministic computation over the binary | reproducible, auditable to an r2 primitive |
| **Heuristic** | deterministic code encoding fuzzy judgment (patterns, thresholds) | reproducible, confidence-scored, can be wrong |
| **Inference** | needs a learned model to reason about *meaning* | non-deterministic, token-cost |

**binocular is ~75% algorithm, ~25% heuristic, and 0% model inference.** It never calls
an LLM. All semantic inference — "what does this function do," "is this flow actually
exploitable," "which sink is worth a human's time" — is deliberately left to the
*consuming agent*, which performs it on real disassembly *at the address binocular points
to*.

The reasons this matters:

- **No inference-feeding-inference.** If binocular guessed semantically, the agent could
  not distinguish binocular's guesses from ground truth, and the "trustworthy index"
  value proposition would collapse.
- **Reproducible:** same binary → same query results, always.
- **Auditable:** every T1 fact traces to a concrete r2 call.
- **Cheap:** a query costs CPU, not tokens.

> "Uncertain" ≠ "inference." Taint analysis, value slicing, even symbolic execution are
> *algorithms* — they can answer "I can't prove it," and that is a determinate fact about
> the analysis, not a model hedge. The algo/heuristic line is *deterministic vs. learned*,
> not *certain vs. uncertain*.

The division of labor:

```
binocular  =  deterministic facts  +  confidence-tagged heuristics      (zero model calls)
     │ query narrows the field, points at an address, attaches a reason
     ▼
the agent  =  all semantic inference, performed on real disassembly at that address
```

### 2.2 Cost tier is a property of resolution, not syntax

The grammar parses the entire vocabulary — structural and value fields alike. The
*evaluator* tags each field with a cost tier and resolves it accordingly:

- **T0** — free / instant, no analysis pass (`iI`, `ii`, `iE`, `is`, `iS`, `iz`, hardening flags).
- **T1** — one `aa`/`aaa` pass, then indexed (functions, blocks, xrefs, call graph, stack vars, opcode types).
- **T2** — lazy / expensive, computed per-query on first reference and cached (ESIL value
  slicing, arg provenance, interprocedural taint, decompilation).

A query that only touches T1 fields never triggers emulation. The moment it names
`sink.arg[3].const`, *that one sink's* argument is sliced — nothing else. This is exactly
how repology bolted on lazily-computed `introduced_*` fields without touching its grammar.
**New analysis rungs slot in as lazy fields with no language change.**

### 2.3 Honesty is a first-class output

A silently-incomplete result is the most dangerous thing a VR tool can emit. binocular
reports what it could and could not see (§6.4), and every derived fact that could be wrong
carries its provenance and confidence (§6.3) so the agent can calibrate trust.

---

## 3. Architecture

Mirrors repology's stack: **Lark grammar → AST → evaluator over an assembled Context.**

```
                        ┌─────────────────────────────────────┐
  binary ──► r2 (aaa) ──►  fact store  (passes, tiered)        │
                        │   T0: headers/imports/strings/sects  │
                        │   T1: functions/blocks/xrefs/graph   │
                        │   T2: (lazy) ESIL slices / taint      │
                        └──────────────┬──────────────────────┘
                                       │
   query text ──► Lark parse ──► AST ──► evaluator ──► typed result set
                                       │                   (items carry addresses)
                                       ▼
                             agent reads disasm at refs
```

- **Fact store** is assembled from r2pipe JSON output, normalized into typed entities.
  T0/T1 are computed up front and indexed; T2 fields are resolved on demand and memoized.
- **Evaluator** resolves dotted paths through attributes, single-hop traversals, and
  collections (with `.count`), identical in spirit to repology's `context.py` /`engine.py`.
- **API surface** (proposed): `POST /query { "q": "…" }`, plus a read-back endpoint that
  turns a result ref into disassembly/decompilation on demand (§7).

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
- **chain** — the one net-new statement form (§4.5): a call-graph path query returning an
  ordered path, not a set.

### 4.2 Grammar (Lark draft — not yet validated against Lark)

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
      | "source"|"sink"|"flow"|"type"|"struct"      // (+ plurals)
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

### 4.3 Operators & value types

- `:` match (glob `*`/`?`, else case-insensitive substring) · `~` / `=~` regex · `=` `!=`
  `>` `>=` `<` `<=` · `in {…}` set membership · `in A..B` range.
- Values: bareword, `"double"`/`'single'` quoted, glob, **hex address (`0x…`)**, integer,
  **byte-size compares** (`function.stackframe > 512`), **enum** (`section.perms:rwx`).

### 4.4 Entity roots & schema

`**bold**` = default field for a bare root. **⚡ = lazy T2** (parses now, backed later).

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
| `sink` | T1 | `**category**` api subtype site function method confidence reachable tainted | `function arg[N]` | ⚡`arg[N].const` `arg[N].value` `arg[N].origin` `arg[N].tainted` |
| `flow` | T2 | — | — | ⚡ entire entity |

Notes:
- `sink.reachable` / `sink.tainted` at the **structural** level are **T1** (pure call-graph:
  is this sink reachable from an entry / from a source-bearing function). The **per-argument**
  `arg[N].tainted` is the **T2** refinement.
- `arg[N].origin ∈ {const, stack, global, param, retval, unknown}`. `unknown` is a
  determinate answer, not a hedge.
- `type`/`struct` exist only with DWARF/PDB; T0 when present.

### 4.5 `chain` — the call-path query

The one construct repology has no analog for, and the headline VR query. Both sides are
full parenthesized sub-selectors (reusing the whole qualifier engine); the chain engine
finds call-graph paths from any entity in set A to any in set B and returns an **ordered
path result type**. `maxhops` bounds the search.

```
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5
```

Pure call-graph chaining is T1. A feasibility-respecting chain (pruning infeasible paths)
is T2.

### 4.6 Default entity for bare fields

Proposed: **`function`** (so a bare `canary:false` or `reachable` reads as "functions
where…"). Repology uses `files`; `function` is the VR-natural default. *(Open — §9.)*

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
chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5  # net-input → memcpy call chains
sink group_by sink.category                                 # capability inventory
sink.confidence:high                                        # trust-as-ground-truth sinks only

# ── value-level, T2 ⚡: parse identically today, light up with the slicer ─────
sink.category:CMD_EXEC sink.arg[1].const:false              # system() with a non-constant command
sink.category:MEM_COPY sink.arg[3].origin:param             # memcpy size comes from a caller argument
sink.category:MEM_COPY sink.arg[3].tainted                  # memcpy size derived from an untrusted source
```

---

## 6. Sink identification

Sink enumeration is the backbone of VR triage. At its core it is one join:
**dangerous-API dictionary ⋈ cross-references.**

### 6.1 The 80% case — xrefs to known symbols (algorithm)

A sink is a *call site*. After `aa`/`aaa`:

```
imports = r2 "iij"
for api in imports where api.name in DICTIONARY:
    for xref in r2 f"axtj @ {api.flagname}":     # sym.imp.<name> (ELF PLT) / IAT (PE)
        if xref.type == "CALL":
            emit Sink(site=xref.from, function=xref.fcn_addr,
                      category=DICTIONARY[api].category, api=api.name,
                      method="import_xref", confidence="high")
```

`import.dangerous` and `sink` are **two projections of the same join** — one analysis
backs both roots. The xref record already carries the call instruction, the containing
function (the `sink.function` hop, free), and the opcode. Sinks are fully populated at T1
with no emulation.

### 6.2 The dictionary — the real domain artifact

Maps each dangerous API to a category **and the argument that makes it dangerous** (which
is what the lazy slicer later targets):

```yaml
memcpy:   {category: MEM_COPY,      arg_of_interest: 3, meaning: size}
strcpy:   {category: MEM_COPY,      arg_of_interest: 2, meaning: src, unbounded: true}
sprintf:  {category: MEM_COPY,      arg_of_interest: 2, meaning: fmt}
system:   {category: CMD_EXEC,      arg_of_interest: 1, meaning: command}
printf:   {category: FORMAT_STRING, arg_of_interest: 1, meaning: fmt}
malloc:   {category: MEM_ALLOC,     arg_of_interest: 1, meaning: size}
mprotect: {category: CODE_EXEC,     arg_of_interest: 3, meaning: prot}   # watch RWX
```

A call site is *always* catalogued as a sink; whether it is an actual bug
(`arg[1].const:false`) is the T2 refinement, not part of enumeration.

**Categories:** `MEM_COPY MEM_ALLOC FORMAT_STRING CMD_EXEC CODE_EXEC DESERIALIZE
INT_ARITH PATH RAW_SYSCALL CRYPTO_WEAK`.

### 6.3 Recovering the other 20% — the escalation ladder

The clean xref method assumes dynamic linkage + resolvable symbols. Four scenarios break
that; each has its own recovery technique, cost, and **confidence**, recorded on the sink:

| Miss | Technique | Bucket | `method` / confidence |
|---|---|---|---|
| **Static, not stripped** | same xref method on `sym.*` | algo | `symbol_xref` / high |
| **Direct syscalls** | scan `syscall`/`int 0x80`/`svc`, resolve number via r2 syscall table | algo | `syscall_scan` / high |
| **Static + stripped** | FLIRT / structural **signatures** (r2 `zignatures`) re-label fns, then xref | **heuristic** | `signature` / med |
| **Dynamically resolved** | slice name arg of `dlsym`/`GetProcAddress` → string → dictionary | algo | `dlsym_resolved` / med |
| **Indirect call** | vtable/RTTI + const/GOT backward-slice; else catalogue site only | algo | `vtable`→med / `indirect_unresolved`→site-only |
| **Inlined / intrinsic** | idiom detection (`rep movs`, loop-with-store) | **heuristic** | `idiom` / low |

**Every sink carries `method` and `confidence`.** These are the literal encoding of the
algo/heuristic boundary (§2.1) inside the data model: `method:import_xref` is ground truth;
`method:idiom`/`signature` is a lead to verify. The agent filters on them
(`sink.confidence:high` for conservative triage; drop to `method:idiom` only when hunting
hard). binocular never presents a heuristic as a fact.

The 20% shrinks as you spend more analysis, each rung at lower confidence. Indirect
resolution and dlsym slicing share the **same T2 ESIL slicer** built for value fields, so
they arrive almost for free once it exists.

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
  reasons:        ["11 indirect calls unresolved", "idiom scan off"],
}
```

Degrades predictably: **packed → `low`** (static enumeration meaningless until unpacked);
**stripped + no sig match → `partial`**; **dynamic + symbols + sigs applied → `full`**.
Queryable (`binary.sink_coverage.overall:partial`) so an agent can gate its own confidence.

---

## 7. Results contract

Typed result set, repology-shaped but with addresses as the payload:

```
{ type, count, returned, coverage, items: [ { addr, size, kind, label, fields, refs } ] }
```

- `group_by` returns `{ type: "aggregate", rows: [{label, count}] }`.
- `chain` returns `{ type: "path", hops: [ {addr, function, callee}, … ] }`.
- **refs carry addresses, not just ids.** The read-back half of the system turns a ref into
  disassembly / decompilation **on demand** — the query points, the agent then reads. The
  query language and the read-back fetch are two coupled halves, designed together.

---

## 8. Cost tiers (summary)

| Tier | Trigger | Examples |
|---|---|---|
| **T0** | load only | arch, imports, exports, strings, sections, hardening flags |
| **T1** | one `aaa` pass, indexed | functions, blocks, xrefs, call graph, reachability, stack vars, opcode types, sinks/sources (structural), `chain` |
| **T2** | lazy, per-query, memoized | `sink.arg[N].*`, `flow`, feasibility-pruned chains, decompilation, indirect/dlsym resolution |

---

## 9. Open decisions

1. **Default bare-field entity** — proposed `function`. Confirm.
2. **`reached_by` / `reaches` value syntax** — simple name glob (`reached_by:*recv*`) only,
   or also set-valued sub-selectors (`reached_by:(source.category:NETWORK)`)? The `chain`
   grammar proves the parser can handle sub-selectors; question is whether to carry that
   weight in qualifiers too or leave set-to-set reachability to `chain`.
3. **Dataflow ladder commitment** — v1 = tier (a) structural, with value fields present in
   the grammar but lazily backed. Confirmed direction; (b) ESIL slicing is the first T2
   rung; (c) symbolic (angr) is a deferred research rung, not promised.
4. **v1 sink scope** — proposed: xref + syscall-scan + signatures (high-confidence coverage,
   loud reporting on the rest); indirect-call and dlsym resolution ride in with the T2
   slicer; idiom detection opt-in / off by default. Confirm.
5. **Multi-binary scope** — single artifact for v1; bindiff / binary-vs-libs deferred.

---

## 10. Non-goals

- Not a decompiler or a disassembler — it sits *on top of* r2 and points *into* its output.
- No LLM / model inference inside binocular (§2.1).
- Not a soundness-guaranteed static analyzer — it is a **triage prioritizer**: presence and
  reachability are leads, not proofs. (Mirrors repology's "a triage prior, not proof.")
- Not an exploit generator — reachability ≠ exploitability; that judgment is the agent's.
