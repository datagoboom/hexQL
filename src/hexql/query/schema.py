"""Entity/field registry — the data model the evaluator resolves against (DESIGN_V2 §4.4).

Declarative: a new entity is a new `Entity` here, not an evaluator change. Phase 1
registers the full structural skeleton. `const`, `instruction`, `sink`/`source`/`flow`,
and graph predicates (`reaches`/`reached_by`) arrive in later phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Scalar:
    kind: str                 # "str" | "int" | "bool"
    col: str | None = None    # storage column, if different from the field name


@dataclass(frozen=True)
class Relation:
    target: str
    collection: bool


@dataclass(frozen=True)
class Entity:
    root: str
    default_field: str
    table: str                # storage table name
    scalars: dict[str, Scalar]
    relations: dict[str, Relation] = field(default_factory=dict)


def _b(**names) -> dict[str, Scalar]:
    return names


ENTITIES: dict[str, Entity] = {
    "binary": Entity("binary", "format", "bininfo", {
        "format": Scalar("str"), "arch": Scalar("str"), "bits": Scalar("int"),
        "endian": Scalar("str"), "stripped": Scalar("bool"), "static": Scalar("bool"),
        "pic": Scalar("bool"), "nx": Scalar("bool"), "canary": Scalar("bool"),
        "relro": Scalar("enum"), "fortify": Scalar("bool"), "signed": Scalar("bool"),
        "cfg": Scalar("bool"), "version": Scalar("str"),
        "entropy": Scalar("num"), "has_overlay": Scalar("bool"), "baddr": Scalar("int"),
    }, {
        "sink_coverage": Relation("coverage", collection=False),
    }),
    "function": Entity("function", "name", "functions", {
        "name": Scalar("str"), "addr": Scalar("int"), "size": Scalar("int"),
        "nargs": Scalar("int"), "nlocals": Scalar("int"), "nblocks": Scalar("int"),
        "edges": Scalar("int"), "complexity": Scalar("int"), "stackframe": Scalar("int"),
        "maxbuf": Scalar("int"), "indirect_calls": Scalar("int"),
        "indirect_resolved": Scalar("int"),
        "variadic": Scalar("bool", col="is_variadic"), "recursive": Scalar("bool"),
        "has_loop": Scalar("bool"),
        "canary": Scalar("bool"), "is_entry": Scalar("bool"),
        "reachable": Scalar("bool"), "entry_distance": Scalar("int"),
        "is_handler": Scalar("bool"),   # §12 C1: request-handler / callback entry point
    }, {
        "callees": Relation("function", True), "callers": Relation("function", True),
        "blocks": Relation("block", True), "vars": Relation("var", True),
        "sinks": Relation("sink", True), "sources": Relation("source", True),
        "guards": Relation("guard", True),
        "annotations": Relation("annotation", True),
    }),
    "call": Entity("call", "callee", "calls", {
        "caller": Scalar("int"), "callee": Scalar("int"), "site": Scalar("int"),
        "indirect": Scalar("bool"), "resolved_by": Scalar("str"),
    }),
    "section": Entity("section", "name", "sections", {
        "name": Scalar("str"), "perms": Scalar("enum"), "size": Scalar("int"),
        "vsize": Scalar("int"), "entropy": Scalar("num"), "is_code": Scalar("bool"),
        "is_rwx": Scalar("bool"),
    }),
    "import": Entity("import", "name", "imports_", {
        "name": Scalar("str"), "addr": Scalar("int"), "lib": Scalar("str"),
        "ordinal": Scalar("int"),
        "dangerous": Scalar("bool"), "callsites": Scalar("int"),   # computed (vr.enrich)
    }),
    "export": Entity("export", "name", "exports_", {
        "name": Scalar("str"), "addr": Scalar("int"),
    }),
    "symbol": Entity("symbol", "name", "symbols", {
        "name": Scalar("str"), "addr": Scalar("int"), "type": Scalar("str"),
        "binding": Scalar("str"), "demangled": Scalar("str"),
    }),
    "string": Entity("string", "value", "strings", {
        "value": Scalar("str"), "len": Scalar("int", col="length"),
        "encoding": Scalar("enum"), "section": Scalar("str"),
        "class": Scalar("enum", col="cls"),
        # sensitive-data classification (computed in vr.enrich, §6): Shannon entropy and the
        # matched secret-format rule id (`secret` class) — over_approx leads.
        "entropy": Scalar("num"), "secret_kind": Scalar("str"),
    }),
    "var": Entity("var", "name", "fvars", {
        "name": Scalar("str"), "kind": Scalar("enum"), "type": Scalar("str"),
        "size": Scalar("int"), "is_array": Scalar("bool"), "is_buffer": Scalar("bool"),
        "is_ptr": Scalar("bool"),
    }),
    "block": Entity("block", "addr", "blocks", {
        "addr": Scalar("int"), "size": Scalar("int"), "ninsn": Scalar("int"),
        "in_loop": Scalar("bool"), "is_loop_header": Scalar("bool"),
    }),
    "xref": Entity("xref", "dst", "xrefs", {
        "src": Scalar("int"), "dst": Scalar("int"), "type": Scalar("enum"),
    }),
    # --- VR entities (computed in vr.enrich, not stored by the adapter) ---
    "sink": Entity("sink", "category", "sink", {
        "category": Scalar("enum"), "api": Scalar("str"), "subtype": Scalar("str"),
        "site": Scalar("int"), "method": Scalar("enum"), "confidence": Scalar("enum"),
        "bias": Scalar("enum"), "reachable": Scalar("bool"), "tainted": Scalar("enum"),
        "unbounded": Scalar("bool"), "arg_of_interest": Scalar("int"),
        "source_reachable": Scalar("bool"), "score": Scalar("int"),
        "barriers": Scalar("int"), "has_barrier": Scalar("bool"),
        "via_wrapper": Scalar("bool"),
        # destination-buffer primitive (T2 pcode_slice, §6.6): fixed stack buffer vs length,
        # length-bound provenance (§6.6), and integer-overflow-in-size (§6.7)
        "dest_kind": Scalar("enum"), "dest_size": Scalar("int"),
        "stack_oob_risk": Scalar("bool"), "len_bound": Scalar("enum"),
        "size_arith": Scalar("enum"), "int_overflow_risk": Scalar("bool"),
        # lifetime primitive (§6.8): use-after-free / double-free on MEM_FREE sinks
        "freed_origin": Scalar("enum"), "use_after_free": Scalar("bool"),
        "double_free": Scalar("bool"),
        "t2_resolved": Scalar("bool"),   # honesty: did a T2 slice actually examine this sink
        "reviewed": Scalar("bool"), "cleared": Scalar("bool"),   # §9e (annotation-derived)
    }, {
        "function": Relation("function", collection=False),
        "annotations": Relation("annotation", True),
    }),
    "source": Entity("source", "category", "source", {
        "category": Scalar("enum"), "api": Scalar("str"), "site": Scalar("int"),
        "reachable": Scalar("bool"),
    }, {
        "function": Relation("function", collection=False),
    }),
    # the check half of the model (§6 Tier C): recognized auth/lock/path/ct-compare checks.
    # Composition against sinks (unguarded entry->sink paths) arrives with `avoiding` (Phase 4).
    "guard": Entity("guard", "kind", "guard", {
        "kind": Scalar("enum"), "api": Scalar("str"), "site": Scalar("int"),
        "method": Scalar("enum"), "confidence": Scalar("enum"), "bias": Scalar("enum"),
        "reachable": Scalar("bool"),
    }, {
        "function": Relation("function", collection=False),
    }),
    # cross-version patch diff (§6.1): a correspondence row over two intact analyses. Present
    # only in diff context (a query naming a `base`). `function` resolves on the TARGET side.
    "delta": Entity("delta", "change_kind", "delta", {
        "change_kind": Scalar("enum"), "similarity": Scalar("int"), "churn": Scalar("int"),
        "match_method": Scalar("enum"), "confidence": Scalar("enum"), "bias": Scalar("enum"),
        "target_addr": Scalar("int"), "base_addr": Scalar("int"),
        "name": Scalar("str"), "base_name": Scalar("str"),
    }, {
        "function": Relation("function", collection=False),
    }),
    "coverage": Entity("coverage", "overall", "coverage", {
        "overall": Scalar("enum"), "linkage": Scalar("enum"), "symbols": Scalar("enum"),
        "signatures": Scalar("enum"), "indirect_total": Scalar("int"),
        "indirect_resolved": Scalar("int"), "packed": Scalar("bool"),
        "reviewed": Scalar("int"), "reviewed_sinks": Scalar("int"),   # §9e analysis coverage
        "sink_total": Scalar("int"),
    }),
    # --- the inference layer: agent/human judgments, from the AnnotationStore (Phase 9) ---
    "annotation": Entity("annotation", "text", "annotations", {
        "addr": Scalar("int"), "length": Scalar("int"), "kind": Scalar("enum"),
        "text": Scalar("str"), "tags": Scalar("list"), "author": Scalar("str"),
        "confidence": Scalar("enum"), "created": Scalar("int"), "id": Scalar("str"),
    }, {
        "function": Relation("function", collection=False),
    }),
}

ALIASES = {
    "func": "function", "funcs": "function", "functions": "function", "calls": "call",
    "sections": "section", "imports": "import", "exports": "export",
    "symbols": "symbol", "strings": "string", "vars": "var", "blocks": "block",
    "xrefs": "xref", "annotations": "annotation", "note": "annotation", "notes": "annotation",
}

DEFAULT_ENTITY = "function"   # bare fields bind here (DESIGN_V2 §4.6)


def resolve_root(name: str) -> str:
    return ALIASES.get(name, name)


def get_entity(root: str) -> Entity | None:
    return ENTITIES.get(resolve_root(root))
