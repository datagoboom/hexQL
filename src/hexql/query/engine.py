"""Query engine entrypoint: parse -> evaluate over the warm Context (DESIGN_V2 §4).

Replaces the Phase 0 hardcoded stand-in. The result contract is unchanged, so the API
and read-back path are untouched.
"""

from __future__ import annotations

from typing import Any

from hexql.query import ast
from hexql.query.ast import ParseError, parse
from hexql.query.context import Context
from hexql.query.evaluator import EvalError, FanoutError, evaluate, plan_explain
from hexql.store import FactStore


class QueryError(ValueError):
    """Bad query — parse error or evaluation error."""

    def __init__(self, msg: str, payload: dict | None = None):
        super().__init__(msg)
        self.payload = payload


def _ctx(store: FactStore, sha256: str, escalate: bool, ignore_annotations: bool = False,
         base: str | None = None, ref: str | None = None, fid: str | None = None) -> Context:
    ctx = Context(store, sha256, provider="taint_vex" if escalate else "pcode_slice",
                  ignore_annotations=ignore_annotations, base_sha=base, ref_sha=ref, fid=fid)
    ctx.escalate = escalate
    return ctx


def _ignores_annotations(tree) -> bool:
    clauses = getattr(tree, "clauses", ())
    return any(isinstance(c, ast.Ignore) and c.name in ("annotations", "annotation")
               for c in clauses)


def run_query(store: FactStore, sha256: str, q: str, escalate: bool = False,
              base: str | None = None, ref: str | None = None,
              fid: str | None = None) -> dict[str, Any]:
    if not store.exists(sha256):
        raise QueryError(f"no analyzed binary {sha256}")
    if base is not None and not store.exists(base):
        raise QueryError(f"no analyzed base binary {base}")
    if ref is not None and not store.exists(ref):
        raise QueryError(f"no analyzed reference binary {ref}")
    if fid is not None and not store.read_fiddb(fid):
        raise QueryError(f"no function-ID database {fid!r} (build it with /fid/build)")
    try:
        tree = parse(q)
    except ParseError as e:
        raise QueryError(f"parse error: {e}") from e
    try:
        return evaluate(tree, _ctx(store, sha256, escalate, _ignores_annotations(tree),
                                   base, ref, fid))
    except FanoutError as e:
        raise QueryError(str(e), payload=e.payload) from e
    except EvalError as e:
        raise QueryError(str(e)) from e


def explain_query(store: FactStore, sha256: str, q: str, escalate: bool = False) -> dict[str, Any]:
    if not store.exists(sha256):
        raise QueryError(f"no analyzed binary {sha256}")
    try:
        tree = parse(q)
    except ParseError as e:
        raise QueryError(f"parse error: {e}") from e
    try:
        return plan_explain(_ctx(store, sha256, escalate), tree)
    except EvalError as e:
        raise QueryError(str(e)) from e
