"""Evaluator — walks the AST over the warm Context and returns the typed result set.

Semantics mirror repology: the return type is the path root; space = AND; a qualifier
whose path ends in a collection matches existentially; `.count` turns a collection into
an int; a bare path is a boolean flag. Phase 2 supports a single return root per query.
"""

from __future__ import annotations

import fnmatch
import os
import re
from typing import Any

from hexql.query import ast
from hexql.query.context import Context
from hexql.query.schema import DEFAULT_ENTITY, Entity, get_entity, resolve_root

MAX_T2_FANOUT = int(os.environ.get("HEXQL_MAX_T2_FANOUT", "256"))


class EvalError(ValueError):
    pass


class FanoutError(EvalError):
    """A query would trigger too many T2 slices without a limit (DESIGN_V2 §4.7)."""

    def __init__(self, payload: dict):
        self.payload = payload
        super().__init__(
            f"refused: {payload['t2_slices_required']} T2 slices required "
            f"(cap {MAX_T2_FANOUT}); add a limit or a tighter T1 filter. "
            f"/explain for details."
        )


# ---- T2 planning helpers ----------------------------------------------------


def _path_is_t2(path: ast.Path) -> bool:
    return any(isinstance(s, ast.Field) and s.name == "arg" for s in path.segs)


def _expr_has_t2(expr: ast.Expr) -> bool:
    if isinstance(expr, ast.Qualifier):
        return _path_is_t2(expr.path)
    if isinstance(expr, (ast.And, ast.Or)):
        return any(_expr_has_t2(t) for t in expr.terms)
    if isinstance(expr, ast.Not):
        return _expr_has_t2(expr.term)
    return False


def _flatten_conj(expr: ast.Expr) -> list[ast.Qualifier] | None:
    """Flatten a pure conjunction of qualifiers; None if Or/Not present (no pushdown)."""
    if isinstance(expr, ast.Qualifier):
        return [expr]
    if isinstance(expr, ast.And):
        out: list[ast.Qualifier] = []
        for t in expr.terms:
            r = _flatten_conj(t)
            if r is None:
                return None
            out.extend(r)
        return out
    return None


# ---- value coercion / comparison --------------------------------------------


def _num(v: ast.Value) -> int | None:
    if v.num is not None:
        return v.num
    try:
        return int(v.raw, 0)
    except (ValueError, TypeError):
        return None


def _fnum(v: ast.Value) -> float | None:
    """Parse a numeric literal as float (for `num` fields like entropy — `4.5` is valid)."""
    if v.num is not None:
        return float(v.num)
    try:
        return float(v.raw)
    except (ValueError, TypeError):
        return None


def _as_bool(v: ast.Value) -> bool | None:
    s = v.raw.lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return None


def _match_scalar(fv: Any, kind: str, m: ast.Matcher) -> bool:
    # list field (e.g. annotation.tags): match existentially over the elements. `tags:overflow`
    # is membership; `tags ~ "re"` matches any element; `.count`/length handled upstream.
    if kind == "list":
        items = fv if isinstance(fv, (list, tuple)) else ([] if fv is None else [fv])
        return any(_match_scalar(it, "enum", m) for it in items)
    if isinstance(m, ast.InSet):
        return any(_match_scalar(fv, kind, ast.Colon(None, v)) for v in m.values)
    if isinstance(m, ast.InRange):
        try:
            n = int(fv)
        except (TypeError, ValueError):
            return False
        return m.lo <= n <= m.hi

    value = m.value
    op = m.op if isinstance(m, (ast.Colon, ast.Op)) else None

    # regex
    if op in ("~", "=~"):
        return re.search(value.raw, str(fv if fv is not None else ""), re.IGNORECASE) is not None
    # numeric compares
    if op in (">", ">=", "<", "<="):
        n = _fnum(value) if kind == "num" else _num(value)
        if n is None or fv is None:
            return False
        try:
            fvn = float(fv) if kind == "num" else int(fv)
        except (TypeError, ValueError):
            return False
        return {">": fvn > n, ">=": fvn >= n, "<": fvn < n, "<=": fvn <= n}[op]
    if op in ("=", "!="):
        eq = _eq(fv, kind, value)
        return eq if op == "=" else not eq

    # bare colon (op is None): glob/substring for str, equality for int/bool
    return _eq(fv, kind, value, colon=True)


def _eq(fv: Any, kind: str, value: ast.Value, colon: bool = False) -> bool:
    if kind == "num":
        n = _fnum(value)
        try:
            return n is not None and float(fv) == n
        except (TypeError, ValueError):
            return False
    if kind == "int":
        n = _num(value)
        try:
            return n is not None and int(fv) == n
        except (TypeError, ValueError):
            return False
    if kind == "bool":
        b = _as_bool(value)
        return b is not None and bool(fv) == b
    # string / enum
    s = "" if fv is None else str(fv)
    if colon:
        if value.is_glob:
            return fnmatch.fnmatch(s.lower(), value.raw.lower())
        if kind == "enum":                       # exact — avoids tainted ⊂ untainted
            return s.lower() == value.raw.lower()
        return value.raw.lower() in s.lower()     # substring (names, content)
    return s.lower() == value.raw.lower()


# ---- path resolution --------------------------------------------------------


def _resolve(ctx: Context, return_root: str, row: dict, path: ast.Path):
    """Return ('scalars', kind, [values]) | ('rows', root, [rows]) | ('count', 'int', [n])."""
    root = resolve_root(path.root) if path.root else return_root
    if path.root and resolve_root(path.root) != return_root:
        raise EvalError(
            f"path root {path.root!r} != query return type {return_root!r} "
            f"(Phase 2 supports one return type per query)"
        )
    ent = get_entity(root)
    cur_rows = [row]
    cur_root = root

    for i, seg in enumerate(path.segs):
        if isinstance(seg, ast.Index):
            cur_rows = [cur_rows[seg.i - 1]] if 0 < seg.i <= len(cur_rows) else []
            continue
        name = seg.name
        ent = get_entity(cur_root)
        if ent is None:
            raise EvalError(f"unknown entity {cur_root!r}")
        # lazy T2 arg provenance: sink.arg[N].<field> (DESIGN_V2 §6)
        if cur_root == "sink" and name == "arg":
            segs = path.segs
            if (i + 2 >= len(segs) or not isinstance(segs[i + 1], ast.Index)
                    or not isinstance(segs[i + 2], ast.Field)):
                raise EvalError("sink.arg requires arg[N].<const|value|origin|tainted>")
            n = segs[i + 1].i
            vf = segs[i + 2].name
            kind = {"const": "bool", "value": "int", "origin": "enum",
                    "tainted": "enum", "guarded": "bool"}.get(vf)
            if kind is None:
                raise EvalError(f"unknown arg field {vf!r}")
            return ("scalars", kind, [ctx.sink_arg(r, n, vf) for r in cur_rows])
        if name == "count":
            return ("count", "int", [len(cur_rows)])
        if name in ent.relations:
            rel = ent.relations[name]
            nxt: list[dict] = []
            for r in cur_rows:
                nxt.extend(ctx.expand(cur_root, name, r))
            cur_rows = nxt
            cur_root = rel.target
            continue
        if name in ent.scalars:
            if i != len(path.segs) - 1:
                raise EvalError(f"scalar field {name!r} cannot be traversed further")
            sc = ent.scalars[name]
            col = sc.col or name
            return ("scalars", sc.kind, [r.get(col) for r in cur_rows])
        raise EvalError(f"unknown field {name!r} on {cur_root}")

    return ("rows", cur_root, cur_rows)


def _eval_qualifier(ctx: Context, return_root: str, row: dict, qual: ast.Qualifier) -> bool:
    mode, kind, values = _resolve(ctx, return_root, row, qual.path)
    if qual.matcher is None:                      # bare flag
        if mode == "scalars":
            return any(bool(v) for v in values)
        if mode == "count":
            return values[0] > 0
        return len(values) > 0                    # rows: existence
    if mode == "rows":
        raise EvalError("matcher requires a field or .count, not a bare entity path")
    return any(_match_scalar(v, kind, qual.matcher) for v in values)


def _eval_expr(ctx: Context, return_root: str, row: dict, expr: ast.Expr) -> bool:
    if isinstance(expr, ast.Qualifier):
        return _eval_qualifier(ctx, return_root, row, expr)
    if isinstance(expr, ast.And):
        return all(_eval_expr(ctx, return_root, row, t) for t in expr.terms)
    if isinstance(expr, ast.Or):
        return any(_eval_expr(ctx, return_root, row, t) for t in expr.terms)
    if isinstance(expr, ast.Not):
        return not _eval_expr(ctx, return_root, row, expr.term)
    raise EvalError(f"unhandled expr {type(expr).__name__}")


# ---- return-root inference --------------------------------------------------


def _collect_roots(expr: ast.Expr | None, out: set[str]) -> None:
    if expr is None:
        return
    if isinstance(expr, ast.Qualifier):
        if expr.path.root:
            out.add(resolve_root(expr.path.root))
    elif isinstance(expr, (ast.And, ast.Or)):
        for t in expr.terms:
            _collect_roots(t, out)
    elif isinstance(expr, ast.Not):
        _collect_roots(expr.term, out)


def _return_root(fq: ast.FilterQuery) -> str:
    roots: set[str] = set()
    _collect_roots(fq.expr, roots)
    for cl in fq.clauses:
        if isinstance(cl, (ast.OrderBy, ast.GroupBy)) and cl.path.root:
            roots.add(resolve_root(cl.path.root))
    if len(roots) > 1:
        raise EvalError(f"multiple return types in one query: {sorted(roots)}")
    return next(iter(roots)) if roots else DEFAULT_ENTITY


# ---- item shaping -----------------------------------------------------------


def _scalar_of(ctx: Context, root: str, row: dict, path: ast.Path):
    mode, _kind, values = _resolve(ctx, root, row, path)
    return values[0] if values else None


def _item(root: str, ent: Entity, row: dict) -> dict[str, Any]:
    addr = row.get("addr", row.get("site"))
    name = row.get("name")
    label = name if name else (f"{root}.{addr:08x}" if addr is not None else root)
    return {
        "addr": int(addr) if addr is not None else None,
        "size": int(row["size"]) if "size" in row else None,
        "kind": root,
        "label": label,
        "fields": {k: row.get(sc.col or k) for k, sc in ent.scalars.items()},
        "refs": {"addr": int(addr)} if addr is not None else {},
    }


# ---- top level --------------------------------------------------------------


def _selector_functions(ctx: Context, expr: ast.Expr) -> set[int]:
    """Resolve a chain selector to the set of function addrs it pins (DESIGN_V2 §4.5)."""
    roots: set[str] = set()
    _collect_roots(expr, roots)
    if len(roots) > 1:
        raise EvalError(f"chain selector mixes return types: {sorted(roots)}")
    root = next(iter(roots)) if roots else DEFAULT_ENTITY
    if get_entity(root) is None:
        raise EvalError(f"unknown entity {root!r} in chain selector")
    out: set[int] = set()
    for r in ctx.rows(root):
        if not _eval_expr(ctx, root, r, expr):
            continue
        if root == "function":
            a = r.get("addr")
        elif root in ("sink", "source", "guard"):
            a = r.get("function")
        else:
            raise EvalError(f"chain selector must be function/sink/source/guard, not {root!r}")
        if a is not None:
            out.add(a)
    return out


def evaluate(query: ast.Query, ctx: Context) -> dict[str, Any]:
    if isinstance(query, ast.ChainQuery):
        from hexql.query.chain import run_chain

        maxhops = next((c.n for c in query.clauses if isinstance(c, ast.Maxhops)), 8)
        k = next((c.n for c in query.clauses if isinstance(c, ast.Limit)), 1)
        starts = _selector_functions(ctx, query.src)
        targets = _selector_functions(ctx, query.dst)
        avoid: set[int] = set()
        for c in query.clauses:
            if isinstance(c, ast.Avoiding):
                avoid |= _selector_functions(ctx, c.expr)
        return run_chain(ctx, starts, targets, maxhops, k, frozenset(avoid))

    fq: ast.FilterQuery = query

    root = _return_root(fq)
    ent = get_entity(root)
    if ent is None:
        raise EvalError(f"unknown return type {root!r}")

    # T2 escalation runs BEFORE filtering so a filter/order on a resolved T2 field (tainted,
    # int_overflow_risk, size_arith, dest_kind, use_after_free, ...) sees the resolved value, not
    # the pre-slice default. rank_with_taint slices the top-K for taint; resolve_struct_facts adds
    # the cheap structural facts across ALL size-bearing sinks (honest whole-set coverage, §6.7).
    if root == "sink" and getattr(ctx, "escalate", False):
        ctx.rank_with_taint()
        ctx.resolve_struct_facts()

    has_limit = any(isinstance(c, ast.Limit) for c in fq.clauses)
    rows = _plan_rows(ctx, root, fq.expr, has_limit)

    group_by = next((c for c in fq.clauses if isinstance(c, ast.GroupBy)), None)
    if group_by is not None:
        buckets: dict[str, int] = {}
        for r in rows:
            label = str(_scalar_of(ctx, root, r, group_by.path))
            buckets[label] = buckets.get(label, 0) + 1
        out_rows = sorted(({"label": k, "count": v} for k, v in buckets.items()),
                          key=lambda d: (-d["count"], d["label"]))
        return {"type": "aggregate", "count": len(out_rows), "rows": out_rows,
                "coverage": getattr(ctx, "coverage", {})}

    order_by = next((c for c in fq.clauses if isinstance(c, ast.OrderBy)), None)
    if order_by is not None:
        keyed = [(_scalar_of(ctx, root, r, order_by.path), r) for r in rows]
        keyed.sort(key=lambda kr: _sort_key(kr[0]), reverse=(order_by.order == "desc"))
        rows = [r for _, r in keyed]
    elif root == "sink":
        # default triage order: highest score first (DESIGN_V2 §8.5)
        rows = sorted(rows, key=lambda r: r.get("score", 0), reverse=True)

    limit = next((c for c in fq.clauses if isinstance(c, ast.Limit)), None)
    total = len(rows)
    if limit is not None:
        rows = rows[: limit.n]

    out = {
        "type": root,
        "count": total,
        "returned": len(rows),
        "coverage": getattr(ctx, "coverage", {}),
        "items": [_item(root, ent, r) for r in rows],
    }
    if getattr(ctx, "names_recovered", 0):   # transparency: names restored (ref sibling / fid db)
        out["names_recovered"] = ctx.names_recovered
    return out


def _plan_rows(ctx: Context, root: str, expr: ast.Expr | None, has_limit: bool) -> list[dict]:
    """Predicate pushdown + fan-out guard for sink T2 queries (DESIGN_V2 §4.7)."""
    all_rows = ctx.rows(root)
    if expr is None:
        return list(all_rows)
    if root != "sink" or not _expr_has_t2(expr):
        return [r for r in all_rows if _eval_expr(ctx, root, r, expr)]

    terms = _flatten_conj(expr)
    if terms is None:                      # Or/Not around T2 — no pushdown; guard on all
        if not has_limit and len(all_rows) > MAX_T2_FANOUT:
            raise FanoutError(plan_explain_from(len(all_rows), all_rows, [], has_limit))
        return [r for r in all_rows if _eval_expr(ctx, root, r, expr)]

    t1 = [t for t in terms if not _path_is_t2(t.path)]
    t2 = [t for t in terms if _path_is_t2(t.path)]
    candidates = [r for r in all_rows if all(_eval_qualifier(ctx, root, r, t) for t in t1)]
    if not has_limit and len(candidates) > MAX_T2_FANOUT:
        raise FanoutError(plan_explain_from(len(candidates), candidates, t2, has_limit))
    return [r for r in candidates if all(_eval_qualifier(ctx, root, r, t) for t in t2)]


def _distinct_arg_indices(t2_terms: list[ast.Qualifier]) -> int:
    idx: set[int] = set()
    for q in t2_terms:
        for s in q.path.segs:
            if isinstance(s, ast.Index):
                idx.add(s.i)
    return max(1, len(idx))


def plan_explain_from(candidates_after_t1: int, candidates: list[dict],
                      t2_terms: list[ast.Qualifier], has_limit: bool) -> dict:
    slices = candidates_after_t1 * _distinct_arg_indices(t2_terms) if t2_terms else 0
    return {
        "candidates_after_t1": candidates_after_t1,
        "t2_slices_required": slices,
        "fanout_cap": MAX_T2_FANOUT,
        "would_refuse": bool(slices > MAX_T2_FANOUT and not has_limit),
    }


def plan_explain(ctx: Context, query: ast.Query) -> dict:
    """Dry-run cost accounting without running the T2 work (POST /explain, §4.7)."""
    if isinstance(query, ast.ChainQuery):
        return {"type": "chain", "note": "chain cost is call-graph BFS (T1)"}
    fq: ast.FilterQuery = query
    root = _return_root(fq)
    has_limit = any(isinstance(c, ast.Limit) for c in fq.clauses)
    if root != "sink" or fq.expr is None or not _expr_has_t2(fq.expr):
        n = len([r for r in ctx.rows(root)
                 if fq.expr is None or _eval_expr(ctx, root, r, fq.expr)])
        return {"candidates_after_t1": n, "t2_slices_required": 0,
                "fanout_cap": MAX_T2_FANOUT, "would_refuse": False}
    terms = _flatten_conj(fq.expr)
    if terms is None:
        rows = ctx.rows("sink")
        return plan_explain_from(len(rows), rows, [], has_limit)
    t1 = [t for t in terms if not _path_is_t2(t.path)]
    t2 = [t for t in terms if _path_is_t2(t.path)]
    candidates = [r for r in ctx.rows("sink") if all(_eval_qualifier(ctx, "sink", r, t) for t in t1)]
    return plan_explain_from(len(candidates), candidates, t2, has_limit)


def _sort_key(v: Any):
    # None sorts last regardless of direction; ints and strings compared within type.
    if v is None:
        return (2, 0)
    if isinstance(v, (int, float)):
        return (0, v)
    return (1, str(v).lower())
