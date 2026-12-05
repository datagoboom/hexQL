"""`chain` — call-graph path query (DESIGN_V2 §4.5).

Returns **existence + a shortest witness path** (and up to k shortest via `limit k`),
never the full (exponential) path set. Pure call-graph chaining is T1; feasibility
pruning is a deferred T2 research rung.

BFS over the callee graph yields paths in nondecreasing length, so the first k reached
targets are the k shortest. `maxhops` bounds depth; an explore cap guards against blowup
(the call-graph twin of the Phase 6 fan-out guard).
"""

from __future__ import annotations

from collections import deque
from typing import Any

from hexql.query.context import Context

_EXPLORE_CAP = 200_000


def k_shortest(ctx: Context, starts: set[int], targets: set[int],
               maxhops: int, k: int, avoid: frozenset[int] = frozenset()) -> list[list[int]]:
    """Up to k shortest simple paths (as function-addr lists) from any start to any target.

    `avoid` functions are *walls*: no returned path may include one. This powers the
    absence-detection query (§12) — `avoiding (guard.kind:authz)` yields only paths that
    cross no authz check, i.e. the unguarded ones. A start or target that is itself a wall
    cannot anchor an unguarded path."""
    if not starts or not targets:
        return []
    results: list[list[int]] = []
    seen: set[tuple[int, ...]] = set()
    dq: deque[list[int]] = deque([s] for s in starts if s not in avoid)
    explored = 0

    while dq and len(results) < k and explored < _EXPLORE_CAP:
        path = dq.popleft()
        explored += 1
        node = path[-1]
        if node in targets:
            key = tuple(path)
            if key not in seen:
                seen.add(key)
                results.append(path)
            continue                     # a target ends the path (shortest; don't extend)
        if len(path) - 1 >= maxhops:
            continue
        for ca in ctx.callee_addrs(node):
            if ca not in path and ca not in avoid:   # simple path, never through a wall
                dq.append(path + [ca])
    return results


def run_chain(ctx: Context, starts: set[int], targets: set[int],
              maxhops: int, k: int, avoid: frozenset[int] = frozenset()) -> dict[str, Any]:
    paths = k_shortest(ctx, starts, targets, maxhops, k, avoid)
    nodes = lambda p: [{"addr": a, "name": ctx.func_label(a)} for a in p]
    witness = nodes(paths[0]) if paths else []
    out: dict[str, Any] = {
        "type": "path",
        "exists": bool(paths),
        "hops": (len(paths[0]) - 1) if paths else None,
        "witness": witness,
        "paths": [nodes(p) for p in paths],
        "count": len(paths),
        "avoided": len(avoid),
        "coverage": getattr(ctx, "coverage", {}),
    }
    # Intra-function domination gap. `avoid` walls whole FUNCTIONS, so a sink-function that also
    # CONTAINS an avoided guard is walled off and silently credited as guarded — but at call-graph
    # granularity we cannot prove the guard *dominates* the sink (it may guard a different path in
    # that function). Rather than hide those reaches (a false "clean"), surface them: paths that
    # reach a guard-co-resident target crossing no OTHER guard. `exists`/`paths` stay strictly the
    # provably-unguarded set; `guard_coresident` is the undetermined remainder to confirm by
    # reading. A true block/dominator-level `avoiding` is the roadmap resolution.
    coresident = set(targets) & set(avoid)
    if coresident:
        undet = k_shortest(ctx, starts, coresident, maxhops, k, frozenset(avoid - coresident))
        undet = [p for p in undet if p[-1] in coresident]
        if undet:
            out["guard_coresident"] = {
                "note": "an avoided guard shares the sink's function; domination is undetermined "
                        "at function granularity — read the function to confirm the guard "
                        "dominates the sink's basic block.",
                "functions": sorted(coresident),
                "witness": nodes(undet[0]),
                "paths": [nodes(p) for p in undet],
                "count": len(undet),
            }
    return out
