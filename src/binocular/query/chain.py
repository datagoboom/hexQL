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

from binocular.query.context import Context

_EXPLORE_CAP = 200_000


def k_shortest(ctx: Context, starts: set[int], targets: set[int],
               maxhops: int, k: int) -> list[list[int]]:
    """Up to k shortest simple paths (as function-addr lists) from any start to any target."""
    if not starts or not targets:
        return []
    results: list[list[int]] = []
    seen: set[tuple[int, ...]] = set()
    dq: deque[list[int]] = deque([s] for s in starts)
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
            if ca not in path:           # simple path (no cycles)
                dq.append(path + [ca])
    return results


def run_chain(ctx: Context, starts: set[int], targets: set[int],
              maxhops: int, k: int) -> dict[str, Any]:
    paths = k_shortest(ctx, starts, targets, maxhops, k)
    nodes = lambda p: [{"addr": a, "name": ctx.func_label(a)} for a in p]
    witness = nodes(paths[0]) if paths else []
    return {
        "type": "path",
        "exists": bool(paths),
        "hops": (len(paths[0]) - 1) if paths else None,
        "witness": witness,
        "paths": [nodes(p) for p in paths],
        "count": len(paths),
        "coverage": getattr(ctx, "coverage", {}),
    }
