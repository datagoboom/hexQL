"""VR enrichment: compute sinks, sources, and coverage from structural facts.

The join (DESIGN_V2 §6.1): a sink is a CALL xref whose target is a dangerous import.
This is algorithmic; the dangerousness comes from the frozen dictionary (§2.1, §6.2).
Every sink carries method/confidence/bias (§2.3). `tainted` is tri-state and stays
`undetermined` in Phase 3 — structural enumeration can't prove value taint (that is the
Phase 6 T2 `pcode_slice`/`taint_vex` refinement).
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from typing import Any

from binocular.vr.dictionary import DICT_VERSION, SINKS, SOURCES, is_dangerous

# structural barrier/sanitizer APIs (§6.5): a length-bounded call on the path is a
# candidate barrier. Detection under-approximates (can miss a custom check).
_BARRIER_APIS = {"strncpy", "snprintf", "strlcpy", "strlcat", "strncat", "strnlen"}


def _containing(addrs: list[int], by_addr: dict[int, dict], site: int) -> dict | None:
    i = bisect.bisect_right(addrs, site) - 1
    if i >= 0:
        f = by_addr[addrs[i]]
        if f["addr"] <= site < f["addr"] + (f.get("size") or 0):
            return f
    return None


def enrich(rows: dict[str, list[dict]], binary: dict) -> dict[str, Any]:
    funcs = rows.get("function", [])
    imports = rows.get("import", [])
    xrefs = rows.get("xref", [])

    addrs = sorted(f["addr"] for f in funcs)
    func_by_addr = {f["addr"]: f for f in funcs}
    imp_by_addr = {im["addr"]: im for im in imports if im.get("addr")}

    # augment imports: callsites + dangerous (powers `import.dangerous order_by callsites`)
    callsites: dict[int, int] = defaultdict(int)
    for x in xrefs:
        if x["type"] == "call" and x["dst"] in imp_by_addr:
            callsites[x["dst"]] += 1
    for im in imports:
        im["callsites"] = callsites.get(im.get("addr"), 0)
        im["dangerous"] = is_dangerous(im["name"])

    # per-function set of called API names (for structural barrier detection)
    func_apis: dict[int, set[str]] = defaultdict(set)
    for x in xrefs:
        if x["type"] == "call" and x["dst"] in imp_by_addr:
            fn = _containing(addrs, func_by_addr, x["src"])
            if fn:
                func_apis[fn["addr"]].add(imp_by_addr[x["dst"]]["name"])

    sinks: list[dict] = []
    sources: list[dict] = []
    for x in xrefs:
        if x["type"] != "call":
            continue
        im = imp_by_addr.get(x["dst"])
        if im is None:
            continue
        name, site = im["name"], x["src"]
        fn = _containing(addrs, func_by_addr, site)
        fn_addr = fn["addr"] if fn else None
        reachable = bool(fn and fn.get("reachable"))
        barriers = len(func_apis.get(fn_addr, set()) & _BARRIER_APIS) if fn_addr else 0

        for aoi in SINKS.get(name, []):
            sinks.append({
                "id": len(sinks), "category": aoi.category, "api": name,
                "subtype": aoi.meaning, "site": site, "function": fn_addr,
                "arg_of_interest": aoi.n, "unbounded": aoi.unbounded,
                "method": "import_xref", "confidence": "high", "bias": "exact",
                "reachable": reachable, "tainted": "undetermined",
                "barriers": barriers, "has_barrier": barriers > 0,
            })
        if name in SOURCES:
            sources.append({
                "id": len(sources), "category": SOURCES[name], "api": name,
                "site": site, "function": fn_addr, "reachable": reachable,
            })

    coverage = _coverage(binary, funcs)
    return {"sink": sinks, "source": sources, "coverage": [coverage]}


def _coverage(binary: dict, funcs: list[dict]) -> dict:
    stripped = bool(binary.get("stripped"))
    static = bool(binary.get("static"))
    entropy = float(binary.get("entropy") or 0.0)
    signatures = "none"        # FID application is a Ghidra-side step (coded, not in mock)
    indirect_total = sum(int(f.get("indirect_calls") or 0) for f in funcs)
    indirect_resolved = 0
    packed = entropy > 7.2

    reasons: list[str] = []
    if packed:
        overall = "low"
        reasons.append("high entropy — possibly packed; static enumeration unreliable")
    elif static and signatures == "none":
        # inlined libc: dangerous-API sinks have no import to join against (§6.1) and are
        # invisible until FunctionID signatures re-label them. A '0 sinks' result here means
        # "couldn't see", not "clean".
        overall = "low"
        reasons.append("statically linked, no signatures applied — inlined libc sinks "
                       "are not visible; sink inventory is unreliable")
    elif stripped and signatures == "none":
        overall = "partial"
        reasons.append("stripped local symbols, no signatures applied")
    else:
        overall = "full"
    if indirect_total > indirect_resolved:
        reasons.append(f"{indirect_total - indirect_resolved} indirect calls unresolved")

    return {
        "overall": overall, "linkage": "static" if static else "dynamic",
        "symbols": "stripped" if stripped else "present", "signatures": signatures,
        "indirect_total": indirect_total, "indirect_resolved": indirect_resolved,
        "packed": packed, "dict_version": DICT_VERSION, "reasons": reasons,
    }
