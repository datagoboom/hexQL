"""Default sink ranking score — the triage product (DESIGN_V2 §8.5).

The agent consumes top-k, so the *default order* of sinks is where triage intelligence
lives. This composes the signals binocular already computes into a single 0–100 score.
It is a **named, versioned, tunable artifact** on par with the dictionary — tune `WEIGHTS`
and bump `RANKING_VERSION`; the eval harness (binocular.bench) measures the effect.

Deliberately simple and transparent (no learned model — §2.1). Barrier-absence and proven
value-taint are not yet inputs; they fold in with Phase 3 barriers and the Phase 6 slicer.
"""

from __future__ import annotations

RANKING_VERSION = "2026-12-02b"

# category severity priors
_CATEGORY = {
    "CMD_EXEC": 30, "CODE_EXEC": 30, "FORMAT_STRING": 25, "MEM_COPY": 25,
    "DESERIALIZE": 25, "MEM_FREE": 18, "RAW_SYSCALL": 15, "INT_ARITH": 12,
    "PATH": 12, "MEM_ALLOC": 10, "CRYPTO_WEAK": 10,
}

WEIGHTS = {
    "reachable": 20,          # in code reachable from an entry (dead-code filter)
    "source_reachable": 20,   # reachable from untrusted input — the core VR signal
    "unbounded": 10,          # no size argument (strcpy/gets/sprintf)
    "confidence_high": 10,
    "confidence_med": 5,
    "no_canary": 8,           # containing function lacks a stack canary
    "big_buffer": 7,          # containing function has a >=256B local buffer
    "entry_proximity": 10,    # closeness to an entry (scaled by entry_distance)
    # T2 taint-assist (§T*): only the sinks escalated by rank_with_taint carry resolved
    # `tainted`/`guarded`; an undetermined sink gets neither, keeping its structural score.
    "taint_proven": 30,       # attacker data proven to reach the dangerous arg — the signal
    "taint_absent": -25,      # proven NOT attacker-controlled (const/untainted) — demote
    "guarded": -15,           # a bounds/size check dominates the sink — demote
}


def score_sink(sink: dict, func: dict | None) -> int:
    """0–100 triage score. `func` is the containing function row (may be None)."""
    s = _CATEGORY.get(sink.get("category", ""), 10)
    if sink.get("reachable"):
        s += WEIGHTS["reachable"]
    if sink.get("source_reachable"):
        s += WEIGHTS["source_reachable"]
    if sink.get("unbounded"):
        s += WEIGHTS["unbounded"]
    conf = sink.get("confidence")
    s += WEIGHTS["confidence_high"] if conf == "high" else (
        WEIGHTS["confidence_med"] if conf == "med" else 0)
    tainted = sink.get("tainted")            # tri-state; "undetermined" leaves score untouched
    if tainted == "tainted":
        s += WEIGHTS["taint_proven"]
    elif tainted == "untainted":
        s += WEIGHTS["taint_absent"]
    if sink.get("guarded"):
        s += WEIGHTS["guarded"]
    if func is not None:
        if func.get("canary") is False:
            s += WEIGHTS["no_canary"]
        if (func.get("maxbuf") or 0) >= 256:
            s += WEIGHTS["big_buffer"]
        d = func.get("entry_distance")
        if d is not None:
            s += max(0, WEIGHTS["entry_proximity"] - int(d))
    return max(0, min(100, s))
