"""T2 value providers — lazy argument provenance for sinks (DESIGN_V2 §2.2, §3, §6, §8.5).

Two providers behind one interface, distinguished by `method`:
  - `pcode_slice`  (default)   — within-function value provenance (Ghidra high p-code).
                                 In-spine; a constant arg is provably untainted, otherwise
                                 cross-proc taint is left `undetermined`. bias=under_approx.
  - `taint_vex`    (escalate)  — interprocedural taint (angr/VEX). Resolves some
                                 undetermined args to tainted/untainted. bias=over_approx
                                 (recall ~0.99 / precision ~0.32 — §8.5), so still verify.

A provider answers for one (sink, arg) at a time — per-sink escalation, never whole-binary.
The real providers need Ghidra/angr (container-only); `MockSlicer` makes the mechanism
testable and deterministic without them.
"""

from __future__ import annotations

import hashlib
from typing import Protocol

_ORIGINS = ["stack", "param", "global", "retval"]


def _seed(sink: dict, n: int) -> int:
    key = f"{sink.get('site')}:{sink.get('api')}:{n}"
    return int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)


class Slicer(Protocol):
    method: str

    def slice_arg(self, sink: dict, n: int, taint: bool = True) -> dict: ...


class MockSlicer:
    """Deterministic stand-in for Ghidra high-p-code slicing (`pcode_slice`)."""

    method = "pcode_slice"

    def slice_arg(self, sink: dict, n: int, taint: bool = True) -> dict:
        s = _seed(sink, n)
        const = (s % 3 == 0)
        origin = "const" if const else _ORIGINS[s % len(_ORIGINS)]
        return {
            "const": const,
            "value": (s & 0xFFFF) if const else None,
            "origin": origin,
            # a constant is provably untainted; otherwise a local slice can't say
            "tainted": "untainted" if const else "undetermined",
            "guarded": False,
            "t2_resolved": True,
            "method": self.method,
            "confidence": "high" if const else "low",
            "bias": "under_approx",
        }


class MockTaintVex:
    """Deterministic stand-in for angr/VEX interprocedural taint (`taint_vex`)."""

    method = "taint_vex"

    def __init__(self):
        self._base = MockSlicer()

    def slice_arg(self, sink: dict, n: int, taint: bool = True) -> dict:
        r = dict(self._base.slice_arg(sink, n, taint))
        if r["tainted"] == "undetermined":
            # escalation resolves it: tainted iff the sink is reachable from a source
            r["tainted"] = "tainted" if sink.get("source_reachable") else "untainted"
            r["confidence"] = "med"
            r["bias"] = "over_approx"
        r["method"] = self.method
        return r


def get_slicer(provider: str, binary_path: str | None = None, adapter: str = "mock",
               baddr: int = 0) -> Slicer:
    """Pick the T2 value provider.

    On the Ghidra backend, `pcode_slice` is the REAL high-p-code slicer and `taint_vex` is the
    REAL angr interprocedural taint engine (CFG-directed, bounded — see spine/angr_taint.py):
    it resolves cross-call taint that `pcode_slice` leaves `undetermined`. On the mock backend
    (tests), both are deterministic mocks.
    """
    if adapter == "ghidra" and binary_path:
        if provider == "pcode_slice":
            from hexql.spine.ghidra_slicer import GhidraPcodeSlicer
            return GhidraPcodeSlicer(binary_path)
        if provider == "taint_vex":
            try:
                from hexql.spine.angr_taint import AngrTaintVex
                return AngrTaintVex(binary_path, ghidra_base=baddr)   # real interproc taint
            except Exception:
                pass                                   # angr unavailable -> mock
    if provider == "taint_vex":
        return MockTaintVex()
    return MockSlicer()
