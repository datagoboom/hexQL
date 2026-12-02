"""recall@k over binocular's ranked sink output (DESIGN_V2 §8.5).

recall@k = |truth ∩ top-k(ranked)| / |truth| — of the real bug locations, how many the
agent would see in the first k ranked results. The axis binocular claims to win is not raw
recall but recall *with* honest coverage and zero silent misses (§6.4), so every case
carries its coverage verdict alongside the numbers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Hashable, Iterable

from binocular.query import run_query
from binocular.store import FactStore


def recall_at_k(ranked: list[Hashable], truth: set[Hashable],
                ks: Iterable[int] = (1, 5, 10)) -> dict[int, float]:
    if not truth:
        return {k: 0.0 for k in ks}
    out: dict[int, float] = {}
    for k in ks:
        topk = set(ranked[:k])
        out[k] = len(truth & topk) / len(truth)
    return out


@dataclass
class CaseResult:
    sha256: str
    n_sinks: int
    coverage: str
    recall: dict[int, float]


def evaluate_case(store: FactStore, sha256: str, truth_sites: set[int],
                  ks: Iterable[int] = (1, 5, 10, 20)) -> CaseResult:
    """Rank a binary's sinks (default score order) and score against known bug sites."""
    res = run_query(store, sha256, "sink")      # default = score-descending (§8.5)
    ranked = [it["refs"].get("addr") for it in res["items"]]
    return CaseResult(
        sha256=sha256, n_sinks=len(ranked),
        coverage=res.get("coverage", {}).get("overall", "?"),
        recall=recall_at_k(ranked, set(truth_sites), ks),
    )


def run_corpus(store: FactStore, corpus: list[dict[str, Any]],
               ks: Iterable[int] = (1, 5, 10, 20)) -> dict[str, Any]:
    """A corpus is [{"sha256": ..., "truth": [site, ...]}, ...] — binaries already analyzed.

    Returns per-case results + macro-averaged recall@k. The real corpus (Magma) is built by
    analyzing labeled binaries in the container, then mapping source-level labels to sink
    sites; this runner then needs no backend.
    """
    cases = [evaluate_case(store, c["sha256"], set(c["truth"]), ks) for c in corpus]
    ks = list(ks)
    macro = {k: (sum(c.recall[k] for c in cases) / len(cases) if cases else 0.0) for k in ks}
    return {
        "n_cases": len(cases),
        "macro_recall": macro,
        "cases": [c.__dict__ for c in cases],
        "ranking_version": _ranking_version(),
    }


def _ranking_version() -> str:
    from binocular.vr.ranking import RANKING_VERSION
    return RANKING_VERSION
