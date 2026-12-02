"""Benchmark harness (DESIGN_V2 §8.5).

binocular is ranked retrieval, so it's evaluated as such: recall@k on a labeled bug
corpus (Magma or equivalent). The harness is decoupled from the backend — it scores any
ranked list against ground truth — so the math runs in-process (tested via the mock); the
real recall numbers come from running the container over a labeled corpus (`run_corpus`).
"""

from binocular.bench.harness import evaluate_case, recall_at_k, run_corpus

__all__ = ["evaluate_case", "recall_at_k", "run_corpus"]
