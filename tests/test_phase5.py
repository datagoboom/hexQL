"""Phase 5: default sink ranking + recall@k harness mechanics (via the mock).

Real recall numbers require the container over a labeled corpus (Magma); this proves the
ranking function and the harness math are correct and wired.
"""

from __future__ import annotations

import pytest

from hexql.bench import evaluate_case, recall_at_k, run_corpus
from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore


@pytest.fixture
def store_sha(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    store = FactStore(str(tmp_path / "store"))
    store.write(ents)
    return store, sha


# ---- recall@k math ----------------------------------------------------------

def test_recall_at_k_math():
    ranked = [10, 20, 30, 40]
    truth = {10, 30}
    r = recall_at_k(ranked, truth, ks=(1, 2, 3, 4))
    assert r[1] == 0.5 and r[2] == 0.5 and r[3] == 1.0 and r[4] == 1.0
    assert recall_at_k(ranked, set(), ks=(1,))[1] == 0.0


# ---- ranking ----------------------------------------------------------------

def test_default_order_is_score_desc(store_sha):
    store, sha = store_sha
    items = run_query(store, sha, "sink")["items"]
    scores = [it["fields"]["score"] for it in items]
    assert scores == sorted(scores, reverse=True)
    assert all(s > 0 for s in scores)


def test_severity_prior_is_deterministic():
    # Hold the function context fixed: category prior alone must order CMD_EXEC > MEM_ALLOC.
    from hexql.vr.ranking import score_sink
    func = {"canary": True, "maxbuf": 0, "entry_distance": 3}
    base = {"reachable": True, "source_reachable": True, "confidence": "high",
            "unbounded": False}
    cmd = score_sink({**base, "category": "CMD_EXEC"}, func)
    alloc = score_sink({**base, "category": "MEM_ALLOC"}, func)
    assert cmd > alloc


def test_source_reachable_annotation(store_sha):
    store, sha = store_sha
    # every sink's function is reachable from main, which holds the recv() source
    assert run_query(store, sha, "sink.source_reachable")["count"] == 4


# ---- harness integration ----------------------------------------------------

def test_evaluate_case_and_corpus(store_sha):
    store, sha = store_sha
    system_site = run_query(store, sha, "sink.category:CMD_EXEC")["items"][0]["refs"]["addr"]

    res = evaluate_case(store, sha, {system_site}, ks=(1, 4))
    assert res.n_sinks == 4
    assert res.coverage == "partial"   # 1 unresolved indirect call in the mock caps full->partial (§6.4)
    assert res.recall[4] == 1.0           # the real sink is within the full ranking

    corpus = run_corpus(store, [{"sha256": sha, "truth": [system_site]}], ks=(1, 4))
    assert corpus["n_cases"] == 1
    assert corpus["macro_recall"][4] == 1.0
    assert corpus["ranking_version"]
