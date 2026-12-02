"""Phase 9a/9b — AnnotationStore CRUD + query integration (docs/ANNOTATIONS.md)."""

import pytest

from binocular.hashing import sha256_file
from binocular.query import run_query
from binocular.spine.mock import MockSpineAdapter
from binocular.store import Annotation, AnnotationStore, FactStore

SHA = "a" * 64


@pytest.fixture
def store(tmp_path):
    return AnnotationStore(str(tmp_path))


# ---- 9b: query integration --------------------------------------------------

@pytest.fixture
def fact_and_anno(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    store_dir = str(tmp_path / "store")
    FactStore(store_dir).write(MockSpineAdapter().analyze(str(binp), sha))
    anno = AnnotationStore(store_dir)
    # main @ 0x401000 (holds the memcpy/strcpy sinks); annotate inside it
    anno.add(sha, Annotation(addr=0x401000, length=8, text="palette overread, attacker len",
                             kind="finding", tags=["overflow", "attacker-controlled"],
                             author="human:andrew", confidence="high"))
    anno.add(sha, Annotation(addr=0x401004, text="reviewed, benign", kind="cleared",
                             tags=["safe"], author="agent:sess1", confidence="med"))
    return FactStore(store_dir), sha


def aq(fact_and_anno, text):
    store, sha = fact_and_anno
    return run_query(store, sha, text)


def test_annotation_entity_loads(fact_and_anno):
    assert aq(fact_and_anno, "annotation")["count"] == 2


def test_fulltext_match(fact_and_anno):
    assert aq(fact_and_anno, 'annotation.text ~ "overread"')["count"] == 1
    assert aq(fact_and_anno, 'annotation.text ~ "benign"')["count"] == 1
    assert aq(fact_and_anno, 'annotation.text ~ "nonesuch"')["count"] == 0


def test_tag_membership_and_kind(fact_and_anno):
    assert aq(fact_and_anno, "annotation.tags:overflow")["count"] == 1
    assert aq(fact_and_anno, "annotation.tags:safe")["count"] == 1
    assert aq(fact_and_anno, "annotation.kind:finding")["count"] == 1
    assert aq(fact_and_anno, "annotation.kind:cleared")["count"] == 1


def test_function_annotations_relation(fact_and_anno):
    # exactly one function (main) contains the annotations
    assert aq(fact_and_anno, "function function.annotations")["count"] == 1


def test_triage_frontier(fact_and_anno):
    # sinks live in main (memcpy, strcpy), sub_1 (system), sub_2 (printf) -> 4 total.
    # main is annotated; the frontier is the sinks in un-annotated functions.
    total = aq(fact_and_anno, "sink")["count"]
    reviewed = aq(fact_and_anno, "sink.function.annotations")["count"]
    frontier = aq(fact_and_anno, "not sink.function.annotations")["count"]
    assert total == 4 and reviewed == 2 and frontier == 2


def test_annotation_to_function(fact_and_anno):
    assert aq(fact_and_anno, "annotation.function.name:main")["count"] == 2


def test_add_and_get(store):
    a = store.add(SHA, Annotation(addr=0x401000, length=16, text="palette overread",
                                  kind="finding", tags=["overflow", "attacker-controlled"],
                                  author="agent:sess1", confidence="high"))
    assert a.id and a.created and a.updated
    got = store.get(SHA, a.id)
    assert got["addr"] == 0x401000 and got["length"] == 16
    assert got["kind"] == "finding" and got["confidence"] == "high"
    assert set(got["tags"]) == {"overflow", "attacker-controlled"}


def test_list_is_per_binary_and_empty_before_write(store):
    assert store.list(SHA) == []                      # no store file yet
    store.add(SHA, Annotation(addr=0x10, text="one"))
    store.add(SHA, Annotation(addr=0x20, text="two"))
    assert len(store.list(SHA)) == 2
    assert store.list("b" * 64) == []                 # a different binary is isolated


def test_update(store):
    a = store.add(SHA, Annotation(addr=0x10, text="maybe a bug", kind="hypothesis",
                                  confidence="low"))
    assert store.update(SHA, a.id, kind="finding", confidence="high", tags=["uaf"])
    got = store.get(SHA, a.id)
    assert got["kind"] == "finding" and got["confidence"] == "high" and got["tags"] == ["uaf"]
    assert got["updated"] >= got["created"]
    assert store.update(SHA, "nope", text="x") is False


def test_delete(store):
    a = store.add(SHA, Annotation(addr=0x10, text="tmp"))
    assert store.delete(SHA, a.id) is True
    assert store.get(SHA, a.id) is None
    assert store.delete(SHA, a.id) is False


def test_supersede_preserves_history(store):
    a = store.add(SHA, Annotation(addr=0x10, text="first pass", kind="hypothesis"))
    b = store.supersede(SHA, a.id, Annotation(addr=0x10, text="confirmed", kind="finding"))
    assert b.supersedes == a.id
    ids = {r["id"] for r in store.list(SHA)}
    assert a.id in ids and b.id in ids               # history kept, not overwritten


def test_validation():
    with pytest.raises(ValueError):
        Annotation(addr=0x10, text="x", kind="bogus")
    with pytest.raises(ValueError):
        Annotation(addr=0x10, text="x", confidence="certain")
    with pytest.raises(ValueError):
        Annotation(addr=-1, text="x")
