"""Regression: list_binaries() must ignore sidecar files that end in .ddb (the annotation
store `<sha>.anno.ddb`) instead of querying bininfo on them and 500ing /binaries."""
from __future__ import annotations

import os

from hexql.hashing import sha256_file
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore


def test_list_binaries_ignores_sidecars(tmp_path):
    store = FactStore(str(tmp_path / "store"))
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    store.write(MockSpineAdapter().analyze(str(binp), sha))

    # sidecars / strays that also end in .ddb (or look ddb-ish) must not be treated as binaries
    open(os.path.join(store.store_dir, f"{sha}.anno.ddb"), "w").close()
    open(os.path.join(store.store_dir, "notasha.ddb"), "w").close()
    open(os.path.join(store.store_dir, f"{sha}.t2.json"), "w").close()

    bins = store.list_binaries()                 # must not raise
    assert [b.sha256 for b in bins] == [sha]
