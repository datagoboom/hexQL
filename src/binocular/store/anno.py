"""Annotation store — the agent's judgments, keyed to a binary's vaddr space (Phase 9a).

Separate writable DuckDB per binary (`<hash>.anno.ddb`), content-hash keyed exactly like the
fact store, so annotations auto-bind to their binary and survive re-analysis of identical
bytes. This is the INFERENCE layer: mutable, authored, confidence-carrying — kept physically
apart from the immutable fact `.ddb` so it can never contaminate derived facts (DESIGN_V2
§2.3; docs/ANNOTATIONS.md). An annotation is a *claim*, not a fact.
"""

from __future__ import annotations

import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

import duckdb

ANNO_SCHEMA_VERSION = 1

_KINDS = {"finding", "cleared", "hypothesis", "label", "question", "ref"}
_CONFIDENCE = {"low", "med", "high"}

_DDL = """
CREATE TABLE IF NOT EXISTS annotations (
    id VARCHAR PRIMARY KEY, addr UBIGINT, length UBIGINT, kind VARCHAR,
    text VARCHAR, tags VARCHAR[], author VARCHAR, confidence VARCHAR,
    evidence VARCHAR, created BIGINT, updated BIGINT, supersedes VARCHAR
);
CREATE INDEX IF NOT EXISTS idx_anno_addr ON annotations(addr);
"""

_COLS = ["id", "addr", "length", "kind", "text", "tags", "author",
         "confidence", "evidence", "created", "updated", "supersedes"]


@dataclass
class Annotation:
    addr: int
    text: str
    length: int = 0
    kind: str = "label"
    tags: list[str] = field(default_factory=list)
    author: str = "agent"
    confidence: str = "med"
    evidence: str | None = None
    id: str = ""
    created: int = 0
    updated: int = 0
    supersedes: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in _KINDS:
            raise ValueError(f"kind {self.kind!r} not in {sorted(_KINDS)}")
        if self.confidence not in _CONFIDENCE:
            raise ValueError(f"confidence {self.confidence!r} not in {sorted(_CONFIDENCE)}")
        if int(self.addr) < 0 or int(self.length) < 0:
            raise ValueError("addr and length must be non-negative")


class AnnotationStore:
    """One `<hash>.anno.ddb` per binary under `store_dir` (shared with the fact store)."""

    def __init__(self, store_dir: str):
        self.store_dir = store_dir
        os.makedirs(store_dir, exist_ok=True)

    def path_for(self, sha256: str) -> str:
        return os.path.join(self.store_dir, f"{sha256}.anno.ddb")

    def _connect(self, sha256: str) -> duckdb.DuckDBPyConnection:
        con = duckdb.connect(self.path_for(sha256))
        con.execute(_DDL)
        return con

    # -- write -------------------------------------------------------------------

    def add(self, sha256: str, anno: Annotation) -> Annotation:
        now = int(time.time())
        anno.id = anno.id or uuid.uuid4().hex
        anno.created = anno.created or now
        anno.updated = now
        con = self._connect(sha256)
        try:
            con.execute(
                f"INSERT INTO annotations ({','.join(_COLS)}) VALUES ({','.join(['?'] * len(_COLS))})",
                [getattr(anno, c) for c in _COLS],
            )
        finally:
            con.close()
        return anno

    def update(self, sha256: str, id: str, **fields: Any) -> bool:
        """Patch mutable fields of one annotation. Returns False if the id is unknown."""
        allowed = {"addr", "length", "kind", "text", "tags", "author", "confidence", "evidence"}
        bad = set(fields) - allowed
        if bad:
            raise ValueError(f"cannot update {sorted(bad)}")
        if "kind" in fields and fields["kind"] not in _KINDS:
            raise ValueError(f"kind {fields['kind']!r} invalid")
        if "confidence" in fields and fields["confidence"] not in _CONFIDENCE:
            raise ValueError(f"confidence {fields['confidence']!r} invalid")
        if not fields:
            return True
        sets = ", ".join(f"{k} = ?" for k in fields) + ", updated = ?"
        con = self._connect(sha256)
        try:
            cur = con.execute(
                f"UPDATE annotations SET {sets} WHERE id = ?",
                [*fields.values(), int(time.time()), id],
            )
            return cur.fetchall() is not None and self._exists(con, id)
        finally:
            con.close()

    def supersede(self, sha256: str, id: str, anno: Annotation) -> Annotation:
        """Record a revision: the new annotation points back at `id` (history preserved)."""
        anno.supersedes = id
        return self.add(sha256, anno)

    def delete(self, sha256: str, id: str) -> bool:
        con = self._connect(sha256)
        try:
            existed = self._exists(con, id)
            con.execute("DELETE FROM annotations WHERE id = ?", [id])
            return existed
        finally:
            con.close()

    @staticmethod
    def _exists(con: duckdb.DuckDBPyConnection, id: str) -> bool:
        return con.execute("SELECT 1 FROM annotations WHERE id = ? LIMIT 1", [id]).fetchone() is not None

    # -- read --------------------------------------------------------------------

    def get(self, sha256: str, id: str) -> dict | None:
        con = self._connect(sha256)
        try:
            row = con.execute(
                f"SELECT {','.join(_COLS)} FROM annotations WHERE id = ?", [id]
            ).fetchone()
            return dict(zip(_COLS, row)) if row else None
        finally:
            con.close()

    def list(self, sha256: str) -> list[dict]:
        """All annotations for a binary, oldest first. Empty if the store doesn't exist yet."""
        if not os.path.exists(self.path_for(sha256)):
            return []
        con = self._connect(sha256)
        try:
            rows = con.execute(
                f"SELECT {','.join(_COLS)} FROM annotations ORDER BY created, id"
            ).fetchall()
            return [_normalize(dict(zip(_COLS, r))) for r in rows]
        finally:
            con.close()


def _normalize(row: dict) -> dict:
    """DuckDB returns LIST as a python list already; guard None -> []."""
    row["tags"] = list(row.get("tags") or [])
    return row
