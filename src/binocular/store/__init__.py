"""Fact store — DuckDB, one file per binary, content-hash keyed (DESIGN_V2 §3.2).

The store is storage + indices + (later) a T2 memo cache. It is NOT the query engine.
"""

from binocular.store.anno import Annotation, AnnotationStore
from binocular.store.duck import FactStore

__all__ = ["Annotation", "AnnotationStore", "FactStore"]
