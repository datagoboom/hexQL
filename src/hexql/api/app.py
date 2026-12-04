"""FastAPI app: /analyze /status /binaries /query /read (DESIGN_V2 §3.3).

Phase 0 endpoints. The service process owns the FactStore and the JobManager.
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from hexql import __version__, config
from hexql.api.jobs import JobManager
from hexql.query import QueryError, explain_query, run_query
from hexql.readback import read_back
from hexql.store import Annotation, AnnotationStore, FactStore


class AnalyzeRequest(BaseModel):
    filename: str  # a name inside the inbox volume


class QueryRequest(BaseModel):
    binary: str    # sha256 (the TARGET, in diff context)
    q: str
    escalate: bool = False   # T2 provider: pcode_slice (default) -> taint_vex (angr)
    base: str | None = None  # diff context (§6.1): enables the `delta` root vs this base
    ref: str | None = None   # name-transfer source (§P6): recover stripped names from this ref
    fid: str | None = None   # function-ID database to recover stripped names from (§P6 fiddb)


class RecoverRequest(BaseModel):
    target: str      # sha256 of the stripped binary
    reference: str   # sha256 of a symboled reference (sibling build / un-stripped release)


class DiffRequest(BaseModel):
    base: str      # sha256 of the older version
    target: str    # sha256 of the newer version


class LineageReleaseModel(BaseModel):
    binary: str    # sha256
    release: str   # declared version label, e.g. "1.10.0"


class LineageRequest(BaseModel):
    name: str
    releases: list[LineageReleaseModel]   # ordered oldest -> newest


class FidBuildRequest(BaseModel):
    name: str                 # database name, e.g. "glibc" / "msvcrt-14"
    references: list[str]     # sha256 of symboled reference binaries to ingest


class ReadRequest(BaseModel):
    binary: str
    addr: int
    level: str = "asm"
    length: int = 64   # only used by the `bytes` rung


class AnnotateRequest(BaseModel):
    binary: str
    addr: int
    text: str
    length: int = 0
    kind: str = "label"
    tags: list[str] = []
    author: str = "agent"
    confidence: str = "med"
    evidence: str | None = None


class AnnotationPatch(BaseModel):
    addr: int | None = None
    length: int | None = None
    kind: str | None = None
    text: str | None = None
    tags: list[str] | None = None
    author: str | None = None
    confidence: str | None = None
    evidence: str | None = None


def _safe_inbox_path(inbox_dir: str, filename: str) -> str:
    """Constrain `filename` to the inbox volume — no `../` escape (§3.3)."""
    if not filename or filename != os.path.basename(filename):
        raise HTTPException(400, detail="filename must be a bare name inside /inbox")
    path = os.path.join(inbox_dir, filename)
    real = os.path.realpath(path)
    if os.path.commonpath([real, os.path.realpath(inbox_dir)]) != os.path.realpath(inbox_dir):
        raise HTTPException(400, detail="path escapes the inbox volume")
    if not os.path.isfile(real):
        raise HTTPException(404, detail=f"no such file in inbox: {filename}")
    return real


def create_app(cfg: config.Config | None = None) -> FastAPI:
    cfg = cfg or config.load()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        app.state.jobs.shutdown()

    app = FastAPI(title="hexQL", version=__version__, lifespan=lifespan)
    store = FactStore(cfg.store_dir)
    jobs = JobManager(cfg.store_dir, cfg.adapter, cfg.max_workers)
    os.makedirs(cfg.inbox_dir, exist_ok=True)

    annos = AnnotationStore(cfg.store_dir)

    app.state.cfg = cfg
    app.state.store = store
    app.state.jobs = jobs
    app.state.annos = annos

    def _require_binary(sha: str) -> None:
        if store.summary(sha) is None:
            raise HTTPException(404, detail=f"no analyzed binary {sha}")

    @app.get("/health")
    def health():
        return {"ok": True, "version": __version__, "adapter": cfg.adapter}

    @app.post("/analyze")
    def analyze(req: AnalyzeRequest):
        path = _safe_inbox_path(cfg.inbox_dir, req.filename)
        job = jobs.submit(path)
        return {"job_id": job.id, "state": job.state}

    @app.get("/status/{job_id}")
    def status(job_id: str):
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(404, detail="no such job")
        return {
            "job_id": job.id,
            "state": job.state,
            "sha256": job.sha256,
            "error": job.error,
            "result": job.result,
        }

    @app.get("/binaries")
    def binaries():
        return {
            "binaries": [
                {
                    "sha256": b.sha256,
                    "format": b.format,
                    "arch": b.arch,
                    "bits": b.bits,
                    "stripped": b.stripped,
                    "function_count": b.function_count,
                }
                for b in store.list_binaries()
            ]
        }

    @app.post("/query")
    def query(req: QueryRequest):
        try:
            return run_query(store, req.binary, req.q, escalate=req.escalate,
                             base=req.base, ref=req.ref, fid=req.fid)
        except QueryError as e:
            detail = {"error": str(e), "explain": e.payload} if e.payload else str(e)
            raise HTTPException(400, detail=detail) from e

    @app.post("/recover")
    def recover(req: RecoverRequest):
        _require_binary(req.target)
        _require_binary(req.reference)
        from hexql.vr.recover import recover_names
        names = recover_names(store, req.target, req.reference)
        return {"target": req.target, "reference": req.reference,
                "names_recovered": len(names),
                "sample": [{"addr": a, "name": v["name"], "method": v["method"]}
                           for a, v in list(names.items())[:20]]}

    @app.post("/fid/build")
    def fid_build(req: FidBuildRequest):
        """Build/extend a reusable function-ID database from symboled references (§P6 fiddb).
        Accumulates across calls — ingest several glibc/msvcrt builds into one database."""
        from hexql.vr.fiddb import build_sigdb
        if not req.references:
            raise HTTPException(400, detail="need at least one reference binary")
        for sha in req.references:
            _require_binary(sha)
        existing = store.read_fiddb(req.name)
        new = build_sigdb(store, req.references)
        merged = {**new, **existing}              # first/earliest name for a hash wins (stable)
        meta = store.read_fiddb_meta(req.name)
        sources = sorted(set(meta.get("sources", [])) | set(req.references))
        store.write_fiddb(req.name, merged, sources)
        return {"name": req.name, "signatures": len(merged),
                "added": len(merged) - len(existing), "sources": sources}

    @app.get("/fid/{name}")
    def fid_info(name: str):
        meta = store.read_fiddb_meta(name)
        if not meta:
            raise HTTPException(404, detail=f"no function-ID database {name}")
        return {"name": meta.get("name", name), "signatures": meta.get("n", 0),
                "sources": meta.get("sources", [])}

    @app.post("/diff")
    def diff(req: DiffRequest):
        _require_binary(req.base)
        _require_binary(req.target)
        from hexql.vr.diff import get_diff
        d = get_diff(store, req.base, req.target)
        return {"base": req.base, "target": req.target, "diff_coverage": d["coverage"]}

    @app.post("/lineage")
    def lineage(req: LineageRequest):
        from hexql.vr.lineage import build_lineage
        if len(req.releases) < 2:
            raise HTTPException(400, detail="a lineage needs at least two releases")
        for r in req.releases:
            _require_binary(r.binary)
        releases = [(r.binary, r.release) for r in req.releases]
        store.write_lineage_def(req.name, releases)       # declared ordering is authoritative
        return build_lineage(store, releases)

    @app.get("/lineage/{name}")
    def get_lineage(name: str):
        from hexql.vr.lineage import build_lineage
        releases = store.read_lineage_def(name)
        if releases is None:
            raise HTTPException(404, detail=f"no lineage {name}")
        return build_lineage(store, releases)

    @app.post("/explain")
    def explain(req: QueryRequest):
        try:
            return explain_query(store, req.binary, req.q, escalate=req.escalate)
        except QueryError as e:
            raise HTTPException(400, detail=str(e)) from e

    @app.post("/read")
    def read(req: ReadRequest):
        _require_binary(req.binary)
        try:
            return read_back(store, req.binary, req.addr, req.level, length=req.length)
        except ValueError as e:
            raise HTTPException(400, detail=str(e)) from e

    # -- annotations (Phase 9c) ------------------------------------------------

    @app.post("/annotate")
    def annotate(req: AnnotateRequest):
        _require_binary(req.binary)
        try:
            a = annos.add(req.binary, Annotation(
                addr=req.addr, length=req.length, text=req.text, kind=req.kind,
                tags=req.tags, author=req.author, confidence=req.confidence,
                evidence=req.evidence))
        except ValueError as e:
            raise HTTPException(400, detail=str(e)) from e
        return annos.get(req.binary, a.id)

    @app.get("/annotations/{binary}")
    def list_annotations(binary: str):
        _require_binary(binary)
        return {"annotations": annos.list(binary)}

    @app.patch("/annotations/{binary}/{anno_id}")
    def patch_annotation(binary: str, anno_id: str, patch: AnnotationPatch):
        _require_binary(binary)
        fields = {k: v for k, v in patch.model_dump().items() if v is not None}
        try:
            ok = annos.update(binary, anno_id, **fields)
        except ValueError as e:
            raise HTTPException(400, detail=str(e)) from e
        if not ok:
            raise HTTPException(404, detail=f"no such annotation {anno_id}")
        return annos.get(binary, anno_id)

    @app.delete("/annotations/{binary}/{anno_id}")
    def delete_annotation(binary: str, anno_id: str):
        _require_binary(binary)
        if not annos.delete(binary, anno_id):
            raise HTTPException(404, detail=f"no such annotation {anno_id}")
        return {"deleted": anno_id}

    return app

