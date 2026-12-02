"""FastAPI app: /analyze /status /binaries /query /read (DESIGN_V2 §3.3).

Phase 0 endpoints. The service process owns the FactStore and the JobManager.
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from binocular import __version__, config
from binocular.api.jobs import JobManager
from binocular.query import QueryError, explain_query, run_query
from binocular.readback import read_back
from binocular.store import FactStore


class AnalyzeRequest(BaseModel):
    filename: str  # a name inside the inbox volume


class QueryRequest(BaseModel):
    binary: str    # sha256
    q: str
    escalate: bool = False   # T2 provider: pcode_slice (default) -> taint_vex (angr)


class ReadRequest(BaseModel):
    binary: str
    addr: int
    level: str = "asm"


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

    app = FastAPI(title="binocular", version=__version__, lifespan=lifespan)
    store = FactStore(cfg.store_dir)
    jobs = JobManager(cfg.store_dir, cfg.adapter, cfg.max_workers)
    os.makedirs(cfg.inbox_dir, exist_ok=True)

    app.state.cfg = cfg
    app.state.store = store
    app.state.jobs = jobs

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
            return run_query(store, req.binary, req.q, escalate=req.escalate)
        except QueryError as e:
            detail = {"error": str(e), "explain": e.payload} if e.payload else str(e)
            raise HTTPException(400, detail=detail) from e

    @app.post("/explain")
    def explain(req: QueryRequest):
        try:
            return explain_query(store, req.binary, req.q, escalate=req.escalate)
        except QueryError as e:
            raise HTTPException(400, detail=str(e)) from e

    @app.post("/read")
    def read(req: ReadRequest):
        if store.summary(req.binary) is None:
            raise HTTPException(404, detail=f"no analyzed binary {req.binary}")
        try:
            return read_back(store, req.binary, req.addr, req.level)
        except ValueError as e:
            raise HTTPException(400, detail=str(e)) from e

    return app

