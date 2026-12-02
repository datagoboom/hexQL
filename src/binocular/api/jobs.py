"""Async analysis jobs, run in isolated worker subprocesses (DESIGN_V2 §3.3).

The API process never runs Ghidra/angr itself: it submits `analyze_job` to a
ProcessPoolExecutor, so a crash or hang in analysis takes down a worker, not the service.
"""

from __future__ import annotations

import time
import uuid
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

from binocular.hashing import sha256_file
from binocular.spine.adapter import get_adapter
from binocular.store import FactStore


# ---- the worker entrypoint (must be top-level & picklable) -------------------


def analyze_job(binary_path: str, store_dir: str, adapter_name: str) -> dict[str, Any]:
    """Runs in a worker process: hash -> (skip if present) -> analyze -> write store.

    Any failure (including a Java exception from Ghidra, which is NOT picklable across the
    process boundary) is converted to a string result here so it reaches the API intact.
    """
    import traceback

    try:
        sha = sha256_file(binary_path)
        store = FactStore(store_dir)
        if store.exists(sha):
            s = store.summary(sha)
            return {"ok": True, "sha256": sha, "skipped": True,
                    "function_count": s.function_count}
        adapter = get_adapter(adapter_name)
        entities = adapter.analyze(binary_path, sha)
        store.write(entities)
        return {"ok": True, "sha256": sha, "skipped": False,
                "function_count": len(entities.functions)}
    except BaseException as e:  # noqa: BLE001 - Java exceptions aren't picklable; stringify
        return {"ok": False, "error": f"{type(e).__name__}: {e}",
                "traceback": traceback.format_exc()[-2000:]}


# ---- job tracking in the API process ----------------------------------------


@dataclass
class Job:
    id: str
    binary_path: str
    state: str = "queued"          # queued | analyzing | ready | failed
    sha256: str | None = None
    error: str | None = None
    result: dict[str, Any] | None = None
    created_at: float = field(default_factory=time.time)


class JobManager:
    def __init__(self, store_dir: str, adapter_name: str, max_workers: int = 2):
        self._store_dir = store_dir
        self._adapter = adapter_name
        self._pool = ProcessPoolExecutor(max_workers=max_workers)
        self._jobs: dict[str, Job] = {}
        self._lock = Lock()

    def submit(self, binary_path: str) -> Job:
        job = Job(id=uuid.uuid4().hex, binary_path=binary_path)
        with self._lock:
            self._jobs[job.id] = job
        fut: Future = self._pool.submit(
            analyze_job, binary_path, self._store_dir, self._adapter
        )
        job.state = "analyzing"
        fut.add_done_callback(lambda f, jid=job.id: self._finish(jid, f))
        return job

    def _finish(self, job_id: str, fut: Future) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            try:
                res = fut.result()
            except Exception as e:  # noqa: BLE001 - pool/transport failure
                job.state = "failed"
                job.error = f"{type(e).__name__}: {e}"
                return
            if res.get("ok"):
                job.result = res
                job.sha256 = res["sha256"]
                job.state = "ready"
            else:
                job.state = "failed"
                job.error = res.get("error")
                job.result = {"traceback": res.get("traceback")}

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
