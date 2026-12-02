"""Runtime config from env (DESIGN_V2 §3.3). Defaults suit the single-user localhost box."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    inbox_dir: str = os.environ.get("BINOCULAR_INBOX", "/inbox")
    store_dir: str = os.environ.get("BINOCULAR_STORE", "/store")
    adapter: str = os.environ.get("BINOCULAR_ADAPTER", "mock")
    host: str = os.environ.get("BINOCULAR_HOST", "127.0.0.1")
    port: int = int(os.environ.get("BINOCULAR_PORT", "8000"))
    max_workers: int = int(os.environ.get("BINOCULAR_MAX_WORKERS", "2"))
    # Phase 0 light resource governance (§3.3). Enforced in a later phase.
    job_timeout_s: int = int(os.environ.get("BINOCULAR_JOB_TIMEOUT_S", "900"))


def load() -> Config:
    return Config()
