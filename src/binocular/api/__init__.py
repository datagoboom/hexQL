"""HTTP API — the single service process that owns the store (DESIGN_V2 §3.3).

Run with uvicorn's factory mode so no app is built at import time:
    uvicorn binocular.api.app:create_app --factory --host 127.0.0.1 --port 8000
"""

from binocular.api.app import create_app

__all__ = ["create_app"]
