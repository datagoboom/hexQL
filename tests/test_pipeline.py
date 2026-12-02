"""Phase 0 end-to-end: analyze -> status -> query -> read, via the mock adapter.

Proves the API + async jobs + DuckDB store + query + read-back plumbing without Ghidra.
"""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from binocular import config
from binocular.api.app import create_app


def _wait_ready(client: TestClient, job_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/status/{job_id}")
        body = r.json()
        if body["state"] in ("ready", "failed"):
            return body
        time.sleep(0.1)
    raise AssertionError("job did not finish in time")


def test_end_to_end(tmp_path):
    inbox = tmp_path / "inbox"
    store = tmp_path / "store"
    inbox.mkdir()
    store.mkdir()

    # A fake ELF so the mock reports format=elf.
    binpath = inbox / "sample.bin"
    binpath.write_bytes(b"\x7fELF" + b"\x00" * 1024)

    cfg = config.Config(
        inbox_dir=str(inbox), store_dir=str(store), adapter="mock", max_workers=1
    )
    app = create_app(cfg)

    with TestClient(app) as client:
        assert client.get("/health").json()["adapter"] == "mock"

        # analyze
        r = client.post("/analyze", json={"filename": "sample.bin"})
        assert r.status_code == 200, r.text
        job_id = r.json()["job_id"]

        done = _wait_ready(client, job_id)
        assert done["state"] == "ready", done
        sha = done["sha256"]
        assert done["result"]["function_count"] >= 1

        # library listing
        libs = client.get("/binaries").json()["binaries"]
        assert any(b["sha256"] == sha for b in libs)
        assert libs[0]["format"] == "elf"

        # query: main must exist at 0x401000
        q = client.post("/query", json={"binary": sha, "q": "function.name:main"}).json()
        assert q["type"] == "function"
        assert q["count"] == 1
        main = q["items"][0]
        assert main["addr"] == 0x401000
        assert main["label"] == "main"

        # query: glob
        g = client.post("/query", json={"binary": sha, "q": "function.name:sub_*"}).json()
        assert g["count"] >= 1

        # read-back at main's address
        rb = client.post("/read", json={"binary": sha, "addr": main["addr"]}).json()
        assert rb["level"] == "asm"
        assert rb["lines"][0]["addr"] == main["addr"]
        assert rb["lines"][0]["mnemonic"] == "push"


def test_inbox_path_escape_rejected(tmp_path):
    inbox = tmp_path / "inbox"
    store = tmp_path / "store"
    inbox.mkdir()
    store.mkdir()
    cfg = config.Config(inbox_dir=str(inbox), store_dir=str(store), adapter="mock")
    app = create_app(cfg)
    with TestClient(app) as client:
        r = client.post("/analyze", json={"filename": "../etc/passwd"})
        assert r.status_code == 400
