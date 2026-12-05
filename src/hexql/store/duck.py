"""DuckDB fact store: <hash>.ddb per binary (DESIGN_V2 §3.2).

Phase 1 stores the full structural skeleton (not per-instruction detail — §3.2). Table
names avoid DuckDB reserved words (`imports`/`exports` -> `imports_`/`exports_`,
`vars` -> `fvars`, `binary` -> `bininfo`); the Context maps query roots to these.
"""

from __future__ import annotations

import os
import threading
import uuid
from dataclasses import dataclass

import duckdb


def _atomic_write_json(path: str, obj: dict) -> None:
    """Write JSON to `path` atomically via a per-call unique temp (concurrent writers of the
    same path must not share one `.tmp`, or they race os.replace -> FileNotFoundError)."""
    import json
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(obj, fh)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

from hexql.spine.adapter import Entities

SCHEMA_VERSION = 4

# DDL per table. Keep column order in sync with `_rows` below.
_DDL = """
CREATE TABLE bininfo (
    schema_version INTEGER, sha256 VARCHAR, path VARCHAR, format VARCHAR, arch VARCHAR,
    bits INTEGER, endian VARCHAR, stripped BOOLEAN, static BOOLEAN, pic BOOLEAN,
    nx BOOLEAN, canary BOOLEAN, relro VARCHAR, fortify BOOLEAN, signed BOOLEAN,
    cfg BOOLEAN, version VARCHAR, entropy DOUBLE, has_overlay BOOLEAN, baddr UBIGINT,
    function_count INTEGER
);
CREATE TABLE functions (
    addr UBIGINT, name VARCHAR, size UBIGINT, nargs INTEGER, nlocals INTEGER,
    nblocks INTEGER, edges INTEGER, complexity INTEGER, stackframe INTEGER,
    maxbuf INTEGER, indirect_calls INTEGER, indirect_resolved INTEGER,
    is_variadic BOOLEAN, recursive BOOLEAN,
    has_loop BOOLEAN, canary BOOLEAN, is_entry BOOLEAN
);
CREATE INDEX idx_func_addr ON functions(addr);
CREATE INDEX idx_func_name ON functions(name);
CREATE TABLE calls (caller UBIGINT, callee UBIGINT, site UBIGINT, indirect BOOLEAN,
                    resolved_by VARCHAR);
CREATE INDEX idx_call_caller ON calls(caller);
CREATE INDEX idx_call_callee ON calls(callee);
CREATE TABLE sections (
    name VARCHAR, perms VARCHAR, size UBIGINT, vsize UBIGINT, entropy DOUBLE,
    is_code BOOLEAN, is_rwx BOOLEAN
);
CREATE TABLE imports_ (name VARCHAR, addr UBIGINT, lib VARCHAR, ordinal INTEGER);
CREATE TABLE exports_ (name VARCHAR, addr UBIGINT);
CREATE TABLE symbols (name VARCHAR, addr UBIGINT, type VARCHAR, binding VARCHAR, demangled VARCHAR);
CREATE TABLE strings (value VARCHAR, length INTEGER, encoding VARCHAR, section VARCHAR, cls VARCHAR);
CREATE TABLE fvars (
    func UBIGINT, name VARCHAR, kind VARCHAR, type VARCHAR, size INTEGER,
    is_array BOOLEAN, is_buffer BOOLEAN, is_ptr BOOLEAN
);
CREATE INDEX idx_var_func ON fvars(func);
CREATE TABLE blocks (
    func UBIGINT, addr UBIGINT, size UBIGINT, ninsn INTEGER,
    in_loop BOOLEAN, is_loop_header BOOLEAN
);
CREATE INDEX idx_block_func ON blocks(func);
CREATE TABLE xrefs (src UBIGINT, dst UBIGINT, type VARCHAR);
"""


def _rows(e: Entities) -> dict[str, list[tuple]]:
    b = e.binary
    return {
        "bininfo": [(SCHEMA_VERSION, b.sha256, b.path, b.format, b.arch, b.bits, b.endian,
                     b.stripped, b.static, b.pic, b.nx, b.canary, b.relro, b.fortify,
                     b.signed, b.cfg, b.version, b.entropy, b.has_overlay, b.baddr,
                     len(e.functions))],
        "functions": [(f.addr, f.name, f.size, f.nargs, f.nlocals, f.nblocks, f.edges,
                       f.complexity, f.stackframe, f.maxbuf, f.indirect_calls,
                       f.indirect_resolved, f.variadic,
                       f.recursive, f.has_loop, f.canary, f.is_entry) for f in e.functions],
        "calls": [(c.caller, c.callee, c.site, c.indirect, c.resolved_by) for c in e.calls],
        "sections": [(s.name, s.perms, s.size, s.vsize, s.entropy, s.is_code, s.is_rwx)
                     for s in e.sections],
        "imports_": [(im.name, im.addr, im.lib, im.ordinal) for im in e.imports],
        "exports_": [(ex.name, ex.addr) for ex in e.exports],
        "symbols": [(sy.name, sy.addr, sy.type, sy.binding, sy.demangled) for sy in e.symbols],
        "strings": [(st.value, st.length, st.encoding, st.section, st.cls) for st in e.strings],
        "fvars": [(v.func, v.name, v.kind, v.type, v.size, v.is_array, v.is_buffer, v.is_ptr)
                  for v in e.vars],
        "blocks": [(bl.func, bl.addr, bl.size, bl.ninsn, bl.in_loop, bl.is_loop_header)
                   for bl in e.blocks],
        "xrefs": [(x.frm, x.to, x.type) for x in e.xrefs],
    }


@dataclass
class StoredBinary:
    sha256: str
    path: str
    format: str
    arch: str
    bits: int
    endian: str
    stripped: bool
    function_count: int


class FactStore:
    """One DuckDB file per binary. Content-hash keyed under `store_dir`."""

    def __init__(self, store_dir: str):
        self.store_dir = store_dir
        os.makedirs(store_dir, exist_ok=True)
        self._lineage_lock = threading.Lock()   # serialize the lineages.json read-modify-write

    def path_for(self, sha256: str) -> str:
        return os.path.join(self.store_dir, f"{sha256}.ddb")

    def exists(self, sha256: str) -> bool:
        return os.path.exists(self.path_for(sha256))

    # -- write -------------------------------------------------------------------

    def write(self, entities: Entities) -> None:
        path = self.path_for(entities.binary.sha256)
        tmp = path + ".tmp"
        if os.path.exists(tmp):
            os.remove(tmp)
        con = duckdb.connect(tmp)
        try:
            con.execute(_DDL)
            for table, rows in _rows(entities).items():
                if rows:
                    placeholders = ",".join(["?"] * len(rows[0]))
                    con.executemany(f"INSERT INTO {table} VALUES ({placeholders})", rows)
            con.close()
            os.replace(tmp, path)  # atomic publish
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    # -- read --------------------------------------------------------------------

    def open(self, sha256: str) -> duckdb.DuckDBPyConnection:
        return duckdb.connect(self.path_for(sha256), read_only=True)

    def summary(self, sha256: str) -> StoredBinary | None:
        if not self.exists(sha256):
            return None
        con = None
        try:
            con = self.open(sha256)   # a corrupt/incompatible .ddb raises here — must be inside try
            row = con.execute(
                "SELECT sha256,path,format,arch,bits,endian,stripped,function_count "
                "FROM bininfo LIMIT 1"
            ).fetchone()
        except Exception:
            return None            # not a readable binary fact store (sidecar/corrupt) — not an error
        finally:
            if con is not None:
                con.close()
        return StoredBinary(*row) if row else None

    # -- durable T2 cache (sidecar JSON; avoids DuckDB single-writer on the main file) ------

    def _t2_path(self, sha256: str) -> str:
        return os.path.join(self.store_dir, f"{sha256}.t2.json")

    def read_t2(self, sha256: str) -> dict:
        p = self._t2_path(sha256)
        if not os.path.exists(p):
            return {}
        try:
            import json
            with open(p) as fh:
                d = json.load(fh)
            return d.get("entries", {}) if d.get("ver") == SCHEMA_VERSION else {}
        except Exception:
            return {}

    def write_t2(self, sha256: str, entries: dict) -> None:
        _atomic_write_json(self._t2_path(sha256), {"ver": SCHEMA_VERSION, "entries": entries})

    # -- durable patch-diff cache (pair-keyed sidecar; DESIGN §6.1) --------------------------

    def _diff_path(self, base: str, target: str) -> str:
        return os.path.join(self.store_dir, f"{base}__{target}.diff.json")

    def read_diff(self, base: str, target: str) -> dict | None:
        p = self._diff_path(base, target)
        if not os.path.exists(p):
            return None
        try:
            import json
            with open(p) as fh:
                d = json.load(fh)
            return d.get("diff") if d.get("ver") == SCHEMA_VERSION else None
        except Exception:
            return None

    def write_diff(self, base: str, target: str, diff: dict) -> None:
        _atomic_write_json(self._diff_path(base, target),
                           {"ver": SCHEMA_VERSION, "base": base, "target": target, "diff": diff})

    # -- lineage registry (declared ordered release sequences; DESIGN §6.2) -----------------

    def _lineages_path(self) -> str:
        return os.path.join(self.store_dir, "lineages.json")

    def read_lineage_def(self, name: str) -> list[tuple[str, str]] | None:
        import json
        p = self._lineages_path()
        if not os.path.exists(p):
            return None
        try:
            with open(p) as fh:
                defs = json.load(fh)
        except Exception:
            return None
        rel = defs.get(name)
        return [tuple(r) for r in rel] if rel else None

    def write_lineage_def(self, name: str, releases: list[tuple[str, str]]) -> None:
        import json
        p = self._lineages_path()
        with self._lineage_lock:              # serialize the read-modify-write (lost-update safety)
            defs = {}
            if os.path.exists(p):
                try:
                    with open(p) as fh:
                        defs = json.load(fh)
                except Exception:
                    defs = {}
            defs[name] = [list(r) for r in releases]
            _atomic_write_json(p, defs)

    # -- function-ID databases (reusable {exact-byte-hash: name} sidecars; DESIGN §P6 fiddb) ----

    def _fid_path(self, name: str) -> str:
        safe = "".join(c for c in name if c.isalnum() or c in "-_.") or "default"
        return os.path.join(self.store_dir, f"fid_{safe}.json")

    def read_fiddb(self, name: str) -> dict[str, str]:
        import json
        p = self._fid_path(name)
        if not os.path.exists(p):
            return {}
        try:
            with open(p) as fh:
                d = json.load(fh)
            return d.get("db", {}) if d.get("ver") == SCHEMA_VERSION else {}
        except Exception:
            return {}

    def read_fiddb_meta(self, name: str) -> dict:
        import json
        p = self._fid_path(name)
        if not os.path.exists(p):
            return {}
        try:
            with open(p) as fh:
                return json.load(fh)
        except Exception:
            return {}

    def write_fiddb(self, name: str, db: dict[str, str], sources: list[str]) -> None:
        _atomic_write_json(self._fid_path(name),
                           {"ver": SCHEMA_VERSION, "name": name,
                            "sources": sources, "n": len(db), "db": db})

    def load_rows(self, sha256: str, table: str) -> list[dict]:
        con = self.open(sha256)
        try:
            cur = con.execute(f"SELECT * FROM {table}")  # table name is internal, not user input
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            con.close()

    def list_binaries(self) -> list[StoredBinary]:
        out: list[StoredBinary] = []
        for fn in sorted(os.listdir(self.store_dir)):
            # a binary fact store is "<64-hex-sha>.ddb" — not the "<sha>.anno.ddb" annotation
            # DB (which has no bininfo table) nor any other sidecar that happens to end .ddb
            if not fn.endswith(".ddb") or fn.endswith(".anno.ddb"):
                continue
            sha = fn[:-4]
            if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha.lower()):
                continue
            s = self.summary(sha)
            if s:
                out.append(s)
        return out
