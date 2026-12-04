"""Tier C guard enumeration (DESIGN_V2 §6/§12, Phase 3): the `guard` entity — recognized
auth/lock/path/ct-compare checks — mirrors sink enumeration (dictionary ⋈ call-xref)."""
from __future__ import annotations

import pytest

from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.adapter import Call, Function, Import, Xref
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore
from hexql.vr.dictionary import guard_kind, is_authz_name


# ---- the guard dictionary ---------------------------------------------------

@pytest.mark.parametrize("api,kind", [
    ("pthread_mutex_lock", "lock"), ("access", "path_check"),
    ("CRYPTO_memcmp", "ct_compare"), ("setuid", "privilege"),
])
def test_guard_kinds(api, kind):
    assert guard_kind(api) == kind


def test_guard_kind_unknown():
    assert guard_kind("memcpy") is None


@pytest.mark.parametrize("name", [
    "authenticate_user", "check_permission", "do_authorization",
    "require_login", "verify_token", "is_admin", "access_control_check",
])
def test_authz_names_match(name):
    assert is_authz_name(name)


@pytest.mark.parametrize("name", ["author", "main", "sub_401abc", "read_header", "authority_url"])
def test_authz_names_conservative(name):
    # over-recognizing a guard hides a bug, so the heuristic is specific:
    # bare "auth"/"author" must NOT read as an auth check
    assert not is_authz_name(name)


# ---- enumeration through the full query path --------------------------------

@pytest.fixture
def store_guards(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    base = ents.functions[0].addr                 # main, body [base, base+0x80)

    # a dictionary guard: a lock acquisition call inside main
    lock_addr = 0x402000 + 0x70
    ents.imports.append(Import("pthread_mutex_lock", addr=lock_addr, lib="libpthread.so.0"))
    ents.xrefs.append(Xref(base + 0x30, lock_addr, "call"))

    # a name-heuristic authz guard: a call to a check_permission function inside main
    authz_addr = base + 0x500
    ents.functions.append(Function(
        addr=authz_addr, name="check_permission", size=0x20, nargs=1, nlocals=0,
        nblocks=1, edges=0, complexity=1, stackframe=0, maxbuf=0, indirect_calls=0,
        variadic=False, recursive=False, has_loop=False, canary=False, is_entry=False))
    ents.calls.append(Call(caller=base, callee=authz_addr, site=base + 0x34, indirect=False))
    ents.xrefs.append(Xref(base + 0x34, authz_addr, "call"))

    store = FactStore(str(tmp_path / "store"))
    store.write(ents)
    return store, sha


def q(store_sha, text):
    store, sha = store_sha
    return run_query(store, sha, text)


def test_guards_enumerated(store_guards):
    assert q(store_guards, "guard")["count"] >= 2
    assert q(store_guards, "guard.kind:lock")["count"] == 1
    assert q(store_guards, "guard.kind:authz")["count"] == 1


def test_guard_provenance(store_guards):
    # the lock is a dictionary guard (exact); the authz guard is name-heuristic (over_approx)
    assert q(store_guards, "guard.kind:lock guard.method:import_xref guard.bias:exact")["count"] == 1
    authz = q(store_guards, "guard.kind:authz")["items"][0]["fields"]
    assert authz["method"] == "name_heuristic"
    assert authz["bias"] == "over_approx"
    assert authz["confidence"] == "med"


def test_function_guards_relation(store_guards):
    # both guards live in main, so main is reachable via function.guards
    r = q(store_guards, "function.guards.kind:authz")
    assert r["count"] == 1
    assert r["items"][0]["fields"]["name"] == "main"


def test_guard_coverage_reported(store_guards):
    cov = q(store_guards, "guard")["coverage"]
    assert cov["guards_identified"] >= 2
