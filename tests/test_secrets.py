"""Sensitive-data detection: the vendored gitleaks secret dictionary + string classification
(DESIGN_V2 §6, Phase 2). Unit coverage of the dictionary, then the full query path."""
from __future__ import annotations

import pytest

from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.adapter import StringLit
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore
from hexql.vr import secrets
from hexql.vr.enrich import enrich


# ---- the secret dictionary --------------------------------------------------

def test_ruleset_loaded():
    # the vendored gitleaks ruleset loads; we track loaded/total for coverage honesty
    assert secrets.SECRET_RULES_TOTAL >= 200
    assert secrets.SECRET_RULES_LOADED >= 200
    assert secrets.SECRET_RULES_LOADED <= secrets.SECRET_RULES_TOTAL
    assert secrets.SECRET_DICT_VERSION.startswith("gitleaks-")


@pytest.mark.parametrize("value", [
    "AKIAIOSFODNN7EXAMPLE",                          # AWS access key id
    "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB",    # GitHub PAT
    "AIzaSyB1cDeFgHiJkLmNoPqRsTuVwXyZ0123456",       # GCP api key
])
def test_known_keys_match(value):
    assert secrets.match_secret(value) is not None


@pytest.mark.parametrize("value", ["/usr/local/bin", "Hello, world!", "GET /index.html", ""])
def test_prose_and_paths_do_not_match(value):
    assert secrets.match_secret(value) is None


def test_high_entropy_fallback():
    # a tokenish base64 blob with no format match is a low-confidence candidate, not a secret
    blob = "dGhpcyBpcyBhIHZlcnkgbG9uZyBoaWdoIGVudHJvcHkgYmxvYg=="
    assert secrets.match_secret(blob) is None
    assert secrets.is_high_entropy(blob)
    assert not secrets.is_high_entropy("short")
    assert not secrets.is_high_entropy("a normal sentence with spaces in it")


def test_shannon_monotone():
    assert secrets.shannon("aaaa") < secrets.shannon("abcd")


def test_mangled_symbols_excluded_from_high_entropy():
    # C++ mangled names are tokenish + high-entropy but not secrets — the dominant false
    # positive on real C++ binaries (civetweb showed 134; this cut high_entropy 38 -> 1).
    for m in ["_ZNSt8_Rb_treeIPK13mg_connectionSt4pairIKS2_N11Civet",
              "_ZN11CivetServer9urlDecodeEPKcmRNSt7__cxx1112basic",
              "__ZN3fooIiEEvv"]:
        assert not secrets.is_high_entropy(m)
    # a genuine base64 blob is still flagged
    assert secrets.is_high_entropy("dGhpcyBpcyBhIHZlcnkgbG9uZyBoaWdoIGVudHJvcHkgYmxvYg==")


# ---- enrichment mutates string rows + reports coverage ----------------------

def test_enrich_classifies_strings_and_reports_coverage():
    rows = {
        "string": [
            {"value": "AKIAIOSFODNN7EXAMPLE", "cls": "ascii"},
            {"value": "/usr/local/bin", "cls": "path"},
        ],
        "function": [], "call": [], "import": [], "export": [],
    }
    out = enrich(rows, {})
    s0, s1 = rows["string"]
    assert s0["cls"] == "secret" and s0["secret_kind"]           # the AWS key
    assert "entropy" in s0
    assert s1["cls"] == "path"                                    # path classification preserved
    cov = out["coverage"][0]
    assert cov["secrets_found"] >= 1
    assert cov["secret_rules"].endswith(f"/{secrets.SECRET_RULES_TOTAL}")


# ---- full query path --------------------------------------------------------

@pytest.fixture
def store_with_secret(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    ents.strings.append(StringLit(value="AKIAIOSFODNN7EXAMPLE", length=20,
                                  encoding="ascii", section=None, cls="ascii"))
    store = FactStore(str(tmp_path / "store"))
    store.write(ents)
    return store, sha


def test_secret_queryable(store_with_secret):
    store, sha = store_with_secret
    assert run_query(store, sha, "string.class:secret")["count"] >= 1
    assert run_query(store, sha, "string.secret_kind:aws*")["count"] >= 1
    # entropy field is populated and comparable
    assert run_query(store, sha, "string.entropy>2")["count"] >= 1


def test_entropy_fractional_comparison(tmp_path):
    # audit #5: string.entropy holds a float; the int-truncation bug silently dropped a 4.61-
    # entropy blob from `> 4` (int(4.61)=4 > 4 = False), and fractional thresholds didn't parse.
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    blob = "dGhpcyBpcyBhIHZlcnkgbG9uZyBoaWdoIGVudHJvcHkgYmxvYg=="   # Shannon entropy ~4.61
    ents.strings.append(StringLit(value=blob, length=len(blob), encoding="ascii",
                                  section=None, cls="ascii"))
    store = FactStore(str(tmp_path / "store"))
    store.write(ents)

    def vals(q):
        return {(i["fields"].get("value") or "") for i in run_query(store, sha, q)["items"]}
    assert blob in vals("string.entropy>4")        # 4.61 > 4 — was dropped by int truncation
    assert blob in vals("string.entropy>4.5")      # fractional threshold parses + compares as float
    assert blob not in vals("string.entropy>4.9")  # 4.61 < 4.9
