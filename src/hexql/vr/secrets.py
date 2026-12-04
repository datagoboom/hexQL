"""Secret-format dictionary — a vendored, pinned, curated prior (DESIGN_V2 §6.2).

Sensitive-data detection is the signature-shaped half of VR triage: API keys, tokens,
and key material are structural facts (string/const signatures), not a dataflow problem.
Per the "adopt, don't invent" decision, the ruleset is a vendored copy of the **gitleaks**
default config (MIT, pinned v8.30.1) — we track upstream, we do not hand-author regexes.

Honesty (§2.3): every hit is `over_approx` — a format match or a high-entropy blob is a
*lead*, not a proof (a random string can match a shape). Coverage reports how many of the
upstream rules actually loaded (some use Go RE2 syntax Python's `re` rejects), so a clean
result is never ambiguous between "no secrets" and "rules failed to load".
"""

from __future__ import annotations

import math
import os
import re
import tomllib
import warnings
from dataclasses import dataclass

# Pinned upstream release this ruleset was vendored from (see secret_rules/NOTICE.md).
SECRET_DICT_VERSION = "gitleaks-v8.30.1"

_RULES_PATH = os.path.join(os.path.dirname(__file__), "secret_rules", "gitleaks.toml")

# high-entropy fallback: a tokenish blob with no format match is a low-confidence candidate.
HIGH_ENTROPY_MIN = 4.5       # Shannon bits/char — base64/binary blobs land ~4.5-6
HIGH_ENTROPY_MINLEN = 20
_TOKENISH = re.compile(r"^[A-Za-z0-9+/_\-=.]+$")   # no spaces: looks like a token, not prose
# hex key/digest material (AES keys, SHA/MD5 digests) maxes out at log2(16)=4.0 bits/char, so it
# can never reach HIGH_ENTROPY_MIN — match long pure-hex explicitly instead of lowering the bar.
_HEX_KEY = re.compile(r"^[0-9a-fA-F]{32,}$")
# C++ mangled symbol names (Itanium `_Z...`/`__Z...`, MSVC `?...`) are long, tokenish and
# high-entropy but are NOT secrets — the dominant false positive on C++ binaries. Exclude them.
_MANGLED = re.compile(r"^(_+Z[A-Z0-9]|\?[A-Za-z?@$])")


@dataclass(frozen=True)
class SecretRule:
    id: str
    regex: "re.Pattern"
    entropy: float            # min Shannon entropy of the match, 0 = no gate
    keywords: tuple[str, ...]  # lowercased pre-filter; empty = always run


def _compile(rx: str) -> "re.Pattern":
    """Compile a gitleaks (Go RE2) regex under Python `re`. Go allows a global `(?i)` flag
    mid-pattern, which Python rejects — lift it to a compile flag. Rules that still don't
    compile are skipped by the caller and reported in coverage."""
    flags = 0
    if "(?i)" in rx:
        flags |= re.IGNORECASE
        rx = rx.replace("(?i)", "")
    with warnings.catch_warnings():
        # Go RE2 charclass idioms (e.g. [[:x:]]-style) warn under Python `re` but compile.
        warnings.simplefilter("ignore", FutureWarning)
        return re.compile(rx, flags)


def _load() -> tuple[list[SecretRule], int]:
    with open(_RULES_PATH, "rb") as fh:
        data = tomllib.load(fh)
    raw = data.get("rules", [])
    rules: list[SecretRule] = []
    for r in raw:
        rx = r.get("regex")
        if not rx:                       # keyword-only rule: no pattern to match on a string
            continue
        try:
            cre = _compile(rx)
        except re.error:
            continue                     # Go-specific syntax Python can't take — reported below
        rules.append(SecretRule(
            id=r["id"], regex=cre,
            entropy=float(r.get("entropy") or 0.0),
            keywords=tuple(k.lower() for k in r.get("keywords", [])),
        ))
    return rules, len(raw)


RULES, SECRET_RULES_TOTAL = _load()
SECRET_RULES_LOADED = len(RULES)


def shannon(s: str) -> float:
    """Shannon entropy in bits/char. 0 for empty."""
    if not s:
        return 0.0
    n = len(s)
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def match_secret(value: str) -> str | None:
    """Return the id of the first gitleaks rule that matches `value`, else None.

    Keyword pre-filter then regex (gitleaks' own fast path), then the rule's entropy gate
    on the matched text. `over_approx`: a match is a lead to verify, never a proof.
    """
    if not value:
        return None
    low = value.lower()
    for rule in RULES:
        if rule.keywords and not any(k in low for k in rule.keywords):
            continue
        m = rule.regex.search(value)
        if not m:
            continue
        if rule.entropy and shannon(m.group(0)) < rule.entropy:
            continue
        return rule.id
    return None


def is_high_entropy(value: str) -> bool:
    """A tokenish, high-entropy blob with no format match — a low-confidence candidate.
    Excludes C++ mangled symbol names, the dominant false positive on real C++ binaries."""
    if len(value) < HIGH_ENTROPY_MINLEN or not _TOKENISH.match(value) or _MANGLED.match(value):
        return False
    return bool(_HEX_KEY.match(value)) or shannon(value) >= HIGH_ENTROPY_MIN
