# Vendored secret-detection ruleset

`gitleaks.toml` is the default rule set from **gitleaks**, vendored unmodified and pinned.

- **Upstream:** https://github.com/gitleaks/gitleaks
- **File:** `config/gitleaks.toml`
- **Pinned release:** `v8.30.1`
- **License:** MIT (© gitleaks authors) — compatible with vendoring and redistribution.
- **Rules:** 222 upstream; hexQL loads the 221 whose regex compiles under Python `re`
  (one is keyword-only with no pattern; a `(?i)` global-flag normalization is applied at load —
  see `hexql/vr/secrets.py`). The loaded/total count is surfaced in `coverage.secret_rules` so a
  clean result is never ambiguous between "no secrets" and "rules failed to load".

Per hexQL's sourcing policy (`docs/PLAN_structural_primitives.md` §2): we **adopt** a
permissively-licensed data list rather than inventing patterns, track upstream by pinning a
release, and treat it as a curated prior (§6.2) carrying `method`/`confidence`/`bias`.

To update: re-vendor `config/gitleaks.toml` at a newer tag and bump `SECRET_DICT_VERSION` in
`hexql/vr/secrets.py`.
