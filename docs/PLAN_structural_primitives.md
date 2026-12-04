# hexQL — structural-primitives update plan

**Status:** approved plan (pre-spec) · **Date:** 2026-12-04 · **Feeds:** `DESIGN_V2.md` edits ·
**Governing principle:** build on the Ghidra spine or borrow *open-source* behind the `SpineAdapter`
seam; **no proprietary backends** (Binary Ninja is off the table, on principle). Fill analysis gaps
in-house or with permissively-licensed OSS data/techniques, never a paid tool.

This plan folds five threads into one coherent "structural primitives" expansion. The unifying bet:
the highest-ROI robustness work is **structural/compositional facts + honest coverage**, not deeper
dataflow (taint is the weak, bias-tagged T2 escalation we're honest about). Every new signal here is
computed from the call graph / CFG / dictionaries — **no dataflow dependency** — and ships as an
`over_approx`, confidence-tagged, agent-verified lead that composes with `delta`.

---

## 1. Threads

| # | Thread | Status entering this plan |
|---|---|---|
| A | Patch-diff `delta` (§11) | Design in spec; prototype + CVE-2025-55763 evidence gathered; **evidence write-up pending** |
| B | Indirect-call surfacing | **Implemented + validated** (317 sites on civetweb); grade-downgrade + permanence pending |
| C | Tier C primitives — access-control / TOCTOU / side-channel | Sketched; → new §12 |
| D | Sensitive-data detection (Tier A completion) | URLs/paths half-done; secrets not done; → §6 |
| E | §3.1 Binary Ninja cutover | **Retire** (decision E) |

## 2. Secret-pattern sourcing (confirmed)

The secret-format dictionary is a **vendored, version-pinned, attributed copy of an upstream data
list**, shaped like the sink dictionary (§6.2) — we track upstream, we do not hand-author regexes.

| Source | License (SPDX, verified via GitHub) | Form | Role |
|---|---|---|---|
| **gitleaks** | **MIT** | TOML: regex + per-rule Shannon entropy + allowlists | **Primary — vendor it.** Maintenance-only upstream is fine for a stable pattern list; pin a release. |
| detect-secrets (Yelp) | Apache-2.0 | Python plugins + regex/entropy | Optional permissive breadth. |
| secrets-patterns-db | CC-BY-SA-4.0 (share-alike) | YAML, 1600+ | Only as a *separate, clearly-licensed optional pack*; copyleft attaches to the data. Not in the MIT core. |
| trufflehog | AGPL-3.0 | Go detectors (code) | **Oracle only** — run to compare recall; never vendor. |
| YARA rules | varies | matching engine | Not for secret strings. Parked for a *separate* binary-signature primitive (crypto constants / packer sigs → `CRYPTO_WEAK` / `coverage.packed`). |

**Decision:** vendor gitleaks TOML (MIT) as the secret-format dictionary + entropy scan for unknown/raw
key material; detect-secrets as optional breadth; trufflehog as an offline recall oracle; YARA deferred.

## 3. Spec deltas (DESIGN_V2.md)

- **§3.1** — retire the BN cutover; replace with the committed stance (no proprietary backend; gaps
  in-house on Ghidra or OSS behind the `SpineAdapter` seam). Keep the seam/reversibility rationale.
- **§6.2** — three curated priors now: sink dictionary, **guard dictionary**, **secret-format
  dictionary** (vendored, pinned, attributed).
- **§4.4 schema** — new entity **`guard`** (`kind`/`api`/`site`/`function`/`method`/`confidence`/`bias`);
  `string.class` += `secret`,`credential`; new `string.entropy`; `const.class:key_material`; derived
  fields `function.is_handler`, `function.thread_reachable`, `sink.gated`, `ct_safe`; `toctou` pairing.
- **§4 grammar/engine** — `chain … avoiding (<selector>)`; a **dominance-pair** predicate
  (guard-dominates-sink on a shared operand). Both general-purpose.
- **§6.4 coverage** — honesty fix: `overall:full` requires `indirect_total == indirect_resolved`;
  surface secret-detection method/freshness.
- **§8.5 ranking** — fold new `over_approx` leads into the default score; note `delta` composition.
- **§11** — write the measured-evidence subsection (civetweb pairs, Crow, the CVE "delta recovers the
  inlined-sink miss").
- **New §12 — "Structural primitives (no-dataflow VR leads)"** — C1 access-control (absence-via-
  composition), C2 TOCTOU + races, C3 side-channel (non-CT compare). Sensitive-data lives in §6,
  cross-referenced from §12 as the "is a real secret involved" input to C1/C3.

## 4. Phased implementation

Shared machinery already exists (sink dictionary + reachability/chain), so most of this is new
dictionary instances + ~6 derived fields + 2 query operators — **no new backend, no dataflow**.

- **Phase 1 — finish indirect calls (B).** Grade-downgrade in `enrich.py` (`full` ⇒ no unresolved
  indirect calls) + update `test_phase3:86` / `test_phase5:74`; make permanent (rebuild image from the
  `hexql/` context, fix the `binocular→hexql` inbox-mount drift so code + mount match the project).
  *Prereq for C1/C2b (need resolved indirect targets).*
- **Phase 2 — sensitive-data (D).** Vendor gitleaks TOML → secret-format dictionary + loader; extend
  string classification (`secret`/`high_entropy`) + add `string.entropy`; raw-const entropy scan
  (`const.class:key_material`). Cheapest, pure T0, feeds C1/C3.
  - **2b — string-extraction completeness (coverage honesty).** The adapter's `_strings()` only
    takes Ghidra-*defined* data and hardcodes `encoding="ascii"`, so UTF-16LE strings (`strings -e l`)
    are under-captured and mislabeled — a real blind spot on PE/Windows/.NET targets where secrets,
    URLs and config are routinely wide-char. Secret detection is only as good as the strings fed in,
    so: label `string.encoding` honestly (ascii/utf16/...), add a wide-char pass (or a brute
    fallback scan), and have `coverage` report string-extraction completeness. Verify on a real PE
    target. Without this, "no secrets" on a Windows binary is ambiguous — exactly what §6.4 forbids.
- **Phase 3 — `guard` entity + guard dictionary (C).** Reuses sink-dictionary machinery; unlocks C1 +
  the C3 compare half.
- **Phase 4 — `avoiding` chain clause (C1).** The unguarded-reach query.
- **Phase 5 — dominance-pair operator (C2a TOCTOU).**
- **Phase 6 — C2b races / branch-on-secret.** Later, `confidence:low` rungs.
- **Parallel — A (§11 evidence write-up).** No code dependency.

## 5. Honesty invariants (non-negotiable)

Everything ships `over_approx`, confidence-tagged, ranked, agent-verified; coverage reports derivation
(regex vs entropy; dict version). Each primitive carries a `delta` **fix-signature** (auth-added,
mutex-wrapped, `memcmp→CRYPTO_memcmp`, secret-removed) so Tier C and patch-diff compound. No `exact`
claims; no SAST overpromise.

## 6. Confirmed decisions

1. Secret source: **gitleaks (MIT) primary**; detect-secrets optional; secrets-patterns-db only as a
   separate CC-BY-SA pack; trufflehog oracle-only.
2. Grade-downgrade: **yes** — `full` requires `indirect_total == indirect_resolved` (reclassifies most
   real binaries to `partial` until VSA exists — the honest state, and the pull toward building it).
3. §3.1: **reword** to "no proprietary backend", keep the seam rationale.
4. Doc structure: sensitive-data in **§6**, Tier C in **§12**.
