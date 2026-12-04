"""Cross-version function matcher (DESIGN §6.1) — the correspondence between two analyzed
binaries, the mechanism under `delta` and lineage.

A ladder of signals, cheap→expensive, each carrying method/confidence/bias. **Unmatched is
tri-state** (`bias:under_approx`): an apparent `added`/`removed` may be a matcher miss, not new
or deleted code. The ladder, validated on real pairs (DESIGN §6.1 evidence):

  byte_exact  — identical raw bytes (optional; needs a byte reader). Safe: identical bytes ⇒
                identical function, so never a false match. Low recall on PIE (reloc operands
                differ), but it is the only rung that proves `change_kind:identical`.
  cfg_hash    — a unique structural fingerprint on BOTH sides (1:1 bucket). ~100% precise.
  callgraph   — propagation: match if enough already-matched neighbours agree (fixpoint),
                scored only over pairs that share a matched neighbour (sparse, not all-pairs).
  fuzzy       — nearest feature vector on the remainder, mutual-NN + margin gate so ambiguous
                pairs are LEFT UNMATCHED (reported, not guessed) — report-don't-guess.

This module is pure (no I/O): the caller supplies function/call facts and, for byte_exact,
a per-binary `bytes_at(addr, size)->bytes`. Backend-neutral — no Ghidra/ELF types here.
"""

from __future__ import annotations

import hashlib
import math
import statistics
from dataclasses import dataclass, field
from typing import Callable

MATCH_METHODS = ("byte_exact", "cfg_hash", "callgraph", "fuzzy")
_FUZZ_MAX = 1.5      # absolute feature-distance ceiling for a fuzzy match
_FUZZ_MARGIN = 0.25  # 2nd-nearest must be >=25% farther than nearest (a clear winner)


@dataclass
class FuncSig:
    """The per-function facts the matcher needs, in address space of one binary."""
    addr: int
    name: str
    size: int
    nblocks: int
    edges: int
    nargs: int
    complexity: int
    stackframe: int
    maxbuf: int
    indirect_calls: int
    callees: set[int] = field(default_factory=set)
    callers: set[int] = field(default_factory=set)
    raw: str = ""        # sha1 of NORMALIZED bytes (rel32 masked) — used for matching/recall
    raw_exact: str = ""  # sha1 of UN-normalized bytes — used only to prove change_kind:identical

    @classmethod
    def from_rows(cls, funcs: list[dict], calls: list[dict]) -> dict[int, "FuncSig"]:
        sigs = {f["addr"]: cls(
            addr=f["addr"], name=f.get("name") or "", size=f.get("size") or 0,
            nblocks=f.get("nblocks") or 0, edges=f.get("edges") or 0, nargs=f.get("nargs") or 0,
            complexity=f.get("complexity") or 0, stackframe=f.get("stackframe") or 0,
            maxbuf=f.get("maxbuf") or 0, indirect_calls=f.get("indirect_calls") or 0,
        ) for f in funcs}
        for c in calls:
            caller, callee = c.get("caller"), c.get("callee")
            if caller in sigs and callee in sigs:      # internal edges only
                sigs[caller].callees.add(callee)
                sigs[callee].callers.add(caller)
        return sigs


@dataclass
class Match:
    target: int           # target-side addr
    base: int             # base-side addr
    method: str
    change_kind: str      # identical | modified
    similarity: int       # 0..100 (100 = identical)
    churn: int            # changed-feature magnitude (|size delta| proxy without bytes)


@dataclass
class DiffResult:
    matched: dict[int, Match]     # target_addr -> Match
    added: list[int]              # target addrs with no base counterpart (bias: under_approx)
    removed: list[int]            # base addrs with no target counterpart
    coverage: dict


def _cfg_sig(f: FuncSig) -> tuple:
    return (f.nblocks, f.edges, f.nargs, f.complexity, f.size // 16)


def _feat(f: FuncSig) -> tuple:
    return (f.size, f.nblocks, f.edges, f.nargs, f.complexity, f.stackframe,
            f.maxbuf, f.indirect_calls, len(f.callees), len(f.callers))


def _similarity_churn(b: FuncSig, t: FuncSig) -> tuple[int, int]:
    """Crude structural similarity (0..100) + churn when bytes don't prove identity."""
    fb, ft = _feat(b), _feat(t)
    denom = sum(max(x, y) for x, y in zip(fb, ft)) or 1
    diff = sum(abs(x - y) for x, y in zip(fb, ft))
    sim = max(0, min(100, round(100 * (1 - diff / denom))))
    return sim, abs(b.size - t.size)


def match(base: dict[int, FuncSig], tgt: dict[int, FuncSig]) -> DiffResult:
    matched: dict[int, Match] = {}
    used_base: set[int] = set()

    def record(ta: int, ba: int, method: str):
        b, t = base[ba], tgt[ta]
        # change_kind:identical requires UN-normalized byte equality. byte_exact buckets on
        # NORMALIZED bytes (so a function whose only change is a redirected internal call still
        # matches — recall), but that is a real, if tiny, modification — not "identical" (§6.1).
        if b.raw_exact and t.raw_exact and b.raw_exact == t.raw_exact:
            kind, sim, churn = "identical", 100, 0
        else:
            sim, churn = _similarity_churn(b, t)
            kind = "modified"
        matched[ta] = Match(ta, ba, method, kind, sim, churn)
        used_base.add(ba)

    # Rung 0: byte_exact — unique raw-byte-hash bucket on both sides (only if bytes were read).
    if any(f.raw for f in base.values()):
        bmap: dict[str, list[int]] = {}
        tmap: dict[str, list[int]] = {}
        for a, f in base.items():
            if f.raw:
                bmap.setdefault(f.raw, []).append(a)
        for a, f in tgt.items():
            if f.raw:
                tmap.setdefault(f.raw, []).append(a)
        for h, ta in tmap.items():
            ba = bmap.get(h, [])
            if len(ta) == 1 and len(ba) == 1 and ba[0] not in used_base:
                record(ta[0], ba[0], "byte_exact")

    # Rung 1: cfg_hash — unique structural fingerprint, 1:1 bucket.
    bsig: dict[tuple, list[int]] = {}
    tsig: dict[tuple, list[int]] = {}
    for a, f in base.items():
        if a not in used_base:
            bsig.setdefault(_cfg_sig(f), []).append(a)
    for a, f in tgt.items():
        if a not in matched:
            tsig.setdefault(_cfg_sig(f), []).append(a)
    for sig, ta in tsig.items():
        ba = bsig.get(sig, [])
        if len(ta) == 1 and len(ba) == 1:
            record(ta[0], ba[0], "cfg_hash")

    # Rung 2: call-graph propagation to a fixpoint, over neighbour-adjacent candidates only.
    changed = True
    while changed:
        changed = False
        inv = {m.base: ta for ta, m in matched.items()}     # base_addr -> target_addr (once/iter)
        cands: list[tuple[float, int, int]] = []
        for ta in [a for a in tgt if a not in matched]:
            tf = tgt[ta]
            partners: set[int] = set()
            for tn in tf.callees | tf.callers:
                if tn in matched:
                    bn = matched[tn].base
                    partners |= {c for c in base[bn].callees | base[bn].callers if c not in used_base}
            best = None
            for ba in partners:
                bf = base[ba]
                mapped = tot = 0
                for bset, tset in ((bf.callees, tf.callees), (bf.callers, tf.callers)):
                    for bc in bset:
                        tc = inv.get(bc)
                        if tc is not None:
                            tot += 1
                            if tc in tset:
                                mapped += 1
                if tot >= 2:
                    s = mapped / tot
                    if s >= 0.6 and (best is None or s > best[1]):
                        best = (ba, s)
            if best:
                cands.append((best[1], ta, best[0]))
        cands.sort(reverse=True)
        for _s, ta, ba in cands:
            if ta not in matched and ba not in used_base:
                record(ta, ba, "callgraph")
                changed = True

    # Rung 3: fuzzy — mutual nearest neighbour + margin gate (leave ambiguous unmatched).
    um_t = [a for a in tgt if a not in matched]
    um_b = [a for a in base if a not in used_base]
    if um_t and um_b:
        scale = [max(1e-9, statistics.pstdev(d)) for d in zip(*[_feat(f) for f in
                 list(base.values()) + list(tgt.values())])]

        def dist(fa: FuncSig, fb: FuncSig) -> float:
            return math.sqrt(sum(((x - y) / s) ** 2 for x, y, s in zip(_feat(fa), _feat(fb), scale)))

        t_near = {ta: sorted((dist(tgt[ta], base[ba]), ba) for ba in um_b)[:2] for ta in um_t}
        b_near = {ba: sorted((dist(base[ba], tgt[ta]), ta) for ta in um_t)[:2] for ba in um_b}
        for ta in um_t:
            nn = t_near[ta]
            if not nn or nn[0][0] > _FUZZ_MAX:
                continue
            if len(nn) > 1 and nn[1][0] <= nn[0][0] * (1 + _FUZZ_MARGIN):
                continue                              # target-side ambiguity: don't guess
            ba = nn[0][1]
            bn = b_near.get(ba)
            if ba in used_base or not bn or bn[0][1] != ta:   # must be mutual nearest
                continue
            if len(bn) > 1 and bn[1][0] <= bn[0][0] * (1 + _FUZZ_MARGIN):
                continue                              # base-side ambiguity (one base, two near
                                                      # targets): also a guess — leave unmatched
            record(ta, ba, "fuzzy")

    added = [a for a in tgt if a not in matched]
    removed = [a for a in base if a not in used_base]
    coverage = _diff_coverage(base, tgt, matched, added, removed)
    return DiffResult(matched, added, removed, coverage)


def _diff_coverage(base, tgt, matched, added, removed) -> dict:
    by_method = {m: 0 for m in MATCH_METHODS}
    kinds = {"identical": 0, "modified": 0}
    for m in matched.values():
        by_method[m.method] += 1
        kinds[m.change_kind] += 1
    n_b, n_t = len(base), len(tgt)
    rate = len(matched) / max(n_b, n_t, 1)
    overall = "full" if rate >= 0.9 else "partial" if rate >= 0.6 else "low"
    reasons = []
    if added:
        reasons.append(f"{len(added)} target functions unmatched (possibly added, bias:under_approx)")
    if removed:
        reasons.append(f"{len(removed)} base functions unmatched (possibly removed)")
    return {
        "overall": overall, "match_rate": round(rate, 3),
        "base_functions": n_b, "target_functions": n_t,
        "matched": len(matched), "by_method": by_method, "change_kinds": kinds,
        "added": len(added), "removed": len(removed), "reasons": reasons,
    }


# -- optional byte source (ELF) ----------------------------------------------
# A caller that wants the byte_exact rung sets FuncSig.raw. For an ELF, the normalized hash
# masks call/jmp rel32 displacements so "same function, callee moved" (the dominant benign
# churn) does not perturb the hash. PE and a lifter-accurate normalization are later rungs
# (DESIGN §8 P6/P7) — this is the safe, raw-ish default.

def normalize_elf(b: bytes) -> bytes:
    out = bytearray(b)
    i, n = 0, len(b)
    while i < n:
        op = b[i]
        if op in (0xE8, 0xE9) and i + 5 <= n:
            out[i + 1:i + 5] = b"\x00\x00\x00\x00"; i += 5; continue
        if op == 0x0F and i + 6 <= n and 0x80 <= b[i + 1] <= 0x8F:
            out[i + 2:i + 6] = b"\x00\x00\x00\x00"; i += 6; continue
        i += 1
    return bytes(out)


def byte_hash(data: bytes, normalize: bool = True) -> str:
    return hashlib.sha1(normalize_elf(data) if normalize else data).hexdigest()
