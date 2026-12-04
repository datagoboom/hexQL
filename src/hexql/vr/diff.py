"""Patch-diff service (DESIGN §6.1): run the cross-version matcher over two stored binaries,
cache the correspondence pair-keyed, and project it into `delta` rows for the query engine.

A diff is a correspondence over two *intact* single-binary analyses — neither `.ddb` is touched.
The byte_exact rung needs the binary's own bytes; we read ELF LOAD segments directly (no external
tool). PE byte_exact and a lifter-accurate normalization are later rungs (DESIGN §8 P6/P7) — on a
non-ELF or a missing file we simply skip byte_exact and the structural ladder still runs.
"""

from __future__ import annotations

import struct
from typing import Any

from hexql.vr.matcher import FuncSig, byte_hash, match

# method -> (confidence, bias) for the delta it produces (mirrors matcher.py's ladder)
_PROVENANCE = {
    "byte_exact": ("high", "exact"),
    "cfg_hash": ("med", "under_approx"),
    "callgraph": ("med", "under_approx"),
    "fuzzy": ("low", "over_approx"),
    "none": ("low", "under_approx"),
}


def _elf_load_segments(data: bytes):
    """(p_vaddr, p_offset, p_filesz) for each PT_LOAD of a little-endian ELF64, or None."""
    if len(data) < 0x40:                                         # too small for an ELF64 header
        return None
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:   # ELF, 64-bit, little-endian
        return None
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 0x30 > len(data):
            break
        if struct.unpack_from("<I", data, off)[0] == 1:   # PT_LOAD
            p_offset = struct.unpack_from("<Q", data, off + 0x08)[0]
            p_vaddr = struct.unpack_from("<Q", data, off + 0x10)[0]
            p_filesz = struct.unpack_from("<Q", data, off + 0x20)[0]
            segs.append((p_vaddr, p_offset, p_filesz))
    return segs or None


def _byte_reader(path: str | None, baddr: int):
    if not path:
        return None
    try:
        data = open(path, "rb").read()
    except OSError:
        return None
    segs = _elf_load_segments(data)
    if segs is None:
        return None
    # ELF's own image base = lowest LOAD vaddr: 0 for PIE, ~0x400000 for a non-PIE ET_EXEC.
    # Ghidra addr = elf_vaddr + (baddr - elf_base), so elf_vaddr = gaddr - baddr + elf_base.
    # (PIE: elf_base 0 -> gaddr-baddr; non-PIE: cancels baddr, elf_vaddr == gaddr.)
    elf_base = min(v for v, _o, _f in segs)

    def read(gaddr: int, size: int) -> bytes:
        va = gaddr - baddr + elf_base
        for p_vaddr, p_offset, p_filesz in segs:
            if p_vaddr <= va < p_vaddr + p_filesz:
                fo = p_offset + (va - p_vaddr)
                return data[fo:fo + size]
        return b""
    return read


def _load_sigs(store, sha: str) -> dict[int, FuncSig]:
    sigs = FuncSig.from_rows(store.load_rows(sha, "functions"), store.load_rows(sha, "calls"))
    bininfo = store.load_rows(sha, "bininfo")
    baddr = (bininfo[0].get("baddr") if bininfo else 0) or 0
    summary = store.summary(sha)
    reader = _byte_reader(summary.path if summary else None, baddr)
    if reader:
        for a, f in sigs.items():
            if f.size > 0:
                b = reader(a, f.size)
                if b:
                    f.raw = byte_hash(b)                       # normalized — for matching
                    f.raw_exact = byte_hash(b, normalize=False)  # un-normalized — for `identical`
    return sigs


def _serialize(result, base: dict[int, FuncSig], tgt: dict[int, FuncSig]) -> dict[str, Any]:
    deltas: list[dict] = []
    for ta, m in result.matched.items():
        conf, bias = _PROVENANCE[m.method]
        deltas.append({
            "change_kind": m.change_kind, "target_addr": ta, "base_addr": m.base, "function": ta,
            "match_method": m.method, "confidence": conf, "bias": bias,
            "similarity": m.similarity, "churn": m.churn,
            "name": tgt[ta].name, "base_name": base[m.base].name,
        })
    for ta in result.added:            # unmatched in base: possibly added (bias: under_approx)
        deltas.append({
            "change_kind": "added", "target_addr": ta, "base_addr": None, "function": ta,
            "match_method": "none", "confidence": "low", "bias": "under_approx",
            "similarity": 0, "churn": tgt[ta].size, "name": tgt[ta].name, "base_name": None,
        })
    for ba in result.removed:          # unmatched in target: no target-side function to resolve
        deltas.append({
            "change_kind": "removed", "target_addr": None, "base_addr": ba, "function": None,
            "match_method": "none", "confidence": "low", "bias": "under_approx",
            "similarity": 0, "churn": base[ba].size, "name": None, "base_name": base[ba].name,
        })
    return {"coverage": result.coverage, "deltas": deltas}


def compute_diff(store, base_sha: str, target_sha: str) -> dict[str, Any]:
    """Run the matcher over two stored binaries and cache the result (pair-keyed)."""
    base = _load_sigs(store, base_sha)
    tgt = _load_sigs(store, target_sha)
    diff = _serialize(match(base, tgt), base, tgt)
    store.write_diff(base_sha, target_sha, diff)
    return diff


def get_diff(store, base_sha: str, target_sha: str) -> dict[str, Any]:
    """Cached correspondence, or compute + cache on first request."""
    cached = store.read_diff(base_sha, target_sha)
    return cached if cached is not None else compute_diff(store, base_sha, target_sha)


def delta_rows(diff: dict[str, Any]) -> list[dict]:
    return diff.get("deltas", [])
