"""SpineAdapter interface + normalized entity records.

This is the backend-neutral seam (DESIGN_V2 §3.1). A backend (Ghidra now, Binary Ninja
later) implements `SpineAdapter` and is the *only* code that knows about that backend.
Everything above — store, query engine, API — depends solely on the normalized records
defined here.

Phase 0 extracts only `Function`. Later phases add the rest of the §4.4 schema
(sections, imports, strings, blocks, xrefs, calls, vars, consts, sinks, sources, ...).
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Normalized entity records (backend-neutral). Addresses are ints.
# ---------------------------------------------------------------------------


@dataclass
class BinaryInfo:
    """Artifact-level facts (§4.4 `binary`), incl. T0 hardening flags."""

    path: str
    sha256: str
    format: str = "unknown"   # elf / pe / macho
    arch: str = "unknown"
    bits: int = 0
    endian: str = "unknown"
    stripped: bool = False
    static: bool = False
    pic: bool = False
    nx: bool = False
    canary: bool = False
    relro: str = "none"       # none / partial / full
    fortify: bool = False
    signed: bool = False      # Authenticode (PE security directory present)
    cfg: bool = False         # Control Flow Guard (PE DllCharacteristics GUARD_CF)
    version: str = ""         # extracted file version (PE VS_FIXEDFILEINFO) — lineage verification
    entropy: float = 0.0
    has_overlay: bool = False
    baddr: int = 0          # image base (for cross-engine address rebasing, §4.4)


@dataclass(frozen=True)
class Function:
    """A function (§4.4 `function`). `reachable`/`entry_distance` are computed in the
    warm Context from the call graph, not stored here."""

    addr: int               # entry address (primary identity, not name)
    name: str | None        # may be None/auto-named when stripped
    size: int               # byte size of the function body
    nargs: int = 0
    nlocals: int = 0
    nblocks: int = 0
    edges: int = 0          # CFG edges (for cyclomatic complexity)
    complexity: int = 0     # cyclomatic
    stackframe: int = 0     # frame size in bytes
    maxbuf: int = 0         # largest local buffer (bytes)
    indirect_calls: int = 0
    indirect_resolved: int = 0   # of those sites, how many now have ≥1 bound target (P8)
    variadic: bool = False
    recursive: bool = False
    has_loop: bool = False
    canary: bool = False
    is_entry: bool = False


@dataclass(frozen=True)
class Call:
    """A call-graph edge (§4.4 `call`). The backbone of traversal + `chain`."""

    caller: int             # entry addr of the calling function
    callee: int             # entry addr of the called function (0 = unresolved indirect)
    site: int               # address of the call instruction
    indirect: bool = False
    # P8 indirect-call resolution. "" = a direct edge (or an unresolved indirect, callee=0);
    # otherwise the method that bound this indirect edge to its target ("ghidra_ref" = a
    # computed-call reference Ghidra's switch/const-propagation analyzer already resolved).
    # An indirect site may resolve to MORE THAN ONE target: one Call row per target, all
    # indirect=True — reachability over-approximates (bias:over_approx), which is the safe
    # direction. A still-unresolved site keeps its single callee=0 sentinel row.
    resolved_by: str = ""


@dataclass(frozen=True)
class Section:
    name: str
    perms: str              # e.g. "r-x", "rw-"
    size: int
    vsize: int
    entropy: float
    is_code: bool
    is_rwx: bool


@dataclass(frozen=True)
class Import:
    name: str
    addr: int = 0           # PLT/IAT thunk address (xrefs to a call of this API land here)
    lib: str | None = None
    ordinal: int | None = None


@dataclass(frozen=True)
class Export:
    name: str
    addr: int


@dataclass(frozen=True)
class Symbol:
    name: str
    addr: int
    type: str = "unknown"   # func / obj / ...
    binding: str = "unknown"  # global / local / weak
    demangled: str | None = None


@dataclass(frozen=True)
class StringLit:
    value: str
    length: int
    encoding: str           # ascii / utf16 / ...
    section: str | None
    cls: str                # class: ascii / path / url / ip / fmt / cmd / ...


@dataclass(frozen=True)
class Var:
    func: int               # owning function entry addr
    name: str
    kind: str               # stack / reg / arg
    type: str
    size: int
    is_array: bool = False
    is_buffer: bool = False
    is_ptr: bool = False


@dataclass(frozen=True)
class Block:
    func: int               # owning function entry addr
    addr: int
    size: int
    ninsn: int
    in_loop: bool = False
    is_loop_header: bool = False


@dataclass(frozen=True)
class Xref:
    frm: int
    to: int
    type: str               # call / code / data / string


@dataclass
class Entities:
    """Everything one analysis pass produced, normalized. Grows per phase."""

    binary: BinaryInfo
    functions: list[Function] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    imports: list[Import] = field(default_factory=list)
    exports: list[Export] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    strings: list[StringLit] = field(default_factory=list)
    vars: list[Var] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)
    xrefs: list[Xref] = field(default_factory=list)


# ---------------------------------------------------------------------------
# The seam
# ---------------------------------------------------------------------------


class SpineAdapter(ABC):
    """Produces normalized `Entities` from a binary on disk.

    Implementations must not leak backend types across this boundary.
    """

    name: str = "abstract"

    @abstractmethod
    def analyze(self, binary_path: str, sha256: str) -> Entities:
        """Run backend analysis and return normalized entities.

        Called inside an isolated worker subprocess (DESIGN_V2 §3.3), never in the
        API process.
        """
        raise NotImplementedError


def get_adapter(name: str | None = None) -> SpineAdapter:
    """Select the spine backend. `HEXQL_ADAPTER=mock|ghidra` (default: mock).

    Mock lets the full pipeline run and be tested without a JVM/Ghidra; the Ghidra
    adapter is the real Phase 0 backend inside the container.
    """
    name = (name or os.environ.get("HEXQL_ADAPTER", "mock")).lower()
    if name == "mock":
        from hexql.spine.mock import MockSpineAdapter

        return MockSpineAdapter()
    if name == "ghidra":
        from hexql.spine.ghidra import GhidraSpineAdapter

        return GhidraSpineAdapter()
    raise ValueError(f"unknown adapter: {name!r} (expected 'mock' or 'ghidra')")
