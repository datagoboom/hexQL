"""The SpineAdapter seam — the sole producer of normalized entities from a backend.

Nothing above this package may import a Ghidra (or any backend) type. See DESIGN_V2 §3.1.
"""

from binocular.spine.adapter import (
    BinaryInfo,
    Block,
    Call,
    Entities,
    Export,
    Function,
    Import,
    Section,
    SpineAdapter,
    StringLit,
    Symbol,
    Var,
    Xref,
    get_adapter,
)

__all__ = [
    "BinaryInfo", "Block", "Call", "Entities", "Export", "Function", "Import",
    "Section", "SpineAdapter", "StringLit", "Symbol", "Var", "Xref", "get_adapter",
]
