"""Mock spine backend — deterministic fake facts for the full §4.4 structural set.

Lets the API + store + query pipeline run and be tested end-to-end without Ghidra.
Values are seeded from the content hash so results are reproducible per input.
"""

from __future__ import annotations

import hashlib
import os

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
)


def _seed(sha256: str, tag: str) -> int:
    return int(hashlib.sha256(f"{sha256}:{tag}".encode()).hexdigest()[:8], 16)


class MockSpineAdapter(SpineAdapter):
    name = "mock"

    def analyze(self, binary_path: str, sha256: str) -> Entities:
        with open(binary_path, "rb") as fh:
            head = fh.read(4)
        fmt = "elf" if head[:4] == b"\x7fELF" else ("pe" if head[:2] == b"MZ" else "unknown")
        s = _seed(sha256, "bin")

        binary = BinaryInfo(
            path=binary_path, sha256=sha256, format=fmt, arch="x86", bits=64,
            endian="little", stripped=False, static=False, pic=bool(s & 2),
            nx=bool(s & 4), canary=bool(s & 8), relro=("full" if s & 16 else "partial"),
            fortify=bool(s & 32), signed=False, entropy=6.1 + (s % 100) / 100.0,
            has_overlay=False,
        )

        base = 0x401000
        functions = [
            Function(addr=base, name="main", size=0x80, nargs=2, nlocals=4, nblocks=6,
                     edges=8, complexity=4, stackframe=0x120, maxbuf=0x100,
                     indirect_calls=1, variadic=False, recursive=False, has_loop=True,
                     canary=bool(s & 8), is_entry=True),
        ]
        for i in range(1, 4):
            h = _seed(sha256, f"fn{i}")
            functions.append(Function(
                addr=base + 0x100 * i + (h & 0xF0), name=f"sub_{(s + i) & 0xFFFFFF:06x}",
                size=0x20 + (h & 0x7F), nargs=(h & 3), nlocals=(h & 7), nblocks=1 + (h & 7),
                edges=(h & 15), complexity=1 + (h & 3), stackframe=(h & 0xFF),
                maxbuf=((h >> 4) & 0xFF), indirect_calls=(h & 1), variadic=bool(h & 2),
                recursive=False, has_loop=bool(h & 4), canary=bool(h & 8), is_entry=False,
            ))

        calls: list[Call] = []
        for i, callee in enumerate(functions[1:], start=1):
            calls.append(Call(caller=functions[0].addr, callee=callee.addr,
                              site=functions[0].addr + 4 * i, indirect=False))
        for a, b in zip(functions[1:], functions[2:]):
            calls.append(Call(caller=a.addr, callee=b.addr, site=a.addr + 8))

        sections = [
            Section(".text", "r-x", 0x1000, 0x1000, 6.2, True, False),
            Section(".data", "rw-", 0x400, 0x400, 3.1, False, False),
            Section(".rodata", "r--", 0x300, 0x300, 4.0, False, False),
            # a deliberate W^X violation so section.is_rwx has a hit
            Section(".bss_rwx", "rwx", 0x200, 0x200, 7.8, True, True),
        ]

        iplt = 0x402000
        import_names = ["memcpy", "strcpy", "system", "recv", "printf", "malloc", "snprintf"]
        imports = [Import(n, addr=iplt + 0x10 * k, lib="libc.so.6")
                   for k, n in enumerate(import_names)]
        imp_addr = {im.name: im.addr for im in imports}
        exports = [Export("main", base)]
        symbols = [Symbol(f.name or f"fcn.{f.addr:08x}", f.addr, "func", "global")
                   for f in functions]

        strings = [
            StringLit("/bin/sh", 7, "ascii", ".rodata", "path"),
            StringLit("%s: %d\n", 6, "ascii", ".rodata", "fmt"),
            StringLit("http://example.com", 18, "ascii", ".rodata", "url"),
            StringLit("GET / HTTP/1.1", 14, "ascii", ".rodata", "ascii"),
        ]

        vars_: list[Var] = []
        blocks: list[Block] = []
        for f in functions:
            vars_.append(Var(f.addr, "buf", "stack", "char[256]", 256,
                            is_array=True, is_buffer=True, is_ptr=False))
            vars_.append(Var(f.addr, "len", "stack", "int", 4))
            for b in range(f.nblocks):
                blocks.append(Block(f.addr, f.addr + 0x10 * b, 0x10, 4,
                                    in_loop=(f.has_loop and b == 1),
                                    is_loop_header=(f.has_loop and b == 1)))

        xrefs = [Xref(c.site, c.callee, "call") for c in calls]
        xrefs.append(Xref(base + 0x40, base, "data"))

        # Call sites to dangerous/source APIs, so sinks and sources exist. The site
        # address must fall inside the owning function's body for attribution.
        # sub_2 (printf) also calls snprintf -> a structural barrier in that function
        plan = [(functions[0].addr, "recv"), (functions[0].addr, "memcpy"),
                (functions[0].addr, "strcpy"), (functions[1].addr, "system"),
                (functions[2].addr, "printf"), (functions[2].addr, "snprintf")]
        per_owner: dict[int, int] = {}
        for owner, api in plan:
            off = per_owner.get(owner, 0x10)
            per_owner[owner] = off + 4
            xrefs.append(Xref(owner + off, imp_addr[api], "call"))

        return Entities(
            binary=binary, functions=functions, calls=calls, sections=sections,
            imports=imports, exports=exports, symbols=symbols, strings=strings,
            vars=vars_, blocks=blocks, xrefs=xrefs,
        )
