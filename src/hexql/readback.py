"""Read-back — the second of the two tools: a tiered-IL zoom ladder (DESIGN_V2 §7.2).

A query points at an address; read-back hands back *the slice with the reasoning attached*,
at the requested tier, so the agent never pays raw-asm noise it didn't ask for. Levels
(coarse → fine): signature / outline / pcode / asm / decomp. Read-back is annotated (the
sink arg / tainted operand is marked) and supports a partial-path mode for undetermined
taint. Mock levels are synthesized; the Ghidra lifter fills them for real (container-only).
"""

from __future__ import annotations

import os
from typing import Any

from hexql.query.chain import k_shortest
from hexql.query.context import Context
from hexql.store import FactStore

LEVELS = ("bytes", "signature", "outline", "pcode", "asm", "decomp")


def read_back(store: FactStore, sha256: str, addr: int, level: str = "asm",
              escalate: bool = False, length: int = 64) -> dict[str, Any]:
    if level not in LEVELS:
        raise ValueError(f"level must be one of {LEVELS}, got {level!r}")
    if length <= 0 or length > 4096:
        raise ValueError("length must be in 1..4096")

    provider = "taint_vex" if escalate else "pcode_slice"
    ctx = Context(store, sha256, provider=provider)
    func = ctx.function_at(addr)

    annotations = _annotations(ctx, func, addr)
    body = _render(store, sha256, ctx, func, addr, level, length)
    out: dict[str, Any] = {
        "ref": {"addr": addr},
        "level": level,
        "function": {"addr": func["addr"], "name": ctx.func_label(func["addr"])} if func else None,
        "annotations": annotations,
        **body,
    }
    # partial-path mode: for an undetermined tainted sink, show the flow up to the dead end
    if func and any(a.get("tainted") == "undetermined" for a in annotations):
        out["partial_path"] = _partial_path(ctx, func["addr"])
    return out


def _annotations(ctx: Context, func: dict | None, addr: int) -> list[dict]:
    if func is None:
        return []
    anns = []
    for sk in ctx.sinks_in(func["addr"]):
        n = sk.get("arg_of_interest", 1)
        anns.append({
            "site": sk["site"], "api": sk["api"], "category": sk["category"],
            "arg_of_interest": n, "meaning": sk.get("subtype"),
            "origin": ctx.sink_arg(sk, n, "origin"),
            "tainted": ctx.sink_arg(sk, n, "tainted"),
            "has_barrier": sk.get("has_barrier"),
        })
    return anns


def _partial_path(ctx: Context, func_addr: int) -> dict:
    """The source->sink flow up to where resolution stopped (CodeQL-style, §7.2)."""
    paths = k_shortest(ctx, ctx.source_funcs(), {func_addr}, maxhops=8, k=1)
    nodes = [{"addr": a, "name": ctx.func_label(a)} for a in paths[0]] if paths else []
    return {"flow": nodes, "stops_at": {"addr": func_addr, "name": ctx.func_label(func_addr)},
            "note": "taint undetermined beyond here — next read target"}


def _render(store, sha256, ctx, func, addr, level, length=64) -> dict:
    adapter = os.environ.get("HEXQL_ADAPTER", "mock").lower()
    if level == "bytes":
        return (_ghidra_render(store, sha256, addr, level, length) if adapter == "ghidra"
                else _mock_render(addr, level, length))
    if level == "signature":
        if not func:
            return {"signature": None}
        return {"signature": {
            "name": ctx.func_label(func["addr"]), "addr": func["addr"],
            "nargs": func.get("nargs"), "stackframe": func.get("stackframe"),
            "canary": func.get("canary"), "nblocks": func.get("nblocks"),
            "complexity": func.get("complexity"), "sinks": len(ctx.sinks_in(func["addr"])),
        }}
    if level == "outline":
        return {"blocks": [
            {"addr": b["addr"], "size": b["size"], "in_loop": b["in_loop"],
             "is_loop_header": b["is_loop_header"]}
            for b in ctx.blocks_of(func["addr"])] if func else []}
    if adapter == "ghidra":
        return _ghidra_render(store, sha256, addr, level)
    return _mock_render(addr, level)


def _mock_render(addr: int, level: str, length: int = 64) -> dict:
    if level == "bytes":
        data = bytes((addr + i) & 0xFF for i in range(length))  # deterministic stub
        return {"bytes": data.hex(), "length": length, "addr": addr}
    if level == "pcode":
        return {"pcode": [
            f"(unique, 0x100, 8) = LOAD (ram, {hex(addr)})",
            "(register, RDI, 8) = COPY (unique, 0x100, 8)",
            "CALL *(register, RAX, 8)",
        ]}
    if level == "decomp":
        return {"decomp": "int f(void) {\n  char buf[256];\n  recv(s, buf, len, 0);\n"
                          "  memcpy(dst, buf, len);  /* <- sink */\n}"}
    # asm
    stub = [("push", "rbp"), ("mov", "rbp, rsp"), ("call", "sub_entry"),
            ("leave", ""), ("ret", "")]
    return {"lines": [{"addr": addr + 4 * i, "mnemonic": m, "operands": o}
                      for i, (m, o) in enumerate(stub)]}


def _ghidra_render(store, sha256, addr, level, length=64) -> dict:
    """Render from the SHARED warm program (hexql.spine.warm): analysis is paid once
    per binary per process, then every read is instant. The `bytes` rung needs no analysis,
    so when nothing is warm yet it uses a throwaway unanalyzed open (fast) rather than
    forcing a full analysis; if a program is already warm, it reads from that for free."""
    from hexql.spine import warm

    path = store.summary(sha256).path

    if level == "bytes":
        w = warm.peek(path)
        if w is not None:
            return _bytes_at(w["prog"], addr, length)
        import pyghidra
        pyghidra.start()
        with pyghidra.open_program(path, analyze=False) as flat_api:   # not cached: unanalyzed
            return _bytes_at(flat_api.getCurrentProgram(), addr, length)

    w = warm.warm_program(path)   # analyzed, cached for the process lifetime
    if w is None:
        return {}
    program = w["prog"]
    space = program.getAddressFactory().getDefaultAddressSpace()
    a = space.getAddress(addr)
    if level == "asm":
        listing = program.getListing()
        ins = _instr_near(program, listing, a)    # snap to a real instruction boundary
        lines = []
        for _ in range(32):
            if ins is None:
                break
            t = ins.toString()
            m = t.split(" ", 1)[0]
            lines.append({"addr": int(ins.getAddress().getOffset()), "mnemonic": m,
                          "operands": t[len(m):].strip()})
            ins = ins.getNext()
        out: dict = {"lines": lines}
        if lines and lines[0]["addr"] != addr:     # requested addr wasn't an instruction start
            out["snapped_from"] = addr
        return out
    if level == "pcode":
        ins = _instr_near(program, program.getListing(), a)
        out = {"pcode": [str(p) for p in ins.getPcode()] if ins else []}
        if ins is not None and int(ins.getAddress().getOffset()) != addr:
            out["snapped_from"] = addr
        return out
    if level == "decomp":
        from ghidra.util.task import TaskMonitor  # type: ignore
        di = warm.decompiler(w)
        fn = program.getFunctionManager().getFunctionContaining(a)
        if fn is None:
            return {"decomp": None}
        res = di.decompileFunction(fn, 30, TaskMonitor.DUMMY)
        return {"decomp": res.getDecompiledFunction().getC() if res.decompileCompleted() else None}
    return {}


def _instr_near(program, listing, a):
    """The instruction at `a`, or the one CONTAINING it (so a mid-instruction / approximated
    address still resolves), or — if `a` isn't disassembled code — the containing function's
    first instruction. None only when `a` is outside any known function and any instruction."""
    ins = listing.getInstructionContaining(a)
    if ins is not None:
        return ins
    fn = program.getFunctionManager().getFunctionContaining(a)
    if fn is not None:
        return listing.getInstructionAt(fn.getEntryPoint())
    return None


def _bytes_at(program, addr: int, length: int) -> dict:
    space = program.getAddressFactory().getDefaultAddressSpace()
    mem, buf, cur = program.getMemory(), bytearray(), space.getAddress(addr)
    for _ in range(length):
        try:
            buf.append(mem.getByte(cur) & 0xFF)
            cur = cur.add(1)
        except Exception:  # uninitialized/unmapped — stop at the gap
            break
    return {"bytes": buf.hex(), "length": len(buf), "addr": addr}
