"""Ghidra spine backend (PyGhidra headless).

Phase 1: the full structural skeleton (§4.4). All Ghidra API use is confined to this
module (the seam, §3.1). Instruction-level detail is NOT bulk-extracted — it is fetched
lazily for read-back (§3.2, §7.2).

NOTE: this backend needs a JVM + a Ghidra install (GHIDRA_INSTALL_DIR) and is exercised
only inside the container, not by the local mock-based tests. Extractions marked
"best-effort" (hardening flags, some function metrics) are derived heuristically and need
validation against a live Ghidra; defaults are used where a precise value needs a deeper
pass that belongs to a later phase.
"""

from __future__ import annotations

from hexql.spine.adapter import (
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


def _u64(n) -> int:
    """Mask a Ghidra address offset to unsigned 64-bit (non-memory spaces can be negative)."""
    return int(n) & 0xFFFFFFFFFFFFFFFF


class GhidraSpineAdapter(SpineAdapter):
    name = "ghidra"

    def analyze(self, binary_path: str, sha256: str) -> Entities:
        import pyghidra

        pyghidra.start()
        with pyghidra.open_program(binary_path, analyze=True) as flat_api:
            program = flat_api.getCurrentProgram()
            imports = self._imports(program)
            import_names = {im.name for im in imports}
            functions = self._functions(program)
            binary = self._binary_info(program, binary_path, sha256, import_names)
            # linkage + stripped are clearer post-extraction (DESIGN_V2 §6.4):
            # no external imports => statically linked; mostly auto-named => stripped.
            binary.static = len([n for n in import_names]) == 0
            autonamed = sum(1 for f in functions if (f.name or "").startswith("FUN_"))
            binary.stripped = bool(functions) and autonamed / len(functions) > 0.5
            return Entities(
                binary=binary,
                functions=functions,
                calls=self._calls(program),
                sections=self._sections(program),
                imports=imports,
                exports=self._exports(program),
                symbols=self._symbols(program),
                strings=self._strings(program),
                vars=self._vars(program),
                blocks=self._blocks(program),
                xrefs=self._xrefs(program),
            )

    # -- binary ------------------------------------------------------------------

    @staticmethod
    def _pe_dll_characteristics(path: str) -> int | None:
        """The PE OptionalHeader DllCharacteristics word (hardening bits), or None if not PE.
        Parsed from the file directly — DEP/ASLR/CFG live here, not in the ELF-centric fields."""
        try:
            with open(path, "rb") as fh:
                data = fh.read(0x400)
        except OSError:
            return None
        import struct
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        # PE sig(4) + COFF header(20); DllCharacteristics sits at optional-header offset 0x46 for
        # both PE32 and PE32+ (the width difference is after it).
        off = e_lfanew + 4 + 20 + 0x46
        if e_lfanew == 0 or off + 2 > len(data) or data[e_lfanew:e_lfanew + 2] != b"PE":
            return None
        return struct.unpack_from("<H", data, off)[0]

    @staticmethod
    def _binary_info(program, path, sha256, import_names) -> BinaryInfo:
        lang = program.getLanguage()
        fmt = (program.getExecutableFormat() or "").lower()
        norm = "elf" if "elf" in fmt else "pe" if "pe" in fmt or "portable" in fmt \
            else "macho" if "mach" in fmt else "unknown"
        stripped = program.getSymbolTable().getNumSymbols() < 8
        # best-effort hardening heuristics (validate on live Ghidra; r2 does these natively):
        canary = any("__stack_chk" in n for n in import_names)
        fortify = any(n.endswith("_chk") for n in import_names)
        pic = bool(program.getImageBase() and "DYN" in str(program.getExecutableFormat() or ""))
        nx = False
        if norm == "pe":
            # PE: map DllCharacteristics onto the hardening fields (ELF nx/pic are misleading here).
            dc = GhidraSpineAdapter._pe_dll_characteristics(path)
            if dc is not None:
                nx = bool(dc & 0x0100)          # NX_COMPAT = DEP (PE's NX)
                pic = bool(dc & 0x0040)          # DYNAMIC_BASE = ASLR (PE's PIC)
        return BinaryInfo(
            path=path, sha256=sha256, format=norm, arch=lang.getProcessor().toString().lower(),
            bits=int(lang.getLanguageDescription().getSize()),
            endian="big" if lang.isBigEndian() else "little", stripped=bool(stripped),
            canary=canary, fortify=fortify, pic=pic, nx=nx,
            baddr=_u64(program.getImageBase().getOffset()),
            # relro / signed / entropy / overlay: deeper header pass (later phase)
        )

    # -- functions / call graph --------------------------------------------------

    @staticmethod
    def _indirect_call_sites(program, func) -> list[int]:
        """Addresses of *computed* (indirect) call instructions in `func`.

        These are calls through a register/pointer/vtable that Ghidra could not bind to a
        concrete target (``call rax``, ``call [mem]``, C++ virtual dispatch). They are
        invisible to ``getCalledFunctions()`` — which returns only *resolved* callees — so
        unless they are counted directly, the call graph (and every reachability / sink-
        reachability / chain fact built on it, §6.4) silently under-approximates, which is
        the dangerous direction (a false "not reachable"). Counting them is what lets
        ``binary.sink_coverage`` report indirect calls honestly instead of implying zero.
        """
        listing = program.getListing()
        sites: list[int] = []
        insns = listing.getInstructions(func.getBody(), True)
        while insns.hasNext():
            insn = insns.next()
            ft = insn.getFlowType()
            if ft is not None and ft.isCall() and ft.isComputed():
                sites.append(_u64(insn.getAddress().getOffset()))
        return sites

    @staticmethod
    def _functions(program) -> list[Function]:
        from ghidra.program.model.block import BasicBlockModel  # type: ignore
        from ghidra.util.task import TaskMonitor  # type: ignore

        monitor = TaskMonitor.DUMMY
        out: list[Function] = []
        fm = program.getFunctionManager()
        bbm = BasicBlockModel(program)
        for f in fm.getFunctions(True):
            entry = _u64(f.getEntryPoint().getOffset())
            nblocks = edges = 0
            cbs = bbm.getCodeBlocksContaining(f.getBody(), monitor)
            while cbs.hasNext():
                blk = cbs.next()
                nblocks += 1
                dests = blk.getDestinations(monitor)
                while dests.hasNext():
                    dests.next(); edges += 1
            called = set(f.getCalledFunctions(monitor))
            indirect_calls = len(GhidraSpineAdapter._indirect_call_sites(program, f))
            out.append(Function(
                addr=entry, name=f.getName(),
                size=int(f.getBody().getNumAddresses()),
                nargs=int(f.getParameterCount()),
                nlocals=int(len(f.getLocalVariables())),
                nblocks=nblocks, edges=edges,
                complexity=max(1, edges - nblocks + 2),  # cyclomatic
                stackframe=int(f.getStackFrame().getFrameSize()),
                indirect_calls=indirect_calls,
                variadic=bool(f.hasVarArgs()),
                recursive=f in called,
                is_entry=bool(f.getName() in ("main", "_start", "entry")),
                # maxbuf / has_loop / canary: later refinement
            ))
        return out

    @staticmethod
    def _calls(program) -> list[Call]:
        from ghidra.util.task import TaskMonitor  # type: ignore

        monitor = TaskMonitor.DUMMY
        out: list[Call] = []
        fm = program.getFunctionManager()
        for f in fm.getFunctions(True):
            caller = _u64(f.getEntryPoint().getOffset())
            for callee in f.getCalledFunctions(monitor):
                out.append(Call(caller=caller, callee=_u64(callee.getEntryPoint().getOffset()),
                                site=caller, indirect=False))
            # indirect call sites: real edges Ghidra could not bind to a target. Recorded
            # with callee=0 (unresolved) so `call.indirect` and the coverage counts see them;
            # VSA/points-to resolution of the target is a later T2 rung (§6.3).
            for site in GhidraSpineAdapter._indirect_call_sites(program, f):
                out.append(Call(caller=caller, callee=0, site=site, indirect=True))
        return out

    # -- T0 entities -------------------------------------------------------------

    @staticmethod
    def _sections(program) -> list[Section]:
        out: list[Section] = []
        for b in program.getMemory().getBlocks():
            r, w, x = b.isRead(), b.isWrite(), b.isExecute()
            perms = ("r" if r else "-") + ("w" if w else "-") + ("x" if x else "-")
            out.append(Section(name=b.getName(), perms=perms, size=int(b.getSize()),
                               vsize=int(b.getSize()), entropy=0.0, is_code=bool(x),
                               is_rwx=bool(r and w and x)))
        return out

    @staticmethod
    def _imports(program) -> list[Import]:
        """Imports keyed by the address call sites actually reference.

        On ELF/PE a call to an imported API targets a PLT/IAT **thunk**, not the external
        symbol itself, so we key each import on its thunk entry — that is what xrefs (and
        thus the sink join, §6.1) land on. Externals without a thunk are still recorded.
        """
        out: list[Import] = []
        seen: set[str] = set()
        fm = program.getFunctionManager()
        for f in fm.getFunctions(True):
            if not f.isThunk():
                continue
            tf = f.getThunkedFunction(True)   # follow the chain to the external
            if tf is None or not tf.isExternal():
                continue
            lib = None
            try:
                lib = tf.getParentNamespace().getName()
            except Exception:
                pass
            out.append(Import(name=tf.getName(),
                              addr=_u64(f.getEntryPoint().getOffset()), lib=lib))
            seen.add(tf.getName())
        for s in program.getSymbolTable().getExternalSymbols():
            if s.getName() in seen:
                continue
            addr = 0
            try:
                a = s.getAddress()
                if a is not None:
                    addr = _u64(a.getOffset())
            except Exception:
                pass
            out.append(Import(name=s.getName(), addr=addr, lib=None))
        return out

    @staticmethod
    def _exports(program) -> list[Export]:
        out: list[Export] = []
        st = program.getSymbolTable()
        it = st.getExternalEntryPointIterator()
        while it.hasNext():
            addr = it.next()
            sym = st.getPrimarySymbol(addr)
            out.append(Export(name=sym.getName() if sym else f"entry_{addr}",
                              addr=_u64(addr.getOffset())))
        return out

    @staticmethod
    def _symbols(program) -> list[Symbol]:
        out: list[Symbol] = []
        for s in program.getSymbolTable().getAllSymbols(True):
            addr = s.getAddress()
            out.append(Symbol(name=s.getName(),
                              addr=_u64(addr.getOffset()) if addr else 0,
                              type=str(s.getSymbolType()),
                              binding="global" if s.isGlobal() else "local"))
        return out

    @staticmethod
    def _strings(program) -> list[StringLit]:
        out: list[StringLit] = []
        for data in program.getListing().getDefinedData(True):
            try:
                if not data.hasStringValue():
                    continue
            except Exception:
                continue
            val = str(data.getValue() or "")
            if not val:
                continue
            out.append(StringLit(value=val, length=len(val), encoding="ascii",
                                 section=None, cls=_classify_string(val)))
        return out

    @staticmethod
    def _vars(program) -> list[Var]:
        out: list[Var] = []
        fm = program.getFunctionManager()
        for f in fm.getFunctions(True):
            owner = _u64(f.getEntryPoint().getOffset())
            for v in f.getAllVariables():
                dt = v.getDataType()
                tn = dt.getName() if dt else "undefined"
                is_arr = "[" in tn
                is_ptr = tn.endswith("*")
                out.append(Var(func=owner, name=v.getName(), kind="stack" if v.isStackVariable()
                               else "reg", type=tn, size=int(v.getLength()),
                               is_array=is_arr, is_buffer=is_arr and "char" in tn.lower(),
                               is_ptr=is_ptr))
        return out

    @staticmethod
    def _blocks(program) -> list[Block]:
        from ghidra.program.model.block import BasicBlockModel  # type: ignore
        from ghidra.util.task import TaskMonitor  # type: ignore

        monitor = TaskMonitor.DUMMY
        out: list[Block] = []
        fm = program.getFunctionManager()
        bbm = BasicBlockModel(program)
        for f in fm.getFunctions(True):
            owner = _u64(f.getEntryPoint().getOffset())
            cbs = bbm.getCodeBlocksContaining(f.getBody(), monitor)
            while cbs.hasNext():
                blk = cbs.next()
                out.append(Block(func=owner, addr=_u64(blk.getFirstStartAddress().getOffset()),
                                 size=int(blk.getNumAddresses()), ninsn=0))
        return out

    @staticmethod
    def _xrefs(program) -> list[Xref]:
        out: list[Xref] = []
        rm = program.getReferenceManager()
        for src in rm.getReferenceSourceIterator(program.getMinAddress(), True):
            for ref in rm.getReferencesFrom(src):
                rt = ref.getReferenceType()
                kind = "call" if rt.isCall() else "data" if rt.isData() else "code"
                out.append(Xref(frm=_u64(src.getOffset()),
                                to=_u64(ref.getToAddress().getOffset()), type=kind))
        return out


def _classify_string(s: str) -> str:
    sl = s.lower()
    if "%" in s and any(c in s for c in "sdxnp"):
        return "fmt"
    if s.startswith(("http://", "https://", "ftp://")):
        return "url"
    if s.startswith("/") or "\\" in s:
        return "path"
    if any(k in sl for k in ("/bin/sh", "cmd.exe", "system(")):
        return "cmd"
    return "ascii"
