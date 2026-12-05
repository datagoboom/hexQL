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
            # P8a: resolve indirect-call targets ONCE, shared by _functions (counts) and
            # _calls (edges).
            resolution = self._indirect_resolution(program)
            functions = self._functions(program, resolution)
            binary = self._binary_info(program, binary_path, sha256, import_names)
            # linkage + stripped are clearer post-extraction (DESIGN_V2 §6.4):
            # no external imports => statically linked; mostly auto-named => stripped.
            binary.static = len([n for n in import_names]) == 0
            autonamed = sum(1 for f in functions if (f.name or "").startswith("FUN_"))
            binary.stripped = bool(functions) and autonamed / len(functions) > 0.5
            return Entities(
                binary=binary,
                functions=functions,
                calls=self._calls(program, resolution),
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
    def _pe_facts(path: str) -> dict | None:
        """PE-native hardening facts parsed straight from the file (DEP/ASLR/CFG from
        DllCharacteristics; Authenticode from the security data directory). None if not PE.
        Works for PE32 and PE32+; these replace the misleading ELF-centric fields on PE."""
        import struct
        try:
            with open(path, "rb") as fh:
                data = fh.read(0x600)
        except OSError:
            return None
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if e == 0 or e + 0x60 > len(data) or data[e:e + 2] != b"PE":
            return None
        magic = struct.unpack_from("<H", data, e + 24)[0]
        pe32plus = magic == 0x20b
        dc = struct.unpack_from("<H", data, e + 4 + 20 + 0x46)[0]   # DllCharacteristics
        # data directories start at optional-header off 0x60 (PE32) / 0x70 (PE32+); security = idx 4
        dd = e + 4 + 20 + (0x70 if pe32plus else 0x60) + 4 * 8
        sec_size = struct.unpack_from("<I", data, dd + 4)[0] if dd + 8 <= len(data) else 0
        return {
            "dep": bool(dc & 0x0100), "aslr": bool(dc & 0x0040),
            "cfg": bool(dc & 0x4000), "signed": sec_size > 0,
        }

    @staticmethod
    def _pe_version(path: str) -> str:
        """FileVersion from the PE VS_FIXEDFILEINFO resource — the 'extracted second opinion' a
        lineage uses to verify a declared release label (DESIGN §6.2). '' if absent/not PE."""
        import struct
        try:
            data = open(path, "rb").read()
        except OSError:
            return ""
        i = data.find(b"\xbd\x04\xef\xfe")          # VS_FIXEDFILEINFO signature (LE)
        if i < 0 or i + 24 > len(data):
            return ""
        ms, ls = struct.unpack_from("<II", data, i + 8)   # dwFileVersionMS / LS
        return f"{ms >> 16}.{ms & 0xffff}.{ls >> 16}.{ls & 0xffff}"

    @staticmethod
    def _elf_facts(path: str) -> dict | None:
        """NX / PIC / RELRO parsed straight from the ELF — the authoritative source. Ghidra's
        ELF-centric summary was unfaithful here (it reported every ELF as pic:false via a dead
        format-name test, nx:false hardcoded, and relro never set — faithfulness audit 2026-12-05,
        all in the unsafe direction). Like `_pe_facts`, read the container format ourselves rather
        than trust the disassembler; no GPL dependency. None if not ELF.

          pic   = ET_DYN (shared object or PIE)
          nx    = PT_GNU_STACK present and NOT executable
          relro = none | partial (PT_GNU_RELRO) | full (+ DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW)
        """
        import struct
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            return None
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return None
        try:
            is64 = data[4] == 2
            en = "<" if data[5] == 1 else ">"
            e_type = struct.unpack_from(en + "H", data, 16)[0]
            pic = e_type == 3                               # ET_DYN
            if is64:
                e_phoff = struct.unpack_from(en + "Q", data, 32)[0]
                e_phentsize = struct.unpack_from(en + "H", data, 54)[0]
                e_phnum = struct.unpack_from(en + "H", data, 56)[0]
            else:
                e_phoff = struct.unpack_from(en + "I", data, 28)[0]
                e_phentsize = struct.unpack_from(en + "H", data, 42)[0]
                e_phnum = struct.unpack_from(en + "H", data, 44)[0]
            PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 2, 0x6474E551, 0x6474E552
            nx, relro, dyn = False, "none", None
            phdr = 56 if is64 else 32
            for i in range(min(e_phnum, 4096)):
                off = e_phoff + i * e_phentsize
                if off + phdr > len(data):
                    break
                p_type = struct.unpack_from(en + "I", data, off)[0]
                if is64:
                    p_flags = struct.unpack_from(en + "I", data, off + 4)[0]
                    p_offset = struct.unpack_from(en + "Q", data, off + 8)[0]
                    p_filesz = struct.unpack_from(en + "Q", data, off + 32)[0]
                else:
                    p_offset = struct.unpack_from(en + "I", data, off + 4)[0]
                    p_filesz = struct.unpack_from(en + "I", data, off + 16)[0]
                    p_flags = struct.unpack_from(en + "I", data, off + 24)[0]
                if p_type == PT_GNU_STACK:
                    nx = not (p_flags & 1)                  # PF_X = 1
                elif p_type == PT_GNU_RELRO:
                    relro = "partial"
                elif p_type == PT_DYNAMIC:
                    dyn = (p_offset, p_filesz)
            if relro == "partial" and dyn is not None:       # BIND_NOW upgrades partial -> full
                off, sz = dyn
                esz = 16 if is64 else 8
                end = min(off + sz, len(data))
                DT_NULL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 0, 24, 30, 0x6FFFFFFB
                DF_BIND_NOW, DF_1_NOW = 0x8, 0x1
                p = off
                while p + esz <= end:
                    if is64:
                        tag = struct.unpack_from(en + "q", data, p)[0]
                        val = struct.unpack_from(en + "Q", data, p + 8)[0]
                    else:
                        tag = struct.unpack_from(en + "i", data, p)[0]
                        val = struct.unpack_from(en + "I", data, p + 4)[0]
                    if tag == DT_BIND_NOW or (tag == DT_FLAGS and val & DF_BIND_NOW) \
                            or (tag == DT_FLAGS_1 and val & DF_1_NOW):
                        relro = "full"
                        break
                    if tag == DT_NULL:
                        break
                    p += esz
            return {"pic": pic, "nx": nx, "relro": relro}
        except Exception:
            return None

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
        # NX / PIC / RELRO: parse the container format ourselves (authoritative), not Ghidra's
        # summary. The old ELF pic/nx were a dead format-name test + a hardcoded false — wrong in
        # the unsafe direction (faithfulness audit 2026-12-05). relro is now computed for ELF too.
        pic = nx = cfg = signed = False
        relro = "none"
        version = ""
        if norm == "elf":
            ef = GhidraSpineAdapter._elf_facts(path)
            if ef is not None:
                pic, nx, relro = ef["pic"], ef["nx"], ef["relro"]
        elif norm == "pe":
            # PE: hardening + version live in the PE header/resources, not the ELF-centric fields.
            pe = GhidraSpineAdapter._pe_facts(path)
            if pe is not None:
                nx = pe["dep"]          # NX_COMPAT = DEP (PE's NX)
                pic = pe["aslr"]         # DYNAMIC_BASE = ASLR (PE's PIC)
                cfg = pe["cfg"]          # Control Flow Guard
                signed = pe["signed"]    # Authenticode (security directory present)
            version = GhidraSpineAdapter._pe_version(path)
        return BinaryInfo(
            path=path, sha256=sha256, format=norm, arch=lang.getProcessor().toString().lower(),
            bits=int(lang.getLanguageDescription().getSize()),
            endian="big" if lang.isBigEndian() else "little", stripped=bool(stripped),
            canary=canary, fortify=fortify, pic=pic, nx=nx, relro=relro, cfg=cfg, signed=signed,
            version=version, baddr=_u64(program.getImageBase().getOffset()),
            # entropy / overlay: deeper header pass (later phase)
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
    def _indirect_targets(program, func) -> dict[int, list[int]]:
        """P8 increment 1 — harvest the indirect-call targets Ghidra ALREADY computed.

        An indirect (computed) call is invisible to ``getCalledFunctions()``, which returns
        only statically-bound callees. But Ghidra's switch-table and constant-propagation
        analyzers frequently *do* resolve a computed call's target and record it as a
        COMPUTED_CALL reference on the instruction — the edge exists, it just never surfaced.
        Reading ``getReferencesFrom()`` recovers those targets with no new analysis and no
        emulation: a resolved target is one Ghidra computed, so the edge is exact per target.
        A site with no such reference stays unresolved (honest missing edge). Returns
        ``{call_site_addr -> [target_entry_addr, ...]}`` for sites with ≥1 bound target; a
        site resolving to several targets (a jump table) yields several entries.
        """
        from ghidra.program.model.symbol import RefType  # type: ignore

        listing = program.getListing()
        fm = program.getFunctionManager()
        out: dict[int, list[int]] = {}
        insns = listing.getInstructions(func.getBody(), True)
        while insns.hasNext():
            insn = insns.next()
            ft = insn.getFlowType()
            if ft is None or not (ft.isCall() and ft.isComputed()):
                continue
            site = _u64(insn.getAddress().getOffset())
            targets: list[int] = []
            for ref in insn.getReferencesFrom():
                rt = ref.getReferenceType()
                if rt is None or not isinstance(rt, RefType) or not rt.isCall():
                    continue
                to = ref.getToAddress()
                # Require the ref to land EXACTLY on a function entry (getFunctionAt, not
                # getFunctionContaining): a computed call's resolved target is an entry, and the
                # entry-exact form refuses mid-function garbage, keeping the rung exact.
                if to is None:
                    continue
                tfn = fm.getFunctionAt(to)
                if tfn is None:
                    continue
                if tfn.isThunk():
                    th = tfn.getThunkedFunction(True)
                    if th is not None:
                        tfn = th
                # Resolve ONLY to in-program functions. An import/PLT target lives in Ghidra's
                # synthetic EXTERNAL space, where getOffset() returns a tiny space-local number
                # (1, 3, 0x11…) that would both collide with real low addresses and dangle in a
                # call graph keyed on the in-binary function table. Indirect→import edges are a
                # separate model (import xrefs already exist); a later rung if we want them here.
                ep = tfn.getEntryPoint()
                if tfn.isExternal() or ep is None or ep.isExternalAddress():
                    continue
                tgt = _u64(ep.getOffset())
                if tgt not in targets:
                    targets.append(tgt)
            if targets:
                out[site] = targets
        return out

    @staticmethod
    def _indirect_resolution(program) -> dict[int, list[tuple[int, str]]]:
        """The whole-program indirect-call resolution map, ``{site -> [(callee, method), …]}``,
        computed ONCE and shared by `_functions` (counts) and `_calls` (edges).

        P8a (`ghidra_ref`) — harvest the computed-call targets Ghidra's own switch/
        constant-propagation analyzers already resolved but `getCalledFunctions()` never
        surfaces. Free (no decompile), exact per target, in-program entries only.

        A value-set backward slice over the CALLIND target varnode (the planned P8b/P8c) was
        built and measured: on expat (335 indirect), civetweb (317) and crow (503, C++) it
        resolved ZERO beyond P8a. Ghidra already refs the constant/global function-pointer cases,
        and the real residual on these binaries is heap-struct / polymorphic runtime dispatch,
        which no single-pass value analysis reaches. So the slice was removed rather than shipped
        as a decompile-cost pass that pays nothing; the residual is the honest remaining work
        (flow-sensitive heap points-to — §8 P8 residual, Tier 2)."""
        fm = program.getFunctionManager()
        site_targets: dict[int, list[tuple[int, str]]] = {}
        for f in fm.getFunctions(True):
            p8a = GhidraSpineAdapter._indirect_targets(program, f)
            for s in GhidraSpineAdapter._indirect_call_sites(program, f):
                if s in p8a:
                    site_targets[s] = [(t, "ghidra_ref") for t in p8a[s]]
        return site_targets

    @staticmethod
    def _functions(program, resolution: dict[int, list[tuple[int, str]]] | None = None) -> list[Function]:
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
            ind_sites = GhidraSpineAdapter._indirect_call_sites(program, f)
            indirect_calls = len(ind_sites)
            # P8: of those indirect sites, how many were bound to ≥1 target (P8a refs + P8b/P8c
            # value-set slice), from the shared whole-program resolution map.
            res = resolution if resolution is not None else {}
            indirect_resolved = sum(1 for s in ind_sites if s in res)
            # per-function stack canary: the function references the checker. binary.canary says
            # "the toolchain emits canaries"; THIS says "this function is actually protected" —
            # the distinction drives exploitability (a canaried overflow is abort, not control).
            canary = any("__stack_chk" in (cf.getName() or "") for cf in called)
            out.append(Function(
                addr=entry, name=f.getName(),
                size=int(f.getBody().getNumAddresses()),
                nargs=int(f.getParameterCount()),
                nlocals=int(len(f.getLocalVariables())),
                nblocks=nblocks, edges=edges,
                complexity=max(1, edges - nblocks + 2),  # cyclomatic
                stackframe=int(f.getStackFrame().getFrameSize()),
                indirect_calls=indirect_calls,
                indirect_resolved=indirect_resolved,
                variadic=bool(f.hasVarArgs()),
                recursive=f in called,
                canary=canary,
                is_entry=bool(f.getName() in ("main", "_start", "entry")),
                # maxbuf / has_loop: later refinement
            ))
        return out

    @staticmethod
    def _calls(program, resolution: dict[int, list[tuple[int, str]]] | None = None) -> list[Call]:
        from ghidra.util.task import TaskMonitor  # type: ignore

        monitor = TaskMonitor.DUMMY
        res = resolution if resolution is not None else {}
        out: list[Call] = []
        fm = program.getFunctionManager()
        for f in fm.getFunctions(True):
            caller = _u64(f.getEntryPoint().getOffset())
            ind_sites = GhidraSpineAdapter._indirect_call_sites(program, f)
            # callees this caller reaches via a P8-resolved COMPUTED call. getCalledFunctions()
            # counts a resolved computed-call target as a "called function", so without this it
            # would also emit as a direct edge (site=caller) — double-labeling the same transfer
            # direct AND indirect (faithfulness audit nit). The indirect edge below is the honest
            # one (it carries the real site + resolved_by), so suppress the direct duplicate.
            resolved_callees = {c for s in ind_sites for (c, _m) in res.get(s, [])}
            for callee in f.getCalledFunctions(monitor):
                ca = _u64(callee.getEntryPoint().getOffset())
                if ca in resolved_callees:
                    continue
                out.append(Call(caller=caller, callee=ca, site=caller, indirect=False))
            # indirect call sites: real edges Ghidra could not statically bind. P8a resolves the
            # tractable ones from the shared map (COMPUTED_CALL refs, resolved_by="ghidra_ref") as
            # real edges (indirect=True) so reachability / `chain` / coverage see them. A site with
            # several targets (a jump table) emits one edge each (over_approx, the safe direction).
            # Sites still unbound keep the callee=0 sentinel: visible to `call.indirect`, honestly
            # counted unresolved — the points-to residual (runtime heap-struct field) remains.
            for site in ind_sites:
                tgts = res.get(site)
                if tgts:
                    for tgt, method in tgts:
                        out.append(Call(caller=caller, callee=tgt, site=site,
                                        indirect=True, resolved_by=method))
                else:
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
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        # ONE row per import name. An external can have several thunks (a .plt stub AND an
        # external-block stub); appending per-thunk double-listed every PLT-backed import and
        # inflated `count` ~1.6-2x (faithfulness audit 2026-12-05). Keep, per name, the thunk
        # with the most incoming references — that is the entry call sites actually land on, so
        # its callsites/xrefs drive the sink join (§6.1); the stray stub carried callsites=1.
        best: dict[str, tuple[int, int, object]] = {}   # name -> (refcount, addr, lib)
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
            name = tf.getName()
            try:
                rc = int(rm.getReferenceCountTo(f.getEntryPoint()))
            except Exception:
                rc = 0
            addr = _u64(f.getEntryPoint().getOffset())
            if name not in best or rc > best[name][0]:
                best[name] = (rc, addr, lib)
        for name, (_rc, addr, lib) in best.items():
            out.append(Import(name=name, addr=addr, lib=lib))
        seen = set(best)
        for s in program.getSymbolTable().getExternalSymbols():
            if s.getName() in seen:
                continue
            seen.add(s.getName())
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
            out.append(StringLit(value=val, length=len(val),
                                 encoding=_str_encoding(data), section=None,
                                 cls=_classify_string(val)))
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


def _str_encoding(data) -> str:
    """Honest encoding from Ghidra's string data type (UTF-16 wide strings — common on PE/Windows
    — were silently labeled 'ascii' before). Falls back to ascii when the type is unknown."""
    try:
        dt = data.getDataType()
        nm = (dt.getName() if dt else "").lower()
    except Exception:
        return "ascii"
    if "unicode32" in nm or "utf-32" in nm or "utf32" in nm:
        return "utf-32"
    if "unicode" in nm or "utf-16" in nm or "utf16" in nm or "wchar" in nm:
        return "utf-16"
    return "ascii"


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
