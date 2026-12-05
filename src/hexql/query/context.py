"""Warm Context — entities loaded from DuckDB + the in-memory call graph (DESIGN_V2 §3.2).

Graph-derived function facts (`reachable`, `entry_distance`) are computed here from the
call graph rather than stored, keeping the fact file lean. Graph traversal runs in memory.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque

from hexql.query.schema import ENTITIES, resolve_root
from hexql.store import AnnotationStore, FactStore
from hexql.vr import enrich

# roots that are computed (vr.enrich) or loaded from a side store, not from a fact table
_COMPUTED = {"sink", "source", "guard", "delta", "coverage"}
_SIDE = {"annotation"}

# request-handler / callback entry points (§12 C1): the untrusted attack surface a sink is
# reached from. Structural proxy — exported functions ∪ name-matched handlers — so it is
# over_approx (a config setter is exported too). Function-pointer-registered handlers need T2
# (resolving the pointer passed to a registration API); a later rung.
_HANDLER_NAME = re.compile(
    r"(handler|handle_|request_handler|dispatch|_cb\b|callback|"
    r"on_(connect|message|request|data|read|accept))", re.IGNORECASE)

# T2 slice fields that fold onto a sink row (dest-buffer, length-bound, int-overflow primitives)
_T2_SINK_FIELDS = ("dest_kind", "dest_size", "stack_oob_risk", "len_bound",
                   "size_arith", "int_overflow_risk",
                   "freed_origin", "use_after_free", "double_free", "t2_resolved")


def _fold_t2_facts(sk: dict, sl: dict) -> None:
    """Copy resolved T2 primitive facts from a slice result onto the sink row (only those the
    slice actually produced, so a cache entry predating a primitive leaves its default)."""
    for f in _T2_SINK_FIELDS:
        if f in sl and sl[f] is not None:
            sk[f] = sl[f]


class Context:
    def __init__(self, store: FactStore, sha256: str, provider: str = "pcode_slice",
                 ignore_annotations: bool = False, base_sha: str | None = None,
                 ref_sha: str | None = None, fid: str | None = None):
        self.sha256 = sha256
        self.base_sha = base_sha            # diff context (§6.1): sha256 is the TARGET side
        self.ref_sha = ref_sha              # name-transfer source (§P6): recover stripped names
        self.fid = fid                      # function-ID database to recover from (§P6, fiddb)
        self.provider = provider            # T2 slicer: pcode_slice | taint_vex (§3)
        self.escalate = False               # set by the engine; drives taint-assist ranking
        self._ignore_annotations = ignore_annotations   # facts-only mode (§9e)
        self._store = store
        self._slicers: dict[str, object] = {}   # provider -> slicer (lazy, per provider)
        self._arg_cache: dict[tuple, dict] = {}   # memo: (site, n) -> slice (warm session)
        self._t2_disk: dict | None = None         # durable t2 cache (lazy-loaded)
        self._rows: dict[str, list[dict]] = {}
        for root, ent in ENTITIES.items():
            if root in _COMPUTED or root in _SIDE:
                self._rows[root] = []
                continue
            try:
                self._rows[root] = store.load_rows(sha256, ent.table)
            except Exception:
                self._rows[root] = []

        funcs = self._rows.get("function", [])
        calls = self._rows.get("call", [])
        # name recovery (§P6): transfer names from a symboled reference onto FUN_* functions
        # BEFORE enrichment, so sinks/guards/is_handler (all name-space) reappear on the stripped
        self.names_recovered = 0
        if ref_sha:
            self._apply_recovered_names(store, ref_sha, funcs)
        if fid:
            # DB recovery fills only functions still default-named after the sibling transfer
            # (a specific reference is more trustworthy than a shared-library signature DB).
            self._apply_fid_names(store, fid, funcs)
        self._func_by_addr = {r["addr"]: r for r in funcs}

        self._callees: dict[int, list[dict]] = defaultdict(list)
        self._callers: dict[int, list[dict]] = defaultdict(list)
        for c in calls:
            caller, callee = c["caller"], c["callee"]
            if callee in self._func_by_addr:
                self._callees[caller].append(self._func_by_addr[callee])
            if caller in self._func_by_addr:
                self._callers[callee].append(self._func_by_addr[caller])

        self._blocks_by_func: dict[int, list[dict]] = defaultdict(list)
        for b in self._rows.get("block", []):
            self._blocks_by_func[b["func"]].append(b)
        self._vars_by_func: dict[int, list[dict]] = defaultdict(list)
        for v in self._rows.get("var", []):
            self._vars_by_func[v["func"]].append(v)

        self._compute_reachability(funcs)
        self._mark_handlers(funcs)

        # VR enrichment: sinks/sources/coverage + import.dangerous/callsites (§6).
        binfo = self._rows.get("binary") or [{}]
        enriched = enrich(self._rows, binfo[0])
        self._rows["sink"] = enriched["sink"]
        self._rows["source"] = enriched["source"]
        self._rows["guard"] = enriched.get("guard", [])
        self._rows["coverage"] = enriched["coverage"]
        self.coverage = enriched["coverage"][0] if enriched["coverage"] else {}

        self._sinks_by_func: dict[int, list[dict]] = defaultdict(list)
        for sk in self._rows["sink"]:
            if sk["function"] is not None:
                self._sinks_by_func[sk["function"]].append(sk)
        self._sources_by_func: dict[int, list[dict]] = defaultdict(list)
        for sr in self._rows["source"]:
            if sr["function"] is not None:
                self._sources_by_func[sr["function"]].append(sr)
        self._guards_by_func: dict[int, list[dict]] = defaultdict(list)
        for g in self._rows["guard"]:
            if g["function"] is not None:
                self._guards_by_func[g["function"]].append(g)

        self._rank_sinks()
        self._apply_cached_taint()
        self._load_annotations()
        self._mark_reviewed()

        self._rows["delta"] = []
        self.diff_coverage: dict = {}
        if base_sha:
            self._load_delta(store, base_sha)

    # the ranking taint-assist always slices with pcode_slice (cheap), so cached taint is
    # keyed by that provider regardless of the query's escalate provider
    _RANK_PROVIDER = "pcode_slice"

    def _apply_cached_taint(self) -> None:
        """Make resolved taint STICKY: if a sink's arg taint was ever
        computed (it lives in the durable T2 cache), fold it into the sink's tainted/guarded
        + score at every load — not only when `escalate` re-runs the slicer. Pure cache read,
        no Ghidra. Keeps taint state consistent across escalated and plain queries."""
        from hexql.vr.ranking import score_sink
        if self._t2_disk is None:
            self._t2_disk = self._store.read_t2(self.sha256)
        cache = self._t2_disk or {}
        if not cache:
            return
        for sk in self._rows.get("sink", []):
            n = sk.get("arg_of_interest") or 1
            sl = cache.get(f"{sk.get('site')}:{n}:{self._RANK_PROVIDER}")
            if sl:
                sk["tainted"] = sl.get("tainted", sk.get("tainted"))
                sk["guarded"] = bool(sl.get("guarded"))
                _fold_t2_facts(sk, sl)
                sk["score"] = score_sink(sk, self._func_by_addr.get(sk.get("function")))

    def _load_annotations(self) -> None:
        """The inference layer (Phase 9): judgments from the AnnotationStore, keyed to the
        vaddr space and bound to their containing function for the `.annotations` relations.
        In facts-only mode (`ignore annotations`, §9e) the layer is empty."""
        annos: list[dict] = []
        if not self._ignore_annotations:
            try:
                annos = AnnotationStore(self._store.store_dir).list(self.sha256)
            except Exception:
                annos = []
        self._annos_by_func: dict[int, list[dict]] = defaultdict(list)
        for a in annos:
            f = self.function_at(a["addr"])
            a["function"] = f["addr"] if f else None
            if a["function"] is not None:
                self._annos_by_func[a["function"]].append(a)
        self._annos = annos
        self._rows["annotation"] = annos

    def _mark_reviewed(self) -> None:
        """Cross the annotation layer with the sinks (§9e): a sink is `reviewed` if any
        annotation sits on its callsite or in its function, `cleared` if one of those is a
        `cleared` kind. Also records the analysis-coverage metric on `coverage.reviewed` —
        the honest complement to the false-clean story (what's been looked at)."""
        reviewed_n = 0
        for sk in self._rows.get("sink", []):
            notes = self.expand("sink", "annotations", sk)
            sk["reviewed"] = bool(notes)
            sk["cleared"] = any(n.get("kind") == "cleared" for n in notes)
            reviewed_n += 1 if sk["reviewed"] else 0
        total = len(self._rows.get("sink", []))
        if isinstance(self.coverage, dict):
            self.coverage["reviewed_sinks"] = reviewed_n
            self.coverage["sink_total"] = total
            self.coverage["reviewed"] = round(reviewed_n / total, 3) if total else 0.0

    def _annos_covering(self, addr: int) -> list[dict]:
        """Annotations whose [addr, addr+length) range covers `addr` (point containment)."""
        return [a for a in self._annos
                if a["addr"] <= addr < a["addr"] + max(int(a.get("length") or 0), 1)]

    def _rank_sinks(self) -> None:
        """Annotate sinks with source_reachable + the default triage score (§8.5)."""
        from hexql.vr.ranking import score_sink

        # functions reachable from any source-bearing function (structural taint reach)
        src_funcs = {s["function"] for s in self._rows["source"] if s["function"] is not None}
        reach: set[int] = set(src_funcs)
        dq = deque(src_funcs)
        while dq:
            a = dq.popleft()
            for ca in self.callee_addrs(a):
                if ca not in reach:
                    reach.add(ca)
                    dq.append(ca)
        for sk in self._rows["sink"]:
            sk["source_reachable"] = sk["function"] in reach
            sk["score"] = score_sink(sk, self._func_by_addr.get(sk["function"]))

    def _load_delta(self, store: FactStore, base_sha: str) -> None:
        """Diff context (§6.1): compute-or-read the correspondence against `base_sha` and expose
        it as `delta` rows. `function` on each row resolves on this (target) side."""
        from hexql.vr.diff import delta_rows, get_diff
        try:
            diff = get_diff(store, base_sha, self.sha256)
        except Exception:
            return
        self._rows["delta"] = delta_rows(diff)
        self.diff_coverage = diff.get("coverage", {})

    def _apply_recovered_names(self, store: FactStore, ref_sha: str, funcs: list[dict]) -> None:
        """Override FUN_* function names with names transferred from a symboled reference
        (§P6). Only the precise matcher rungs rename (recover.py), so a wrong match can't
        invent a false sink. Mutates the function rows in place; marks `name_recovered`."""
        from hexql.vr.recover import recover_names
        try:
            recovered = recover_names(store, self.sha256, ref_sha)
        except Exception:
            return
        self.names_recovered += self._override_names(recovered, funcs)

    def _apply_fid_names(self, store: FactStore, fid: str, funcs: list[dict]) -> None:
        """Recover FUN_* names from a function-ID database (§P6, fiddb) — the no-sibling rung.
        Same precision contract as the sibling transfer (exact-byte-hash only, so no false sink)."""
        from hexql.vr.fiddb import recover_from_fid
        try:
            db = store.read_fiddb(fid)
            if not db:
                return
            recovered = recover_from_fid(store, self.sha256, db)
        except Exception:
            return
        self.names_recovered += self._override_names(recovered, funcs)

    def _override_names(self, recovered: dict[int, dict], funcs: list[dict]) -> int:
        """Override default (FUN_*/thunk_FUN) names with recovered ones; returns how many. Never
        overwrites a real name, so a recovered mapping can't mask a genuine symbol."""
        n = 0
        for f in funcs:
            rec = recovered.get(f["addr"])
            nm = f.get("name") or ""
            if rec and (not nm or nm.startswith("FUN_") or nm.startswith("thunk_FUN")):
                f["name"] = rec["name"]
                f["name_recovered"] = rec["method"]
                n += 1
        return n

    def _mark_handlers(self, funcs: list[dict]) -> None:
        """Mark request-handler / callback entry points (§12 C1). Exported functions ∪
        name-matched handlers; over_approx. The chain source for unguarded-reach queries."""
        exported = {e["addr"] for e in self._rows.get("export", []) if e.get("addr") is not None}
        for f in funcs:
            nm = f.get("name") or ""
            f["is_handler"] = (f["addr"] in exported) or bool(_HANDLER_NAME.search(nm))

    def _compute_reachability(self, funcs: list[dict]) -> None:
        """BFS over the callee graph from the consumer-reachable surface (DESIGN_V2 §4.4).

        Seeds = entry functions ∪ exported functions ∪ call-graph roots (no callers).
        Roots matter because the static call graph often lacks the entry→main edge (main is
        passed to __libc_start_main as a pointer), so seeding only from `_start` would mark
        almost nothing reachable. main surfaces as a root and anchors the real surface.
        """
        func_addrs = {f["addr"] for f in funcs}
        seeds: set[int] = {f["addr"] for f in funcs if f.get("is_entry")}
        seeds |= {e["addr"] for e in self._rows.get("export", []) if e["addr"] in func_addrs}
        seeds |= {f["addr"] for f in funcs if not self._callers.get(f["addr"])}
        dist: dict[int, int] = {}
        dq = deque()
        for a in seeds:
            dist[a] = 0
            dq.append(a)
        while dq:
            a = dq.popleft()
            for callee in self._callees.get(a, []):
                ca = callee["addr"]
                if ca not in dist:
                    dist[ca] = dist[a] + 1
                    dq.append(ca)
        for f in funcs:
            d = dist.get(f["addr"])
            f["reachable"] = d is not None
            f["entry_distance"] = d

    def rows(self, root: str) -> list[dict]:
        return self._rows.get(resolve_root(root), [])

    def callee_addrs(self, addr: int) -> list[int]:
        return [c["addr"] for c in self._callees.get(addr, [])]

    def sink_arg(self, sink: dict, n: int, field: str, provider: str | None = None):
        """Lazy T2 arg provenance (DESIGN_V2 §6). Sliced on first reference, memoized
        in-process AND durably in the per-binary t2 cache (survives restarts — §3.2).
        `provider` overrides the context default (the taint-assist forces pcode_slice)."""
        provider = provider or self.provider
        key = (sink.get("site"), n, provider)
        sl = self._arg_cache.get(key)
        if sl is None:
            # durable cache: served without re-warming Ghidra/angr after a restart
            if self._t2_disk is None:
                self._t2_disk = self._store.read_t2(self.sha256)
            dkey = f"{sink.get('site')}:{n}:{provider}"
            sl = self._t2_disk.get(dkey)
            if sl is None:
                sl = self._get_slicer(provider).slice_arg(sink, n)
                self._t2_disk[dkey] = sl
                self._store.write_t2(self.sha256, self._t2_disk)   # write-through
            self._arg_cache[key] = sl
        return sl.get(field)

    def _get_slicer(self, provider: str):
        slicer = self._slicers.get(provider)
        if slicer is None:
            import os
            from hexql.vr.slicer import get_slicer
            summary = self._store.summary(self.sha256)
            path = summary.path if summary else None
            adapter = os.environ.get("HEXQL_ADAPTER", "mock").lower()
            binrows = self._rows.get("binary") or [{}]
            baddr = binrows[0].get("baddr", 0) or 0
            slicer = get_slicer(provider, path, adapter, baddr)
            self._slicers[provider] = slicer
        return slicer

    def resolve_struct_facts(self, provider: str | None = None) -> int:
        """Honest T2 coverage for the WHOLE size-bearing sink set (DESIGN §6.6/§6.7). The taint
        top-K (rank_with_taint) slices only the highest-scored sinks, so on a large binary most
        MEM_ALLOC/MEM_COPY sinks never get their integer-overflow / dest-buffer facts computed —
        and a default then reads as a determination. This runs the LIGHT (no-taint) slice over
        every size-bearing sink not already resolved, so `size_arith`/`int_overflow_risk`/
        `dest_kind` are populated (or honestly `t2_resolved:false`) across the whole set, cheaply
        (the deep backward-taint pass is skipped; per-function decompile is memoized). Returns how
        many additional sinks it examined."""
        provider = provider or self._RANK_PROVIDER
        done = 0
        for sk in self._rows.get("sink", []):
            if sk.get("t2_resolved") or sk.get("category") not in ("MEM_ALLOC", "MEM_COPY"):
                continue
            if sk.get("subtype") != "size" or sk.get("function") is None:
                continue
            n = sk.get("arg_of_interest") or 1
            try:
                sl = self._get_slicer(provider).slice_arg(sk, n, taint=False)
            except Exception:
                continue
            if sl.get("t2_resolved"):
                _fold_t2_facts(sk, sl)
                from hexql.vr.ranking import score_sink
                sk["score"] = score_sink(sk, self._func_by_addr.get(sk.get("function")))
                done += 1
        return done

    def rank_with_taint(self, topn: int | None = None, provider: str | None = None) -> int:
        """T2 taint-assist ranking (§T*): escalate the top-N structurally-ranked sinks via a
        cheap intraprocedural slice, fold resolved `tainted`/`guarded` into the score, re-rank.
        Only the escalated sinks change; `undetermined` ones keep their structural score.
        Returns how many sinks actually had a signal resolve. Idempotent per session."""
        import os
        from hexql.vr.ranking import score_sink
        provider = provider or self._RANK_PROVIDER
        if topn is None:
            topn = int(os.environ.get("HEXQL_RANK_TAINT_TOPN", "48"))
        sinks = self._rows.get("sink", [])
        ordered = sorted(sinks, key=lambda r: r.get("score", 0), reverse=True)
        resolved = 0
        for sk in ordered[:topn]:
            n = sk.get("arg_of_interest") or 1
            sk["tainted"] = self.sink_arg(sk, n, "tainted", provider=provider)
            sk["guarded"] = bool(self.sink_arg(sk, n, "guarded", provider=provider))
            # the slice is memoized whole, so these extra field reads are free (no re-slice)
            _fold_t2_facts(sk, self._arg_cache.get((sk.get("site"), n, provider)) or {})
            sk["score"] = score_sink(sk, self._func_by_addr.get(sk.get("function")))
            if sk["tainted"] in ("tainted", "untainted") or sk["guarded"]:
                resolved += 1
        return resolved

    def func_label(self, addr: int) -> str:
        f = self._func_by_addr.get(addr)
        name = f.get("name") if f else None
        return name if name else f"fcn.{addr:08x}"

    def function_at(self, addr: int) -> dict | None:
        """The function whose body contains `addr` (for read-back)."""
        best = None
        for f in self._rows.get("function", []):
            if f["addr"] <= addr < f["addr"] + (f.get("size") or 0):
                best = f
        return best

    def blocks_of(self, func_addr: int) -> list[dict]:
        return self._blocks_by_func.get(func_addr, [])

    def sinks_in(self, func_addr: int) -> list[dict]:
        return self._sinks_by_func.get(func_addr, [])

    def source_funcs(self) -> set[int]:
        return {s["function"] for s in self._rows.get("source", []) if s["function"] is not None}

    def expand(self, root: str, relation: str, row: dict) -> list[dict]:
        if root == "function":
            if relation == "callees":
                return self._callees.get(row["addr"], [])
            if relation == "callers":
                return self._callers.get(row["addr"], [])
            if relation == "blocks":
                return self._blocks_by_func.get(row["addr"], [])
            if relation == "vars":
                return self._vars_by_func.get(row["addr"], [])
            if relation == "sinks":
                return self._sinks_by_func.get(row["addr"], [])
            if relation == "sources":
                return self._sources_by_func.get(row["addr"], [])
            if relation == "guards":
                return self._guards_by_func.get(row["addr"], [])
            if relation == "annotations":
                return self._annos_by_func.get(row["addr"], [])
        if root in ("sink", "source", "guard", "delta") and relation == "function":
            f = self._func_by_addr.get(row.get("function"))
            return [f] if f else []
        if root == "sink" and relation == "annotations":
            # annotations on the sink's own callsite, plus any in its containing function
            site = self._annos_covering(row["site"]) if row.get("site") is not None else []
            infn = self._annos_by_func.get(row.get("function"), [])
            seen, out = set(), []
            for a in [*site, *infn]:
                if a["id"] not in seen:
                    seen.add(a["id"]); out.append(a)
            return out
        if root == "annotation" and relation == "function":
            f = self._func_by_addr.get(row.get("function"))
            return [f] if f else []
        if root == "binary" and relation == "sink_coverage":
            return self._rows.get("coverage", [])
        return []
