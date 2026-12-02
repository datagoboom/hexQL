"""Magma recall@k driver — runs INSIDE the binocular container (BINOCULAR_ADAPTER=ghidra).

Truth is at function granularity: each Magma bug lives in a known function. A binocular
"hit" = a ranked sink whose containing function is a buggy function. We report recall@k
over the ranked sink list AND the honesty bucket: buggy functions with zero enumerated
sinks are structurally unmodeled (binocular cannot flag them) — reported, never hidden.
"""
import csv, json, os, sys, time

BIN = sys.argv[1]                 # path to the .so
TRUTH_CSV = sys.argv[2]           # truth_libpng.csv
STORE = "/data/magma_store"
os.environ["BINOCULAR_ADAPTER"] = "ghidra"

from binocular.api.jobs import analyze_job
from binocular.store import FactStore
from binocular.query.context import Context

# 1. analyze
t0 = time.time()
r = analyze_job(BIN, STORE, "ghidra")
if not r.get("ok"):
    print("ANALYZE FAILED:", r.get("error")); print(r.get("traceback")); sys.exit(1)
sha = r["sha256"]
print(f"analyzed {os.path.basename(BIN)}: funcs={r['function_count']} sha={sha[:12]} in {time.time()-t0:.1f}s skipped={r.get('skipped')}")

store = FactStore(STORE)
ctx = Context(store, sha)

# 2. truth function names (binary carries the MAGMA_ prefix)
truth = {}
with open(TRUTH_CSV) as fh:
    for row in csv.DictReader(fh):
        truth[row["magma_symbol"]] = row["bug_id"]
truth_names = set(truth)

# 3. ranked sinks — default triage order = score desc (DESIGN_V2 §8.5)
sinks = sorted(ctx.rows("sink"), key=lambda r: r.get("score", 0), reverse=True)
funcs = {f["addr"]: f.get("name") for f in ctx.rows("function")}
cov = getattr(ctx, "coverage", {})
print(f"coverage={cov.get('overall')}  n_sinks={len(sinks)}  n_funcs={len(funcs)}")

ranked_funcs = [funcs.get(s.get("function")) for s in sinks]

# sanity: are the truth function NAMES even recovered by Ghidra?
recovered = set(funcs.values())
missing_syms = [n for n in truth_names if n not in recovered]
if missing_syms:
    print("WARN: truth symbols NOT recovered by Ghidra:", missing_syms)

# 4. modeled vs unmodeled (honesty bucket)
sink_funcs = set(f for f in ranked_funcs if f)
modeled   = {n for n in truth_names if n in sink_funcs}
unmodeled = truth_names - modeled
print(f"\nmodeled buggy funcs (>=1 sink):   {len(modeled)}/{len(truth_names)}")
for n in sorted(truth_names):
    tag = "modeled  " if n in modeled else "UNMODELED"
    note = "" if n in modeled else "  (no enumerated sink -> structural miss)"
    print(f"   [{tag}] {truth[n]:7} {n}{note}")

# 5. recall@k over ranked sink list (function granularity, first appearance)
def recall_at_k(ranked, truthset, ks):
    firsthit = {}
    for rank, f in enumerate(ranked):
        if f in truthset and f not in firsthit:
            firsthit[f] = rank
    out = {k: (sum(1 for rk in firsthit.values() if rk < k) / len(truthset) if truthset else 0.0) for k in ks}
    return out, firsthit

ks = [1, 3, 5, 10, 20, 50]
rec_all, fh_all = recall_at_k(ranked_funcs, truth_names, ks)
rec_mod, _      = recall_at_k(ranked_funcs, modeled, ks)
print(f"\nrecall@k vs ALL {len(truth_names)} buggy funcs:     " + "  ".join(f"@{k}={rec_all[k]:.2f}" for k in ks))
print(f"recall@k vs MODELED {len(modeled)} buggy funcs: " + "  ".join(f"@{k}={rec_mod[k]:.2f}" for k in ks))
print(f"\nrank of first sink in each hit buggy func (of {len(sinks)} ranked sinks):")
for n in sorted(fh_all, key=lambda x: fh_all[x]):
    print(f"   rank {fh_all[n]:4}  {truth[n]:7} {n}")

out = {"sha": sha, "n_sinks": len(sinks), "n_funcs": len(funcs), "coverage": cov.get("overall"),
       "truth": len(truth_names), "modeled": sorted(modeled), "unmodeled": sorted(unmodeled),
       "missing_syms": missing_syms,
       "recall_all": rec_all, "recall_modeled": rec_mod,
       "first_hit_rank": {n: fh_all[n] for n in fh_all}}
with open("/tmp/magma_result.json", "w") as fh:
    json.dump(out, fh, indent=2)
print("\nwrote /tmp/magma_result.json")
