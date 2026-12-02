"""Validate wrapper recognition + arg-remap on independent code with KNOWN ground truth."""
import os
os.environ["BINOCULAR_ADAPTER"]="ghidra"
from binocular.api.jobs import analyze_job
from binocular.store import FactStore
from binocular.query.context import Context

sha=analyze_job("/data/wrapstress","/data/store","ghidra")["sha256"]
ctx=Context(FactStore("/data/store"), sha)
funcs={f["addr"]:f for f in ctx.rows("function")}

# recognized wrappers = sink api names that are via_wrapper, with their remapped aoi
wrap={}
for s in ctx.rows("sink"):
    if s.get("via_wrapper"):
        wrap.setdefault(s["api"], (s["category"], s["arg_of_interest"]))

print("recognized wrappers (api -> category, arg_of_interest):")
for api,(cat,aoi) in sorted(wrap.items()):
    print(f"   {api:12} {cat:9} aoi={aoi}")

EXPECT={"xmalloc":("MEM_ALLOC",1), "ctx_alloc":("MEM_ALLOC",2),
        "xfree":("MEM_FREE",1), "xmemcpy":("MEM_COPY",3)}
print("\nground-truth check:")
ok=True
for api,(cat,aoi) in EXPECT.items():
    got=wrap.get(api)
    good = got==(cat,aoi)
    ok &= good
    print(f"   {'PASS' if good else 'FAIL'} {api:12} expect {cat}/aoi{aoi}  got {got}")
# the consumer must NOT be promoted
noprom = "build_record" not in wrap and "main" not in wrap
print(f"   {'PASS' if noprom else 'FAIL'} consumer build_record/main NOT promoted  (promoted set: {sorted(wrap)})")
print("\nALL CORRECT" if ok and noprom else "\nMISMATCH")
