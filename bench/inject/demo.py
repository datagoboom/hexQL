"""T-b: taint-assist ranking on an injection binary where taint resolves."""
import os
os.environ["BINOCULAR_ADAPTER"]="ghidra"
from binocular.api.jobs import analyze_job
from binocular.store import FactStore
from binocular.query import run_query

BIN="/data/inject"; STORE="/data/store"
r=analyze_job(BIN, STORE, "ghidra"); assert r.get("ok"), r
sha=r["sha256"]; store=FactStore(STORE)

def show(label, escalate):
    res=run_query(store, sha, "sink", escalate=escalate)
    print(f"\n=== {label} (escalate={escalate}) ===")
    funcs={it['refs']['addr']: it for it in run_query(store, sha, 'function')['items']}
    for it in res["items"]:
        f=it["fields"]
        print(f"  score={f['score']:3}  {f['category']:9} api={f['api']:8} tainted={str(f.get('tainted')):13} @ {hex(it['refs']['addr'])}")
    return res

base=show("DEFAULT structural", False)
esc =show("TAINT-ASSIST", True)

# rank of each sink by (category, tainted) after escalation
def ranks(res):
    return [(it['fields']['category'], it['fields']['api'], it['fields'].get('tainted'),
             it['fields']['score']) for it in res['items']]
print("\nescalated order:", ranks(esc))
# proven-tainted CMD_EXEC and MEM_COPY must outrank their const siblings
cmd=[x for x in ranks(esc) if x[0]=="CMD_EXEC"]
cpy=[x for x in ranks(esc) if x[0]=="MEM_COPY"]
def top_is_tainted(xs): return xs and xs[0][2]=="tainted"
print(f"\nCMD_EXEC: tainted on top? {top_is_tainted(sorted(cmd,key=lambda x:-x[3]))}  {cmd}")
print(f"MEM_COPY: tainted on top? {top_is_tainted(sorted(cpy,key=lambda x:-x[3]))}  {cpy}")
