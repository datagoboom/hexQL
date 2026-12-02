#!/bin/bash
# Live MVP loop against the running service (real ghidra backend, over HTTP).
H=localhost:8000
jget(){ python3 -c "import sys,json;print(json.load(sys.stdin)$1)"; }

echo "=== /health ==="
for i in $(seq 1 30); do curl -sf $H/health && { echo; break; } || sleep 2; done

echo "=== POST /analyze (inject) ==="
JID=$(curl -s -XPOST $H/analyze -H 'content-type: application/json' -d '{"filename":"inject"}' | jget "['job_id']")
echo "job_id=$JID"

echo "=== poll /status until ready (ghidra analysis) ==="
for i in $(seq 1 150); do
  S=$(curl -s $H/status/$JID); st=$(echo "$S" | jget "['state']")
  if [ "$st" = ready ]; then break; fi
  if [ "$st" = failed ]; then echo "ANALYZE FAILED: $S"; exit 1; fi
  sleep 2
done
SHA=$(echo "$S" | jget "['sha256']"); echo "state=$st sha=$SHA funcs=$(echo "$S" | jget "['result']['function_count']")"

echo "=== POST /query  sink  (escalate=true -> taint-assist) ==="
curl -s -XPOST $H/query -H 'content-type: application/json' -d "{\"binary\":\"$SHA\",\"q\":\"sink\",\"escalate\":true}" > /tmp/mvp_q.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/mvp_q.json"))
print("coverage:", d["coverage"].get("overall"), "n=", d["count"])
for i in d["items"]:
    f=i["fields"]
    print("  score=%3d %-9s %-8s tainted=%s @ %#x" % (f["score"], f["category"], f["api"], f.get("tainted"), i["refs"]["addr"]))
PY
ADDR=$(jget "['items'][0]['refs']['addr']" < /tmp/mvp_q.json)
echo "top sink addr=$(printf 0x%x $ADDR)"

echo "=== POST /read  decomp @ top sink ==="
curl -s -XPOST $H/read -H 'content-type: application/json' -d "{\"binary\":\"$SHA\",\"addr\":$ADDR,\"level\":\"decomp\"}" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);print("function:",d.get("function"));print("\n".join((d.get("decomp") or "<none>").splitlines()[:10]))'

echo "=== POST /annotate finding @ top sink ==="
curl -s -XPOST $H/annotate -H 'content-type: application/json' \
  -d "{\"binary\":\"$SHA\",\"addr\":$ADDR,\"text\":\"getenv flows into system - command injection\",\"kind\":\"finding\",\"tags\":[\"cmd-injection\"],\"confidence\":\"high\"}" \
  | jget "['id']" | sed 's/^/annotation id=/'

echo "=== POST /query  frontier: not sink.function.annotations ==="
curl -s -XPOST $H/query -H 'content-type: application/json' -d "{\"binary\":\"$SHA\",\"q\":\"not sink.function.annotations\"}" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);print("unreviewed sinks:",d["count"],"coverage.reviewed:",d["coverage"].get("reviewed"))'

echo "=== GET /annotations/<sha> ==="
curl -s $H/annotations/$SHA | python3 -c 'import sys,json;d=json.load(sys.stdin);[print(" ",a["kind"],"-",a["text"][:50]) for a in d["annotations"]]'
echo "=== LIVE LOOP OK ==="
