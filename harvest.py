#!/usr/bin/env python3
"""GHA-side harvester: list RR (3nbkydyn) over HTTPS, save new r41_out_* to harvest/, DELETE from RR."""
import json, urllib.request, base64, os, time, concurrent.futures as cf, sys
TOK = os.environ["RR_TOK"]
BASE = "https://requestrepo.com"
def api(method, path, timeout=40):
    req = urllib.request.Request(BASE + path, method=method, headers={"Authorization": "Bearer " + TOK, "User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()
t0 = time.time()
st, body = api("GET", "/api/v2/files")
d = json.loads(body)
keys = [k for k in d if k.startswith("r41_out_")]
os.makedirs("harvest", exist_ok=True)
new = 0; saved = []
for k in keys:
    p = os.path.join("harvest", k)
    if not os.path.exists(p):
        raw = d[k].get("raw") or ""
        try: b = base64.b64decode(raw)
        except Exception: continue
        if not b or b.startswith(b"Request logged successfully"): continue
        open(p, "wb").write(b); new += 1
    saved.append(k)
def dele(k):
    try: return api("DELETE", "/api/v2/files/" + k, timeout=40)[0]
    except Exception as e: return str(e)[:30]
delok = 0
if saved:
    with cf.ThreadPoolExecutor(64) as ex:
        res = list(ex.map(dele, saved))
    delok = sum(1 for x in res if x in (200, 204))
print(f"list_keys={len(d)} r41_out={len(keys)} new={new} delok={delok}/{len(saved)} el={time.time()-t0:.1f}s", flush=True)
# prune old tarballs (keep last 2)
import glob
tars = sorted(glob.glob("harvest_*.tgz"))
for t in tars[:-2]:
    try: os.remove(t)
    except Exception: pass
