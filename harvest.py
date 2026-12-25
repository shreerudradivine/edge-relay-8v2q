#!/usr/bin/env python3
"""GHA harvester for RR 3nbkydyn. usage: harvest.py save|delete
save: list (https w/ retry) -> write new r41_out_* into harvest/ -> keys.json
delete: read keys.json -> DELETE each key over https (parallel 96, retries)
"""
import json, urllib.request, base64, os, time, sys, concurrent.futures as cf
TOK = os.environ["RR_TOK"]
BASE = "https://requestrepo.com"
def api(method, path, timeout=30):
    req = urllib.request.Request(BASE + path, method=method, headers={"Authorization": "Bearer " + TOK, "User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()
def get_list(attempts=40):
    last = None
    for a in range(attempts):
        try:
            st, body = api("GET", "/api/v2/files", timeout=30)
            return json.loads(body)
        except Exception as e:
            last = e; time.sleep(0.5 + 0.3 * (a % 4))
    raise last
mode = sys.argv[1] if len(sys.argv) > 1 else "save"
t0 = time.time()
if mode == "save":
    d = get_list()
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
    json.dump(saved, open("keys.json", "w"))
    print(f"SAVE list_keys={len(d)} r41_out={len(keys)} new={new} el={time.time()-t0:.1f}s", flush=True)
else:
    keys = json.load(open("keys.json"))
    def dele(k):
        for a in range(10):
            try:
                st, _ = api("DELETE", "/api/v2/files/" + k, timeout=25)
                if st in (200, 204): return st
            except Exception:
                time.sleep(0.2 + 0.2 * (a % 3))
        return 0
    ok = 0; done = 0
    with cf.ThreadPoolExecutor(96) as ex:
        for st in ex.map(dele, keys):
            done += 1; ok += 1 if st in (200, 204) else 0
            if done % 1000 == 0: print(f"DEL {done}/{len(keys)} ok={ok} el={time.time()-t0:.1f}s", flush=True)
    print(f"DELETE done={done} ok={ok} el={time.time()-t0:.1f}s", flush=True)
