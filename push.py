#!/usr/bin/env python3
"""Push us-west-2 AMAZON rawhello scan chunks (8 IP/msg) to CF Queues from GHA (Azure egress)."""
import json, base64, ssl, http.client, time, threading, queue, argparse, sys, urllib.request, ipaddress, bisect

HDR_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"

def load_accts(path):
    accts = json.load(open(path))
    qs = []; tok = {}
    for a in accts:
        tk = a.get("token") or base64.b64decode(a["token_b64"]).decode()
        tok[a["name"]] = (a["aid"], tk)
        for qn, qid in sorted(a["queues"].items()):
            qs.append((a["name"], qn, qid))
    return qs, tok

def load_nets(region):
    url = "https://ip-ranges.amazonaws.com/ip-ranges.json"
    for a in range(5):
        try:
            data = json.loads(urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": HDR_UA}), timeout=60).read())
            break
        except Exception as e:
            if a == 4: raise
            time.sleep(2)
    nets = []
    for p in data["prefixes"]:
        if p["region"] == region and p["service"] == "AMAZON":
            n = ipaddress.ip_network(p["ip_prefix"])
            nets.append((int(n.network_address), n.num_addresses))
    nets.sort()
    return nets

def ip_str(x):
    return f"{(x>>24)&255}.{(x>>16)&255}.{(x>>8)&255}.{x&255}"

class Enum:
    def __init__(self, nets):
        self.nets = nets
        self.cum = [0]
        for b, s in nets: self.cum.append(self.cum[-1] + s)
        self.total = self.cum[-1]
    def ip_at(self, idx):
        i = bisect.bisect_right(self.cum, idx) - 1
        b, s = self.nets[i]
        return b + (idx - self.cum[i])
    def chunk(self, j):
        out = []
        for t in range(8):
            k = j * 8 + t
            if k >= self.total: break
            out.append(ip_str(self.ip_at(k)))
        return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--accounts", default="gh_accounts.json")
    ap.add_argument("--region", default="eu-central-1")
    ap.add_argument("--tag", default="g2a")
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--threads", type=int, default=12)
    ap.add_argument("--conns", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--onlyhit", type=int, default=1)
    ap.add_argument("--sample", type=int, default=64)
    ap.add_argument("--log-every", type=int, default=1000)
    ap.add_argument("--noerr", type=int, default=1)
    a = ap.parse_args()

    qs, tok = load_accts(a.accounts)
    en = Enum(load_nets(a.region))
    total_chunks = (en.total + 7) // 8
    start = a.start
    end = total_chunks if not a.limit else min(total_chunks, start + a.limit)
    print(f"tag={a.tag} total_ips={en.total} total_chunks={total_chunks} range=[{start},{end}) n={end-start} queues={len(qs)} threads={a.threads}x{a.conns} t={a.timeout}", flush=True)
    if end <= start: return

    jobs = queue.Queue()
    for j in range(start, end): jobs.put(j)
    stats = {"ok": 0, "fail": 0}
    lock = threading.Lock()
    t0 = time.time()
    ctx = ssl.create_default_context()

    def mkreq(j):
        ch = en.chunk(j)
        name, qn, qid = qs[j % len(qs)]
        aid, tk = tok[name]
        msg = {"id": f"{a.tag}-{j:07d}", "mode": "rawhello", "port": 443, "sni": "api-pub.bitfi.one",
               "host": "api-pub.bitfi.one", "timeout": a.timeout, "conc": 8, "rb": 300, "ips": ch, "noack": True}
        if a.onlyhit:
            msg["onlyhit"] = 1
            if a.sample and (j % a.sample == 0): msg["sample"] = 1
        if a.noerr: msg["noerr"] = 1
        data = json.dumps({"body": json.dumps(msg, separators=(",", ":")), "content_type": "text"}).encode()
        path = f"/client/v4/accounts/{aid}/queues/{qid}/messages"
        hdrs = {"Authorization": f"Bearer {tk}", "Content-Type": "application/json", "Connection": "keep-alive", "User-Agent": HDR_UA}
        return path, data, hdrs

    def flush(slot, conns, pend):
        item = pend[slot]; pend[slot] = None
        j, (path, data, hdrs) = item
        ok = False
        try:
            r = conns[slot].getresponse(); bb = r.read()
            if r.status == 200: ok = True
            elif not getattr(flush, 'seen0', False):
                flush.seen0 = True
                print("FIRSTERR0 status=%s body=%s" % (r.status, bb[:300]), flush=True)
        except Exception as e0:
            if not getattr(flush, 'seenx', False):
                flush.seenx = True
                print("FIRSTEXC %r" % (e0,), flush=True)
        if not ok:
            try: conns[slot].close()
            except Exception: pass
            conns[slot] = None
            for attempt in range(5):
                try:
                    c = http.client.HTTPSConnection("api.cloudflare.com", timeout=20, context=ctx)
                    c.request("POST", path, body=data, headers=hdrs)
                    r = c.getresponse(); r.read()
                    if r.status == 200: conns[slot] = c; ok = True; break
                    if attempt == 0 and not getattr(flush, 'seen', False):
                        flush.seen = True
                        print("FIRSTERR status=%s body=%s" % (r.status, r.read()[:300]), flush=True)
                    c.close()
                    if r.status in (400, 401, 403): break
                except Exception:
                    pass
                time.sleep(0.15 + 0.2 * attempt)
        with lock:
            stats["ok" if ok else "fail"] += 1
            done = stats["ok"] + stats["fail"]
            if done % a.log_every == 0 or done == end - start:
                el = time.time() - t0
                print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] pushed={done}/{end-start} ok={stats['ok']} fail={stats['fail']} rate={done/el:.1f}/s", flush=True)

    def worker(tid):
        conns = [None] * a.conns
        pend = [None] * a.conns
        idx = tid % a.conns
        while True:
            try: j = jobs.get_nowait()
            except queue.Empty: break
            item = (j, mkreq(j))
            while True:
                slot = idx % a.conns; idx += 1
                try:
                    if pend[slot] is not None: flush(slot, conns, pend)
                    path, data, hdrs = item[1]
                    c = conns[slot]
                    if c is None:
                        c = http.client.HTTPSConnection("api.cloudflare.com", timeout=20, context=ctx)
                        conns[slot] = c
                    c.request("POST", path, body=data, headers=hdrs)
                    pend[slot] = item
                    break
                except Exception:
                    try: conns[slot].close()
                    except Exception: pass
                    conns[slot] = None
                    pend[slot] = None
                    item[0] if False else None
                    # keep same item, retry with fresh conn (bounded)
                    item = (item[0], item[1])
                    time.sleep(0.1)
                    if time.time() - t0 > 3600 * 5: raise
        for s in range(a.conns):
            if pend[s] is not None: flush(s, conns, pend)

    ths = [threading.Thread(target=worker, args=(i,)) for i in range(a.threads)]
    for t in ths: t.start()
    for t in ths: t.join()
    el = time.time() - t0
    print(f"DONE tag={a.tag} range=[{start},{end}) ok={stats['ok']} fail={stats['fail']} in {el:.1f}s rate={(stats['ok']+stats['fail'])/el:.1f}/s", flush=True)

if __name__ == "__main__":
    main()
