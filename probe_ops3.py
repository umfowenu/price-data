import json, subprocess, time, hashlib, os
from concurrent.futures import ThreadPoolExecutor
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
IP = "3.212.0.93"
HOSTS = [l.strip() for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ops_hosts3.txt")) if l.strip()]

def fetch(host, path):
    a = ["curl", "-k", "-sS", "-m", "6", "-A", UA, "--resolve", host+":443:"+IP,
         "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}", "https://"+host+path]
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=10)
        o = p.stdout
    except Exception as e:
        return None, "EXC:"+str(e)[:80]
    if "__C__" not in o:
        return None, "ERR:"+(p.stderr or "").replace("\n"," ")[:100]
    b, t = o.rsplit("\n__C__", 1)
    return b, t

def probe(host):
    b, t = fetch(host, "/")
    if t.startswith(("ERR:", "EXC:")):
        return "TLSERR|%s|%s" % (host, t[:80])
    st, sz, ct = (t.split("|") + ["","",""])[:3]
    if st == "000":
        return "NOCONN|%s|%s" % (host, t)
    if sz == "21" and st == "404":
        return None
    return "HIT|%s|%s|%s|%s|%s|%s" % (host, st, sz, ct,
        hashlib.md5(b.encode("utf8","replace")).hexdigest()[:10],
        b[:200].replace("\n"," ").replace("|","/"))

print("START n=%d ip=%s" % (len(HOSTS), IP), flush=True)
hits = []
with ThreadPoolExecutor(max_workers=4) as ex:
    for r in ex.map(probe, HOSTS):
        if r is None: continue
        print(r, flush=True)
        if r.startswith("HIT|"): hits.append(r.split("|")[1])
print("HITCOUNT %d" % len(hits), flush=True)
print("HITLIST " + json.dumps(hits), flush=True)

PATHS = ["/","/healthz","/health","/version","/api/version","/api/health","/api/v1/","/metrics",
         "/actuator/health","/actuator/env","/api/server/version","/api/auth/providers","/graphql",
         "/api/v1/targets","/api/v1/status/buildinfo","/v1/sys/health"]
seen_shape = {}
for h in hits[:25]:
    print("=== DEEP " + h, flush=True)
    for p in PATHS:
        b, t = fetch(h, p)
        if t.startswith(("ERR:", "EXC:")):
            print("P|%s|%s|%s" % (h, p, t[:80]), flush=True); continue
        st, sz, ct = (t.split("|") + ["","",""])[:3]
        if st == "404" and sz == "21": continue
        body = b[:400].replace("\n"," ").replace("|","/")
        print("P|%s|%s|%s|%s|%s|%s" % (h, p, st, sz, ct, body), flush=True)
        time.sleep(0.1)
print("DONE", flush=True)
