import json, subprocess, time, os
from concurrent.futures import ThreadPoolExecutor
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
IP = "3.212.0.93"
HOSTS = [l.strip() for l in open("ops_hosts4.txt") if l.strip()]

def fetch(host, path="/"):
    a = ["curl", "-k", "-sS", "-m", "6", "-A", UA, "--resolve", host+":443:"+IP,
         "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}", "https://"+host+path]
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=9)
        o = p.stdout
    except Exception as e:
        return None, "EXC"
    if "__C__" not in o:
        return None, "ERR:"+((p.stderr or "").replace("\n"," ")[:60])
    b, t = o.rsplit("\n__C__", 1)
    return b, t

def probe(host):
    b, t = fetch(host)
    if t.startswith(("ERR:", "EXC")):
        return "X|%s|%s" % (host, t[:60])
    st, sz, ct = (t.split("|") + ["","",""])[:3]
    if st == "000":
        return "X|%s|NOCONN" % host
    tag = ""
    if sz == "21" and st == "404":
        tag = "DEF"
    elif not (st == "404" and sz in ("0",)):
        tag = "HIT"
    ret = "%s|%s|%s|%s|%s" % (tag or "OTH", host, st, sz, ct)
    if tag == "HIT":
        ret += "|" + b[:180].replace("\n"," ").replace("|","/")
    return ret

print("START2 n=%d" % len(HOSTS), flush=True)
hits=[]
with ThreadPoolExecutor(max_workers=6) as ex:
    for r in ex.map(probe, HOSTS):
        print(r, flush=True)
        if r.startswith("HIT|"): hits.append(r.split("|")[1])
print("HIT2COUNT %d" % len(hits), flush=True)
print("HIT2LIST " + json.dumps(hits), flush=True)
PATHS=["/","/healthz","/health","/version","/api/version","/api/health","/metrics","/api/v1/","/api/auth/providers","/api/server/version","/actuator/health"]
for h in hits[:25]:
    print("=== D2 " + h, flush=True)
    for p in PATHS:
        b,t=fetch(h,p)
        if t.startswith(("ERR:","EXC")):
            print("P2|%s|%s|%s"%(h,p,t[:60]),flush=True); continue
        st,sz,ct=(t.split("|")+["","",""])[:3]
        if st=="404" and sz=="21": continue
        print("P2|%s|%s|%s|%s|%s|%s"%(h,p,st,sz,ct,b[:350].replace("\n"," ").replace("|","/")),flush=True)
print("DONE2", flush=True)
