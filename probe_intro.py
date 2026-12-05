import subprocess, re, json, sys
from concurrent.futures import ThreadPoolExecutor
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
IPS = ["3.212.0.93","3.222.252.101","3.226.79.75","54.157.238.145","54.221.140.61","3.229.28.179"]

def sh(a, to=20):
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=to)
        return p.stdout, p.stderr
    except Exception as e:
        return "", "EXC:%s" % type(e).__name__

def req(label, ip, path, host=None, scheme="https", getbody=True):
    url = "%s://%s%s" % (scheme, host if host else ip, path)
    a = ["curl","-k","-sS","-m","6","-A",UA,"-D","/tmp/h.txt","-o","/tmp/b.bin",
         "-w","__C__%{http_code}|%{size_download}|%{time_total}","--max-time","7"]
    if host:
        a += ["--resolve","%s:443:%s" % (host, ip)]
    a += [url]
    out, err = sh(a, to=18)
    code = size = "000"; body = ""
    if "__C__" in out:
        t = out.rsplit("__C__",1)[1].split("|")
        code, size = t[0], t[1]
    srv = ""
    try:
        hd = open("/tmp/h.txt", errors="replace").read()
        m = re.search(r"(?im)^server:\s*(.+)$", hd)
        if m: srv = m.group(1).strip()
        m2 = re.search(r"(?im)^content-type:\s*(.+)$", hd)
        if m2: srv += " ct=" + m2.group(1).strip()[:40]
    except Exception: pass
    if getbody:
        try: body = open("/tmp/b.bin","rb").read(600).decode("utf-8","replace")
        except Exception: pass
    print("R|%s|%s|%s|%s|%s|%s|%s" % (label, ip, path, code, size, srv[:80],
          body.replace("\n"," ").replace("|","/")[:200]), flush=True)
    # metrics special handling
    if "metrics" in path and code == "200":
        try:
            allb = open("/tmp/b.bin","rb").read(3000000).decode("utf-8","replace")
            lines = allb.split("\n")
            names = set()
            for ln in lines:
                for m in re.finditer(r'ingress="([^"]+)"', ln):
                    names.add(m.group(1))
            print("M|%s|%s|lines=%d|ingress_names=%d|%s" % (
                label, path, len(lines), len(names), ",".join(sorted(names))[:2000]), flush=True)
            prefixes = set()
            for ln in lines:
                if ln.startswith("# HELP "):
                    prefixes.add(ln.split()[2])
            print("MP|%s|%s|%s" % (label, path, ",".join(sorted(prefixes))[:3000]), flush=True)
            for ln in lines[:6]:
                print("MB|%s|%s" % (label, ln[:200]), flush=True)
        except Exception as e:
            print("MERR|%s|%s" % (label, e), flush=True)
    return code, size, body

# ---- Phase 0: port reachability + http on 80 + tcp 10254
import socket
for ip in IPS:
    for port in (80, 443, 10254):
        try:
            s = socket.create_connection((ip, port), timeout=5); s.close()
            print("TCP|%s|%d|open" % (ip, port), flush=True)
        except Exception as e:
            print("TCP|%s|%d|%s" % (ip, port, type(e).__name__), flush=True)

tasks = []
PATHS = ["/","/metrics","/healthz","/nginx_status","/version","/debug/pprof/cmdline","/debug/vars","/stub_status"]
for ip in IPS:
    for p in PATHS:
        tasks.append(("A-"+ip, ip, p, None, "https"))
# path on port 80 for the primary IP only
for p in ("/","/metrics","/healthz"):
    tasks.append(("A80-3.212.0.93","3.212.0.93",p,None,"http"))

with ThreadPoolExecutor(max_workers=4) as ex:
    list(ex.map(lambda t: req(*t), tasks))

# ---- Phase B: candidate internal/controller hosts on primary ingress
CTRL = ["ingress-nginx-controller.circle.com","ingress.shared.circle.com","kube.circle.com",
        "kubernetes.circle.com","cluster.circle.com","eks.circle.com","ops.circle.com"]
b = []
for h in CTRL:
    for p in ("/metrics","/healthz","/nginx_status"):
        b.append(("B-"+h,"3.212.0.93",p,h,"https"))
with ThreadPoolExecutor(max_workers=4) as ex:
    list(ex.map(lambda t: req(*t), b))

# ---- Phase C: app introspection on known non-CF apps
APPS = ["microvm.circle.com","chatai.circle.com","sonarqube.circle.com"]
APATHS = ["/debug/pprof/cmdline","/debug/pprof/","/debug/vars","/metrics","/actuator","/actuator/env","/actuator/health","/v3/api-docs"]
c = []
for h in APPS:
    for p in APATHS:
        c.append(("C-"+h,"3.212.0.93",p,h,"https"))
with ThreadPoolExecutor(max_workers=4) as ex:
    list(ex.map(lambda t: req(*t), c))

print("DONE_PHASE_ABC", flush=True)
