import subprocess, re, sys, socket
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
STG = ["18.232.192.50","44.217.108.0","18.206.116.244","44.217.108.202","44.217.108.110","54.224.112.200"]

def sh(a, to=18):
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=to)
        return p.stdout, p.stderr
    except Exception as e:
        return "", "EXC:%s" % type(e).__name__

def req(label, ip, path, host=None, scheme="https"):
    url = "%s://%s%s" % (scheme, host if host else ip, path)
    a = ["curl","-k","-sS","-m","6","-A",UA,"-D","/tmp/h2.txt","-o","/tmp/b2.bin",
         "-w","__C__%{http_code}|%{size_download}"]
    if host: a += ["--resolve","%s:443:%s" % (host, ip)]
    a += [url]
    out, err = sh(a, to=15)
    code = size = "000"
    if "__C__" in out:
        t = out.rsplit("__C__",1)[1].split("|"); code, size = t[0], t[1]
    srv = ""
    try:
        hd = open("/tmp/h2.txt", errors="replace").read()
        m = re.search(r"(?im)^server:\s*(.+)$", hd)
        if m: srv = m.group(1).strip()
        m2 = re.search(r"(?im)^content-type:\s*(.+)$", hd)
        if m2: srv += " ct=" + m2.group(1).strip()[:40]
    except Exception: pass
    body = ""
    try: body = open("/tmp/b2.bin","rb").read(200).decode("utf-8","replace")
    except Exception: pass
    print("D|%s|%s|%s|%s|%s|%s|%s" % (label, ip, path, code, size, srv[:70],
          body.replace("\n"," ").replace("|","/")[:120]), flush=True)
    if "metrics" in path and code == "200":
        try:
            allb = open("/tmp/b2.bin","rb").read(2000000).decode("utf-8","replace")
            names = sorted(set(re.findall(r'ingress="([^"]+)"', allb)))
            print("DM|%s|%s|lines=%d|ingress=%s" % (label, ip, allb.count("\n"), ",".join(names)[:1000]), flush=True)
        except Exception: pass
    return code, size

# control: re-confirm prod default server (2 requests)
req("PROD", "3.212.0.93", "/healthz")
req("PROD", "3.212.0.93", "/nginx_status")

# target status ports on prod primary (TCP only)
for port in (8080, 8443, 18080):
    try:
        s = socket.create_connection(("3.212.0.93", port), timeout=5); s.close()
        print("TCP|3.212.0.93|%d|open" % port, flush=True)
    except Exception as e:
        print("TCP|3.212.0.93|%d|%s" % (port, type(e).__name__), flush=True)

# phase D: ops-stg 6 IPs x 3 paths = 18 requests
from concurrent.futures import ThreadPoolExecutor
tasks = [("STG", ip, p) for ip in STG for p in ("/healthz","/metrics","/nginx_status")]
with ThreadPoolExecutor(max_workers=4) as ex:
    list(ex.map(lambda t: req(*t), tasks))
print("DONE_PHASE_D", flush=True)
