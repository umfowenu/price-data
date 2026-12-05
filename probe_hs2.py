#!/usr/bin/env python3
# read-only TLS/SNI + Host spray against candidate Circle ELB endpoints
import socket, ssl, sys, tempfile, os, json, time

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

CONTROL = [
    ("100.63.224.129", "radius.circle.com"),
    ("184.197.205.218", "radius-staging.circle.com"),
    ("184.196.83.65", "superset.circle.com"),
    ("184.196.83.65", "datahub.circle.com"),
    ("98.85.246.68", "superset.circle.com"),
    ("52.86.184.222", "superset-dev.data-platform.circle.com"),
    ("100.59.67.39", "datahub-dev.data-platform.circle.com"),
    ("54.236.139.29", "pi-eks-platform.shared.circle.com"),
    ("184.196.29.186", "pi-eks-platform.shared.circle.com"),
    ("3.208.96.230", "stg-pi-eks-platform.shared.circle.com"),
    ("52.203.170.34", "stg-pi-eks-platform.shared.circle.com"),
    ("3.212.0.93", "ops.circle.com"),
    ("18.232.192.50", "ops-stg.circle.com"),
]

SPRAY_HOSTS = [
    "superset.circle.com", "datahub.circle.com", "datahub-dev.data-platform.circle.com",
    "superset-dev.data-platform.circle.com", "tableau.circle.com", "metabase.circle.com",
    "jupyter.circle.com", "airflow.circle.com", "airflow-prod.circle.com", "trino.circle.com",
    "spark.circle.com", "zeppelin.circle.com", "grafana.circle.com", "prometheus.circle.com",
    "argocd.circle.com", "vault.circle.com", "sonarqube.circle.com", "microvm.circle.com",
    "retool.circle.com", "lens.circle.com", "kibana.circle.com", "jenkins.circle.com",
    "radius.circle.com", "verifier.circle.com", "pi.circle.com", "console.circle.com",
    "ledger.circle.com", "signer.circle.com", "settlement.circle.com", "treasury.circle.com",
    "analytics.circle.com", "ai-proxy.circle.com",
]

EXTRA_PATHS = ["/", "/healthz", "/version", "/api/server/version", "/api/v1/", "/actuator/health", "/metrics"]

CN = {}


def cert_names(der):
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fn = tempfile.mktemp()
        open(fn, "w").write(pem)
        d = ssl._ssl._test_decode_cert(fn)
        os.unlink(fn)
        cn = None
        for t in d.get("subject", ()):
            for k, v in t:
                if k == "commonName":
                    cn = v
        san = [v for k2, v in d.get("subjectAltName", ())][:4]
        return cn, san
    except Exception as e:
        return None, [str(e)[:40]]


def fetch(ip, sni, path="/", host=None, timeout=6.0, body_bytes=420, use_tls=True):
    """returns dict"""
    t0 = time.time()
    res = {"ip": ip, "sni": sni, "path": path, "ok": False, "err": "", "status": None,
           "size": 0, "server": "", "ctype": "", "loc": "", "cn": "", "san": "", "body": ""}
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = socket.create_connection((ip, 443), timeout)
            s.settimeout(timeout)
            ss = ctx.wrap_socket(s, server_hostname=sni)
            try:
                der = ss.getpeercert(binary_form=True)
                cn, san = cert_names(der)
                res["cn"] = cn or ""
                res["san"] = "|".join(san)
            except Exception:
                pass
            sock = ss
        else:
            sock = socket.create_connection((ip, 443), timeout)
            sock.settimeout(timeout)
        h = host or sni
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n"
               "Accept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n" % (path, h, UA))
        sock.sendall(req.encode())
        data = b""
        while len(data) < 200000:
            try:
                ch = sock.recv(65536)
            except socket.timeout:
                break
            if not ch:
                break
            data += ch
        sock.close()
        if not data:
            res["err"] = "EMPTY"
            return res
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin1", "replace").split("\r\n")
        if lines and lines[0].startswith("HTTP/"):
            parts = lines[0].split()
            res["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        res["size"] = len(body)
        res["server"] = hdrs.get("server", "")[:60]
        res["ctype"] = hdrs.get("content-type", "")[:60]
        res["loc"] = hdrs.get("location", "")[:120]
        # chunked decode attempt
        b = body
        if hdrs.get("transfer-encoding", "").lower() == "chunked":
            try:
                out = b""
                i = 0
                while True:
                    j = b.find(b"\r\n", i)
                    if j < 0:
                        break
                    n = int(b[i:j].split(b";")[0], 16)
                    if n == 0:
                        break
                    out += b[j + 2:j + 2 + n]
                    i = j + 2 + n + 2
                b = out
            except Exception:
                pass
        res["body"] = b[:body_bytes].decode("utf8", "replace").replace("\n", " ").replace("\r", " ")
        res["ok"] = True
    except Exception as e:
        res["err"] = (type(e).__name__ + ":" + str(e))[:90]
    res["ms"] = int((time.time() - t0) * 1000)
    return res


def pr(tag, r):
    print("%s|%s|%s|%s|st=%s|sz=%s|sv=%s|ct=%s|loc=%s|cn=%s|san=%s|err=%s|ms=%s|%s" % (
        tag, r["ip"], r["sni"], r["path"], r["status"], r["size"], r["server"], r["ctype"],
        r["loc"], r["cn"], r["san"][:80], r["err"], r["ms"], r["body"][:300]), flush=True)


def main():
    print("PUBIP", end=" ", flush=True)
    try:
        import urllib.request
        print(urllib.request.urlopen("https://api.ipify.org", timeout=8).read().decode(), flush=True)
    except Exception as e:
        print("?", e, flush=True)

    print("### PHASE1 control", flush=True)
    live = []
    seen = set()
    for ip, h in CONTROL:
        if (ip, h) in seen:
            continue
        seen.add((ip, h))
        r = fetch(ip, h)
        pr("C1", r)
        if r["status"] is not None:
            live.append((ip, h, r["status"], r["size"], r["body"][:60]))
        time.sleep(0.3)

    print("### PHASE1b no-SNI (plain tcp + http)", flush=True)
    for ip, _ in [("100.63.224.129", 0), ("184.196.83.65", 0), ("54.236.139.29", 0), ("184.197.205.218", 0)]:
        r = fetch(ip, ip, path="/", use_tls=False)
        pr("C1b", r)
        time.sleep(0.3)

    # decide spray targets: unique IPs that gave a real HTTP status
    cand = []
    for ip, h, st, sz, b in live:
        if ip not in [c[0] for c in cand]:
            cand.append((ip, h))
    cand = cand[:6]
    print("### PHASE2 spray targets", json.dumps(cand), flush=True)

    hits = []
    for ip, base in cand:
        for h in SPRAY_HOSTS:
            r = fetch(ip, h)
            mark = ""
            if r["status"] is not None and r["size"] > 100 and "default backend" not in r["body"]:
                mark = "**HIT**"
                hits.append((ip, h, r))
            print("S2|%s|%s|st=%s|sz=%s|sv=%s|loc=%s|cn=%s|err=%s|%s|%s" % (
                ip, h, r["status"], r["size"], r["server"], r["loc"], r["cn"], r["err"], mark,
                r["body"][:200]), flush=True)
            time.sleep(0.25)

    print("### PHASE3 extra paths on hits: %d" % len(hits), flush=True)
    n = 0
    for ip, h, r0 in hits:
        for p in EXTRA_PATHS[:5]:
            if n >= 55:
                break
            r = fetch(ip, h, path=p)
            pr("P3|" + h, r)
            n += 1
            time.sleep(0.25)
    print("DONE hits=%d" % len(hits), flush=True)


if __name__ == "__main__":
    main()
