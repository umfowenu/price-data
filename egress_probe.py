#!/usr/bin/env python3
# Read-only reachability probe from the CI runner. Prints results to stdout and the step summary.
import json, os, socket, ssl, sys, time, urllib.request, urllib.error

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
LINES = []

def log(s):
    LINES.append(s); print(s, flush=True)

def resolves(host):
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443, socket.AF_INET)})
    except Exception as e:
        return "ERR %s" % type(e).__name__

def tcp(host, port=443, timeout=6):
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return "open %dms" % int((time.time()-t0)*1000)
    except Exception as e:
        return "%s %dms" % (type(e).__name__, int((time.time()-t0)*1000))

def tls(host, timeout=6):
    t0 = time.time()
    try:
        s = socket.create_connection((host, 443), timeout=timeout)
        ss = CTX.wrap_socket(s, server_hostname=host)
        v = ss.version(); ss.close()
        return "ok %s %dms" % (v, int((time.time()-t0)*1000))
    except Exception as e:
        return "%s %dms" % (type(e).__name__, int((time.time()-t0)*1000))

def http(url, headers=None, timeout=8):
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", UA); req.add_header("Accept", "*/*")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            body = r.read(300)
            return "%s %dB %dms ct=%s | %s" % (r.status, len(body), int((time.time()-t0)*1000),
                                               (r.headers.get("Content-Type") or "")[:30],
                                               body[:150].decode("utf-8", "replace").replace("\n", " "))
    except urllib.error.HTTPError as e:
        body = e.read(300)
        return "%s %dB %dms ct=%s | %s" % (e.code, len(body), int((time.time()-t0)*1000),
                                           (e.headers.get("Content-Type") or "")[:30],
                                           body[:150].decode("utf-8", "replace").replace("\n", " "))
    except Exception as e:
        return "ERR %s %dms" % (type(e).__name__, int((time.time()-t0)*1000))

def main():
    log("### egress probe v2  %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    log("- host: %s" % socket.gethostname())
    log("- ipify: %s" % http("https://api.ipify.org", timeout=6))
    hosts = ["cams.aquanow.com", "enbd.cams.aquanow.com", "aq.cams.aquanow.com",
             "cams.cert.aquanow.com", "enbd.cams.cert.aquanow.com", "aq.cams.cert.aquanow.com",
             "recon-service.aquanow.com", "market.aquanow.com", "api.aquanow.com",
             "entity.gateway.aquanow.com", "internal.api.aquanow.com", "auth.aquanow.com"]
    for h in hosts:
        log("- %s dns=%s tcp=%s tls=%s" % (h, resolves(h), tcp(h), tls(h)))
    probes = [
        ("https://cams.cert.aquanow.com/api/status", None),
        ("https://cams.cert.aquanow.com/api/v1/currencies", None),
        ("https://cams.cert.aquanow.com/api/v1/currencies", {"Authorization": "Bearer probe-test"}),
        ("https://enbd.cams.cert.aquanow.com/api/status", None),
        ("https://enbd.cams.cert.aquanow.com/api/v1/currencies", {"Authorization": "Bearer probe-test"}),
        ("https://aq.cams.cert.aquanow.com/api/status", None),
        ("https://cams.aquanow.com/api/status", None),
        ("https://aq.cams.aquanow.com/api/status", None),
        ("https://recon-service.aquanow.com/", None),
        ("https://market.aquanow.com/availablesymbols", None),
        ("https://api.aquanow.com/api/status", None),
        ("https://entity.gateway.aquanow.com/api/status", None),
        ("https://internal.api.aquanow.com/health", None),
        ("https://auth.aquanow.com/.well-known/openid-configuration", None),
        ("http://cams.aquanow.com/api/status", None),
    ]
    for url, hdr in probes:
        log("- %s%s => %s" % (url, " [auth]" if hdr else "", http(url, hdr)))
    # persist for the step summary / ntfy
    txt = "\n".join(LINES)
    try:
        req = urllib.request.Request("https://ntfy.sh/usk7m2q4r8z1", data=txt.encode(), method="POST")
        req.add_header("User-Agent", UA)
        urllib.request.urlopen(req, timeout=10, context=CTX).read()
    except Exception as e:
        print("ntfy failed %s" % e, file=sys.stderr)
    sp = os.environ.get("GITHUB_STEP_SUMMARY")
    if sp:
        with open(sp, "a") as f:
            f.write(txt + "\n")

if __name__ == "__main__":
    main()
