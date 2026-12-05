#!/usr/bin/env python3
# DECIDE-5: ask Okta for the IdX JSON directly on microvm's authorize URL (Accept: application/json).
import json, time, socket, ssl, urllib.parse, re
from http.client import HTTPSConnection
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
ipmap = {"microvm.circle.com": "3.212.0.93"}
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
        ck = ckh(h)
        if ck: hd["Cookie"] = ck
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

def brief(j, n=1400):
    if not isinstance(j, dict): return str(j)[:n]
    out = {}
    for k in ["version", "stateHandle", "user", "messages", "currentAuthenticator",
              "currentAuthenticatorEnrollment", "authenticators", "remediation", "app", "factor"]:
        if k in j:
            v = j[k]
            if k == "remediation" and isinstance(v, dict):
                out[k] = [{"n": r.get("name"), "href": r.get("href"), "rel": list((r.get("relatesTo") or [{}])[0].keys())} for r in v.get("value", [])]
            elif k == "authenticators" and isinstance(v, dict):
                out[k] = [{"n": a.get("name")} for a in v.get("value", [])]
            else:
                out[k] = v
    return json.dumps(out, ensure_ascii=False)[:n]

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)
jar.pop("microvm.circle.com", None)
st, hd, d = http("microvm.circle.com", "GET", "/api/auth/csrf"); csrf = json.loads(d)["csrfToken"]
st, hd, d = http("microvm.circle.com", "POST", "/api/auth/signin/okta",
                 urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://microvm.circle.com/", "json": "true"}).encode(),
                 "application/x-www-form-urlencoded", {"Accept": "application/json"})
au = hd.get("location", "") or json.loads(d).get("url", "")
p = urllib.parse.urlparse(au); prm = {k: v[0] for k, v in urllib.parse.parse_qs(p.query, keep_blank_values=True).items()}
ipmap.setdefault(p.hostname, p.hostname)
for acc in ["application/json", "application/ion+json; okta-version=1.0.0"]:
    st, hd, d = http(p.hostname, "GET", p.path + "?" + urllib.parse.urlencode(prm),
                     extra={"Accept": acc, "X-Okta-User-Agent-Extended": "okta-signin-widget-7.31.1"})
    print("IDX %s -> %s ct=%s loc=%s" % (acc.split(";")[0], st, hd.get("content-type", ""), hd.get("location", "")[:160]), flush=True)
    try:
        j = json.loads(d); print("  ", brief(j), flush=True)
    except Exception:
        print("  raw:", re.sub(r"\s+", " ", d[:400].decode("utf-8", "replace")), flush=True)

# also: /app/UserHome? and the app's branding/metadata isn't public. Try the stg client too.
# and: what does the "redirect to idp" page actually point at? (IdP discovery / saml)
st, hd, d = http(p.hostname, "GET", p.path + "?" + urllib.parse.urlencode(prm), extra={"Accept": "text/html"})
html = d.decode("utf-8", "replace")
for m in re.finditer(r'(https?://[a-zA-Z0-9.\-]*(?:microsoft|login\.microsoft|okta\.com)[a-zA-Z0-9./?=&\-_%]*)', html):
    print("URLREF", m.group(1)[:200], flush=True)
m = re.search(r'"issuer"\s*:\s*"([^"]+)"', html)
print("ISSUER_IN_PAGE", m.group(1) if m else None, flush=True)
for kw in ["redirect-idp", "saml", "oidc", "openid-client", "AzureAD", "azure", "hint"]:
    print("  kw %-14s %s" % (kw, kw in html), flush=True)
mt = re.findall(r'"stateToken"\s*:\s*"([^"]{50,})"', html)
print("STATETOKEN_CANDIDATES", len(mt), [len(x) for x in mt[:3]], flush=True)
if mt:
    st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/introspect",
                     json.dumps({"stateToken": mt[0]}).encode(), "application/json", {"Accept": "application/json"})
    try: j = json.loads(d)
    except Exception: j = {}
    print("INTROSPECT_FROM_PAGE", st, brief(j, 1600), flush=True)
print("DONE", flush=True)
