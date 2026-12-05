#!/usr/bin/env python3
# DECIDE-3: exactly HOW does one log in to circlefin.okta.com (federated IdP vs password vs self-enroll)?
import json, time, base64, hmac, hashlib, struct, socket, ssl, urllib.parse, re
from http.client import HTTPSConnection
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"; SECRET = "SBBTA7INCV3YYME7"; FID = "uftycjpm4p3n5caMT5d7"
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
def totp(s):
    k = base64.b32decode(s.upper() + "=" * ((8 - len(s) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest(); o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)
def showjson(label, st, d, n=1200):
    try:
        j = json.loads(d)
        print(label, st, "|", json.dumps(j, ensure_ascii=False)[:n], flush=True); return j
    except Exception:
        print(label, st, "| (non-json)", re.sub(r"\s+", " ", d[:300].decode("utf-8", "replace")), flush=True); return {}

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)
# microvm -> authorize url
ipmap["microvm.circle.com"] = "3.212.0.93"; jar.pop("microvm.circle.com", None)
st, hd, d = http("microvm.circle.com", "GET", "/api/auth/csrf"); csrf = json.loads(d)["csrfToken"]
st, hd, d = http("microvm.circle.com", "POST", "/api/auth/signin/okta",
                 urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://microvm.circle.com/", "json": "true"}).encode(),
                 "application/x-www-form-urlencoded", {"Accept": "application/json"})
au = hd.get("location", "") or json.loads(d).get("url", "")
p = urllib.parse.urlparse(au); q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
prm = {k: v[0] for k, v in q.items()}
ipmap.setdefault(p.hostname, p.hostname)
st, hd, d = http(p.hostname, "GET", p.path + "?" + urllib.parse.urlencode(prm), extra={"Accept": "text/html"})
html = d.decode("utf-8", "replace")
open("authz_page.html", "w").write(html)
print("AUTHZ_PAGE", st, "len", len(d), flush=True)
# find the embedded Okta config / remediation JSON
for pat in [r'"remediation"\s*:\s*(\{.*?\})\s*,\s*"', r'var\s+config\s*=\s*(\{.*?\});']:
    m = re.search(pat, html, re.S)
    if m:
        print("  cfgblock:", re.sub(r"\s+", " ", m.group(1))[:2500], flush=True); break
names = re.findall(r'"name"\s*:\s*"([a-zA-Z0-9\-_]+)"', html)
print("  remediation-ish names:", sorted(set(n for n in names if n)[:40]), flush=True)
for kw in ["Microsoft", "Google", "redirect-idp", "select-authenticator-authenticate", "enroll-profile",
           "identify", "recover", "unlock", "signup", "Sign up", "registr", "okta-signin-submit"]:
    print("  kw %-32s %s" % (kw, kw in html), flush=True)
mt = re.findall(r'"stateToken"\s*:\s*"([A-Za-z0-9_\-\.]{100,})"', html)
stt = mt[0] if mt else ""
print("  stateTokens", len(mt), "len", len(stt), flush=True)
# form actions present
print("  form actions:", sorted(set(re.findall(r'<form[^>]*action="([^"]+)"', html)))[:6], flush=True)
print("  href idx:", sorted(set(re.findall(r'href="([^"]*idx[^"]*)"', html)))[:6], flush=True)

# introspect -> full remediation list
st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/introspect",
                 json.dumps({"stateToken": stt}).encode(), "application/json", {"Accept": "application/json"})
j = showjson("IDX_introspect", st, d, 60)
sh = j.get("stateHandle", "")
rem = j.get("remediation", {}).get("value", []) if isinstance(j.get("remediation"), dict) else []
print("  remediations:", [(r.get("name"), list((r.get("relatesTo") or [{}])[0].keys())) for r in rem], flush=True)
for r in rem:
    print("   *", r.get("name"), "href=", r.get("href"), flush=True)
print("  currentAuthenticator:", json.dumps(j.get("currentAuthenticator", {}))[:400], flush=True)
print("  user:", json.dumps(j.get("user", {}))[:300], flush=True)
print("  messages:", json.dumps(j.get("messages", []))[:300], flush=True)

# identify with a real Circle email and a fake one
for ident in [EMAIL, "zzz-nobody-951137@example.invalid"]:
    st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/introspect",
                     json.dumps({"stateToken": stt}).encode(), "application/json", {"Accept": "application/json"})
    try: sh2 = json.loads(d).get("stateHandle", "")
    except Exception: sh2 = ""
    st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/identify",
                     json.dumps({"stateHandle": sh2, "identifier": ident}).encode(), "application/json",
                     {"Accept": "application/json"})
    jj = showjson("IDENTIFY %s" % ident, st, d, 900)
    rr = jj.get("remediation", {}).get("value", []) if isinstance(jj.get("remediation"), dict) else []
    print("   rem:", [r.get("name") for r in rr], flush=True)
print("DONE", flush=True)
