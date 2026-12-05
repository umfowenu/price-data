#!/usr/bin/env python3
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

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)
jar.pop("microvm.circle.com", None)
st, hd, d = http("microvm.circle.com", "GET", "/api/auth/csrf"); csrf = json.loads(d)["csrfToken"]
st, hd, d = http("microvm.circle.com", "POST", "/api/auth/signin/okta",
                 urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://microvm.circle.com/", "json": "true"}).encode(),
                 "application/x-www-form-urlencoded", {"Accept": "application/json"})
au = hd.get("location", "") or json.loads(d).get("url", "")
p = urllib.parse.urlparse(au); prm = {k: v[0] for k, v in urllib.parse.parse_qs(p.query, keep_blank_values=True).items()}
ipmap.setdefault(p.hostname, p.hostname)
st, hd, d = http(p.hostname, "GET", p.path + "?" + urllib.parse.urlencode(prm), extra={"Accept": "text/html"})
html = d.decode("utf-8", "replace")
print("AUTHZ_URL_HOST", p.hostname, "len", len(d), flush=True)
# strip scripts for structural read
txt = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S)
print("TITLE", (re.search(r"<title>(.*?)</title>", html, re.S) or [None, ""])[1].strip()[:80], flush=True)
print("A_HREF", sorted(set(re.findall(r'<a[^>]+href="([^"]{0,200})"', html)))[:12], flush=True)
print("FORMS", re.findall(r'<form[^>]{0,300}>', html)[:4], flush=True)
print("INPUTS", sorted(set(re.findall(r'<input[^>]{0,200}>', html)))[:10], flush=True)
print("BUTTONS", sorted(set(re.sub(r"\s+", " ", b) for b in re.findall(r'<button[^>]{0,300}>.*?</button>', html, re.S)))[:8], flush=True)
vis = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", txt)).strip()
print("VISIBLE_TEXT", vis[:900], flush=True)
for kw in ["Microsoft", "Google", "signup", "sign up", "register", "enroll", "forgot", "SSO", "Single sign"]:
    print("  kw %-12s %s" % (kw, kw.lower() in html.lower()), flush=True)
# any embedded JSON config
for m in re.finditer(r'window\.\w+\s*=\s*(\{.{0,400})', html):
    print("  winvar:", m.group(0)[:300], flush=True)
mt = re.findall(r'"stateToken"\s*:\s*"([A-Za-z0-9_\-\.]{100,})"', html)
stt = mt[0] if mt else ""
print("STATETOKENS", len(mt), len(stt), flush=True)
st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/introspect",
                 json.dumps({"stateToken": stt}).encode(), "application/json", {"Accept": "application/json"})
try:
    j = json.loads(d)
except Exception:
    j = {}
print("INTROSPECT", st, "keys", sorted(j.keys())[:15], flush=True)
for k in ["user", "messages", "currentAuthenticator", "currentAuthenticatorEnrollment", "remediation", "authenticators"]:
    print("  %s: %s" % (k, json.dumps(j.get(k, {}), ensure_ascii=False)[:700]), flush=True)
for ident in ["zzz-nobody-951137@example.invalid", "alexchen356318@maildrop.cc"]:
    st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/introspect",
                     json.dumps({"stateToken": stt}).encode(), "application/json", {"Accept": "application/json"})
    try: sh2 = json.loads(d).get("stateHandle", "")
    except Exception: sh2 = ""
    st, hd, d = http("circlefin.okta.com", "POST", "/idp/idx/identify",
                     json.dumps({"stateHandle": sh2, "identifier": ident}).encode(), "application/json", {"Accept": "application/json"})
    try: jj = json.loads(d)
    except Exception: jj = {}
    print("IDENTIFY %-40s -> %s rem=%s msgs=%s" % (ident, st,
          [r.get("name") for r in (jj.get("remediation", {}) or {}).get("value", [])] if isinstance(jj.get("remediation"), dict) else "",
          json.dumps(jj.get("messages", []))[:200]), flush=True)
print("DONE", flush=True)
