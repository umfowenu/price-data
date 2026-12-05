#!/usr/bin/env python3
# Final decisive hops: PKCE authorize at login.circle.com (console app) -> console session; capture microvm-app
# cross-org error text; probe whether circlefin federates to login org. Read-only.
import json, time, base64, hmac, hashlib, struct, socket, ssl, urllib.parse, re
from http.client import HTTPSConnection

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"; SECRET = "SBBTA7INCV3YYME7"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
ipmap = {"microvm.circle.com": "3.212.0.93"}
_r = socket.getaddrinfo
socket.getaddrinfo = lambda h, p, *a, **k: _r(ipmap.get(h, h), p, *a, **k)
jar = {}
def ckh(h): return "; ".join("%s=%s" % kv for kv in jar.get(h, {}).items())
def take(h, hs):
    for k, v in hs:
        if k.lower() != "set-cookie": continue
        f = v.split(";")[0]
        if "=" not in f: continue
        n, val = f.split("=", 1)
        if "max-age=0" in v.lower(): jar.setdefault(h, {}).pop(n.strip(), None)
        else: jar.setdefault(h, {})[n.strip()] = val.strip()
def http(host, method, path, body=None, ctype=None, extra=None, limit=300000, retries=2):
    err = ""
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
            err = "%s:%s" % (type(e).__name__, str(e)[:40]); time.sleep(1)
    return None, {"err": err}, b""
def g(t, st, hd, d, n=240):
    print("R %s | %s | loc=%s | err=%s | %s" % (t, st, hd.get("location", "")[:200], hd.get("err", ""),
          re.sub(r"\s+", " ", d[:n].decode("utf-8", "replace"))), flush=True)
def totp(sec, off=0):
    k = base64.b32decode(sec.upper()); d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30 + off), hashlib.sha1).digest()
    o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)

# login
st, hd, d = http("login.circle.com", "POST", "/api/v1/authn", json.dumps({"username": EMAIL, "password": PW}).encode(), "application/json")
j = {}
try: j = json.loads(d)
except Exception: pass
tok = ""
if j.get("status") == "MFA_REQUIRED":
    f = [x for x in j["_embedded"]["factors"] if str(x["factorType"]).startswith("token:software")][0]
    st, hd, d = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % f["id"],
                     json.dumps({"stateToken": j["stateToken"], "passCode": totp(SECRET)}).encode(), "application/json")
    tok = json.loads(d).get("sessionToken", "")
elif j.get("status") == "SUCCESS":
    tok = j.get("sessionToken", "")
print("LOGIN status=%s st_len=%d" % (j.get("status"), len(tok)), flush=True)

# 1) console app (confidential + PKCE) with our sessionToken -> code
ver = base64.urlsafe_b64encode(hashlib.sha256(b"ok1verifierok1verifierok1verifier01").digest()).decode().rstrip("=")
q = urllib.parse.urlencode({"client_id": "0oa9v0plfmQsqwzPS5d7", "response_type": "code",
                            "scope": "openid profile email", "state": "ok1", "sessionToken": tok,
                            "code_challenge": ver, "code_challenge_method": "S256",
                            "redirect_uri": "https://console.circle.com/api/auth/callback/okta"})
st, hd, d = http("login.circle.com", "GET", "/oauth2/ausjngwm9gGd5l8vG5d6/v1/authorize?" + q)
g("console/app-authorize", st, hd, d, 200)
CODE = ""
loc = hd.get("location", "")
if "code=" in loc: CODE = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
print("CODE", "yes" if CODE else "no", flush=True)

# 2) exchange at console Auth.js (PKCE cookie expected on console domain)
if CODE:
    st, hd, d = http("console.circle.com", "GET",
                     "/api/auth/callback/okta?" + urllib.parse.urlencode({"code": CODE, "state": "ok1"}))
    print("R console/callback | %s | loc=%s | body=%s" % (
        st, hd.get("location", "")[:160], re.sub(r"\s+", " ", d[:120].decode("utf-8", "replace"))), flush=True)
    g("console/session", *http("console.circle.com", "GET", "/api/auth/session"), 600)
    # 3) console GraphQL with the session
    for qy in ['{__typename}', '{viewer{__typename}}', '{accounts{id}}', '{apiKeys{keyId keyName}}',
               '{entityConfig{__typename}}', '{allApplications{__typename}}']:
        st, hd, d = http("console.circle.com", "POST", "/api/graphql", json.dumps({"query": qy}).encode(),
                         "application/json", {"Origin": "https://console.circle.com", "Referer": "https://console.circle.com/"})
        print("R gql %s | %s | %s" % (qy[:34], st, re.sub(r"\s+", " ", d[:260].decode("utf-8", "replace"))), flush=True)

# 4) microvm app at login.circle.com: capture precise error code (JSON accept)
q2 = urllib.parse.urlencode({"client_id": "0oawpw7kl9CAPFXtK4x7", "response_type": "code", "scope": "openid",
                             "state": "ok1", "sessionToken": tok,
                             "redirect_uri": "https://microvm.circle.com/api/auth/callback/okta"})
st, hd, d = http("login.circle.com", "GET", "/oauth2/v1/authorize?" + q2, extra={"Accept": "application/json"})
t = d.decode("utf-8", "replace")
print("R mv-app@login | %s | %s" % (st, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t))[:400]), flush=True)

# 5) does circlefin federate? check login page for idp/social buttons
st, hd, d = http("circlefin.okta.com", "GET", "/login/default")
t = d.decode("utf-8", "replace")
print("R circlefin/login/default | %s | idp hits=%s | saml hits=%s | oidc=%s" % (
    st, len(re.findall(r"idp", t, re.I)), len(re.findall(r"saml", t, re.I)), len(re.findall(r"oidc", t, re.I))), flush=True)
for k in ["Sign in with", "social-auth", "idp-discovery"]:
    i = t.find(k)
    if i > 0: print("   ", k, "->", re.sub(r"\s+", " ", t[i:i+160])[:160], flush=True)
# 6) id_token route: openid scope at microvm with id_token_hint from login org? cheap check of iss
print("DONE", flush=True)
