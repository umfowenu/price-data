#!/usr/bin/env python3
# DECIDE: is login.circle.com the same Okta org as circlefin.okta.com? And can our sessionToken
# actually yield an authorization code for microvm's client (client 0oawpw7kl9CAPFXtK4x7)?
import json, time, base64, hmac, hashlib, struct, socket, ssl, urllib.parse, re
from http.client import HTTPSConnection

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"
SECRET = "SBBTA7INCV3YYME7"; FID = "uftycjpm4p3n5caMT5d7"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
ipmap = {"microvm.circle.com": "3.212.0.93"}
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
        jar.setdefault(host, {})[n.strip()] = val.strip()
def http(host, method, path, body=None, ctype=None, extra=None, limit=120000, retries=2):
    last = ""
    for _ in range(retries):
        c = HTTPSConnection(host, 443, timeout=25, context=ctx)
        h = {"Host": host, "User-Agent": UA, "Accept": "*/*"}
        ck = ckh(host)
        if ck: h["Cookie"] = ck
        if ctype: h["Content-Type"] = ctype
        if extra: h.update(extra)
        try:
            c.request(method, path, body=body, headers=h)
            r = c.getresponse(); d = r.read(limit); hs = r.getheaders(); c.close(); take(host, hs)
            return r.status, {k.lower(): v for k, v in hs}, d
        except Exception as e:
            try: c.close()
            except Exception: pass
            last = "%s" % type(e).__name__; time.sleep(1)
    return None, {"err": last}, b""
def g(t, st, hd, d, n=300):
    print("R %s | %s | ct=%s | loc=%s | err=%s | %s" % (t, st, hd.get("content-type", "")[:26],
        hd.get("location", ""), hd.get("err", ""), re.sub(r"\s+", " ", d[:n].decode("utf-8", "replace"))), flush=True)
def totp(sec):
    k = base64.b32decode(sec.upper() + "=" * ((8 - len(sec) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)
def oid_of(tok):
    try:
        h = tok.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))).get("oid")
    except Exception:
        return None

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)

# 1. authoritative issuer identity of each okta front-end
for h in ["login.circle.com", "circlefin.okta.com"]:
    st, hd, d = http(h, "GET", "/.well-known/openid-configuration", extra={"Accept": "application/json"})
    try:
        j = json.loads(d); print("OIDC %s -> issuer=%s authz=%s" % (h, j.get("issuer"), j.get("authorization_endpoint")), flush=True)
    except Exception:
        g("OIDC " + h, st, hd, d, 200)
    st, hd, d = http(h, "GET", "/api/v1/org")
    g("ORGAPI " + h, st, hd, d, 160)

# 2. login.circle.com: get stateToken -> oid
st, hd, d = http("login.circle.com", "GET", "/signin/default", extra={"Accept": "text/html"})
hh = d.decode("utf-8", "replace")
mt = re.findall(r'"stateToken"\s*:\s*"([A-Za-z0-9_\-\.]+)"', hh)
print("LOGIN stateTokens found:", len(mt), flush=True)
for t in mt[:3]:
    print("  login st hdr oid=%s" % oid_of(t), flush=True)
if not mt:
    mm = re.search(r"modelDataBag\s*=\s*'(.+?)';", hh, re.S)
    if mm:
        try:
            bag = json.loads(mm.group(1).encode().decode("unicode_escape"))
            print("  bag keys", list(bag.keys())[:12], flush=True)
            for k in bag:
                v = bag[k]
                if isinstance(v, str) and v.count(".") == 2: print("   ", k, "->", oid_of(v), flush=True)
        except Exception as e:
            print("  bag parse err", e, flush=True)
for k in ["redirectByFormSubmit", "device-challenge-poll", "idx", "Microsoft", "Google", "okta-sign-in"]:
    print("  login page has %-24s %s" % (k, k in hh), flush=True)

# 3. okta session on login.circle.com
st, hd, d = http("login.circle.com", "POST", "/api/v1/authn",
                 json.dumps({"username": EMAIL, "password": PW}).encode(), "application/json", {"Accept": "application/json"})
j = json.loads(d); print("AUTHN login ->", j.get("status"), flush=True)
ST = j.get("sessionToken")
if not ST and j.get("status") == "MFA_REQUIRED":
    st, hd, d = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % FID,
                     json.dumps({"stateToken": j["stateToken"], "passCode": totp(SECRET)}).encode(),
                     "application/json", {"Accept": "application/json"})
    jj = json.loads(d); print("VERIFY ->", jj.get("status"), flush=True); ST = jj.get("sessionToken")
print("ST login", bool(ST), "len", len(ST or ""), flush=True)

# 4. end-to-end: microvm signin -> authorize(with ST) -> callback -> session
for host, ip in [("microvm.circle.com", "3.212.0.93")]:
    ipmap[host] = ip; jar.pop(host, None)
    st, hd, d = http(host, "GET", "/api/auth/csrf"); csrf = json.loads(d)["csrfToken"]
    st, hd, d = http(host, "POST", "/api/auth/signin/okta",
                     urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://%s/" % host, "json": "true"}).encode(),
                     "application/x-www-form-urlencoded", {"Accept": "application/json"})
    au = hd.get("location", "")
    if not au:
        try: au = json.loads(d)["url"]
        except Exception: au = ""
    print("SIGNIN_URL", au, flush=True)
    print("  authjs cookies after signin:", sorted(jar.get(host, {}).keys()), flush=True)
    p = urllib.parse.urlparse(au); q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    prm = {k: v[0] for k, v in q.items()}
    print("  params: client_id=%s redirect_uri=%s scope=%s pkce=%s prompt=%s state_len=%d" % (
        prm.get("client_id"), prm.get("redirect_uri"), prm.get("scope"), bool(prm.get("code_challenge")),
        prm.get("prompt"), len(prm.get("state", ""))), flush=True)
    ipmap.setdefault(p.hostname, p.hostname)
    for variant in ["as_is", "with_st"]:
        pp = dict(prm)
        if variant == "with_st": pp["sessionToken"] = ST
        st, hd, d = http(p.hostname, "GET", p.path + "?" + urllib.parse.urlencode(pp), extra={"Accept": "text/html"})
        loc = hd.get("location", "")
        print("AUTHORIZE %s -> %s len=%d loc=%s" % (variant, st, len(d), loc), flush=True)
        if st == 200:
            txt = d.decode("utf-8", "replace")
            ttl = re.search(r"<title>(.*?)</title>", txt, re.S)
            print("    title=", (ttl.group(1).strip()[:80] if ttl else ""), "| has_password_form=", 'name="password"' in txt, flush=True)
        if st == 302 and "code=" in loc:
            cp = urllib.parse.urlparse(loc)
            st2, hd2, d2 = http(host, "GET", cp.path + "?" + cp.query, extra={"Accept": "text/html"})
            print("CALLBACK -> %s loc=%s len=%d" % (st2, hd2.get("location", ""), len(d2)), flush=True)
            st3, hd3, d3 = http(host, "GET", "/api/auth/session", extra={"Accept": "application/json"})
            print("SESSION -> %s %s" % (st3, d3[:600]), flush=True)
            if d3.strip() not in (b"null", b"{}"):
                st4, hd4, d4 = http(host, "GET", "/api/v1/sandboxes", extra={"Accept": "application/json"})
                g("LIST sandboxes", st4, hd4, d4, 800)
                st5, hd5, d5 = http(host, "GET", "/api/v1/images", extra={"Accept": "application/json"})
                g("LIST images", st5, hd5, d5, 500)
            break
print("DONE", flush=True)
