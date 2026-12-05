#!/usr/bin/env python3
# DECIDE-2: (a) full authorize Location, (b) OIE identify for a real user vs unknown -> is there enroll-profile?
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
        if "=" in f:
            n, val = f.split("=", 1); jar.setdefault(host, {})[n.strip()] = val.strip()
def http(host, method, path, body=None, ctype=None, extra=None, limit=300000, retries=2):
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
            last = type(e).__name__; time.sleep(1)
    return None, {"err": last}, b""
def totp(sec):
    k = base64.b32decode(sec.upper() + "=" * ((8 - len(sec) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest(); o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)
def bag_state(html):
    m = re.search(r"var modelDataBag = '(.+?)';", html, re.S)
    if not m: return ""
    try: return json.loads(m.group(1).encode().decode("unicode_escape")).get("stateToken", "")
    except Exception: return ""

print("PUBIP", http("ifconfig.me", "GET", "/ip", limit=64)[2].decode().strip(), flush=True)

# 1. self-registration page
for p in ["/signin/register", "/signin/default"]:
    st, hd, d = http("circlefin.okta.com", "GET", p, extra={"Accept": "text/html"})
    hh = d.decode("utf-8", "replace")
    t = re.search(r"<title>(.*?)</title>", hh, re.S)
    print("REG %s -> %s loc=%s title=%s len=%d has_register_api=%s" % (
        p, st, hd.get("location", ""), (t.group(1).strip()[:60] if t else ""), len(d),
        "registration" in hh.lower()), flush=True)

# 2. microvm signin -> authorize -> full location; then OIE identify on that flow's state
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
stt = bag_state(html)
print("AUTHZ_PAGE %s len=%d stateToken_len=%d" % (st, len(d), len(stt)), flush=True)
m = re.search(r'"remediation"\s*:\s*(\[|")', html)
print("  page mentions idx:", "idx" in html, "| enroll:", "enroll" in html.lower(),
      "| forgot:", "forgot" in html.lower(), "| Sign up:", ("sign up" in html.lower() or "register" in html.lower()), flush=True)

# introspect once per identifier (state is consumed by identify)
for ident in [EMAIL, "noreply@circle.com", "zzz-nobody-951137@example.invalid"]:
    st1, hd1, d1 = http("circlefin.okta.com", "POST", "/idp/idx/introspect",
                        json.dumps({"stateToken": stt}).encode(), "application/json", {"Accept": "application/json"})
    try: sh = json.loads(d1).get("stateHandle", "")
    except Exception: sh = ""
    if not sh:
        print("IDX introspect fail", st1, d1[:200], flush=True); continue
    st2, hd2, d2 = http("circlefin.okta.com", "POST", "/idp/idx/identify",
                        json.dumps({"stateHandle": sh, "identifier": ident}).encode(), "application/json",
                        {"Accept": "application/json"})
    txt = d2.decode("utf-8", "replace")
    msgs = re.findall(r'"message"\s*:\s*"([^"]{0,160})"', txt)
    rem = re.findall(r'"name"\s*:\s*"([a-zA-Z\-]+)"', txt)
    print("IDENTIFY %-42s -> %s msgs=%s rem=%s" % (ident, st2, msgs[:3], sorted(set(rem))[:8]), flush=True)

# 3. full authorize Location variants (untruncated)
for lbl, extra_p in [("as_is", {}), ("with_st", {"sessionToken": ""})]:
    pp = dict(prm); pp.update(extra_p)
    if lbl == "with_st":
        st, hd, d = http("login.circle.com", "POST", "/api/v1/authn",
                         json.dumps({"username": EMAIL, "password": PW}).encode(), "application/json", {"Accept": "application/json"})
        j = json.loads(d); ST = j.get("sessionToken")
        if not ST:
            st, hd, d = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % FID,
                             json.dumps({"stateToken": j["stateToken"], "passCode": totp(SECRET)}).encode(),
                             "application/json", {"Accept": "application/json"})
            ST = json.loads(d).get("sessionToken")
        pp["sessionToken"] = ST
    st, hd, d = http(p.hostname, "GET", p.path + "?" + urllib.parse.urlencode(pp), extra={"Accept": "text/html"})
    loc = hd.get("location", "")
    print("AUTHZ %s -> %s LOC=[%s]" % (lbl, st, loc), flush=True)
    if loc and "error=" in loc:
        print("   error:", urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("error"), flush=True)
    if loc and "code=" in loc:
        print("   >>> GOT CODE", flush=True)
        cp = urllib.parse.urlparse(loc)
        st, hd, d = http("microvm.circle.com", "GET", cp.path + "?" + cp.query, extra={"Accept": "text/html"})
        print("   CALLBACK -> %s loc=%s" % (st, hd.get("location", "")), flush=True)
        st, hd, d = http("microvm.circle.com", "GET", "/api/auth/session", extra={"Accept": "application/json"})
        print("   SESSION -> %s %s" % (st, d[:600]), flush=True)
print("DONE", flush=True)
