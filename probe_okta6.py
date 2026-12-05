#!/usr/bin/env python3
# Intent 690588 probe #6: app.circle.com with proper PKCE -> Auth.js session at app.circle.com
# (developer console, where API keys live). Then console.circle.com PKCE with fresh token + capture why 200.
import json, ssl, socket, base64, hmac, hashlib, struct, time, urllib.parse, re

EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"; SECRET = "SBBTA7INCV3YYME7"
AS = "ausjngwm9gGd5l8vG5d6"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

def totp(off=0):
    k = base64.b32decode(SECRET.upper() + "=" * ((8 - len(SECRET) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30 + off), hashlib.sha1).digest()
    o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)

def http(host, method, path, body=None, ctype=None, extra=None, redir=0):
    st, hdr, b = _raw(host, method, path, body, ctype, extra)
    n = 0
    while redir and st in (301, 302, 303, 307) and hdr.get("location") and n < redir:
        loc = hdr["location"]; n += 1
        u = urllib.parse.urlparse(loc)
        nh = u.netloc or host; np = u.path + ("?" + u.query if u.query else "")
        st, hdr, b = _raw(nh, "GET", np, None, None, extra)
    return st, hdr, b

def _raw(host, method, path, body=None, ctype=None, extra=None):
    last = None
    for _ in range(3):
        try:
            s = socket.create_connection((host, 443), timeout=20)
            ss = ctx.wrap_socket(s, server_hostname=host)
            hd = "Host: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n" % (host, UA)
            if ctype: hd += "Content-Type: %s\r\n" % ctype
            for k, v in (extra or {}).items(): hd += "%s: %s\r\n" % (k, v)
            if body is not None: hd += "Content-Length: %d\r\n" % len(body)
            ss.sendall((method + " " + path + " HTTP/1.1\r\n" + hd + "\r\n").encode() + (body or b""))
            buf = b""
            while True:
                c = ss.recv(65536)
                if not c: break
                buf += c
            ss.close()
            head, _, b = buf.partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
            st = int(lines[0].split()[1]); hdr = {}
            for L in lines[1:]:
                if ":" in L:
                    k, v = L.split(":", 1); hdr.setdefault(k.strip().lower(), v.strip())
            if "chunked" in (hdr.get("transfer-encoding") or ""):
                out = b""; i = 0
                while True:
                    j = b.find(b"\r\n", i)
                    if j < 0: break
                    ln = int(b[i:j].split(b";")[0], 16)
                    if ln == 0: break
                    out += b[j+2:j+2+ln]; i = j+2+ln+2
                b = out
            return st, hdr, b
        except Exception as e:
            last = e; time.sleep(1.5)
    return 0, {"_err": str(last)}, b""

def login():
    st, hd, b = http("login.circle.com", "POST", "/api/v1/authn",
                     json.dumps({"username": EMAIL, "password": PW}).encode(), "application/json")
    d = json.loads(b or b"{}")
    fac = [f["id"] for f in (d.get("_embedded", {}).get("factors") or [])
           if f.get("factorType") == "token:software:totp"]
    if not fac:
        print("AUTHN", st, d.get("status"), d.get("errorCode")); return None
    s2, h2, b2 = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % fac[0],
                      json.dumps({"stateToken": d["stateToken"], "passCode": totp()}).encode(), "application/json")
    d2 = json.loads(b2 or b"{}")
    print("VERIFY", s2, d2.get("status"), "st_len=%d" % len(d2.get("sessionToken") or ""))
    return d2.get("sessionToken")

ver = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"  # RFC7636 example
chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).decode().rstrip("=")

def cookie_from(hd):
    sc = hd.get("set-cookie") or ""
    parts = [x.split(";")[0].strip() for x in re.split(r",\s*(?=[A-Za-z0-9_\-]+=)", sc) if "=" in x]
    return "; ".join(parts)

for host, cid, note in [("app.circle.com", "0oajnags7MTnE3HHc5d6", "developer console"),
                        ("console.circle.com", "0oa9v0plfmQsqwzPS5d7", "console")]:
    tok = login()
    if not tok: continue
    p = {"client_id": cid, "response_type": "code", "scope": "openid profile email",
         "redirect_uri": "https://%s/api/auth/callback/okta" % host, "state": "ok1",
         "sessionToken": tok, "code_challenge": chal, "code_challenge_method": "S256"}
    st, hd, b = http("login.circle.com", "GET", "/oauth2/%s/v1/authorize?%s" % (AS, urllib.parse.urlencode(p)))
    loc = hd.get("location", "")
    print("AUTHZ %s(%s) | %s | %s" % (host, note, st, loc[:200]))
    q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    if not q.get("code"):
        txt = re.sub(r"<[^>]+>", " ", (b or b"").decode("utf-8", "replace"))
        txt = re.sub(r"\s+", " ", txt)
        print("   NOCODE | body300=%s" % txt[:300])
        continue
    st2, hd2, b2 = http(host, "GET", "/api/auth/callback/okta?" + urllib.parse.urlencode(
        {"code": q["code"][0], "state": "ok1"}))
    ck = cookie_from(hd2)
    print("CB %s | %s | loc=%s | ck=%s" % (host, st2, (hd2.get("location") or "")[:100], ck[:110]))
    st3, hd3, b3 = http(host, "GET", "/api/auth/session", extra={"Cookie": ck})
    print("   SESSION | %s | %s" % (st3, (b3 or b"")[:400]))
    # try the console's authenticated GraphQL with the same cookie
    st4, hd4, b4 = http(host, "POST", "/api/graphql", json.dumps({"query": "{viewer{__typename}}"}).encode(),
                        "application/json", {"Cookie": ck})
    print("   GQL | %s | %s" % (st4, (b4 or b"")[:250]))
print("DONE")
