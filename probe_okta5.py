#!/usr/bin/env python3
# Intent 690588 final (#5): does app.circle.com / console.circle.com accept our login-org sessionToken
# when scopes are minimal (no offline_access / live / test)? And what session do we get back?
import json, ssl, socket, base64, hmac, hashlib, struct, time, urllib.parse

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

def http(host, method, path, body=None, ctype=None, extra=None):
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
    print("AUTHN", st, d.get("status"), "factor", fac[:1])
    if not fac: return None
    time.sleep(1)
    st, hd, b = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % fac[0],
                     json.dumps({"stateToken": d["stateToken"], "passCode": totp()}).encode(), "application/json")
    d = json.loads(b or b"{}")
    print("VERIFY", st, d.get("status"), d.get("errorCode") or "")
    return d.get("sessionToken")

def authorize(tok, host, cid, scope, pkce=False, prompt=None):
    p = {"client_id": cid, "response_type": "code", "scope": scope,
         "redirect_uri": "https://%s/api/auth/callback/okta" % host, "state": "ok1", "sessionToken": tok}
    if pkce:
        p.update({"code_challenge": base64.urlsafe_b64encode(hashlib.sha256(b"v1").digest()).decode().rstrip("="),
                  "code_challenge_method": "S256"})
    if prompt: p["prompt"] = prompt
    st, hd, b = http("login.circle.com", "GET", "/oauth2/%s/v1/authorize?%s" % (AS, urllib.parse.urlencode(p)))
    loc = hd.get("location", "")
    print("AUTHZ %s scope=%r pkce=%s | %s | %s" % (host, scope, pkce, st, loc[:210]))
    return st, loc

tok = login()
if tok:
    # 1) developer console, minimal scope, plain
    st, loc = authorize(tok, "app.circle.com", "0oajnags7MTnE3HHc5d6", "openid profile email")
    q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    # 2) console.circle.com with PKCE minimal (fresh sessionToken needed? reuse: sid cookie not kept -> same token)
    st2, loc2 = authorize(tok, "console.circle.com", "0oa9v0plfmQsqwzPS5d7", "openid profile email", pkce=True)
    q2 = urllib.parse.parse_qs(urllib.parse.urlparse(loc2).query)
    for host, qq in (("app.circle.com", q), ("console.circle.com", q2)):
        if qq.get("code"):
            st3, hd3, b3 = http(host, "GET", "/api/auth/callback/okta?" +
                                urllib.parse.urlencode({"code": qq["code"][0], "state": "ok1"}))
            print("CB %s | %s | loc=%s" % (host, st3, (hd3.get("location") or "")[:120]))
            print("   SETCOOKIE", (hd3.get("set-cookie") or "")[:150])
            sc = hd3.get("set-cookie") or ""
            ck = "; ".join(x.split(";")[0] for x in sc.split(", ") if "=" in x) if sc else ""
            if ck:
                st4, hd4, b4 = http(host, "GET", "/api/auth/session", extra={"Cookie": ck})
                print("   SESSION %s | %s | %s" % (host, st4, (b4 or b"")[:300]))
        else:
            print("   NОCODE %s err=%s %s" % (host, qq.get("error"), qq.get("error_description")))
print("DONE")
