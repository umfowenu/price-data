#!/usr/bin/env python3
# Intent 690588 probe #8: fresh PKCE code flow on our own client -> access_token + userinfo + refresh_token
# (reveals the claim set that makes Circle's Auth.js reject our user: "Client exception when getting user data").
import json, ssl, socket, base64, hmac, hashlib, struct, time, urllib.parse, re

EMAIL = "alexchen356318@maildrop.cc"; PW = "Nq7-Tv2x-Lp9"; SECRET = "SBBTA7INCV3YYME7"
AS = "ausjngwm9gGd5l8vG5d6"; CID = "0oasqhyl6xezpLIL95d7"
REDIR = "https://auth.circle.com/api/auth/callback/okta"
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

st, hd, b = http("login.circle.com", "POST", "/api/v1/authn",
                 json.dumps({"username": EMAIL, "password": PW}).encode(), "application/json")
d = json.loads(b or b"{}")
fac = [f["id"] for f in (d.get("_embedded", {}).get("factors") or []) if f.get("factorType") == "token:software:totp"]
time.sleep(1)
s2, h2, b2 = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % fac[0],
                  json.dumps({"stateToken": d["stateToken"], "passCode": totp()}).encode(), "application/json")
tok = json.loads(b2 or b"{}").get("sessionToken")
print("AUTHN+VERIFY |", s2, "| st_len", len(tok or ""))
ver = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).decode().rstrip("=")
p = {"client_id": CID, "response_type": "code", "scope": "openid profile email offline_access",
     "redirect_uri": REDIR, "state": "ok1", "code_challenge": chal, "code_challenge_method": "S256",
     "sessionToken": tok}
st, hd, b = http("login.circle.com", "GET", "/oauth2/%s/v1/authorize?%s" % (AS, urllib.parse.urlencode(p)))
loc = hd.get("location", "")
q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
print("AUTHZ own-client |", st, "|", loc[:170])
code = (q.get("code") or [None])[0]
if code:
    s3, h3, b3 = http("login.circle.com", "POST", "/oauth2/%s/v1/token" % AS,
                      urllib.parse.urlencode({"grant_type": "authorization_code", "code": code,
                                              "redirect_uri": REDIR, "client_id": CID,
                                              "code_verifier": ver}).encode(),
                      "application/x-www-form-urlencoded")
    t = json.loads(b3 or b"{}")
    print("TOKEN |", s3, "| keys", sorted(t.keys()))
    print("   RT =", (t.get("refresh_token") or "")[:60], "| scope", t.get("scope"))
    at = t.get("access_token")
    if at:
        s4, h4, b4 = http("login.circle.com", "GET", "/oauth2/%s/v1/userinfo" % AS, extra={"Authorization": "Bearer " + at})
        print("USERINFO |", s4, "|", (b4 or b"")[:700])
print("DONE")
