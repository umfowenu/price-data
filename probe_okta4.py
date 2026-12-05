#!/usr/bin/env python3
# Intent 690588 final probe: sessionToken -> which login-org Auth.js apps accept us (code=?),
# and whether microvm accepts sessionToken as bearer / authjs cookie.
import json, ssl, socket, base64, hmac, hashlib, struct, time, urllib.parse

EMAIL = "alexchen356318@maildrop.cc"
PW = "Nq7-Tv2x-Lp9"
SECRET = "SBBTA7INCV3YYME7"
AS = "ausjngwm9gGd5l8vG5d6"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
IPMAP = {"microvm.circle.com": "3.212.0.93"}
_orig = socket.getaddrinfo
def gai(*a, **k):
    h = a[0]
    if h in IPMAP:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (IPMAP[h], a[1] if len(a) > 1 else 443))]
    return _orig(*a, **k)
socket.getaddrinfo = gai
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def totp(off=0):
    k = base64.b32decode(SECRET.upper() + "=" * ((8 - len(SECRET) % 8) % 8))
    d = hmac.new(k, struct.pack(">Q", int(time.time()) // 30 + off), hashlib.sha1).digest()
    o = d[-1] & 0xf
    return "%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)

def http(host, method, path, body=None, ctype=None, extra=None):
    last = None
    for att in range(3):
        try:
            s = socket.create_connection((host, 443), timeout=20)
            ss = ctx.wrap_socket(s, server_hostname=host)
            ss.do_handshake()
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
            st = int(lines[0].split()[1])
            hdr = {}
            for L in lines[1:]:
                if ":" in L:
                    k, v = L.split(":", 1); hdr.setdefault(k.strip().lower(), v.strip())
            if "chunked" in (hdr.get("transfer-encoding") or ""):
                try:
                    out=b""; i=0
                    while True:
                        j=b.find(b"\r\n",i)
                        if j<0: break
                        ln=int(b[i:j].split(b";")[0],16)
                        if ln==0: break
                        out+=b[j+2:j+2+ln]; i=j+2+ln+2
                    b=out
                except Exception: pass
            return st, hdr, b
        except Exception as e:
            last = e; time.sleep(1.5)
    return 0, {"_err": str(last)}, b""

def J(o): return json.dumps(o).encode()

# 1 login
st, hd, b = http("login.circle.com", "POST", "/api/v1/authn", J({"username": EMAIL, "password": PW}), "application/json")
d = json.loads(b or b"{}")
print("AUTHN |", st, "|", d.get("status"))
stt = d.get("stateToken")
sid = (d.get("_embedded", {}).get("factors") or [{}])
fac = None
for f in (d.get("_embedded", {}).get("factors") or []):
    if f.get("factorType") == "token:software:totp": fac = f["id"]
print("FACTOR |", fac)
tok = None
if fac:
    time.sleep(1)
    st, hd, b = http("login.circle.com", "POST", "/api/v1/authn/factors/%s/verify" % fac,
                     J({"stateToken": stt, "passCode": totp()}), "application/json")
    d2 = json.loads(b or b"{}")
    print("VERIFY |", st, "|", d2.get("status"), "| err=", d2.get("errorCode"))
    tok = d2.get("sessionToken")
print("ST len", len(tok or ""))

ver = base64.urlsafe_b64encode(hashlib.sha256(b"verifier-ok1").digest()).decode().rstrip("=")
chal = base64.urlsafe_b64encode(hashlib.sha256(b"verifier-ok1").digest()).decode().rstrip("=")

APPS = [("app.circle.com", "0oajnags7MTnE3HHc5d6"),
        ("access.circle.com", "0oab8stitiYfbT6gd5d7"),
        ("cpn.circle.com", "0oanrvcg0lm7VQzyK5d7")]
codes = {}
for host, cid in APPS:
    q = urllib.parse.urlencode({"client_id": cid, "response_type": "code",
                                "scope": "openid profile email offline_access",
                                "redirect_uri": "https://%s/api/auth/callback/okta" % host,
                                "state": "ok1", "sessionToken": tok or "",
                                "code_challenge": chal, "code_challenge_method": "S256"})
    st, hd, b = http("login.circle.com", "GET", "/oauth2/%s/v1/authorize?%s" % (AS, q))
    loc = hd.get("location", "")
    print("AUTHZ %s | %s | %s" % (host, st, loc[:220]))
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    if qs.get("code"): codes[host] = qs["code"][0]

for host, code in codes.items():
    st, hd, b = http(host, "GET", "/api/auth/callback/okta?" + urllib.parse.urlencode({"code": code, "state": "ok1"}))
    print("CB %s | %s | setco=%s | loc=%s" % (host, st, (hd.get("set-cookie") or "")[:100], (hd.get("location") or "")[:90]))
    sc = hd.get("set-cookie") or ""

# microvm with sessionToken as bearer / authjs cookie
st, hd, b = http("microvm.circle.com", "GET", "/api/v1/sandboxes", extra={"Authorization": "Bearer " + (tok or "")})
print("MV bearer(st) |", st, "|", (b or b"")[:120])
ck = "authjs.session-token=%s; __Secure-authjs.session-token=%s" % (tok or "", tok or "")
st, hd, b = http("microvm.circle.com", "GET", "/api/v1/sandboxes", extra={"Cookie": ck})
print("MV cookie(st) |", st, "|", (b or b"")[:120])
print("DONE")
