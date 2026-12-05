import json, subprocess, re, time

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
H, I = "chatai.circle.com", "3.212.0.93"

def run(a, timeout=15):
    try:
        p = subprocess.run(["curl", "-k", "-sS", "-m", str(timeout), "-A", UA] + a,
                           capture_output=True, text=True, timeout=timeout + 8)
        return p.stdout, p.stderr
    except Exception as e:
        return "", str(e)[:100]

def q(tag, path, method="GET", hdrs=None, data=None, follow=False):
    a = ["--resolve", H + ":443:" + I, "-D", "-", "-X", method,
         "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}|%{redirect_url}"]
    if follow: a.append("-L")
    for k, v in (hdrs or {}).items():
        a += ["-H", k + ": " + v]
    if data is not None:
        a += ["--data-binary", data]
    a.append("https://" + H + path)
    out, err = run(a)
    if "__C__" not in out:
        print("Q %s | ERR %s" % (tag, err[:100]), flush=True); return
    raw, meta = out.rsplit("\n__C__", 1)
    st, sz, ct, loc = (meta.split("|") + ["", "", "", ""])[:4]
    body = raw.split("\r\n\r\n", 1)[-1]
    print("Q %s | %s | ct=%s | size=%s | loc=%s | body=%s" % (
        tag, st, ct, sz, loc[:120], body[:200].replace("\n", " ")), flush=True)

print("=== CHATAI6 START ===", flush=True)
q("health junk cookie", "/api/health", hdrs={"Cookie": "next-auth.session-token=junk; __Secure-next-auth.session-token=junk"})
time.sleep(0.3)
q("health X-Forwarded-User", "/api/health", hdrs={"X-Forwarded-User": "test@circle.com"})
time.sleep(0.3)
q("health X-Auth-Request-User", "/api/health", hdrs={"X-Auth-Request-Email": "test@circle.com"})
time.sleep(0.3)
q("health pathnorm", "/api/ping/../health")
time.sleep(0.3)
q("PING POST", "/api/ping", method="POST")
time.sleep(0.3)
q("PING HEAD", "/api/ping", method="HEAD")
time.sleep(0.3)
for p in ["/robots.txt", "/health", "/healthz", "/ready", "/metrics", "/.well-known/openid-configuration", "/api/docs", "/api/v1/health"]:
    q("root " + p, p)
    time.sleep(0.3)
q("_next/data index", "/_next/data/wqh9qQ5b9FW-4U6_kOAAg/index.json")
print("=== CHATAI6 END ===", flush=True)
