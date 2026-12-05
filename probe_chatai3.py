import json, subprocess, re, time

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
HOST = "chatai.circle.com"

def run(a, timeout=15):
    try:
        p = subprocess.run(["curl", "-k", "-sS", "-m", str(timeout), "-A", UA] + a,
                           capture_output=True, text=True, timeout=timeout+8)
        return p.stdout, p.stderr
    except Exception as e:
        return "", str(e)[:100]

def req(host, ip, path, hdrs=None, timeout=12, dump=True):
    a = ["--resolve", host + ":443:" + ip, "-D", "-",
         "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}"]
    for k, v in (hdrs or {}).items():
        a += ["-H", k + ": " + v]
    a.append("https://" + host + path)
    out, err = run(a, timeout)
    if "__C__" not in out:
        return {"err": (err or "noout").replace("\n", " ")[:120]}
    raw, meta = out.rsplit("\n__C__", 1)
    st, sz, ct = (meta.split("|") + ["", "", ""])[:3]
    head, _, body = raw.partition("\r\n\r\n")
    hv = {}
    for line in head.split("\n"):
        if ":" in line and not line.startswith("HTTP/"):
            k, v = line.split(":", 1)
            hv.setdefault(k.strip().lower(), []).append(v.strip())
    return {"status": st, "size": sz, "ct": ct, "hdr": hv, "body": body}

def show(tag, r, n=500):
    if "err" in r:
        print("R %s | ERR %s" % (tag, r["err"]), flush=True); return
    print("R %s | %s | ct=%s | size=%s | server=%s | xpb=%s | pow=%s | xnext=%s | vary=%s" % (
        tag, r["status"], r["ct"], r["size"],
        (r["hdr"].get("server") or [""])[0], (r["hdr"].get("x-powered-by") or [""])[0],
        (r["hdr"].get("x-powered-by") or [""])[0], (r["hdr"].get("x-nextjs-cache") or [""])[0],
        (r["hdr"].get("vary") or [""])[0])[:400], flush=True)
    print("H %s | allow=%s | www-auth=%s | set-cookie=%s" % (
        tag, (r["hdr"].get("allow") or [""])[0], (r["hdr"].get("www-authenticate") or [""])[0],
        (r["hdr"].get("set-cookie") or [""])[0][:120]), flush=True)
    b = (r.get("body") or "")[:n].replace("\n", " ").replace("|", "/")
    if b:
        print("B %s | %s" % (tag, b), flush=True)

print("=== CHATAI3 START ===", flush=True)
H, I = HOST, "3.212.0.93"

show("signin?error=okta", req(H, I, "/signin?callbackUrl=https%3A%2F%2Fchatai.circle.com%2F&error=okta"))
show("/api/auth/error?error=okta", req(H, I, "/api/auth/error?error=okta"))
show("/api/ping headers", req(H, I, "/api/ping"))
show("/api/ping + Bearer x", req(H, I, "/api/ping", {"Authorization": "Bearer test123"}))
show("/api/health + Bearer x", req(H, I, "/api/health", {"Authorization": "Bearer test123"}))
show("/api/auth/session + junk cookie", req(H, I, "/api/auth/session", {"Cookie": "next-auth.session-token=junk"}))
show("/api/chat POST anon", req(H, I, "/api/chat", {"Content-Type": "application/json"}) if False else {"err": "skip"})
# POST /api/chat with body
a = ["--resolve", H + ":443:" + I, "-D", "-", "-X", "POST",
     "-H", "Content-Type: application/json", "--data-binary", json.dumps({"messages": [{"role": "user", "content": "hello"}]}),
     "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}", "https://" + H + "/api/chat"]
out, err = run(a, 18)
if "__C__" in out:
    raw, meta = out.rsplit("\n__C__", 1)
    st, sz, ct = (meta.split("|") + ["", "", ""])[:3]
    print("R POST /api/chat | %s | ct=%s | size=%s" % (st, ct, sz), flush=True)
    print("B POST /api/chat | %s" % raw.split("\r\n\r\n", 1)[-1][:400].replace("\n", " "), flush=True)
else:
    print("R POST /api/chat | ERR %s" % err[:100], flush=True)
time.sleep(0.3)

show("/_buildManifest.js", req(H, I, "/_next/static/wqh9qQ5b9FW-4U6_kOAAg/_buildManifest.js"), 300)
show("/favicon.ico", req(H, I, "/favicon.ico"), 60)

# staging comparison
SI = "44.217.108.0"
show("STG chatai-stg /api/auth/providers", req("chatai-stg.circle.com", SI, "/api/auth/providers"))
show("STG chatai-stg /api/ping", req("chatai-stg.circle.com", SI, "/api/ping"))
show("STG chatai-stg /", req("chatai-stg.circle.com", SI, "/"), 250)
print("=== CHATAI3 END ===", flush=True)
