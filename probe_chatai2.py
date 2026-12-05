import json, subprocess, re, time

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
IP = "3.212.0.93"
HOST = "chatai.circle.com"
BASE = "https://" + HOST

def run(args, timeout=20):
    try:
        p = subprocess.run(["curl", "-k", "-sS", "-m", str(timeout), "-A", UA] + args,
                           capture_output=True, text=True, timeout=timeout + 8)
        return p.stdout, p.stderr
    except Exception as e:
        return "", str(e)[:120]

def req(path, method="GET", extra=None, follow=False, jar=None, timeout=12):
    a = ["-X", method, "--resolve", HOST + ":443:" + IP,
         "-H", "Accept: application/json, text/html;q=0.9, */*;q=0.8",
         "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}|%{url_effective}"]
    if follow: a.append("-L")
    if jar:
        a += ["-c", jar, "-b", jar]
    if extra:
        for k, v in extra.items():
            a += ["-H", k + ": " + v]
    a += [BASE + path]
    out, err = run(a)
    if "__C__" not in out:
        return {"err": (err or "no-out").replace("\n", " ")[:160]}
    raw, meta = out.rsplit("\n__C__", 1)
    st, sz, ct, eff = (meta.split("|") + ["", "", "", ""])[:4]
    hdr = {}
    for line in raw.split("\n"):
        if line.strip() == "":
            continue
        if ":" in line and not line.startswith("HTTP/"):
            k, v = line.split(":", 1)
            hdr.setdefault(k.strip().lower(), []).append(v.strip())
    body = ""
    # split off last header block
    parts = re.split(r'\r?\n\r?\n', raw, maxsplit=1)
    if len(parts) == 2:
        body = parts[1]
    return {"status": st, "size": sz, "ct": ct, "eff": eff, "hdr": hdr, "body": body}

def show(tag, r, n=350):
    if "err" in r:
        print("R %s | ERR %s" % (tag, r["err"]), flush=True); return
    loc = r["hdr"].get("location", [""])
    print("R %s | %s | ct=%s | size=%s | eff=%s | loc=%s" % (
        tag, r["status"], r["ct"], r["size"], r["eff"], (loc[0] if loc else "")[:220]), flush=True)
    b = (r.get("body") or "")[:n].replace("\n", " ").replace("|", "/")
    if b:
        print("B %s | %s" % (tag, b), flush=True)

print("=== CHATAI2 START ===", flush=True)

# 1. signin flow -> Okta authorize URL (client_id!)
show("/api/auth/signin", req("/api/auth/signin"))
time.sleep(0.4)
show("/api/auth/signin/okta", req("/api/auth/signin/okta?callbackUrl=%2F"))
time.sleep(0.4)
r = req("/api/auth/signin/okta?callbackUrl=%2F", follow=True, jar="cj.txt", timeout=18)
show("signin/okta FOLLOW", r, 800)
if "err" not in r:
    okta_url = r["eff"]
    print("OKTA_URL %s" % okta_url, flush=True)
    for m in re.finditer(r'(client_id|redirect_uri|scope|response_type|state|nonce|audience|issuer)=([^&]+)', okta_url):
        print("OKTA_PARAM %s=%s" % (m.group(1), m.group(2)[:120]), flush=True)
    # grab okta html config strings
    body = r.get("body") or ""
    for pat in [r'"clientId"\s*:\s*"([^"]+)"', r'"client_id"\s*:\s*"([^"]+)"',
                r'"issuer"\s*:\s*"([^"]+)"', r'0oa[a-zA-Z0-9]{12,}', r'https://circlefin\.okta\.com[^"\\ ]*']:
        hs = sorted(set(re.findall(pat, body)))
        if hs:
            print("OKTA_BODY %s -> %s" % (pat[:24], json.dumps(hs[:8])), flush=True)

# 2. chunks (with leading slash)
chunks = ["/_next/static/chunks/polyfills-42372ed130431b0a.js",
          "/_next/static/chunks/webpack-06c5c96a03e9f041.js",
          "/_next/static/chunks/framework-37f3832b4337c515.js",
          "/_next/static/chunks/main-dfe0baba5812bfe8.js",
          "/_next/static/chunks/pages/_app-8c72221e450bbf77.js",
          "/_next/static/chunks/pages/index-8753e68301997ca0.js",
          "/_next/static/wqh9qQ5b9FW-4U6_kOAAg/_buildManifest.js"]
pat = re.compile(r'NEXT_PUBLIC_[A-Z0-9_]+|okta|clientId|client_id|issuer|https?://[a-z0-9.-]+\.circle\.com|https?://[a-z0-9-]+\.[a-z0-9-]+\.svc|/api/[a-zA-Z0-9/_.:-]+|litellm|ollama|bedrock|openai|anthropic|gpt-[a-z0-9.-]+|claude[a-z0-9.-]*|[a-z0-9-]+\.(internal|amazonaws\.com)|https?://[a-z0-9.-]+')
for c in chunks:
    r = req(c, timeout=15)
    if "err" in r:
        print("R CHUNK %s | ERR %s" % (c, r["err"]), flush=True); continue
    print("R CHUNK %s | %s | size=%s" % (c.split("/")[-1], r["status"], r["size"]), flush=True)
    body = r.get("body") or ""
    hits = []
    for m in pat.finditer(body):
        s = m.group(0)
        if s not in hits:
            hits.append(s)
    print("C %s | %s" % (c.split("/")[-1], json.dumps(hits[:120])), flush=True)
    time.sleep(0.4)

# 3. extra api paths
extra = ["/api/chat", "/api/chat/completions", "/api/completions", "/api/threads",
         "/api/messages", "/api/user", "/api/ping", "/api/status", "/api/healthz", "/api/openapi.json"]
for p in extra:
    show("GET " + p, req(p, timeout=8), 200)
    time.sleep(0.35)

# 4. staging comparison
STG = "44.217.108.0"
def req_stg(path, host="chatai-stg.circle.com", timeout=10):
    a = ["-X", "GET", "--resolve", host + ":443:" + STG,
         "-H", "Accept: application/json", "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}",
         "https://" + host + path]
    out, err = run(a, timeout)
    if "__C__" not in out:
        return {"err": (err or "").replace("\n", " ")[:120]}
    raw, meta = out.rsplit("\n__C__", 1)
    st, sz, ct = (meta.split("|") + ["", "", ""])[:3]
    body = re.split(r'\r?\n\r?\n', raw, maxsplit=1)
    return {"status": st, "size": sz, "ct": ct, "body": body[1] if len(body) == 2 else ""}
show("STG /api/auth/providers", req_stg("/api/auth/providers"))
time.sleep(0.4)
show("STG /", req_stg("/"), 250)
time.sleep(0.4)
show("STG /api/health", req_stg("/api/health"))

print("=== CHATAI2 END ===", flush=True)
