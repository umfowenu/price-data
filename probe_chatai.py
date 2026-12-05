import json, subprocess, re, sys, time

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
IP = "3.212.0.93"
HOST = "chatai.circle.com"
BASE = "https://" + HOST

def req(path, method="GET", body=None, extra=None, timeout=10):
    a = ["curl", "-k", "-sS", "-m", str(timeout), "-A", UA, "--resolve", HOST+":443:"+IP,
         "-D", "-", "-X", method,
         "-w", "\n__C__%{http_code}|%{size_download}|%{content_type}|%{redirect_url}",
         BASE + path]
    if body is not None:
        a += ["-H", "Content-Type: application/json", "--data-binary", body]
    if extra:
        for k, v in extra.items():
            a += ["-H", k + ": " + v]
    try:
        p = subprocess.run(a, capture_output=True, text=True, timeout=timeout+5)
    except Exception as e:
        return {"err": str(e)[:120]}
    out = p.stdout
    if "__C__" not in out:
        return {"err": (p.stderr or "no-out").replace("\n", " ")[:160]}
    raw, meta = out.rsplit("\n__C__", 1)
    st, sz, ct, loc = (meta.split("|") + ["", "", "", ""])[:4]
    hdr = {}
    lines = raw.split("\n")
    i = 0
    while i < len(lines) and lines[i].strip() != "":
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            hdr[k.strip().lower()] = v.strip()
        i += 1
    bodytxt = "\n".join(lines[i+1:])
    return {"status": st, "size": sz, "ct": ct, "loc": loc, "hdr": hdr, "body": bodytxt}

def show(tag, r, n=600):
    if "err" in r:
        print("R %s | ERR %s" % (tag, r["err"]), flush=True); return
    print("R %s | %s | ct=%s | loc=%s | size=%s | loc2=%s" % (
        tag, r["status"], r["ct"], r["loc"], r["size"], r["hdr"].get("location", "")), flush=True)
    print("H %s | server=%s | x-powered=%s | set-cookie=%s" % (
        tag, r["hdr"].get("server"), r["hdr"].get("x-powered-by"),
        (r["hdr"].get("set-cookie", "") or "")[:150]), flush=True)
    b = r["body"][:n].replace("\n", " ").replace("|", "/")
    print("B %s | %s" % (tag, b), flush=True)

print("=== CHATAI PROBE START ===", flush=True)

# 1. root + auth endpoints
paths = ["/", "/api/auth/providers", "/api/auth/session", "/api/auth/csrf", "/login"]
res = {}
for p in paths:
    res[p] = req(p)
    show(p, res[p])
    time.sleep(0.5)

root = res["/"].get("body", "") or ""

# 2. pull chunks
chunks = []
for m in re.finditer(r'_next/static/[^"\'\\?\s]+\.js', root):
    u = m.group(0)
    if u not in chunks:
        chunks.append(u)
print("CHUNKS %d %s" % (len(chunks), json.dumps(chunks[:12])), flush=True)

coords = []
pat = re.compile(r'NEXT_PUBLIC_[A-Z0-9_]+|okta|clientId|client_id|issuer|https?://[a-z0-9.-]+\.circle\.com|https?://[a-z0-9-]+\.[a-z0-9-]+\.svc|"/api/[^"]+"|/api/[a-zA-Z0-9/_.-]+|litellm|ollama|bedrock|openai|anthropic|model|bedrock-runtime|[a-z0-9-]+\.(internal|amazonaws\.com)')
for c in chunks[:6]:
    r = req(c, timeout=12)
    if "err" in r:
        print("R CHUNK %s | ERR %s" % (c, r["err"]), flush=True); continue
    print("R CHUNK %s | %s | size=%s" % (c, r["status"], r["size"]), flush=True)
    body = r.get("body", "") or ""
    # also grab string literals containing suspicious config
    hits = []
    for m in pat.finditer(body):
        s = m.group(0)
        if s not in hits:
            hits.append(s)
    print("C %s | %s" % (c.split("/")[-1], json.dumps(hits[:60])), flush=True)
    coords.extend(hits)
    # sniff env-injected values and base urls
    for m in re.finditer(r'"(https?://[^"]{6,120})"', body):
        u = m.group(1)
        if any(k in u for k in ("circle", "internal", "openai", "anthropic", "bedrock", "ollama", "litellm", "amazonaws", "okta")) and u not in coords:
            print("U %s | %s" % (c.split("/")[-1], u), flush=True)
    time.sleep(0.4)

# 3. api routes seen in html/chunks
api_routes = []
for s in coords:
    if s.startswith('"/api/'):
        s2 = s.strip('"')
    elif s.startswith('/api/'):
        s2 = s
    else:
        continue
    if s2 not in api_routes:
        api_routes.append(s2)
api_routes = [x for x in api_routes if not x.startswith("/api/auth/")][:10]
extra_probe = ["/api/health", "/api/models", "/api/conversations", "/api/version", "/api/me", "/api/config", "/api/chats"]
for e in extra_probe:
    if e not in api_routes and len(api_routes) < 12:
        api_routes.append(e)
print("APIS %s" % json.dumps(api_routes), flush=True)

json_hits = []
for p in api_routes:
    r = req(p, timeout=8)
    show("GET " + p, r, 400)
    if r.get("status") == "200" and "json" in (r.get("ct") or ""):
        json_hits.append(p)
    time.sleep(0.4)

# 4. POST chat probe on any POST-able chat route
post_targets = [p for p in api_routes if any(k in p for k in ("chat", "completion", "message", "conversation"))]
body = json.dumps({"messages": [{"role": "user", "content": "hello"}]})
for p in post_targets[:2]:
    r = req(p, "POST", body, {"Content-Type": "application/json"}, timeout=15)
    show("POST " + p, r, 400)
    time.sleep(0.5)

print("JSONHITS %s" % json.dumps(json_hits), flush=True)
print("=== CHATAI PROBE END ===", flush=True)
