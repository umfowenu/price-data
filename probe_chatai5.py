import json, subprocess, re, time, os

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
H, I = "chatai.circle.com", "3.212.0.93"
JAR = "/tmp/.cj5"

def run(a, timeout=20):
    try:
        p = subprocess.run(["curl", "-k", "-sS", "-m", str(timeout), "-A", UA] + a,
                           capture_output=True, text=True, timeout=timeout+8)
        return p.stdout, p.stderr
    except Exception as e:
        return "", str(e)[:100]

print("=== CHATAI5 START ===", flush=True)
try: os.remove(JAR)
except: pass

out, _ = run(["--resolve", H + ":443:" + I, "-c", JAR, "-b", JAR,
              "https://" + H + "/api/auth/csrf"])
m = re.search(r'"csrfToken":"([^"]+)"', out)
tok = m.group(1) if m else ""
print("CSRF_OK %s" % bool(tok), flush=True)
time.sleep(0.3)

out, _ = run(["--resolve", H + ":443:" + I, "-c", JAR, "-b", JAR, "-D", "-",
              "-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded",
              "--data", "csrfToken=%s&callbackUrl=%s&json=true" % (tok, "https%3A%2F%2Fchatai.circle.com%2F"),
              "https://" + H + "/api/auth/signin/okta"])
body = out.split("\r\n\r\n", 1)[-1]
print("SIGNIN_BODY %s" % body.strip()[:800], flush=True)
mm = re.search(r'"url":"([^"]+)"', body)
auth_url = mm.group(1).replace("\\u0026", "&") if mm else ""
print("AUTH_URL %s" % auth_url[:600], flush=True)
if auth_url:
    for p in re.finditer(r'([a-zA-Z_]+)=([^&]+)', auth_url):
        if p.group(1) in ("client_id", "redirect_uri", "scope", "response_type", "audience",
                          "issuer", "response_mode", "state", "code_challenge_method"):
            print("AUTH_P %s=%s" % (p.group(1), p.group(2)[:160]), flush=True)
    # fetch okta authorize (returns login page) to see the org/issuer + client
    out2, err2 = run(["-L", "-D", "-", "-o", "/dev/null", "-w", "__C__%{http_code}|%{url_effective}",
                      auth_url], 25)
    print("OKTA_FETCH %s" % out2.replace("\r", "")[-1200:].replace("\n", " ")[:900], flush=True)

# static chunks from signin page
for c in ["/_next/static/chunks/pages/signin-e62779731ce2ca00.js",
          "/_next/static/chunks/484-a9a13ccb8a9fc213.js"]:
    out, _ = run(["--resolve", H + ":443:" + I, "-w", "\n__C__%{http_code}|%{size_download}",
                  "https://" + H + c])
    tail = out.rsplit("\n__C__", 1)[-1] if "__C__" in out else "?"
    print("CHUNK %s | %s" % (c.split("/")[-1], tail), flush=True)
    txt = out.split("\n__C__")[0]
    hits = sorted(set(re.findall(r'NEXT_PUBLIC_[A-Z0-9_]+|https?://[a-z0-9.-]+\.(?:circle\.com|okta\.com|amazonaws\.com)|/api/[a-zA-Z0-9/_.:-]+|0oa[a-zA-Z0-9]{14,}', txt)))
    print("CHUNKHITS %s | %s" % (c.split("/")[-1], json.dumps(hits[:30])), flush=True)
    time.sleep(0.3)

print("=== CHATAI5 END ===", flush=True)
