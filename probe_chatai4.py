import json, subprocess, re, time, os

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

def run(a, timeout=20):
    try:
        p = subprocess.run(["curl", "-k", "-sS", "-m", str(timeout), "-A", UA] + a,
                           capture_output=True, text=True, timeout=timeout+8)
        return p.stdout, p.stderr
    except Exception as e:
        return "", str(e)[:100]

def go(host, ip, args, timeout=18):
    a = ["--resolve", host + ":443:" + ip] + args
    return run(a, timeout)

JAR = "/tmp/.cj_chatai"
H, I = "chatai.circle.com", "3.212.0.93"
print("=== CHATAI4 START ===", flush=True)

# 1. /api/ping body
out, err = go(H, I, ["-w", "\n__C__%{http_code}", "https://" + H + "/api/ping"])
print("PING RAW %r" % out[:300], flush=True)

# 2. signin page body
out, err = go(H, I, ["-w", "\n__C__%{http_code}", "https://" + H + "/signin?callbackUrl=https%3A%2F%2Fchatai.circle.com%2F"])
print("SIGNINRAW %s" % out[-2000:].replace("\n", " ")[:1500], flush=True)

# 3. csrf + POST signin/okta -> Location (Okta authorize url w/ client_id)
try: os.remove(JAR)
except: pass
out, _ = go(H, I, ["-c", JAR, "-b", JAR, "-H", "Accept: application/json",
                   "https://" + H + "/api/auth/csrf"])
m = re.search(r'"csrfToken":"([^"]+)"', out)
tok = m.group(1) if m else ""
print("CSRF %s" % tok[:30], flush=True)
time.sleep(0.3)
out, err = go(H, I, ["-c", JAR, "-b", JAR, "-D", "-", "-o", "/dev/null",
                     "-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded",
                     "--data", "csrfToken=%s&callbackUrl=%s&json=true" % (tok, "https%3A%2F%2Fchatai.circle.com%2F"),
                     "-w", "__C__%{http_code}", "https://" + H + "/api/auth/signin/okta"])
print("POSTSIGNIN %s" % out.replace("\r", "")[:1600], flush=True)
for line in out.split("\n"):
    if line.lower().startswith("location:"):
        loc = line.split(":", 1)[1].strip()
        print("OKTA_LOC %s" % loc[:500], flush=True)
        for mm in re.finditer(r'([a-zA-Z_]+)=([^&]+)', loc):
            if mm.group(1) in ("client_id", "redirect_uri", "scope", "response_type", "audience", "issuer", "response_mode"):
                print("OKTA_P %s=%s" % (mm.group(1), mm.group(2)[:160]), flush=True)

# 4. staging: providers body + ping + signin flow client id
SH, SI = "chatai-stg.circle.com", "44.217.108.0"
out, _ = go(SH, SI, ["-w", "\n__C__%{http_code}", "https://" + SH + "/api/auth/providers"])
print("STG_PROVIDERS %s" % out.replace("\n", " ")[:400], flush=True)
time.sleep(0.3)
out, _ = go(SH, SI, ["-w", "\n__C__%{http_code}", "https://" + SH + "/api/ping"])
print("STG_PING %s" % out.replace("\n", " ")[:200], flush=True)

# 5. NextAuth well-known-ish + error page text
out, _ = go(H, I, ["-w", "\n__C__%{http_code}", "https://" + H + "/api/auth/error?error=okta"])
txt = re.sub(r'<[^>]+>', ' ', out)
txt = re.sub(r'\s+', ' ', txt)
print("ERRPAGE %s" % txt[:800], flush=True)
print("=== CHATAI4 END ===", flush=True)
