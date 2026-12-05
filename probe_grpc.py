import socket, ssl, time, subprocess, struct, re

HOSTS=["arctic.circle.com","arctic-staging.circle.com","pi.arctic.circle.com","pi.arctic-staging.circle.com"]
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
REFL=b"\x00\x00\x00\x00\x02\x3a\x00"
HEAL=b"\x00\x00\x00\x00\x02\x0a\x00"

def sh(cmd,to=40):
    try:
        p=subprocess.run(cmd,shell=True,capture_output=True,text=True,timeout=to)
        return ((p.stdout or "")+(p.stderr or "")).strip()
    except Exception as e:
        return "EXC:"+str(e)

def ctx_noverify(alpn=None):
    c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE
    if alpn:
        try: c.set_alpn_protocols(list(alpn))
        except Exception: pass
    return c

def outer(host, ip=None, timeout=6, alpn=None):
    ip=ip or socket.gethostbyname(host)
    s=socket.create_connection((ip,443),timeout=timeout)
    return ctx_noverify(alpn).wrap_socket(s,server_hostname=host)

def drain(ss, wait):
    ss.settimeout(wait); t0=time.time(); d=b""
    try:
        while True:
            b=ss.recv(8192)
            if not b: return d,"EOF@%.2f"%(time.time()-t0)
            d+=b
    except socket.timeout: return d,"TIMEOUT%.0f"%(wait,)
    except Exception as e: return d,"%s@%.2f"%(type(e).__name__,time.time()-t0)

# ---------- 1. nested TLS ----------
for h in ["arctic.circle.com","pi.arctic-staging.circle.com"]:
    try:
        o=outer(h)
        inner=ctx_noverify(["h2","http/1.1"]).wrap_socket(o,server_hostname=h)
        c=inner.getpeercert() or {}
        subj=dict(x[0] for x in c.get('subject',[]))
        iss=dict(x[0] for x in c.get('issuer',[]))
        san=[v for k,v in c.get('subjectAltName',[])][:4]
        ver=inner.version(); alpn=inner.selected_alpn_protocol()
        inner.sendall(b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"%h.encode())
        d,st=drain(inner,6)
        print("NESTED %s: INNER-TLS-OK ver=%s alpn=%s subj=%s iss=%s san=%s resp_len=%d %r %s"%(h,ver,alpn,subj,iss,san,len(d),d[:120],st), flush=True)
        try: inner.close()
        except: pass
    except Exception as e:
        print("NESTED %s: FAIL %s:%s"%(h,type(e).__name__,str(e)[:120]), flush=True)

# ---------- 2. idle vs absolute (keepalive every 1s) ----------
def keepalive_test(h, sends=12, interval=1.0, payload=b"GET / HTTP/1.1\r\nHost: HOST\r\n\r\n"):
    try:
        ss=outer(h)
    except Exception as e:
        return "CONNFAIL %s"%type(e).__name__
    ss.settimeout(0.5); t0=time.time(); closed_at=None; got=0
    for i in range(sends):
        if time.time()-t0 > 40: break
        try: ss.sendall(payload.replace(b"HOST",h.encode()))
        except Exception as e: closed_at=("sendfail",time.time()-t0,type(e).__name__); break
        try:
            b=ss.recv(4096)
            if not b: closed_at=("eof",time.time()-t0,""); break
            got+=len(b)
        except socket.timeout: pass
        except Exception as e: closed_at=("err",time.time()-t0,type(e).__name__); break
        time.sleep(interval)
    if not closed_at:
        try:
            ss.settimeout(6); b=ss.recv(4096)
            closed_at = ("eof",time.time()-t0,"") if not b else ("data",time.time()-t0,"")
        except socket.timeout: closed_at=("still-open",time.time()-t0,"")
        except Exception as e: closed_at=("err",time.time()-t0,type(e).__name__)
    try: ss.close()
    except: pass
    return "closed=%s got=%d"%(closed_at,got)
for h in ["arctic.circle.com","arctic-staging.circle.com"]:
    print("KEEPALIVE %s: %s"%(h,keepalive_test(h)), flush=True)

# ---------- 3. no-SNI cert ----------
for h in ["arctic.circle.com"]:
    ip=socket.gethostbyname(h)
    o=sh("echo | timeout 12 openssl s_client -connect %s:443 -noservername 2>/dev/null | openssl x509 -noout -subject -issuer -ext subjectAltName 2>/dev/null | tr '\\n' ' ' | cut -c1-260"%ip)
    print("NOSNI %s: %s"%(h,o), flush=True)

# ---------- 4. full state (last lines) ----------
ip=socket.gethostbyname("arctic.circle.com")
o=sh("printf 'GET / HTTP/1.1\\r\\nHost: arctic.circle.com\\r\\nConnection: close\\r\\n\\r\\n' | timeout 16 openssl s_client -connect %s:443 -servername arctic.circle.com -state 2>&1 | tail -14"%ip, to=30)
print("FULLSTATE[%s]"%o.replace("\n"," || ")[:900], flush=True)

# ---------- 5. remaining intent variants ----------
def curl_case(url,extra,label):
    a=("curl -k -sS -m 12 -A '%s' %s -D - -o /tmp/b_%s.bin -w '\\n__C__%%{http_code}|%%{size_download}|%%{http_version}' '%s'")%(UA,extra,label,url)
    o=sh(a)
    body=sh("head -c 100 /tmp/b_%s.bin 2>/dev/null | xxd -p | tr -d '\\n'"%label)
    return o.replace("\n"," || ")[:300]+" | bodyhex="+body[:120]
for h in ["arctic.circle.com","arctic-staging.circle.com"]:
    print("V1REFL %s: %s"%(h, curl_case("https://%s/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"%h,
        "--http2-prior-knowledge -H 'content-type: application/grpc' -H 'te: trailers' --data-binary @/tmp/fr.bin","v1"+h[:4])), flush=True)
    print("HTTP2NEG %s: %s"%(h, curl_case("https://%s/"%h,"--http2","h2"+h[:4])), flush=True)
    print("H2GETTE %s: %s"%(h, curl_case("https://%s/grpc.health.v1.Health/Check"%h,"--http2-prior-knowledge -H 'te: trailers' -H 'content-type: application/grpc' --data-binary @/tmp/fh.bin","te"+h[:4])), flush=True)
    for port in [8443,8080]:
        o=sh("timeout 4 bash -c 'cat < /dev/null > /dev/tcp/%s/%d' 2>&1 && echo PORT-OPEN || echo PORT-CLOSED"%(socket.gethostbyname(h),port))
        print("PORT %s:%d -> %s"%(h,port,o), flush=True)

# also confirm exact 5s recurrence 3x with a plain GET and no payload
for i in range(3):
    try:
        ss=outer("arctic.circle.com"); ss.sendall(b"GET / HTTP/1.1\r\nHost: arctic.circle.com\r\n\r\n")
        d,st=drain(ss,10); print("REPEAT%d %s len=%d"%(i,st,len(d)), flush=True); ss.close()
    except Exception as e: print("REPEAT%d EXC %s"%(i,type(e).__name__), flush=True)
    time.sleep(0.5)
print("DONE", flush=True)
