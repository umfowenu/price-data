import socket, ssl, time, subprocess, struct, base64, concurrent.futures

HOSTS=["arctic.circle.com","arctic-staging.circle.com","pi.arctic.circle.com","pi.arctic-staging.circle.com"]
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
REFL=b"\x00\x00\x00\x00\x02\x3a\x00"
HEAL=b"\x00\x00\x00\x00\x02\x0a\x00"
open("/tmp/fr.bin","wb").write(REFL)
open("/tmp/fh.bin","wb").write(HEAL)

def sh(cmd,to=45):
    try:
        p=subprocess.run(cmd,shell=True,capture_output=True,text=True,timeout=to)
        return ((p.stdout or "")+(p.stderr or "")).strip()
    except Exception as e:
        return "EXC:"+str(e)

def ctx(alpn=None):
    c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE
    if alpn:
        try: c.set_alpn_protocols(list(alpn))
        except Exception: pass
    return c

def sess(host, alpn=("h2","http/1.1"), payload=b"", wait=9.0, sni=None, clientcert=False):
    ip=socket.gethostbyname(host)
    c=ctx(alpn)
    if clientcert:
        try: c.load_cert_chain("/tmp/c.pem","/tmp/k.pem")
        except Exception: pass
    t0=time.time()
    try:
        s=socket.create_connection((ip,443),timeout=6); ss=c.wrap_socket(s,server_hostname=(sni if sni is not None else host))
    except Exception as e:
        return "CONNFAIL %s:%s"%(type(e).__name__,str(e)[:80])
    hs=time.time()-t0; ver=ss.version(); sel=ss.selected_alpn_protocol(); ciph=ss.cipher()[0] if ss.cipher() else ""
    ss.settimeout(wait); d=b""; ev=""
    try:
        if payload: ss.sendall(payload)
        while True:
            b=ss.recv(8192)
            if not b: ev="EOF@%.2f"%(time.time()-t0); break
            d+=b
    except socket.timeout: ev="TIMEOUT"
    except Exception as e: ev="%s@%.2f"%(type(e).__name__,time.time()-t0)
    try: ss.close()
    except: pass
    return "hs=%.2f ver=%s alpn=%s cipher=%s %s len=%d hex=%s"%(hs,ver,sel,ciph,ev,len(d),d[:120].hex())

print("PUBIP", sh("curl -sS -m10 https://ifconfig.me/ip"), flush=True)
sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj '/CN=probe' 2>/dev/null")

for h in HOSTS:
    ip=socket.gethostbyname(h)
    print("\n===== %s (%s)"%(h,ip), flush=True)
    print("CERTINFO: "+sh("echo | timeout 12 openssl s_client -connect %s:443 -servername %s 2>/dev/null | openssl x509 -noout -subject -issuer -serial -fingerprint -sha256 -dates -ext subjectAltName 2>/dev/null | tr '\\n' ' ' | cut -c1-420"%(ip,h)), flush=True)
    print("ALPN-H2-ONLY: "+sess(h, alpn=("h2",)), flush=True)
    print("ALPN-NONE: "+sess(h, alpn=None), flush=True)
    print("GRPC-REFL-v1alpha: "+sess(h, payload=REFL), flush=True)
    print("GRPC-HEALTH: "+sess(h, payload=HEAL), flush=True)
    print("NOSEND: "+sess(h, payload=b""), flush=True)
    print("SNI-MISMATCH(www.circle.com): "+sess(h, payload=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", sni="www.circle.com"), flush=True)
    print("WITH-CLIENTCERT: "+sess(h, payload=REFL, clientcert=True), flush=True)
    time.sleep(0.4)

print("\n---- curl truth (exact intent commands) ----", flush=True)
for h in HOSTS:
    for path in ["/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo","/grpc.health.v1.Health/Check","/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"]:
        f="/tmp/fr.bin" if "Reflection" in path else "/tmp/fh.bin"
        a=("curl -k -sS --http2-prior-knowledge -m 12 -A '%s' -H 'content-type: application/grpc' -H 'te: trailers' "
           "--data-binary @%s -D /tmp/hh.txt -o /tmp/bb.bin -w '__C__%%{http_code}|%%{size_download}|%%{http_version}|%%{exitcode}' "
           "'https://%s%s'; echo; echo HDR:$(tr -d '\\r' < /tmp/hh.txt | tr '\\n' '|'); echo BODYHEX:$(xxd -p /tmp/bb.bin | tr -d '\\n')"%(UA,f,h,path))
        print("%s%s -> %s"%(h,path,sh(a).replace("\n"," ")[:400]), flush=True)
        time.sleep(0.4)

ip=socket.gethostbyname("arctic.circle.com")
o=sh("printf 'GET / HTTP/1.1\\r\\nHost: arctic.circle.com\\r\\n\\r\\n' | timeout 16 openssl s_client -connect %s:443 -servername arctic.circle.com -state 2>&1 | grep -E 'alert|error|read|closed|EOF' | tail -8"%ip)
print("\nSTATE-ALERT[%s]"%o.replace("\n"," || ")[:700], flush=True)

def pc(host,port):
    ip=socket.gethostbyname(host); t0=time.time()
    try:
        s=socket.create_connection((ip,port),timeout=3.0); s.close(); return (host,port,"open",round(time.time()-t0,2))
    except Exception as e: return (host,port,type(e).__name__,round(time.time()-t0,2))
jobs=[(h,p) for h in ["arctic.circle.com","pi.arctic.circle.com"] for p in [22,80,443,8080,8443,9090,10340,10350,50051]]
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for r in ex.map(lambda x: pc(*x), jobs): print("PORTSCAN",r, flush=True)
print("DONE",flush=True)
