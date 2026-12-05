import socket, ssl, time, sys, subprocess

HOSTS=["arctic.circle.com","arctic-staging.circle.com","pi.arctic.circle.com","pi.arctic-staging.circle.com"]
REFL=b"\x00\x00\x00\x00\x02\x3a\x00"   # grpc frame, ServerReflectionRequest{list_services:""}
HEAL=b"\x00\x00\x00\x00\x02\x0a\x00"   # grpc frame, HealthCheckRequest{service:""}
REFL_V1=b"\x00\x00\x00\x00\x02\x3a\x00"

def ip_of(h):
    try:
        return socket.gethostbyname(h)
    except Exception as e:
        return "DNSFAIL:"+str(e)[:40]

def once(ip,host,payload,label,port=443,wait=7.0,alpn=("h2","http/1.1")):
    ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    try:
        if alpn:
            try: ctx.set_alpn_protocols(list(alpn))
            except Exception: pass
        t0=time.time()
        s=socket.create_connection((ip,port),timeout=6)
        ss=ctx.wrap_socket(s,server_hostname=host)
    except Exception as e:
        return "%s %s:%d CONNFAIL %s:%s"%(label,ip,port,type(e).__name__,str(e)[:80])
    hs=time.time()-t0
    try:
        c=ss.getpeercert() or {}
        sub=dict(x[0] for x in c.get('subject',[])).get('commonName','')
        san=[v for k,v in c.get('subjectAltName',[])][:2]
        iss=dict(x[0] for x in c.get('issuer',[])).get('commonName','')
        ver=ss.version(); sel=ss.selected_alpn_protocol()
        ss.settimeout(wait)
        if payload: ss.sendall(payload)
        data=b""
        try:
            while True:
                b=ss.recv(8192)
                if not b: break
                data+=b
        except socket.timeout:
            pass
        except Exception as e:
            pass
        el=time.time()-t0
        try: ss.close()
        except: pass
        return "%s %s:%d hs=%.2f ver=%s alpn=%s cn=%s san=%s iss=%s el=%.2f len=%d hex=%s txt=%r"%(
            label,ip,port,hs,ver,sel,sub,san,iss,el,len(data),data[:120].hex(),data[:120])
    except Exception as e:
        try: ss.close()
        except: pass
        return "%s %s:%d hs=%.2f POSTHS-ERR %s:%s"%(label,ip,port,hs,type(e).__name__,str(e)[:80])

def main():
    print("PUBIP", subprocess.run(["curl","-sS","-m","10","https://ifconfig.me/ip"],capture_output=True,text=True).stdout.strip(), flush=True)
    print("H2C-TOOLS", subprocess.run("which curl openssl python3; curl --version | head -2",shell=True,capture_output=True,text=True).stdout.replace("\n"," | "), flush=True)
    for h in HOSTS:
        ip=ip_of(h)
        print("=== %s ip=%s"%(h,ip), flush=True)
        print(once(ip,h,b"", "nosend", wait=9.0), flush=True)
        print(once(ip,h,b"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n"%h.encode(), "http11"), flush=True)
        print(once(ip,h,REFL, "grpc-refl-v1alpha"), flush=True)
        print(once(ip,h,HEAL, "grpc-health"), flush=True)
        time.sleep(0.4)
    # variants on the two prod hosts
    for h in ["arctic.circle.com","pi.arctic.circle.com"]:
        ip=ip_of(h)
        print(once(ip,h,REFL,"grpc-refl-v1-PATH","/x" and 443) if False else once(ip,h,REFL,"grpc-refl-v1alpha-noalpn",alpn=None), flush=True)
        print(once(ip,h,REFL,"port8443",port=8443,wait=5.0), flush=True)
        print(once(ip,h,REFL,"port8080",port=8080,wait=5.0), flush=True)
        # plain h2 preface
        print(once(ip,h,b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00","h2-preface",wait=6.0), flush=True)
        time.sleep(0.4)
    # curl truth for the exact intent command (reflection path) using real gRPC-ish curl
    open("/tmp/fr.bin","wb").write(REFL)
    for h in ["arctic.circle.com","arctic-staging.circle.com"]:
        for path in ["/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo","/grpc.health.v1.Health/Check"]:
            a=["curl","-k","-sS","--http2-prior-knowledge","-m","12",
               "-A","Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
               "-H","content-type: application/grpc","-H","te: trailers",
               "--data-binary","@/tmp/fr.bin","-D","/tmp/hh.txt","-o","/tmp/bb.bin",
               "-w","__C__%{http_code}|%{size_download}|%{http_version}|%{exitcode}","https://%s%s"%(h,path)]
            p=subprocess.run(a,capture_output=True,text=True,timeout=40)
            try: hdr=open("/tmp/hh.txt").read()
            except Exception: hdr=""
            try: body=open("/tmp/bb.bin","rb").read()
            except Exception: body=b""
            print("CURL %s%s -> %s err=%s"%(h,path,p.stdout.strip(),p.stderr.strip().replace("\n"," ")[:100]), flush=True)
            print("CURL HDR %s"%(hdr.replace("\r","").replace("\n"," || ")[:300]), flush=True)
            print("CURL BODY len=%d hex=%s txt=%r"%(len(body),body[:160].hex(),body[:160]), flush=True)
            time.sleep(0.4)
    print("DONE",flush=True)

main()
