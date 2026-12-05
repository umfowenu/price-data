import socket, ssl, time, subprocess, struct

HOSTS=["arctic.circle.com","arctic-staging.circle.com","pi.arctic.circle.com","pi.arctic-staging.circle.com"]
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

def sh(cmd,to=30):
    try:
        p=subprocess.run(cmd,shell=True,capture_output=True,text=True,timeout=to)
        return ((p.stdout or "")+(p.stderr or "")).strip()
    except Exception as e:
        return "EXC:"+str(e)

def h2_headers_frame(host):
    hb=b"\x82\x87\x84"
    hval=host.encode()
    hb+=b"\x41"+bytes([len(hval)])+hval
    return b"\x00\x00"+struct.pack("!H",len(hb))+b"\x01\x05\x00\x00\x00\x01"+hb

def h2_try(host,ip,wait=8.0):
    ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    try: ctx.set_alpn_protocols(["h2","http/1.1"])
    except Exception: pass
    try:
        t0=time.time(); s=socket.create_connection((ip,443),timeout=6); ss=ctx.wrap_socket(s,server_hostname=host)
    except Exception as e:
        return "CONNFAIL %s:%s"%(type(e).__name__,str(e)[:70])
    alpn=ss.selected_alpn_protocol(); ver=ss.version()
    ss.settimeout(wait); payload=(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"+h2_headers_frame(host)+b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")
    try:
        ss.sendall(payload); data=b""
        while True:
            b=ss.recv(8192)
            if not b: break
            data+=b
        return "ver=%s alpn=%s EOF@%.2f len=%d hex=%s txt=%r"%(ver,alpn,time.time()-t0,len(data),data[:160].hex(),data[:160])
    except socket.timeout:
        return "ver=%s alpn=%s STILL-OPEN@%.1fs len=0"%(ver,alpn,time.time()-t0)
    except Exception as e:
        return "ver=%s alpn=%s ERR %s@%.2f"%(ver,alpn,type(e).__name__,time.time()-t0)
    finally:
        try: ss.close()
        except: pass

def timing_case(label, ip, host, idle=0.0, wait=12.0, payload=b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n"):
    ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    try:
        t0=time.time(); s=socket.create_connection((ip,443),timeout=6); ss=ctx.wrap_socket(s,server_hostname=host)
    except Exception as e:
        return "%s CONNFAIL %s"%(label,type(e).__name__)
    hs=time.time()-t0; ss.settimeout(wait)
    try:
        if idle: time.sleep(idle)
        if payload: 
            try: ss.sendall(payload % host.encode() if b"%s" in payload else payload)
            except Exception as e: return "%s hs=%.2f SEND-FAIL %s@%.2f"%(label,hs,type(e).__name__,time.time()-t0)
        d=b""
        while True:
            b=ss.recv(8192)
            if not b: break
            d+=b
        return "%s hs=%.2f EOF@%.2f len=%d %r"%(label,hs,time.time()-t0,len(d),d[:80])
    except socket.timeout:
        return "%s hs=%.2f STILL-OPEN(%.0fs)"%(label,hs,wait)
    except Exception as e:
        return "%s hs=%.2f ERR %s@%.2f"%(label,hs,type(e).__name__,time.time()-t0)
    finally:
        try: ss.close()
        except: pass

print("PUBIP", sh("curl -sS -m10 https://ifconfig.me/ip"), flush=True)
print("OPENSSL", sh("openssl version"), flush=True)

for h in HOSTS:
    try: ip=socket.gethostbyname(h)
    except Exception as e: ip="DNSFAIL"
    print("\n===== %s (%s)"%(h,ip), flush=True)
    # full cert text (verified) - gives SANs, validity, issuer
    cert=sh("echo | timeout 15 openssl s_client -connect %s:443 -servername %s -showcerts 2>/dev/null | openssl x509 -noout -subject -issuer -dates -serial -ext subjectAltName,keyUsage,extendedKeyUsage 2>/dev/null"%(ip,h))
    print("CERT[\n%s\n]"%cert, flush=True)
    chain=sh("echo | timeout 15 openssl s_client -connect %s:443 -servername %s -showcerts 2>/dev/null | grep -E '^ *[0-9] s:|^ *i:|^ *[0-9]+ s:' | head -6"%(ip,h))
    print("CHAIN: %s"%chain.replace("\n"," | "), flush=True)
    # state machine: does peer send close_notify (clean) or abrupt?
    st=sh("echo -e 'GET / HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n' | timeout 14 openssl s_client -connect %s:443 -servername %s -state -quiet 2>&1 | tail -8"%(h,ip,h))
    print("S_CLIENT_STATE: %s"%st.replace("\n"," | ")[:400], flush=True)
    # TLS versions
    for v in ["-tls1_3","-tls1_2","-tls1_1","-tls1"]:
        o=sh("echo | timeout 10 openssl s_client %s -connect %s:443 -servername %s 2>&1 | grep -E 'Protocol *:|alert|no protocols available|handshake failure|New, TLS' | head -2"%(v,ip,h))
        print("  %s: %s"%(v, o.replace("\n"," | ")[:160] if o else "(empty)"), flush=True)
    print("H2-FRAMES: "+h2_try(h,ip), flush=True)
    print("TLST1.1-sec: "+timing_case("t11",ip,h,wait=6.0), flush=True)

# mTLS test: generate self-signed client cert locally and retry (only for arctic prod)
sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj '/CN=probe' 2>/dev/null")
ip=socket.gethostbyname("arctic.circle.com")
o=sh("echo -e 'GET / HTTP/1.1\\r\\nHost: arctic.circle.com\\r\\n\\r\\n' | timeout 15 openssl s_client -connect %s:443 -servername arctic.circle.com -cert /tmp/c.pem -key /tmp/k.pem -state 2>&1 | tail -10"%ip)
print("\nMTLS-WITH-CLIENTCERT: %s"%o.replace("\n"," | ")[:600], flush=True)

# port 80 and raw tcp on 443
for h in ["arctic.circle.com","arctic-staging.circle.com"]:
    ip=socket.gethostbyname(h)
    o=sh("curl -sS -m 8 -A '%s' -D - http://%s/ -o /tmp/p80.bin 2>&1 | head -8; echo BODY=$(head -c 120 /tmp/p80.bin | tr -d '\\n')"%(UA,ip))
    print("PORT80 %s: %s"%(h,o.replace("\n"," | ")[:300]), flush=True)
    print("RAWTCP443 %s: %s"%(h,timing_case("raw",ip,h,wait=7.0,payload=b"GET / HTTP/1.0\r\n\r\n")), flush=True)

# port matrix (TCP connect only)
for h in ["arctic.circle.com","arctic-staging.circle.com"]:
    ip=socket.gethostbyname(h); res=[]
    for p in [22,80,443,8080,8443,9090,10340,10350,50051]:
        t0=time.time()
        try:
            s=socket.create_connection((ip,p),timeout=3.0); s.close(); res.append("%d:open(%.1f)"%(p,time.time()-t0))
        except Exception as e:
            res.append("%d:%s"%(p,type(e).__name__))
    print("PORTS %s: %s"%(h," ".join(res)), flush=True)
print("DONE", flush=True)
