import socket, ssl, tempfile, os, time
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
def cn_of(der):
    try:
        pem=ssl.DER_cert_to_PEM_cert(der); fn=tempfile.mktemp(); open(fn,'w').write(pem)
        d=ssl._ssl._test_decode_cert(fn); os.unlink(fn)
        for t in d.get('subject',()):
            for k,v in t:
                if k=='commonName': return v
    except Exception: pass
    return ''
def g(ip,sni,path,tmo=5.0,nb=500):
    t0=time.time(); r={'st':None,'sz':0,'cn':'','loc':'','body':'','err':''}
    try:
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        s=socket.create_connection((ip,443),tmo); s.settimeout(tmo)
        ss=ctx.wrap_socket(s,server_hostname=sni)
        try: r['cn']=cn_of(ss.getpeercert(binary_form=True))
        except Exception: pass
        ss.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n"%(path,sni,UA)).encode())
        d=b''
        while len(d)<120000:
            try: c=ss.recv(32768)
            except socket.timeout: break
            if not c: break
            d+=c
        ss.close()
        if not d: r['err']='EMPTY'
        else:
            h,_,b=d.partition(b'\r\n\r\n'); L=h.decode('latin1').split('\r\n')
            if L[0].startswith('HTTP/'):
                p=L[0].split(); r['st']=int(p[1]) if p[1].isdigit() else None
            hd={}
            for ln in L[1:]:
                if ':' in ln:
                    k,v=ln.split(':',1); hd[k.strip().lower()]=v.strip()
            if hd.get('transfer-encoding','').lower()=='chunked':
                try:
                    out=b'';i=0
                    while True:
                        j=b.find(b'\r\n',i)
                        if j<0: break
                        n=int(b[i:j].split(b';')[0],16)
                        if n==0: break
                        out+=b[j+2:j+2+n]; i=j+4+n
                    b=out
                except Exception: pass
            r['sz']=len(b); r['loc']=hd.get('location','')[:120]
            r['body']=b[:nb].decode('utf8','replace').replace('\n',' ').replace('\r',' ')
    except Exception as e: r['err']=(type(e).__name__+':'+str(e))[:60]
    r['ms']=int((time.time()-t0)*1000)
    return r
for ip in ("3.229.28.179","3.226.79.75","3.222.252.101"):
    for h,p in [("sonarqube.circle.com","/api/server/version"),("sonarqube.circle.com","/api/system/status"),
                ("sonarqube.circle.com","/api/authentication/validate"),
                ("microvm.circle.com","/api/v1/sandboxes"),("microvm.circle.com","/api/health"),
                ("microvm.circle.com","/api/auth/csrf")]:
        r=g(ip,h,p)
        print("R|%s|%s|%s|st=%s|sz=%s|loc=%s|cn=%s|err=%s|%s"%(ip,h,p,r['st'],r['sz'],r['loc'],r['cn'],r['err'],r['body'][:300]),flush=True)
print("DONE")
