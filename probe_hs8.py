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
def g(ip,sni,path="/",tmo=5.0,nb=260):
    t0=time.time(); r={'st':None,'sz':0,'cn':'','loc':'','body':'','err':''}
    try:
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        s=socket.create_connection((ip,443),tmo); s.settimeout(tmo)
        ss=ctx.wrap_socket(s,server_hostname=sni)
        try: r['cn']=cn_of(ss.getpeercert(binary_form=True))
        except Exception: pass
        ss.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n"%(path,sni,UA)).encode())
        d=b''
        while len(d)<60000:
            try: c=ss.recv(16384)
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
            r['sz']=len(b); r['loc']=hd.get('location','')[:100]
            r['body']=b[:nb].decode('utf8','replace').replace('\n',' ').replace('\r',' ')
    except Exception as e: r['err']=(type(e).__name__+':'+str(e))[:50]
    return r
H=["scim.circle.com","email.ic.circle.com","ic.circle.com","links.circle.com","go.circle.com","info.circle.com",
   "mail.circle.com","click.circle.com","t.circle.com","em.circle.com","email.circle.com","news.circle.com",
   "brand.circle.com","hub.circle.com","www.circle.com","api.circle.com","console.circle.com","app.circle.com",
   "sonarqube.circle.com","arc.circle.com"]
for ip in ("34.102.239.211","52.205.58.38","52.205.58.175","3.216.189.237"):
    for h in H:
        r=g(ip,h)
        ok=r['st'] is not None and not (r['sz']==19 and '404 page not found' in r['body']) and r['sz']>30
        print("T|%s|%s|st=%s|sz=%s|loc=%s|cn=%s|err=%s|%s|%s"%(ip,h,r['st'],r['sz'],r['loc'],r['cn'],r['err'],"**HIT**" if ok else "",r['body'][:160]),flush=True)
print("DONE")
