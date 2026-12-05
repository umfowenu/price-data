import socket, ssl, tempfile, os, time, threading, queue
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
HOSTS=["prod-argocd.circle.internal","argocd.circle.internal","sonarqube.circle.internal","prod-sonarqube.circle.internal",
"microvm.circle.internal","chatai.circle.internal","grafana.circle.internal","vault.circle.internal","retool.circle.internal",
"lens.circle.internal","custody.circle.internal","radius.circle.internal","superset.circle.internal","verifier.circle.internal",
"pi-eks-platform.circle.internal","pi.circle.internal","api.circle.internal","console.circle.internal","ledger.circle.internal",
"signer.circle.internal","settlement.circle.internal","attester.circle.internal","tokenizer.circle.internal","consumer.circle.internal",
"wallet.circle.internal","treasury.circle.internal","analytics.circle.internal","datahub.circle.internal","trino.circle.internal",
"airflow.circle.internal","sonarqube.sonarqube.svc.cluster.local","argocd.argocd.svc.cluster.local","microvm.microvm.svc.cluster.local"]
IPS=["3.212.0.93","3.229.28.179","18.232.192.50"]
def cn_of(der):
    try:
        pem=ssl.DER_cert_to_PEM_cert(der); fn=tempfile.mktemp(); open(fn,'w').write(pem)
        d=ssl._ssl._test_decode_cert(fn); os.unlink(fn)
        for t in d.get('subject',()):
            for k,v in t:
                if k=='commonName': return v
    except Exception: pass
    return ''
def g(ip,sni,tmo=4.0,nb=200):
    r={'st':None,'sz':0,'cn':'','loc':'','body':'','err':''}
    try:
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        s=socket.create_connection((ip,443),tmo); s.settimeout(tmo)
        ss=ctx.wrap_socket(s,server_hostname=sni)
        try: r['cn']=cn_of(ss.getpeercert(binary_form=True))
        except Exception: pass
        ss.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n"%(sni,UA)).encode())
        d=b''
        while len(d)<40000:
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
            r['sz']=len(b); r['loc']=hd.get('location','')[:80]
            r['body']=b[:nb].decode('utf8','replace').replace('\n',' ').replace('\r',' ')
    except Exception as e: r['err']=(type(e).__name__+':'+str(e))[:40]
    return r
q=queue.Queue()
for ip in IPS:
    for h in HOSTS: q.put((ip,h))
lock=threading.Lock(); nh=0
def w():
    global nh
    while True:
        try: ip,h=q.get_nowait()
        except Exception: return
        r=g(ip,h)
        ok=r['st'] is not None and not (r['sz']==21 and 'default backend' in r['body']) and r['sz']>40
        with lock:
            if ok: nh+=1
            print("I|%s|%s|st=%s|sz=%s|loc=%s|cn=%s|err=%s|%s|%s"%(ip,h,r['st'],r['sz'],r['loc'],r['cn'],r['err'],"**HIT**" if ok else "",r['body'][:150]),flush=True)
ths=[threading.Thread(target=w) for _ in range(6)]
[t.start() for t in ths]; [t.join() for t in ths]
print("TOTALREQ %d HITS %d"%(q.qsize()+len(IPS)*len(HOSTS),nh))
print("DONE")
