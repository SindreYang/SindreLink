"""Linux CI smoke: real frps/frpc TCP, UDP, relay and auto mode."""
import json, os, pathlib, secrets, socket, ssl, subprocess, tempfile, threading, time, urllib.request, http.cookiejar
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"sindrelink-ok")
    def log_message(self,*args): pass
def wait(fn, timeout=60):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            val=fn()
            if val: return val
        except (OSError, ValueError): pass
        time.sleep(1)
    raise RuntimeError("condition timed out")
def write(path,obj):
    path.write_text(json.dumps(obj))
def main():
    with tempfile.TemporaryDirectory() as temp:
        d=pathlib.Path(temp); cert=d/"cert.pem"; key=d/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        ctx=ssl.create_default_context(cafile=str(cert))
        opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        secret=secrets.token_hex(32); procs=[]
        def start(exe,cfg):
            proc=subprocess.Popen([exe,"-config",str(cfg)],start_new_session=True);procs.append(proc)
        def api(path,data=None):
            req=urllib.request.Request("https://127.0.0.1:18443/api/"+path,data=None if data is None else json.dumps(data).encode(),headers={"Content-Type":"application/json","X-Link-Request":"1"})
            with opener.open(req,timeout=4) as resp:return json.load(resp)
        backend=ThreadingHTTPServer(("127.0.0.1",18080),Handler);threading.Thread(target=backend.serve_forever,daemon=True).start()
        udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(("127.0.0.1",18081))
        def echo():
            while True:
                try:
                    data,addr=udp.recvfrom(65535);udp.sendto(data,addr)
                except OSError:return
        threading.Thread(target=echo,daemon=True).start()
        try:
            sp=d/"server.json";write(sp,{"Key":secret,"Host":"127.0.0.1","Listen":"127.0.0.1:18443","FRPPort":17000,"PluginAddr":"127.0.0.1:17002","TLSCert":str(cert),"TLSKey":str(key),"Data":str(d/"server"),"MinPort":21000,"MaxPort":21010,"FRPS":os.environ["FRPS"]})
            start(os.environ["LINK_SERVER"],sp)
            wait(lambda:api("login",{"Key":secret}))
            ids=[]
            for i in range(2):
                cp=d/f"client{i}.json";data=d/f"client{i}"
                write(cp,{"Server":"https://127.0.0.1:18443","Key":secret,"CA":str(cert),"FRPC":os.environ["FRPC"],"Data":str(data)})
                start(os.environ["LINK_CLIENT"],cp)
                identity=data/"identity.json"
                ids.append(wait(lambda:json.loads(identity.read_text()) if identity.exists() else None)["ID"])
            for mode,local,port,visitor in [("tcp",18080,21000,""),("udp",18081,21001,""),("relay",18080,18082,ids[1]),("auto",18080,18083,ids[1])]:
                api("tunnel",{"Name":mode,"Device":ids[0],"Visitor":visitor,"Mode":mode,"LocalIP":"127.0.0.1","LocalPort":local,"Port":port,"Enabled":True})
            def get(port):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}",timeout=3) as r:return r.read()==b"sindrelink-ok"
            for p in [21000,18082,18083]:
                wait(lambda:get(p));print("TCP connection OK",p,flush=True)
            def udp_check():
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                    s.settimeout(2);s.sendto(b"udp-ok",("127.0.0.1",21001));return s.recv(1024)==b"udp-ok"
            wait(udp_check);print("UDP connection OK",flush=True)
            # Auto path connectivity does not prove NAT punching / P2P.
        finally:
            import signal
            for proc in reversed(procs):
                try:os.killpg(proc.pid,signal.SIGTERM)
                except ProcessLookupError:pass
            for proc in procs:
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
            backend.shutdown();udp.close()
if __name__=="__main__":main()
