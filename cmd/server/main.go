package main

import(
 "context";"crypto/tls";"embed";"encoding/json";"errors";"flag";"fmt";"io/fs";"log";"net";"net/http";"os";"os/signal";"path/filepath";"strings";"sync";"time";"sort"
 l "github.com/SindreYang/SindreLink/internal/link"
 "github.com/SindreYang/SindreLink/internal/mesh"
)
//go:embed web/*
var assets embed.FS
type app struct{ mu sync.Mutex; cfg l.ServerConfig; state l.State; sessions map[string]time.Time; caddy l.Process; ctx context.Context; mesh *meshEnrollment }
func send(w http.ResponseWriter,v any){w.Header().Set("Content-Type","application/json");w.Header().Set("Cache-Control","no-store");json.NewEncoder(w).Encode(v)}
func fail(w http.ResponseWriter,e error){http.Error(w,e.Error(),400)}
func decode(w http.ResponseWriter,r *http.Request,v any)error{return json.NewDecoder(http.MaxBytesReader(w,r.Body,1<<20)).Decode(v)}
func auth(r *http.Request)string{return strings.TrimPrefix(r.Header.Get("Authorization"),"Bearer ")}
func (a *app) admin(r *http.Request)bool { c,e:=r.Cookie("link_session");return e==nil&&a.sessions[c.Value].After(time.Now()) }
func (a *app) save(s l.State)error{if e:=l.Save(filepath.Join(a.cfg.Data,"state.json"),s);e!=nil{return e};a.state=s;return nil}
func clone(s l.State)l.State{b,_:=json.Marshal(s);v:=l.NewState();json.Unmarshal(b,&v);return v}
func (a *app) device(id,token string)bool{d,ok:=a.state.Devices[id];return ok&&!d.Revoked&&l.Equal(d.TokenHash,l.Secret(a.cfg.Key,"device:"+token))}
func (a *app) api(w http.ResponseWriter,r *http.Request){
 a.mu.Lock();defer a.mu.Unlock()
 if r.Method=="POST"&&r.URL.Path=="/api/login"{
 var in struct{Key string};if decode(w,r,&in)!=nil||!l.Equal(in.Key,a.cfg.Key){http.Error(w,"invalid key",401);return}
 for k,t:=range a.sessions{if t.Before(time.Now()){delete(a.sessions,k)}}
 token,e:=l.Random();if e!=nil{fail(w,e);return};a.sessions[token]=time.Now().Add(12*time.Hour)
 http.SetCookie(w,&http.Cookie{Name:"link_session",Value:token,Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteStrictMode,MaxAge:43200});send(w,l.M{"ok":true});return
 }
 if r.Method=="POST"&&r.URL.Path=="/api/enroll"{
 if !l.Equal(auth(r),a.cfg.Key){http.Error(w,"unauthorized",401);return}
 var in l.SyncRequest;if e:=decode(w,r,&in);e!=nil{fail(w,e);return};if len(in.Name)>100||len(in.OS)>100{fail(w,errors.New("invalid device"));return}
 id,e:=l.Random();if e!=nil{fail(w,e);return};token,e:=l.Random();if e!=nil{fail(w,e);return}
 s:=clone(a.state);s.Devices[id]=l.Device{ID:id,Name:in.Name,OS:in.OS,TokenHash:l.Secret(a.cfg.Key,"device:"+token),LastSeen:time.Now()}
 if e=a.save(s);e!=nil{fail(w,e);return};send(w,l.Enrollment{ID:id,Token:token});return
 }
 if r.Method=="POST"&&r.URL.Path=="/api/sync"{
 var in l.SyncRequest;if e:=decode(w,r,&in);e!=nil{fail(w,e);return};if !a.device(in.ID,auth(r)){http.Error(w,"revoked or unauthorized",401);return}
 d:=a.state.Devices[in.ID];d.LastSeen=time.Now();d.Applied=in.Applied;d.LatencyMS=in.LatencyMS;if len(in.Status)<300{d.Status=in.Status};a.state.Devices[in.ID]=d
 cfg,e:=l.FRPC(a.cfg,a.state,in.ID,auth(r));if e!=nil{fail(w,e);return};send(w,l.SyncResponse{Config:cfg,Version:l.Hash(string(cfg))});return
 }
 if !a.admin(r){http.Error(w,"unauthorized",401);return}
 if r.Method!="GET"&&r.Header.Get("X-Link-Request")!="1"{http.Error(w,"invalid request",403);return}
 if r.Method=="POST"&&r.URL.Path=="/api/logout"{c,_:=r.Cookie("link_session");delete(a.sessions,c.Value);http.SetCookie(w,&http.Cookie{Name:"link_session",Value:"",Path:"/",MaxAge:-1,Secure:true,HttpOnly:true});send(w,l.M{"ok":true});return}
 if r.Method=="GET"&&(r.URL.Path=="/api/state"||r.URL.Path=="/api/backup"){s:=clone(a.state);for id,d:=range s.Devices{d.TokenHash="";s.Devices[id]=d};send(w,s);return}
 s:=clone(a.state)
 switch {
 case r.Method=="POST"&&r.URL.Path=="/api/restore":
 var restored l.State;if e:=decode(w,r,&restored);e!=nil{fail(w,e);return}
 if restored.Tunnels==nil||restored.Sites==nil{fail(w,errors.New("invalid backup"));return}
 s.Tunnels=restored.Tunnels;s.Sites=restored.Sites
 for id,t:=range s.Tunnels{if id!=t.ID{fail(w,errors.New("invalid tunnel id"));return};if e:=l.ValidateTunnel(s,t,a.cfg.MinPort,a.cfg.MaxPort);e!=nil{fail(w,e);return}}
 for id,x:=range s.Sites{if id!=x.ID{fail(w,errors.New("invalid website id"));return};if e:=l.ValidateSite(s,x);e!=nil{fail(w,e);return}}
 case r.Method=="POST"&&r.URL.Path=="/api/tunnel":
 var t l.Tunnel;if e:=decode(w,r,&t);e!=nil{fail(w,e);return};if t.ID==""{t.ID,_=l.Random()};if t.LocalIP==""{t.LocalIP="127.0.0.1"};if t.Port==0&&(t.Mode=="tcp"||t.Mode=="udp"){for p:=a.cfg.MinPort;p<=a.cfg.MaxPort;p++{t.Port=p;if l.ValidateTunnel(s,t,a.cfg.MinPort,a.cfg.MaxPort)==nil{break};t.Port=0}}
 if e:=l.ValidateTunnel(s,t,a.cfg.MinPort,a.cfg.MaxPort);e!=nil{fail(w,e);return};s.Tunnels[t.ID]=t
 case r.Method=="DELETE"&&strings.HasPrefix(r.URL.Path,"/api/tunnel/"):delete(s.Tunnels,strings.TrimPrefix(r.URL.Path,"/api/tunnel/"))
 case r.Method=="POST"&&r.URL.Path=="/api/site":
 var x l.Site;if e:=decode(w,r,&x);e!=nil{fail(w,e);return};if x.ID==""{x.ID,_=l.Random()};x.Domain=strings.ToLower(x.Domain);if e:=l.ValidateSite(s,x);e!=nil{fail(w,e);return};s.Sites[x.ID]=x
 case r.Method=="DELETE"&&strings.HasPrefix(r.URL.Path,"/api/site/"):delete(s.Sites,strings.TrimPrefix(r.URL.Path,"/api/site/"))
 case r.Method=="POST"&&strings.HasPrefix(r.URL.Path,"/api/revoke/"):
 id:=strings.TrimPrefix(r.URL.Path,"/api/revoke/");d,ok:=s.Devices[id];if !ok{http.NotFound(w,r);return};d.Revoked=true;s.Devices[id]=d
 default:http.NotFound(w,r);return
 }
 old:=a.state
 if (strings.HasPrefix(r.URL.Path,"/api/site")||r.URL.Path=="/api/restore"){if e:=a.applySites(s);e!=nil{fail(w,e);return}}
 if e:=a.save(s);e!=nil{if (strings.HasPrefix(r.URL.Path,"/api/site")||r.URL.Path=="/api/restore"){_ = a.applySites(old)};fail(w,e);return};log.Print("management change: ",r.Method," ",r.URL.Path);send(w,l.M{"ok":true})
}
func(a *app) plugin(w http.ResponseWriter,r *http.Request){
 a.mu.Lock();defer a.mu.Unlock()
 var in struct{Content struct{Metas map[string]string;User struct{Metas map[string]string};ProxyName string `json:"proxy_name"`;ProxyType string `json:"proxy_type"`;RemotePort int `json:"remote_port"`;Group string}}
 if e:=decode(w,r,&in);e!=nil{fail(w,e);return}
 c:=in.Content;m:=c.User.Metas;op:=r.URL.Query().Get("op");if op=="Login"{m=c.Metas}
 ok:=a.device(m["device"],m["token"])
 if op=="NewProxy"{ok=ok&&c.Group==""&&l.AllowedProxy(a.state,m["device"],c.ProxyName,c.ProxyType,c.RemotePort)}
 send(w,l.M{"reject":!ok,"unchange":ok,"reject_reason":"device or proxy not authorized"})
}
func(a *app) applySites(s l.State)error{
 if a.cfg.Caddy==""{if len(s.Sites)==0{return nil};return errors.New("Caddy executable not configured")}
 enabled:=0;for _,x:=range s.Sites{if x.Enabled{enabled++}};if enabled==0{a.caddy.Stop();return nil}
 var b strings.Builder;b.WriteString("{\n admin 127.0.0.1:2019\n}\n")
 keys:=[]string{};for k:=range s.Sites{keys=append(keys,k)};sort.Strings(keys)
 for _,k:=range keys{x:=s.Sites[k];if !x.Enabled{continue};if e:=l.ValidateSite(s,x);e!=nil{return e};fmt.Fprintf(&b,"%s {\n",x.Domain);if x.AllowCIDRs!=""{fmt.Fprintf(&b," @denied not remote_ip %s\n respond @denied 403\n",strings.Join(strings.Fields(x.AllowCIDRs)," "))};if x.PasswordHash!=""{fmt.Fprintf(&b," basic_auth {\n link %s\n }\n",x.PasswordHash)};fmt.Fprintf(&b," reverse_proxy %s\n log\n}\n",x.Upstream)}
 path:=filepath.Join(a.cfg.Data,"Caddyfile");if e:=l.Write(path,[]byte(b.String()));e!=nil{return e}
 if e:=l.Run(a.ctx,a.cfg.Caddy,"validate","--config",path,"--adapter","caddyfile");e!=nil{return e}
 if a.caddy.Running(){return l.Run(a.ctx,a.cfg.Caddy,"reload","--config",path,"--adapter","caddyfile","--address","127.0.0.1:2019")}
 return a.caddy.Start(a.ctx,a.cfg.Caddy,"run","--config",path,"--adapter","caddyfile")
}
func main(){
 config:=flag.String("config","server.json","configuration file");flag.Parse()
 c:=l.ServerConfig{Listen:":8443",FRPPort:7000,Data:"data",FRPS:"frps",PluginAddr:"127.0.0.1:17001",MinPort:20000,MaxPort:29999}
 if e:=l.Read(*config,&c);e!=nil{log.Fatal(e)}
 if len(c.Key)<32||strings.HasPrefix(c.Key,"REPLACE_")||c.Host==""||c.TLSCert==""||c.TLSKey==""||!l.Port(c.FRPPort)||!l.Port(c.MinPort)||!l.Port(c.MaxPort)||c.MinPort>c.MaxPort{log.Fatal("configure host, strong key (>=32 characters), TLS files and ports")}
 h,_,e:=net.SplitHostPort(c.PluginAddr);if e!=nil||h!="127.0.0.1"{log.Fatal("plugin must bind loopback")}
 if _,e:=tls.LoadX509KeyPair(c.TLSCert,c.TLSKey);e!=nil{log.Fatal(e)}
 ctx,cancel:=signal.NotifyContext(context.Background(),os.Interrupt);defer cancel()
 a:=&app{cfg:c,state:l.NewState(),sessions:map[string]time.Time{},ctx:ctx}
 if origin,key:=os.Getenv("SINDRELINK_MESH_ORIGIN"),os.Getenv("SINDRELINK_MESH_API_KEY");origin!=""||key!=""{
  provider,err:=mesh.NewHeadscale(origin,key,nil);if err!=nil{log.Fatal(err)}
  a.mesh=&meshEnrollment{invites:mesh.NewInvites(),provider:provider}
 }
 if e:=l.Read(filepath.Join(c.Data,"state.json"),&a.state);e!=nil&&!os.IsNotExist(e){log.Fatal(e)}
 if a.state.Devices==nil||a.state.Tunnels==nil||a.state.Sites==nil{log.Fatal("invalid state")}
 pluginPath:="/"+l.Secret(c.Key,"plugin")
 pm:=http.NewServeMux();pm.HandleFunc(pluginPath,a.plugin)
 pl,e:=net.Listen("tcp",c.PluginAddr);if e!=nil{log.Fatal(e)};ps:=&http.Server{Handler:pm,ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:10*time.Second};defer ps.Close();go ps.Serve(pl)
 fp:=filepath.Join(c.Data,"frps.json");if e=l.Save(fp,l.FRPS(c,pluginPath));e!=nil{log.Fatal(e)}
 var frp l.Process;if e=frp.Start(ctx,c.FRPS,"-c",fp);e!=nil{log.Fatal(e)};defer frp.Stop()
 if e=a.applySites(a.state);e!=nil{log.Print("website startup:",e)};defer a.caddy.Stop()
 mux:=http.NewServeMux();mux.HandleFunc("/api/",a.api);mux.HandleFunc("/api/mesh/",a.meshAPI);web,_:=fs.Sub(assets,"web");mux.Handle("/",http.FileServer(http.FS(web)))
 srv:=&http.Server{Addr:c.Listen,Handler:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("X-Frame-Options","DENY");w.Header().Set("Referrer-Policy","no-referrer");w.Header().Set("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'");mux.ServeHTTP(w,r)}),ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,WriteTimeout:30*time.Second,MaxHeaderBytes:16384}
 go func(){<-ctx.Done();srv.Close()}()
 go func(){t:=time.NewTicker(5*time.Second);defer t.Stop();for{select{case<-ctx.Done():return;case<-t.C:if !frp.Running(){if e:=frp.Start(ctx,c.FRPS,"-c",fp);e!=nil{log.Print(e)}}}}}()
 log.Print("management listening ",c.Listen)
 if e=srv.ListenAndServeTLS(c.TLSCert,c.TLSKey);e!=nil&&e!=http.ErrServerClosed{log.Print(e)}

}
