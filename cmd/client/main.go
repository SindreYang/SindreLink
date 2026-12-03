package main

import(
 "bytes";"context";"crypto/tls";"crypto/x509";"encoding/json";"errors";"flag";"fmt";"io";"log";"net/http";"net/url";"os";"os/signal";"path/filepath";"runtime";"strings";"time"
 l "github.com/SindreYang/SindreLink/internal/link"
)
func request(ctx context.Context,h *http.Client,base,path,key string,in,out any)error{
 b,e:=json.Marshal(in);if e!=nil{return e};r,e:=http.NewRequestWithContext(ctx,"POST",base+path,bytes.NewReader(b));if e!=nil{return e};r.Header.Set("Content-Type","application/json");r.Header.Set("Authorization","Bearer "+key)
 resp,e:=h.Do(r);if e!=nil{return e};defer resp.Body.Close();if resp.StatusCode==401{return errAuth};if resp.StatusCode!=200{return fmt.Errorf("HTTP %d",resp.StatusCode)};return json.NewDecoder(io.LimitReader(resp.Body,4<<20)).Decode(out)
}
var errAuth=errors.New("authorization rejected")
func main(){
 config:=flag.String("config","client.json","configuration file");flag.Parse()
 c:=l.AgentConfig{Data:"client-data",FRPC:"frpc"};if e:=l.Read(*config,&c);e!=nil{log.Fatal(e)}
 u,e:=url.Parse(c.Server);if e!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.RawQuery!=""||u.Fragment!=""||(u.Path!=""&&u.Path!="/"){log.Fatal("server must be HTTPS origin")}
 c.Server=strings.TrimRight(c.Server,"/")
 pool,e:=x509.SystemCertPool();if e!=nil||pool==nil{pool=x509.NewCertPool()};if c.CA!=""{b,e:=os.ReadFile(c.CA);if e!=nil||!pool.AppendCertsFromPEM(b){log.Fatal("invalid CA")}}
 h:=&http.Client{Timeout:12*time.Second,Transport:&http.Transport{TLSClientConfig:&tls.Config{RootCAs:pool,MinVersion:tls.VersionTLS12}},CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 ctx,cancel:=signal.NotifyContext(context.Background(),os.Interrupt);defer cancel()
 name,_:=os.Hostname();in:=l.SyncRequest{Name:name,OS:runtime.GOOS}
 identity:=filepath.Join(c.Data,"identity.json");var id l.Enrollment
 if e=l.Read(identity,&id);os.IsNotExist(e){if e=request(ctx,h,c.Server,"/api/enroll",c.Key,in,&id);e!=nil{log.Fatal(e)};if e=l.Save(identity,id);e!=nil{log.Fatal(e)}}else if e!=nil{log.Fatal(e)}
 in.ID=id.ID
 var proc l.Process;defer proc.Stop()
 path:=filepath.Join(c.Data,"frpc.json");version:=""
 for ctx.Err()==nil{
 var response l.SyncResponse
 e=request(ctx,h,c.Server,"/api/sync",id.Token,in,&response)
 if errors.Is(e,errAuth){proc.Stop();log.Print("device revoked; stop");return}
 if e==nil{
 if response.Version!=version||!proc.Running(){
 var data l.M
 if e=json.Unmarshal(response.Config,&data);e==nil{
 transport:=data["transport"].(map[string]any);tlsConf:=transport["tls"].(map[string]any)
 // Use system trust for HTTPS and an explicit CA file for FRP certificate verification.
 if c.CA!=""{tlsConf["trustedCaFile"]=c.CA}else{
 // Export system CA roots is not portable; require an explicit FRP trust bundle.
 e=errors.New("configure CA file for FRP TLS verification")
 }
 if e==nil{candidate:=path+".candidate.json";e=l.Save(candidate,data);if e==nil{e=l.Run(ctx,c.FRPC,"verify","-c",candidate)};if e==nil{e=l.Write(path,mustJSON(data))};os.Remove(candidate);if e==nil{e=proc.Start(ctx,c.FRPC,"-c",path)};if e==nil{version=response.Version}}
 }
 }
 }else{log.Print("sync:",e)}
 in.Applied=version
 if proc.Running(){in.Status="process running (proxy health not verified)"}else{in.Status="not running"}
 if e!=nil{log.Print(e);in.Status="sync/config error"}
 select{case<-ctx.Done():return;case<-time.After(5*time.Second):}
 }
}
func mustJSON(v any)[]byte{b,_:=json.MarshalIndent(v,"","  ");return b}
