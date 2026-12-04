package link

import "encoding/json"

type M = map[string]any
func FRPS(c ServerConfig,pluginPath string) M {
 return M{"bindPort":c.FRPPort,"auth":M{"method":"token","token":Secret(c.Key,"frp-data")},"transport":M{"tls":M{"force":true,"certFile":c.TLSCert,"keyFile":c.TLSKey}},"allowPorts":[]M{{"start":c.MinPort,"end":c.MaxPort}},"httpPlugins":[]M{{"name":"sindrelink","addr":c.PluginAddr,"path":pluginPath,"ops":[]string{"Login","NewProxy","Ping","NewWorkConn","NewUserConn"}}}}
}
func FRPC(c ServerConfig,s State,id,token string) (json.RawMessage,error) {
 proxies,visitors:=[]M{},[]M{}
 for _,t:=range s.Tunnels {
 if !t.Enabled||s.Devices[t.Device].Revoked||(t.Visitor!=""&&s.Devices[t.Visitor].Revoked){continue}
 secret:=Secret(c.Key,"tunnel:"+t.ID)
 addProxy:=func(typ string){p:=M{"name":t.ID+"-"+typ,"type":typ,"localIP":t.LocalIP,"localPort":t.LocalPort};if typ=="tcp"||typ=="udp"{p["remotePort"]=t.Port}else{p["secretKey"]=secret};proxies=append(proxies,p)}
 addVisitor:=func(typ string,port int) M {v:=M{"name":t.ID+"-"+typ+"-visitor","type":typ,"serverName":t.ID+"-"+typ,"secretKey":secret,"bindAddr":"127.0.0.1","bindPort":port};visitors=append(visitors,v);return v}
 if t.Device==id {switch t.Mode{case "tcp","udp":addProxy(t.Mode);case "auto":addProxy("xtcp");addProxy("stcp");case "p2p":addProxy("xtcp");case "relay":addProxy("stcp")}}
 if t.Visitor==id {switch t.Mode{case "auto":addVisitor("stcp",-1);v:=addVisitor("xtcp",t.Port);v["keepTunnelOpen"]=true;v["fallbackTo"]=t.ID+"-stcp-visitor";v["fallbackTimeoutMs"]=1000;case "p2p":addVisitor("xtcp",t.Port)["keepTunnelOpen"]=true;case "relay":addVisitor("stcp",t.Port)}}
 }
 // Stable ordering ensures unchanged settings do not restart clients.
 sortMaps(proxies);sortMaps(visitors)
 return json.Marshal(M{"serverAddr":c.Host,"serverPort":c.FRPPort,"loginFailExit":false,"auth":M{"method":"token","token":Secret(c.Key,"frp-data")},"transport":M{"tls":M{"enable":true,"serverName":c.Host}},"metadatas":M{"device":id,"token":token},"proxies":proxies,"visitors":visitors})
}
func sortMaps(a []M){for i:=1;i<len(a);i++{for j:=i;j>0&&a[j]["name"].(string)<a[j-1]["name"].(string);j--{a[j],a[j-1]=a[j-1],a[j]}}}
func AllowedProxy(s State,id,name,typ string,port int) bool {
 for _,t:=range s.Tunnels{if !t.Enabled||t.Device!=id||(t.Visitor!=""&&s.Devices[t.Visitor].Revoked){continue};if name!=t.ID+"-"+typ{continue};switch typ{case "tcp","udp":return t.Mode==typ&&t.Port==port;case "xtcp":return t.Mode=="auto"||t.Mode=="p2p";case "stcp":return t.Mode=="auto"||t.Mode=="relay"}}
 return false
}
