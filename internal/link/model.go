package link

import (
 "crypto/rand"
 "crypto/sha256"
 "crypto/hmac"
 "crypto/subtle"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "net"
 "regexp"
 "strings"
 "time"
)

type Device struct { ID string; Name string; OS string; LastSeen time.Time; TokenHash string `json:"TokenHash,omitempty"`; Applied string; Status string; LatencyMS int64; Revoked bool }
type Tunnel struct { ID string; Name string; Device string; Visitor string; Mode string; LocalIP string; LocalPort int; Port int; Enabled bool }
type Site struct { ID string; Domain string; Upstream string; Enabled bool; PasswordHash string; AllowCIDRs string }
type State struct { Devices map[string]Device; Tunnels map[string]Tunnel; Sites map[string]Site }
type ServerConfig struct { Key string; Host string; Listen string; FRPPort int; TLSCert string; TLSKey string; Data string; FRPS string; Caddy string; PluginAddr string; MinPort int; MaxPort int }
type AgentConfig struct { Server string; Key string; Data string; FRPC string; CA string }
type Enrollment struct { ID string; Token string }
type SyncRequest struct { ID string; Name string; OS string; Applied string; Status string; LatencyMS int64 }
type SyncResponse struct { Config json.RawMessage; Version string }
func NewState() State { return State{map[string]Device{},map[string]Tunnel{},map[string]Site{}} }
func Random() (string,error) { b:=make([]byte,32); _,e:=rand.Read(b); return hex.EncodeToString(b),e }
func Hash(s string) string { h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:]) }
func Secret(key,label string) string { h:=hmac.New(sha256.New,[]byte(key));h.Write([]byte(label));return hex.EncodeToString(h.Sum(nil)) }
func Equal(a,b string) bool { return subtle.ConstantTimeCompare([]byte(a),[]byte(b))==1 }
func Save(path string,v any) error { b,e:=json.MarshalIndent(v,"","  ");if e!=nil{return e};return Write(path,b) }
func Write(path string,b []byte) error {
 if e:=os.MkdirAll(filepath.Dir(path),0700);e!=nil{return e}
 f,e:=os.CreateTemp(filepath.Dir(path),".link-");if e!=nil{return e};defer os.Remove(f.Name())
 if _,e=f.Write(b);e!=nil{f.Close();return e};if e=f.Sync();e!=nil{f.Close();return e};if e=f.Close();e!=nil{return e};return os.Rename(f.Name(),path)
}
func Read(path string,v any) error { b,e:=os.ReadFile(path);if e!=nil{return e};return json.Unmarshal(b,v) }
func Port(p int) bool {return p>0&&p<=65535}
var identifier=regexp.MustCompile("^[a-f0-9]{64}$")
func ID(s string) bool{return identifier.MatchString(s)}
func ValidateTunnel(s State,t Tunnel,min,max int) error {
 if ((t.Mode=="tcp"||t.Mode=="udp")&&t.Visitor!="")||!ID(t.ID)||strings.TrimSpace(t.Name)==""||len(t.Name)>100||!Port(t.LocalPort)||net.ParseIP(t.LocalIP)==nil{return fmt.Errorf("invalid tunnel")}
 d,ok:=s.Devices[t.Device];if !ok||d.Revoked{return fmt.Errorf("unknown target device")}
 switch t.Mode {
 case "tcp","udp":if t.Port<min||t.Port>max{return fmt.Errorf("port outside configured range")}
 case "auto","p2p","relay":
 v,ok:=s.Devices[t.Visitor];if !ok||v.Revoked||t.Device==t.Visitor||!Port(t.Port){return fmt.Errorf("invalid visitor")}
 default:return fmt.Errorf("invalid mode")
 }
 for id,x:=range s.Tunnels { if id==t.ID||!x.Enabled||!t.Enabled{continue}; if x.Port==t.Port&&((x.Mode==t.Mode&&(t.Mode=="tcp"||t.Mode=="udp"))||(x.Visitor!=""&&x.Visitor==t.Visitor&&t.Visitor!="")){return fmt.Errorf("port already assigned")} }
 return nil
}
var domainRE=regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
func ValidateSite(s State,x Site) error {
 if !ID(x.ID)||len(x.Domain)>253||!domainRE.MatchString(x.Domain){return fmt.Errorf("invalid domain")}
 host,p,e:=net.SplitHostPort(x.Upstream);if e!=nil||!regexp.MustCompile("^[0-9]{1,5}$").MatchString(p)||host==""{return fmt.Errorf("upstream must be host:port")}
 if net.ParseIP(host)==nil&&!domainRE.MatchString(host)&&host!="localhost"{return fmt.Errorf("invalid upstream host")}
 if port,err:=net.LookupPort("tcp",p);err!=nil||!Port(port){return fmt.Errorf("invalid upstream port")}
 if x.PasswordHash!=""&&!regexp.MustCompile("^\\$2[aby]\\$[0-9]{2}\\$[./A-Za-z0-9]{53}$").MatchString(x.PasswordHash){return fmt.Errorf("invalid bcrypt password hash")}
 for _,ip:=range strings.Fields(x.AllowCIDRs){if net.ParseIP(ip)==nil{if _,_,err:=net.ParseCIDR(ip);err!=nil{return fmt.Errorf("invalid allowed IP/CIDR")}}}
 for id,v:=range s.Sites{if id!=x.ID&&v.Domain==x.Domain{return fmt.Errorf("domain already exists")}}
 return nil
}
