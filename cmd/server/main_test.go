package main
import("encoding/json";"net/http";"net/http/httptest";"strings";"testing";"time";l "github.com/SindreYang/SindreLink/internal/link")
func TestManagementAndDevice(t *testing.T){
 a:=&app{cfg:l.ServerConfig{Key:strings.Repeat("k",40),Data:t.TempDir(),Host:"localhost",FRPPort:7000,MinPort:20000,MaxPort:29999},state:l.NewState(),sessions:map[string]time.Time{}}
 call:=func(method,path,body,key string,c *http.Cookie,csrf bool)*httptest.ResponseRecorder{r:=httptest.NewRequest(method,path,strings.NewReader(body));if key!=""{r.Header.Set("Authorization","Bearer "+key)};if c!=nil{r.AddCookie(c)};if csrf{r.Header.Set("X-Link-Request","1")};w:=httptest.NewRecorder();a.api(w,r);return w}
 if w:=call("GET","/api/state","","",nil,false);w.Code!=401{t.Fatal(w.Code)}
 w:=call("POST","/api/login",`{"Key":"bad"}`,"",nil,false);if w.Code!=401{t.Fatal(w.Code)}
 w=call("POST","/api/login",`{"Key":"`+a.cfg.Key+`"}`,"",nil,false);if w.Code!=200{t.Fatal(w.Body.String())};cookie:=w.Result().Cookies()[0];if !cookie.Secure||!cookie.HttpOnly{t.Fatal("insecure cookie")}
 w=call("POST","/api/enroll",`{"Name":"test","OS":"linux"}`,a.cfg.Key,nil,false);var id l.Enrollment;if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&id)!=nil{t.Fatal(w.Body.String())}
 w=call("POST","/api/sync",`{"ID":"`+id.ID+`"}`,id.Token,nil,false);if w.Code!=200{t.Fatal(w.Body.String())}
 w=call("GET","/api/state","","",cookie,false);if strings.Contains(w.Body.String(),"TokenHash")||strings.Contains(w.Body.String(),id.Token){t.Fatal("credential leaked")}
 if w=call("POST","/api/revoke/"+id.ID,"{}","",cookie,false);w.Code!=403{t.Fatal(w.Code)}
 if w=call("POST","/api/revoke/"+id.ID,"{}","",cookie,true);w.Code!=200{t.Fatal(w.Code,w.Body.String())}
 if w=call("POST","/api/sync",`{"ID":"`+id.ID+`"}`,id.Token,nil,false);w.Code!=401{t.Fatal(w.Code)}
}
