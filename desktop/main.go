package main
import(
 "context";"encoding/json";"flag";"fmt";"net/url";"os";"path/filepath";"runtime";"time"
 "fyne.io/fyne/v2";"fyne.io/fyne/v2/app";"fyne.io/fyne/v2/container";"fyne.io/fyne/v2/driver/desktop";"fyne.io/fyne/v2/widget";"fyne.io/fyne/v2/dialog";"fyne.io/fyne/v2/theme"
 "github.com/SindreYang/SindreLink/internal/agent"
 l "github.com/SindreYang/SindreLink/internal/link"
 "github.com/SindreYang/SindreLink/internal/mesh"
)
func main(){
 background:=flag.Bool("background",false,"start agent and hide window");flag.Parse()
 home,e:=os.UserConfigDir();if e!=nil{panic(e)};dir:=filepath.Join(home,"SindreLink");os.MkdirAll(dir,0700)
 configPath:=filepath.Join(dir,"client.json");exe,_:=os.Executable();ext:="";if runtime.GOOS=="windows"{ext=".exe"}
 cfg:=l.AgentConfig{Data:filepath.Join(dir,"data"),FRPC:filepath.Join(filepath.Dir(exe),"frpc"+ext)}
 _=l.Read(configPath,&cfg)
 a:=app.NewWithID("com.sindre.link");w:=a.NewWindow("SindreLink");w.Resize(fyne.NewSize(410,320));a.SetIcon(theme.ComputerIcon())
 server,key,ca:=widget.NewEntry(),widget.NewPasswordEntry(),widget.NewEntry();server.SetText(cfg.Server);key.SetText(cfg.Key);ca.SetText(cfg.CA)
 status:=widget.NewLabel("未连接");var cancel context.CancelFunc;var done chan error
 stop:=func(){if cancel!=nil{cancel();<-done;cancel=nil;status.SetText("已停止")}}
 start:=func(){if cancel!=nil{return};u,e:=url.Parse(server.Text);if e!=nil||u.Scheme!="https"||u.Hostname()==""||key.Text==""||ca.Text==""{dialog.ShowInformation("设置","填写 HTTPS 地址、密钥及 CA 文件",w);return}
 cfg.Server=server.Text;cfg.Key=key.Text;cfg.CA=ca.Text
 if e=l.Save(configPath,cfg);e!=nil{dialog.ShowError(e,w);return}
 var ctx context.Context;ctx,cancel=context.WithCancel(context.Background());done=make(chan error,1);ch:=done;go func(){ch<-agent.Run(ctx,configPath)}();status.SetText("正在连接")
 }
 open:=func(){u,e:=url.Parse(server.Text);if e==nil&&u.Scheme=="https"&&u.Hostname()!=""{_ = a.OpenURL(u)}}
 quit:=func(){stop();a.Quit()}
 auto:=widget.NewCheck("登录系统后自动启动",nil);auto.SetChecked(isStartup(exe));auto.OnChanged=func(v bool){if err:=setStartup(exe,v);err!=nil{dialog.ShowError(err,w);auto.OnChanged=nil;auto.SetChecked(!v);auto.OnChanged=func(v bool){if err:=setStartup(exe,v);err!=nil{dialog.ShowError(err,w)}}}}
 frpPanel:=container.NewVBox(widget.NewLabelWithStyle("SindreLink",fyne.TextAlignCenter,fyne.TextStyle{Bold:true}),status,widget.NewForm(widget.NewFormItem("服务器",server),widget.NewFormItem("固定密钥",key),widget.NewFormItem("CA 文件",ca)),widget.NewButton("选择 CA 文件",func(){d:=dialog.NewFileOpen(func(r fyne.URIReadCloser,e error){if e==nil&&r!=nil{ca.SetText(r.URI().Path());r.Close()}},w);d.Show()}),container.NewGridWithColumns(2,widget.NewButton("连接",start),widget.NewButton("断开",stop)),auto,widget.NewButton("打开管理网页",open),widget.NewButton("退出",quit))
 var meshConfig mesh.ClientConfig
 if mesh.LocalClientSupported()&&l.Read(filepath.Join(filepath.Dir(exe),"mesh-client.json"),&meshConfig)==nil&&meshConfig.Server!=""&&meshConfig.Control!=""{
  w.SetContent(container.NewAppTabs(container.NewTabItem("私有组网",meshPanel(meshConfig)),container.NewTabItem("穿透",frpPanel)))
 }else{w.SetContent(frpPanel)}
 tray:=false;if desk,ok:=a.(desktop.App);ok{tray=true;desk.SetSystemTrayMenu(fyne.NewMenu("SindreLink",fyne.NewMenuItem("打开窗口",func(){w.Show();w.RequestFocus()}),fyne.NewMenuItem("打开管理网页",open),fyne.NewMenuItem("退出",quit)));w.SetCloseIntercept(w.Hide)}else{w.SetCloseIntercept(quit)}
 go func(){ticker:=time.NewTicker(2*time.Second);defer ticker.Stop();for range ticker.C{fyne.Do(func(){if cancel==nil{return};select{case err:=<-done:cancel=nil;status.SetText(fmt.Sprintf("已停止: %v",err));default:var s struct{Status string;LatencyMS int64;Updated time.Time};if b,e:=os.ReadFile(filepath.Join(cfg.Data,"status.json"));e==nil&&json.Unmarshal(b,&s)==nil&&time.Since(s.Updated)<20*time.Second{status.SetText(fmt.Sprintf("%s · %d ms",s.Status,s.LatencyMS))}}})}}()
 if *background&&tray&&cfg.Server!=""{start()}else{w.Show()};a.Run()
}
