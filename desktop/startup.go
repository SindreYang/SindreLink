package main
import("fmt";"os";"os/exec";"path/filepath";"runtime";"strings";"encoding/xml";"bytes")
const runKey="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
func startupPath()(string,error){switch runtime.GOOS{case "linux":p,e:=os.UserConfigDir();return filepath.Join(p,"autostart","sindrelink.desktop"),e;case "darwin":p,e:=os.UserHomeDir();return filepath.Join(p,"Library","LaunchAgents","com.sindre.link.plist"),e};return "",fmt.Errorf("unsupported startup platform")}
func isStartup(exe string)bool{if runtime.GOOS=="windows"{return exec.Command("reg","query",runKey,"/v","SindreLink").Run()==nil};p,e:=startupPath();if e!=nil{return false};_,e=os.Stat(p);return e==nil}
func setStartup(exe string,on bool)error{
 if strings.ContainsAny(exe,"\n\r\""){return fmt.Errorf("unsupported executable path")}
 if runtime.GOOS=="windows"{if on{return exec.Command("reg","add",runKey,"/v","SindreLink","/t","REG_SZ","/d",fmt.Sprintf("\"%s\" -background",exe),"/f").Run()};if !isStartup(exe){return nil};return exec.Command("reg","delete",runKey,"/v","SindreLink","/f").Run()}
 p,e:=startupPath();if e!=nil{return e};if !on{e=os.Remove(p);if os.IsNotExist(e){return nil};return e};if e=os.MkdirAll(filepath.Dir(p),0700);e!=nil{return e}
 var data string
 if runtime.GOOS=="linux"{if strings.ContainsAny(exe,"\\$`"){return fmt.Errorf("unsupported desktop entry path")};data="[Desktop Entry]\nType=Application\nName=SindreLink\nExec=\""+strings.ReplaceAll(exe,"%","%%")+"\" -background\nTerminal=false\n"}
 if runtime.GOOS=="darwin"{var b bytes.Buffer;xml.EscapeText(&b,[]byte(exe));data="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>com.sindre.link</string><key>ProgramArguments</key><array><string>"+b.String()+"</string><string>-background</string></array><key>RunAtLoad</key><true/></dict></plist>"}
 return os.WriteFile(p,[]byte(data),0600)
}
