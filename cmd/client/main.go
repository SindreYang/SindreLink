package main
import("context";"flag";"log";"os";"os/signal";"github.com/SindreYang/SindreLink/internal/agent")
func main(){p:=flag.String("config","client.json","configuration file");flag.Parse();ctx,cancel:=signal.NotifyContext(context.Background(),os.Interrupt);defer cancel();if e:=agent.Run(ctx,*p);e!=nil{log.Fatal(e)}}
