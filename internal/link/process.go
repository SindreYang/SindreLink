package link
import("context";"fmt";"os";"os/exec";"sync";"time")
type Process struct { mu sync.Mutex; cancel context.CancelFunc; done chan struct{}; running bool }
func (p *Process) Start(ctx context.Context,bin string,args ...string) error {
 p.Stop()
 child,cancel:=context.WithCancel(ctx)
 cmd:=exec.CommandContext(child,bin,args...);cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 if e:=cmd.Start();e!=nil{cancel();return e}
 p.mu.Lock();p.cancel=cancel;p.done=make(chan struct{});done:=p.done;p.running=true;p.mu.Unlock()
 go func(){e:=cmd.Wait();p.mu.Lock();p.running=false;p.mu.Unlock();close(done);if child.Err()==nil{fmt.Fprintln(os.Stderr,"process ended:",bin,e)}}()
 return nil
}
func(p *Process) Running()bool{p.mu.Lock();defer p.mu.Unlock();return p.running}
func(p *Process) Stop(){p.mu.Lock();c,d:=p.cancel,p.done;p.mu.Unlock();if c!=nil{c()};if d!=nil{<-d}}
func Run(ctx context.Context,bin string,args ...string) error { c,cancel:=context.WithTimeout(ctx,20*time.Second);defer cancel();cmd:=exec.CommandContext(c,bin,args...);cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr;return cmd.Run() }
