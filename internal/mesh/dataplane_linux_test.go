//go:build linux

package mesh

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTwoRealMeshNodes uses official clients with independent state and
// userspace networking. TSMP traverses WireGuard, not the host IP stack.
func TestTwoRealMeshNodes(t *testing.T) {
	bin, daemon := os.Getenv("SINDRELINK_TEST_TAILSCALE"), os.Getenv("SINDRELINK_TEST_TAILSCALED")
	if bin == "" || daemon == "" {
		t.Skip("isolated official Tailscale executables not configured")
	}
	origin := os.Getenv("SINDRELINK_TEST_HEADSCALE_ORIGIN")
	caFile := os.Getenv("SINDRELINK_TEST_HEADSCALE_CA")
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid isolated Headscale certificate")
	}
	apiKey, err := os.ReadFile(os.Getenv("SINDRELINK_TEST_HEADSCALE_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewHeadscale(origin, strings.TrimSpace(string(apiKey)), roots)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "slink-mesh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	env := append(os.Environ(), "SSL_CERT_FILE="+caFile, "TS_NO_LOGS_NO_SUPPORT=true")
	a := &labNode{bin: bin, daemon: daemon, dir: dir, name: "node-a", env: env}
	b := &labNode{bin: bin, daemon: daemon, dir: dir, name: "node-b", env: env}
	for _, n := range []*labNode{a, b} {
		if err := n.start(ctx); err != nil {
			t.Fatal(err)
		}
		defer n.stop()
		if err := n.ready(ctx, false); err != nil {
			t.Fatal(err)
		}
		invites := NewInvites()
		code, _, err := invites.Issue()
		if err != nil {
			t.Fatal(err)
		}
		key, err := provider.ExchangeInvite(ctx, invites, code)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.join(ctx, origin, key); err != nil {
			t.Fatal(err)
		}
		if err := n.ready(ctx, true); err != nil {
			t.Fatal(err)
		}
	}

	ipA, ipB := a.ip, b.ip
	prefix := netip.MustParsePrefix("100.64.0.0/24")
	if ipA == ipB || !prefix.Contains(ipA) || !prefix.Contains(ipB) {
		t.Fatal("two distinct virtual addresses in the isolated test range required")
	}
	if err := a.ping(ctx, ipB); err != nil {
		t.Fatal(err)
	}
	if err := b.ping(ctx, ipA); err != nil {
		t.Fatal(err)
	}
	t.Log("two different virtual IPs exchanged authenticated TSMP packets in both directions")
	b.stop()
	if err := b.start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.ready(ctx, true); err != nil {
		t.Fatal(err)
	}
	if b.ip != ipB {
		t.Fatal("virtual address changed after restarting the same node")
	}
	if err := a.ping(ctx, ipB); err != nil {
		t.Fatal(err)
	}
	if err := b.ping(ctx, ipA); err != nil {
		t.Fatal(err)
	}
	t.Log("second daemon restarted with the same identity and restored both directions without another code")
}

type labNode struct {
	bin, daemon, dir, name string
	env                    []string
	proc                   *exec.Cmd
	ip                     netip.Addr
}

func (n *labNode) socket() string { return filepath.Join(n.dir, n.name+".sock") }

func (n *labNode) start(ctx context.Context) error {
	if err := os.Remove(n.socket()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	n.proc = exec.CommandContext(ctx, n.daemon, "--state="+filepath.Join(n.dir, n.name+".state"),
		"--socket="+n.socket(), "--tun=userspace-networking", "--port=0", "--no-logs-no-support")
	n.proc.Env = n.env
	log, err := os.OpenFile(filepath.Join(n.dir, n.name+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	n.proc.Stdout, n.proc.Stderr = log, log
	if err := n.proc.Start(); err != nil {
		n.proc = nil
		return err
	}
	return nil
}

func (n *labNode) stop() {
	if n.proc == nil {
		return
	}
	_ = n.proc.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = n.proc.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		_ = n.proc.Process.Kill()
		<-done
	}
	n.proc = nil
}

func (n *labNode) cli(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, n.bin, append([]string{"--socket=" + n.socket()}, args...)...)
	cmd.Env = n.env
	return cmd
}

func (n *labNode) ready(ctx context.Context, running bool) error {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	last := ""
	for {
		b, _ := n.cli(wait, "status", "--json").Output()
		var s struct {
			BackendState string
			TailscaleIPs []netip.Addr
		}
		if json.Unmarshal(b, &s) == nil {
			last = s.BackendState
			if !running && last == "NeedsLogin" {
				return nil
			}
			if running && last == "Running" {
				for _, ip := range s.TailscaleIPs {
					if ip.Is4() {
						n.ip = ip
						return nil
					}
				}
			}
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("%s did not reach expected state (last state %q)", n.name, last)
		case <-time.After(350 * time.Millisecond):
		}
	}
}

func (n *labNode) join(ctx context.Context, origin, key string) error {
	f, err := os.CreateTemp(n.dir, "join-key-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(key)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	b, err := n.cli(ctx, "up", "--login-server="+origin, "--auth-key=file:"+f.Name(), "--hostname="+n.name,
		"--accept-dns=false", "--accept-routes=false", "--timeout=30s").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s could not join: %s", n.name, strings.ReplaceAll(strings.TrimSpace(string(b)), key, "[redacted]"))
	}
	return nil
}

func (n *labNode) ping(ctx context.Context, target netip.Addr) error {
	out, err := n.cli(ctx, "ping", "--tsmp", "--until-direct=false", "--c=6", "--timeout=4s", target.String()).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "pong") {
		return fmt.Errorf("%s TSMP did not reach %s: %s", n.name, target, out)
	}
	return nil
}
