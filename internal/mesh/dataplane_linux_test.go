//go:build linux

package mesh

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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
	relayOnly := os.Getenv("SINDRELINK_TEST_RELAY_ONLY") == "yes"
	if relayOnly {
		// Disable UDP only inside these temporary daemon processes.
		env = append(env, "TS_DEBUG_ALWAYS_USE_DERP=true")
	}
	a := &labNode{bin: bin, daemon: daemon, dir: dir, name: "node-a", env: env, socks: freeTCP(t)}
	b := &labNode{bin: bin, daemon: daemon, dir: dir, name: "node-b", env: env, socks: freeTCP(t)}
	if a.socks == b.socks {
		t.Fatal("local SOCKS5 port allocation collided")
	}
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
	// Each process serves a different ordinary HTTP application using only
	// its own overlay IP. Their underlying servers bind random loopback ports.
	appA, appB := echoLab("node-a"), echoLab("node-b")
	defer appA.Close()
	defer appB.Close()
	if err := a.serve(ctx, appA.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := b.serve(ctx, appB.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := a.httpProbe(ctx, ipB, "node-b", "a-before-restart"); err != nil {
		t.Fatal(err)
	}
	if err := b.httpProbe(ctx, ipA, "node-a", "b-before-restart"); err != nil {
		t.Fatal(err)
	}
	t.Log("ordinary HTTP payloads and replies crossed both virtual IPs over the VPN")
	if relayOnly {
		for _, n := range []*labNode{a, b} {
			d, err := readDiagnostics(ctx, n.bin, "--socket="+n.socket())
			if err != nil || d.VirtualIP != n.ip.String() || d.Relayed != 1 || d.Direct != 0 || d.Unknown != 0 {
				t.Fatalf("%s did not report one active relayed path after HTTP: direct=%d relay=%d unknown=%d, %v",
					n.name, d.Direct, d.Relayed, d.Unknown, err)
			}
		}
		t.Log("both desktops' diagnostic path rules identified real HTTP over the isolated DERP relay")
	}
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
	if err := a.httpProbe(ctx, ipB, "node-b", "a-after-restart"); err != nil {
		t.Fatal(err)
	}
	if err := b.httpProbe(ctx, ipA, "node-a", "b-after-restart"); err != nil {
		t.Fatal(err)
	}
	t.Log("second daemon restarted with the same identity and restored TSMP and HTTP in both directions without another code")
	devices, err := provider.ListDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var revokedID string
	for _, d := range devices {
		for _, ip := range d.Addresses {
			if ip == ipB {
				revokedID = d.ID
			}
		}
	}
	if len(devices) != 2 || revokedID == "" {
		t.Fatal("managed device directory did not return both nodes")
	}
	if err := provider.RevokeDevice(ctx, revokedID); err != nil {
		t.Fatal(err)
	}
	remain, err := provider.ListDevices(ctx)
	if err != nil || len(remain) != 1 || remain[0].ID == revokedID {
		t.Fatal("removed node remained visible or an unrelated node disappeared")
	}
	if err := a.verifyRemoved(ctx, ipB); err != nil {
		t.Fatal(err)
	}
	t.Log("removing the managed node stopped new overlay HTTP connections while the application remained running")
}

type labNode struct {
	bin, daemon, dir, name, socks string
	env                           []string
	proc                          *exec.Cmd
	ip                            netip.Addr
}

func (n *labNode) socket() string { return filepath.Join(n.dir, n.name+".sock") }

func (n *labNode) start(ctx context.Context) error {
	if err := os.Remove(n.socket()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	n.proc = exec.CommandContext(ctx, n.daemon, "--state="+filepath.Join(n.dir, n.name+".state"),
		"--socket="+n.socket(), "--tun=userspace-networking", "--port=0", "--no-logs-no-support", "--socks5-server="+n.socks)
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

const testOverlayPort = "18084"

func freeTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().String()
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func echoLab(name string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/probe" {
			http.NotFound(w, r)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
		if err != nil {
			http.Error(w, "invalid test payload", 400)
			return
		}
		fmt.Fprintf(w, "%s:%s", name, b)
	}))
}

func (n *labNode) serve(ctx context.Context, target string) error {
	b, err := n.cli(ctx, "serve", "--bg", "--tcp="+testOverlayPort, "tcp://"+target).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s could not start isolated overlay listener: %s", n.name, b)
	}
	return nil
}

func (n *labNode) httpProbe(ctx context.Context, target netip.Addr, wantNode, payload string) error {
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	endpoint := "http://" + net.JoinHostPort(target.String(), testOverlayPort) + "/probe"
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: n.socks})}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		req, err := http.NewRequestWithContext(wait, http.MethodPost, endpoint, strings.NewReader(payload))
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			b, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK && string(b) == wantNode+":"+payload {
				return nil
			}
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("%s did not receive expected test HTTP payload from %s", n.name, target)
		case <-time.After(350 * time.Millisecond):
		}
	}
}

func (n *labNode) verifyRemoved(ctx context.Context, ip netip.Addr) error {
	wait, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: n.socks}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	raw := "http://" + net.JoinHostPort(ip.String(), testOverlayPort) + "/probe"
	failures := 0
	for wait.Err() == nil {
		r, err := http.NewRequestWithContext(wait, http.MethodPost, raw, strings.NewReader("after-removal"))
		if err != nil {
			return err
		}
		resp, err := client.Do(r)
		if err != nil {
			failures++
			if failures == 3 {
				return nil
			}
		} else {
			resp.Body.Close()
			failures = 0
		}
		select {
		case <-wait.Done():
		case <-time.After(time.Second):
		}
	}
	return errors.New("new overlay HTTP connections still succeeded after removing the node")
}
