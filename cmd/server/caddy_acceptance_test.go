package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	link "github.com/SindreYang/SindreLink/internal/link"
)

// TestCaddyLoopback verifies the app's generated routes in a real Caddy
// process. It uses a throwaway local CA and does not test public ACME.
func TestCaddyLoopback(t *testing.T) {
	caddy := os.Getenv("SINDRE_TEST_CADDY")
	if caddy == "" {
		t.Skip("set SINDRE_TEST_CADDY to the absolute path of Caddy")
	}
	dir := t.TempDir()
	freePort := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).String()
	}
	httpAddr, httpsAddr, adminAddr := freePort(), freePort(), freePort()
	_, httpPort, _ := net.SplitHostPort(httpAddr)
	_, httpsPort, _ := net.SplitHostPort(httpsAddr)
	t.Setenv("SINDRE_CADDY_BIN", caddy)
	t.Setenv("SINDRE_CADDY_ADMIN", adminAddr)
	t.Setenv("SINDRE_CADDY_HTTP", httpPort)
	t.Setenv("SINDRE_CADDY_HTTPS", httpsPort)
	t.Setenv("XDG_DATA_HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	// Keep production-generated site routes intact. Only isolate listeners
	// and the certificate authority; nothing touches public DNS or 80/443.
	shim := `#!/bin/sh
set -eu
[ "$2" = "--config" ]
config="$3"
sed "s/127.0.0.1:2019/$SINDRE_CADDY_ADMIN/; 1a\
 http_port $SINDRE_CADDY_HTTP\n https_port $SINDRE_CADDY_HTTPS\n default_bind 127.0.0.1\n local_certs\n skip_install_trust" "$config" > "$config.test"
if [ "$1" = "reload" ]; then
    exec "$SINDRE_CADDY_BIN" reload --config "$config.test" --adapter caddyfile --address "$SINDRE_CADDY_ADMIN"
fi
exec "$SINDRE_CADDY_BIN" "$1" --config "$config.test" --adapter caddyfile
`
	wrapper := filepath.Join(dir, "isolated-caddy")
	if err := os.WriteFile(wrapper, []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: loopback\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		io.WriteString(w, "upstream:"+r.URL.Path)
	}))
	defer upstream.Close()
	password := "loopback-test-only"
	cmd := exec.Command(caddy, "hash-password", "--plaintext", password)
	hash, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	a := &app{cfg: link.ServerConfig{Caddy: wrapper, Data: dir}, ctx: ctx}
	defer a.caddy.Stop()
	state := link.NewState()
	for i, cidr := range []string{"127.0.0.1/32", "192.0.2.0/24"} {
		id := strings.Repeat(string(rune('a'+i)), 64)
		host := []string{"allowed.localhost", "denied.localhost"}[i]
		state.Sites[id] = link.Site{ID: id, Domain: host, Upstream: strings.TrimPrefix(upstream.URL, "http://"),
			Enabled: true, PasswordHash: strings.TrimSpace(string(hash)), AllowCIDRs: cidr}
	}
	if err := a.applySites(state); err != nil {
		t.Fatal(err)
	}

	rootFile := filepath.Join(dir, "caddy", "pki", "authorities", "local", "root.crt")
	deadline := time.Now().Add(12 * time.Second)
	var root []byte
	for time.Now().Before(deadline) {
		root, err = os.ReadFile(rootFile)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		t.Fatal("isolated CA not available")
	}
	client := &http.Client{Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			}},
	}
	defer client.CloseIdleConnections()
	get := func(scheme, host, path, secret string, want int) (string, http.Header) {
		t.Helper()
		port := httpsPort
		if scheme == "http" {
			port = httpPort
		}
		req, err := http.NewRequest(http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if secret != "" {
			req.SetBasicAuth("link", secret)
		}
		var res *http.Response
		for until := time.Now().Add(8 * time.Second); time.Now().Before(until); {
			res, err = client.Do(req)
			if err == nil {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body []byte
		if path == "/events" {
			var line string
			line, err = bufio.NewReader(io.LimitReader(res.Body, 4096)).ReadString('\n')
			body = []byte(line)
		} else {
			body, err = io.ReadAll(io.LimitReader(res.Body, 4096))
		}
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", host, path, res.StatusCode, want)
		}
		return string(body), res.Header
	}
	_, redirect := get("http", "allowed.localhost", "/probe", "", http.StatusPermanentRedirect)
	if !strings.HasPrefix(redirect.Get("Location"), "https://allowed.localhost") {
		t.Fatal("expected HTTPS redirect to the same host")
	}
	get("https", "allowed.localhost", "/probe", "", http.StatusUnauthorized)
	get("https", "allowed.localhost", "/probe", "incorrect", http.StatusUnauthorized)
	if body, _ := get("https", "allowed.localhost", "/probe", password, http.StatusOK); body != "upstream:/probe" {
		t.Fatal("proxy response misses upstream payload")
	}
	if body, headers := get("https", "allowed.localhost", "/events", password, http.StatusOK); !strings.Contains(body, "data: loopback") || !strings.HasPrefix(headers.Get("Content-Type"), "text/event-stream") {
		t.Fatal("SSE event did not reach client")
	}
	get("https", "denied.localhost", "/probe", password, http.StatusForbidden)
	id := strings.Repeat("b", 64)
	site := state.Sites[id]
	site.AllowCIDRs = "127.0.0.1/32"
	state.Sites[id] = site
	if err := a.applySites(state); err != nil {
		t.Fatal(err)
	}
	if body, _ := get("https", "denied.localhost", "/probe", password, http.StatusOK); body != "upstream:/probe" {
		t.Fatal("updated access rule did not take effect after reload")
	}
}
