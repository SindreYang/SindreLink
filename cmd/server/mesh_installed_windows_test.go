package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SindreYang/SindreLink/internal/mesh"
)

// The Windows VM passes a real Headscale endpoint and a signed MSI. The
// manager exposes its actual enrollment handler over a fresh loopback socket.
func TestInstalledWindowsMeshJoin(t *testing.T) {
	if os.Getenv("SINDRELINK_TEST_WINDOWS_LAB") != "yes" {
		t.Skip("Windows Headscale enrollment fixture not configured")
	}
	if os.Getenv("SINDRELINK_DISPOSABLE_VM") != "yes" ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Windows" {
		t.Fatal("requires an isolated GitHub-hosted Windows VM")
	}
	origin := os.Getenv("SINDRELINK_TEST_HEADSCALE_ORIGIN")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" {
		t.Fatal("requires isolated loopback Headscale")
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(os.Getenv(name))
		if err != nil {
			t.Fatalf("missing lab input %s", name)
		}
		return data
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read("SINDRELINK_TEST_HEADSCALE_CA")) {
		t.Fatal("invalid lab certificate")
	}
	pair, err := tls.X509KeyPair(read("SINDRELINK_TEST_HEADSCALE_CA"), read("SINDRELINK_TEST_HEADSCALE_TLS_KEY"))
	if err != nil {
		t.Fatal("invalid lab TLS key pair")
	}
	h, err := mesh.NewHeadscale(origin, strings.TrimSpace(string(read("SINDRELINK_TEST_HEADSCALE_KEY_FILE"))), roots)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	before, err := h.ListDevices(ctx)
	if err != nil || len(before) != 0 {
		t.Fatalf("provider did not start with zero nodes: %v", err)
	}

	a := &app{sessions: map[string]time.Time{"lab-admin": time.Now().Add(time.Minute)},
		mesh: &meshEnrollment{invites: mesh.NewInvites(), provider: h}}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{
		Listener: listener,
		Config:   &http.Server{Handler: http.HandlerFunc(a.meshAPI), ReadHeaderTimeout: 5 * time.Second},
		TLS:      &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
	}
	s.StartTLS()
	defer s.Close()
	// Only the lab certificate is trusted by this admin HTTP request.
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "POST", s.URL+"/api/mesh/invite", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "link_session", Value: "lab-admin"})
	req.Header.Set("X-Link-Request", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var invite struct{ Code string }
	decodeErr := json.NewDecoder(resp.Body).Decode(&invite)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decodeErr != nil || !regexp.MustCompile("^[0-9]{6}$").MatchString(invite.Code) {
		t.Fatal("manager did not issue a six-digit invitation")
	}

	dir := t.TempDir()
	profile, code := filepath.Join(dir, "profile.json"), filepath.Join(dir, "code.txt")
	profileJSON, err := json.Marshal(mesh.ClientConfig{Server: s.URL, Control: origin})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, profileJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(code, []byte(invite.Code), 0600); err != nil {
		t.Fatal(err)
	}
	// go test starts in cmd/server, but the PowerShell fixture runs Go packages
	// relative to the repository root.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "packaging", "windows", "Test-MeshBackend.ps1")
	cmd := exec.CommandContext(ctx, "pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", script,
		"-MsiPath", os.Getenv("SINDRELINK_TEST_WINDOWS_MSI"), "-Sha256", os.Getenv("SINDRELINK_TEST_WINDOWS_MSI_SHA256"),
		"-LabProfile", profile, "-LabCodeFile", code)
	cmd.Dir = root
	// The child needs the profile and short code, not the provider API key.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "SINDRELINK_TEST_HEADSCALE_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	out, err := cmd.CombinedOutput()
	// Defensive redaction in case a future diagnostic prints the lab code.
	t.Log(strings.ReplaceAll(string(out), invite.Code, "[lab code]"))
	if err != nil {
		t.Fatalf("signed Windows service enrollment and service restart failed: %v", err)
	}
	nodes, err := h.ListDevices(ctx)
	if err != nil || len(nodes) != 1 || len(nodes[0].Addresses) == 0 {
		t.Fatalf("provider did not record one admitted Windows node with a virtual IP: %v", err)
	}
	t.Log("Real manager invitation, signed Windows client enrollment and service restart verified; no OS reboot exercised.")
}
