//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SindreYang/SindreLink/internal/mesh"
)

// Exercise the same join path as the desktop application, using the OS
// service and the normal unprivileged desktop operator. Disposable CI only.
func TestInstalledLinuxMeshJoin(t *testing.T) {
	origin := os.Getenv("SINDRELINK_TEST_HEADSCALE_ORIGIN")
	if os.Getenv("SINDRELINK_TEST_INSTALLED_JOIN") != "yes" || origin == "" {
		t.Skip("installed service experiment not configured")
	}
	if os.Geteuid() == 0 {
		t.Fatal("desktop operator must not be root")
	}
	caFile := os.Getenv("SINDRELINK_TEST_HEADSCALE_CA")
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid isolated CA")
	}
	key, err := os.ReadFile(os.Getenv("SINDRELINK_TEST_HEADSCALE_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	h, err := mesh.NewHeadscale(origin, strings.TrimSpace(string(key)), roots)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{sessions: map[string]time.Time{"test-admin": time.Now().Add(time.Minute)},
		mesh: &meshEnrollment{invites: mesh.NewInvites(), provider: h}}
	s := httptest.NewUnstartedServer(http.HandlerFunc(a.meshAPI))
	cert, err := tls.LoadX509KeyPair(caFile, os.Getenv("SINDRELINK_TEST_HEADSCALE_TLS_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()

	cfg := mesh.ClientConfig{Server: s.URL, Control: origin}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 5 * time.Second}
	req, err := http.NewRequest("POST", s.URL+"/api/mesh/invite", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "link_session", Value: "test-admin"})
	req.Header.Set("X-Link-Request", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var invite struct{ Code string }
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&invite) != nil || len(invite.Code) != 6 {
		t.Fatal("no decimal invitation returned")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	if err := mesh.JoinManagedClient(ctx, cfg, invite.Code); err != nil {
		t.Fatalf("installed client could not join: %v", err)
	}
	nodes, err := h.ListDevices(ctx)
	if err != nil || len(nodes) != 1 || len(nodes[0].Addresses) == 0 {
		t.Fatalf("joined node is absent from the provider: %v", err)
	}
	diag, err := mesh.ManagedDiagnostics(ctx, cfg)
	if err != nil || diag.VirtualIP == "" {
		t.Fatalf("installed client did not report a virtual IP: %v", err)
	}
	var matching bool
	for _, addr := range nodes[0].Addresses {
		matching = matching || diag.VirtualIP == addr.String()
	}
	if !matching {
		t.Fatal("desktop diagnostics IP differs from the admitted device")
	}
	t.Log("ordinary desktop operator entered one numeric code and the installed service received a virtual IP")
}
