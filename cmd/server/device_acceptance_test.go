package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	link "github.com/SindreYang/SindreLink/internal/link"
)

// TestDeviceLifecycleOverTLS runs the production API handler over TLS with
// isolated persisted state. It does not launch or claim to validate FRP.
func TestDeviceLifecycleOverTLS(t *testing.T) {
	key, err := link.Random()
	if err != nil {
		t.Fatal(err)
	}
	cfg := link.ServerConfig{
		Key: key, Data: t.TempDir(), Host: "localhost",
		FRPPort: 7000, MinPort: 20000, MaxPort: 20002,
	}
	statePath := filepath.Join(cfg.Data, "state.json")
	start := func(state link.State) *httptest.Server {
		mux := http.NewServeMux()
		a := &app{cfg: cfg, state: state, sessions: make(map[string]time.Time), ctx: context.Background()}
		mux.HandleFunc("/api/", a.api)
		return httptest.NewTLSServer(mux)
	}
	request := func(s *httptest.Server, method, path, token string, admin *http.Cookie, body any, want int) ([]byte, *http.Response) {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, s.URL+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if admin != nil {
			req.AddCookie(admin)
			req.Header.Set("X-Link-Request", "1")
		}
		resp, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", method, path, resp.StatusCode, want)
		}
		return data, resp
	}
	login := func(s *httptest.Server) *http.Cookie {
		t.Helper()
		_, response := request(s, http.MethodPost, "/api/login", "", nil, link.M{"Key": key}, http.StatusOK)
		cookies := response.Cookies()
		if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
			t.Fatal("expected a secure, HttpOnly, same-site admin session")
		}
		return cookies[0]
	}
	load := func() link.State {
		t.Helper()
		var state link.State
		if err := link.Read(statePath, &state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	s := start(link.NewState())
	t.Cleanup(s.Close)
	request(s, http.MethodGet, "/api/state", "", nil, nil, http.StatusUnauthorized)
	request(s, http.MethodPost, "/api/enroll", "", nil, link.SyncRequest{Name: "test"}, http.StatusUnauthorized)
	admin := login(s)
	raw, _ := request(s, http.MethodPost, "/api/enroll", key, nil, link.SyncRequest{Name: "test", OS: "isolated"}, http.StatusOK)
	var device link.Enrollment
	if err := json.Unmarshal(raw, &device); err != nil {
		t.Fatal(err)
	}
	if !link.ID(device.ID) || !link.ID(device.Token) || device.Token == key {
		t.Fatal("enrollment did not issue independent device credentials")
	}
	persisted := load().Devices[device.ID]
	if persisted.TokenHash == "" || persisted.TokenHash == device.Token || persisted.TokenHash == key {
		t.Fatal("disk state does not preserve the hashed device credential")
	}

	syncDevice := func(s *httptest.Server) link.SyncResponse {
		t.Helper()
		raw, _ := request(s, http.MethodPost, "/api/sync", device.Token, nil,
			link.SyncRequest{ID: device.ID, Status: "ready"}, http.StatusOK)
		var result link.SyncResponse
		if err := json.Unmarshal(raw, &result); err != nil || !link.ID(result.Version) || len(result.Config) == 0 {
			t.Fatal("configuration response missing version or payload")
		}
		return result
	}
	before := syncDevice(s)
	request(s, http.MethodPost, "/api/sync", key, nil, link.SyncRequest{ID: device.ID}, http.StatusUnauthorized)
	raw, _ = request(s, http.MethodGet, "/api/backup", "", admin, nil, http.StatusOK)
	if bytes.Contains(raw, []byte(device.Token)) || bytes.Contains(raw, []byte(persisted.TokenHash)) || bytes.Contains(raw, []byte(key)) {
		t.Fatal("backup export leaked credential material")
	}
	tunnel := link.Tunnel{Name: "test mapping", Mode: "tcp", Device: device.ID, LocalPort: 8080, Port: 29999, Enabled: true}
	request(s, http.MethodPost, "/api/tunnel", "", admin, tunnel, http.StatusBadRequest)
	if len(load().Tunnels) != 0 || syncDevice(s).Version != before.Version {
		t.Fatal("rejected configuration changed persisted or effective state")
	}

	tunnel.Port = 20000
	request(s, http.MethodPost, "/api/tunnel", "", admin, tunnel, http.StatusOK)
	applied := syncDevice(s)
	if applied.Version == before.Version || !strings.Contains(string(applied.Config), "remotePort") {
		t.Fatal("valid mapping did not update effective configuration")
	}
	s.Close()
	restarted := start(load())
	t.Cleanup(restarted.Close)
	if syncDevice(restarted).Version != applied.Version {
		t.Fatal("restart did not recover last valid configuration")
	}
	admin = login(restarted)
	request(restarted, http.MethodPost, "/api/revoke/"+device.ID, "", admin, nil, http.StatusOK)
	request(restarted, http.MethodPost, "/api/sync", device.Token, nil, link.SyncRequest{ID: device.ID}, http.StatusUnauthorized)
	restarted.Close()
	restartedAfterRevoke := start(load())
	t.Cleanup(restartedAfterRevoke.Close)
	request(restartedAfterRevoke, http.MethodPost, "/api/sync", device.Token, nil,
		link.SyncRequest{ID: device.ID}, http.StatusUnauthorized)
}
