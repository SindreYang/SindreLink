package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	l "github.com/SindreYang/SindreLink/internal/link"
)

func TestRestoreToFreshServer(t *testing.T) {
	newApp := func(key string) *app {
		return &app{cfg: l.ServerConfig{Key: strings.Repeat(key, 40), Data: t.TempDir(),
			Host: "localhost", FRPPort: 7000, MinPort: 20000, MaxPort: 29999},
			state: l.NewState(), sessions: map[string]time.Time{}}
	}
	source, dest := newApp("s"), newApp("d")
	call := func(a *app, method, path, token string, cookie *http.Cookie, value any) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, "/api/"+path, bytes.NewReader(b))
		r.Header.Set("X-Link-Request", "1")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.api(w, r)
		return w
	}
	expect := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("status %d, want %d: %s", w.Code, code, w.Body)
		}
	}
	login := func(a *app) *http.Cookie {
		w := call(a, "POST", "login", "", nil, l.M{"Key": a.cfg.Key})
		expect(w, 200)
		return w.Result().Cookies()[0]
	}
	enroll := func(a *app, name string) l.Enrollment {
		t.Helper()
		w := call(a, "POST", "enroll", a.cfg.Key, nil, l.SyncRequest{Name: name, OS: "linux"})
		expect(w, 200)
		var d l.Enrollment
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	sc, dc := login(source), login(dest)
	provider, visitor := enroll(source, "source host"), enroll(source, "source visitor")
	enroll(source, "unrelated source")
	newProvider, newVisitor := enroll(dest, "new host"), enroll(dest, "new visitor")
	tunnel := l.Tunnel{ID: strings.Repeat("1", 64), Name: "demo", Mode: "auto",
		Device: provider.ID, Visitor: visitor.ID, LocalIP: "127.0.0.1", LocalPort: 4100, Port: 6100, Enabled: true}
	expect(call(source, "POST", "tunnel", "", sc, tunnel), 200)
	expect(call(source, "GET", "backup", "", nil, nil), 401)
	w := call(source, "GET", "backup", "", sc, nil)
	expect(w, 200)
	raw := w.Body.String()
	for _, secret := range []string{"TokenHash", "LastSeen", "LatencyMS", "unrelated source", provider.Token, visitor.Token, source.cfg.Key} {
		if strings.Contains(raw, secret) {
			t.Fatal("backup includes nonportable data")
		}
	}
	var b configBackup
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Version != 1 || len(b.Devices) != 2 {
		t.Fatalf("could not read exported backup: %v", err)
	}
	// Both same-ID legacy restore and new-server mapping are supported.
	legacy := l.State{Tunnels: b.Tunnels, Sites: b.Sites}
	expect(call(source, "POST", "restore", "", sc, legacy), 200)
	previous, err := os.ReadFile(filepath.Join(dest.cfg.Data, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	expect(call(dest, "POST", "restore", "", dc, b), 400)
	input := struct {
		configBackup
		DeviceMap map[string]string
	}{b, map[string]string{provider.ID: newProvider.ID, visitor.ID: newProvider.ID}}
	expect(call(dest, "POST", "restore", "", dc, input), 400)
	input.DeviceMap[visitor.ID] = newVisitor.ID
	input.Sites = map[string]l.Site{"invalid": {Domain: "test.local"}}
	expect(call(dest, "POST", "restore", "", dc, input), 400)
	input.Sites = b.Sites
	input.Version = 2
	expect(call(dest, "POST", "restore", "", dc, input), 400)
	now, err := os.ReadFile(filepath.Join(dest.cfg.Data, "state.json"))
	if err != nil || !bytes.Equal(previous, now) || len(dest.state.Tunnels) != 0 {
		t.Fatal("rejected restore changed persisted or live state")
	}

	input.Version = 1
	expect(call(dest, "POST", "restore", "", dc, input), 200)
	restarted := newApp("d")
	restarted.cfg = dest.cfg
	if err := l.Read(filepath.Join(restarted.cfg.Data, "state.json"), &restarted.state); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restarted.state.Devices, dest.state.Devices) || len(restarted.state.Devices) != 2 {
		t.Fatal("restore rewrote device credentials")
	}
	tunnel.Device, tunnel.Visitor = newProvider.ID, newVisitor.ID
	if got := restarted.state.Tunnels[tunnel.ID]; got != tunnel {
		t.Fatalf("persisted tunnel did not map both devices: %+v", got)
	}
	expect(call(restarted, "POST", "sync", newProvider.Token, nil, l.SyncRequest{ID: newProvider.ID}), 200)
	expect(call(restarted, "POST", "sync", newVisitor.Token, nil, l.SyncRequest{ID: newVisitor.ID}), 200)
	expect(call(restarted, "POST", "sync", provider.Token, nil, l.SyncRequest{ID: newProvider.ID}), 401)
}
