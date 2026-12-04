package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SindreYang/SindreLink/internal/mesh"
)

type testMeshDirectory struct {
	testMeshProvider
	removed string
}

func (d *testMeshDirectory) ListDevices(context.Context) ([]mesh.Device, error) {
	return []mesh.Device{{ID: "7", Name: "demo"}}, nil
}
func (d *testMeshDirectory) RevokeDevice(_ context.Context, id string) error {
	if id != "7" {
		return mesh.ErrNodeNotManaged
	}
	d.removed = id
	return nil
}

func TestMeshDeviceAPIRequiresAdminAndCSRF(t *testing.T) {
	d := &testMeshDirectory{}
	a := &app{sessions: map[string]time.Time{"admin": time.Now().Add(time.Minute)}, mesh: &meshEnrollment{invites: mesh.NewInvites(), provider: d}}
	call := func(method, path string, admin, csrf bool, status int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://example.invalid/api/mesh/devices"+path, nil)
		if admin {
			r.AddCookie(&http.Cookie{Name: "link_session", Value: "admin"})
		}
		if csrf {
			r.Header.Set("X-Link-Request", "1")
		}
		w := httptest.NewRecorder()
		a.meshAPI(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: got %d, want %d", method, w.Code, status)
		}
	}
	call("GET", "", false, false, 401)
	call("GET", "", true, false, 200)
	call("DELETE", "/7", false, true, 401)
	call("DELETE", "/7", true, false, 403)
	call("DELETE", "/9", true, true, 404)
	if d.removed != "" {
		t.Fatal("device removed without authorization")
	}
	call("DELETE", "/7", true, true, 200)
	if d.removed != "7" {
		t.Fatal("administrative removal did not reach provider")
	}
}
