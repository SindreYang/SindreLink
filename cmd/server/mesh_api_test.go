package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SindreYang/SindreLink/internal/mesh"
)

type testMeshProvider struct{ calls atomic.Int32 }

func (p *testMeshProvider) ExchangeInvite(_ context.Context, invites *mesh.Invites, code string) (string, error) {
	if err := invites.Redeem(code); err != nil {
		return "", err
	}
	p.calls.Add(1)
	return "test-registration-key", nil
}

func TestMeshHTTPEnrollment(t *testing.T) {
	p := &testMeshProvider{}
	verifyMeshHTTPEnrollment(t, p, "test-registration-key")
	if p.calls.Load() != 1 {
		t.Fatal("credential issuance must be unique")
	}
}

func verifyMeshHTTPEnrollment(t *testing.T, p meshProvider, keyPrefix string) {
	t.Helper()
	a := &app{sessions: map[string]time.Time{"test": time.Now().Add(time.Minute)},
		mesh: &meshEnrollment{invites: mesh.NewInvites(), provider: p}}
	s := httptest.NewTLSServer(http.HandlerFunc(a.meshAPI))
	defer s.Close()
	call := func(method, path, body string, login, csrf bool, code int) []byte {
		t.Helper()
		q, err := http.NewRequest(method, s.URL+"/api/mesh/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		q.Header.Set("Content-Type", "application/json")
		if login {
			q.AddCookie(&http.Cookie{Name: "link_session", Value: "test"})
		}
		if csrf {
			q.Header.Set("X-Link-Request", "1")
		}
		w, err := s.Client().Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Body.Close()
		b, err := io.ReadAll(w.Body)
		if err != nil || w.StatusCode != code || w.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response: status %d, want %d; body read error: %v", w.StatusCode, code, err)
		}
		return b
	}
	call("POST", "invite", "{}", false, true, 401)
	call("POST", "invite", "{}", true, false, 403)
	call("GET", "status", "", true, false, 200)
	var invite struct {
		Code    string
		Expires time.Time
	}
	b := call("POST", "invite", "{}", true, true, 200)
	if json.Unmarshal(b, &invite) != nil || len(invite.Code) != 6 || time.Until(invite.Expires) < 4*time.Minute {
		t.Fatal("admin did not receive a six-digit invite with expiration")
	}
	call("GET", "join", "", false, false, 405)
	call("POST", "join", `{"code":"`+invite.Code+`","origin":"https://other.invalid"}`, false, false, 400)
	call("POST", "join", `{"code":"000"}`, false, false, 400)
	call("POST", "join", `{"code":"`+invite.Code+`"} {}`, false, false, 400)
	var joined struct{ RegistrationKey string }
	data := call("POST", "join", `{"code":"`+invite.Code+`"}`, false, false, 200)
	if json.Unmarshal(data, &joined) != nil || !strings.HasPrefix(joined.RegistrationKey, keyPrefix) || joined.RegistrationKey == invite.Code {
		t.Fatal("wrong enrollment response")
	}
	call("POST", "join", `{"code":"`+invite.Code+`"}`, false, false, 400)
}

func TestMeshDisabledAndRequiresTLS(t *testing.T) {
	a := &app{sessions: map[string]time.Time{"test": time.Now().Add(time.Minute)}}
	r := httptest.NewRequest("POST", "http://example.invalid/api/mesh/join", nil)
	w := httptest.NewRecorder()
	a.meshAPI(w, r)
	if w.Code != 400 {
		t.Fatal("plain HTTP must not be accepted")
	}
	r = httptest.NewRequest("GET", "https://example.invalid/api/mesh/status", nil)
	r.AddCookie(&http.Cookie{Name: "link_session", Value: "test"})
	w = httptest.NewRecorder()
	a.meshAPI(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatal("unconfigured mesh should be disabled")
	}
	r = httptest.NewRequest("POST", "https://example.invalid/api/mesh/join", nil)
	w = httptest.NewRecorder()
	a.meshAPI(w, r)
	if w.Code != 404 {
		t.Fatal("unconfigured mesh should not expose enrollment")
	}
}

func TestMeshRealHTTP(t *testing.T) {
	origin := os.Getenv("SINDRELINK_TEST_HEADSCALE_ORIGIN")
	if origin == "" {
		t.Skip("isolated Headscale instance not configured")
	}
	pem, err := os.ReadFile(os.Getenv("SINDRELINK_TEST_HEADSCALE_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid isolated Headscale CA")
	}
	key, err := os.ReadFile(os.Getenv("SINDRELINK_TEST_HEADSCALE_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := mesh.NewHeadscale(origin, strings.TrimSpace(string(key)), roots)
	if err != nil {
		t.Fatal(err)
	}
	verifyMeshHTTPEnrollment(t, provider, "hskey-auth-")
}
