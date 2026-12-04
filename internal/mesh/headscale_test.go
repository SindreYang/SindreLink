package mesh

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeadscaleExchange(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/api/v1/preauthkey" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test-only" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var p struct {
			Reusable, Ephemeral bool
			Expiration          time.Time
			ACLTags             []string
		}
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.Reusable || p.Ephemeral ||
			time.Until(p.Expiration) > enrollmentKeyTTL || time.Until(p.Expiration) < time.Minute ||
			len(p.ACLTags) != 1 || p.ACLTags[0] != meshTag {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"preAuthKey": map[string]any{
			"key": "hskey-auth-test-only", "expiration": p.Expiration, "aclTags": p.ACLTags,
		}})
	}))
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	h, err := NewHeadscale(s.URL, "test-only", pool)
	if err != nil {
		t.Fatal(err)
	}
	verifyProviderExchange(t, h)
	if requests.Load() != 1 {
		t.Fatalf("only a correct fresh invite should call the provider; got %d", requests.Load())
	}
}

func verifyProviderExchange(t *testing.T, h *Headscale) {
	t.Helper()
	i := NewInvites()
	if _, err := h.ExchangeInvite(context.Background(), i, "invalid"); !errors.Is(err, ErrInvalidInvite) {
		t.Fatal("invalid invite was not rejected")
	}
	code, _, err := i.Issue()
	if err != nil {
		t.Fatal(err)
	}
	k, err := h.ExchangeInvite(context.Background(), i, code)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(k, "hskey-auth-") || k == h.apiKey {
		t.Fatal("did not get a device credential")
	}
	if _, err := h.ExchangeInvite(context.Background(), i, code); !errors.Is(err, ErrInvalidInvite) {
		t.Fatal("reused invite was not rejected")
	}
}

func TestHeadscaleReal(t *testing.T) {
	origin := os.Getenv("SINDRELINK_TEST_HEADSCALE_ORIGIN")
	if origin == "" {
		t.Skip("isolated Headscale instance not configured")
	}
	pem, err := os.ReadFile(os.Getenv("SINDRELINK_TEST_HEADSCALE_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("invalid isolated Headscale CA")
	}
	key, err := os.ReadFile(os.Getenv("SINDRELINK_TEST_HEADSCALE_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHeadscale(origin, strings.TrimSpace(string(key)), pool)
	if err != nil {
		t.Fatal(err)
	}
	verifyProviderExchange(t, h)
}
