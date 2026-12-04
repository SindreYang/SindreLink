package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type testLocal struct {
	checkErr error
	control  string
	key      string
}

func (l *testLocal) check(context.Context) error { return l.checkErr }
func (l *testLocal) join(_ context.Context, control, key string) error {
	l.control, l.key = control, key
	return nil
}

func TestClientExchangesOnlyForReadyDaemon(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var input struct{ Code string }
		if r.URL.Path != "/api/mesh/join" || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&input) != nil || input.Code != "000123" {
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"registrationKey": "hskey-auth-fake"})
	}))
	defer s.Close()
	cfg := ClientConfig{s.URL, "https://coordinator.invalid/"}
	ctx := context.Background()
	local := &testLocal{checkErr: ErrLocalService}
	if err := joinClient(ctx, cfg, s.Client(), local, "000123"); !errors.Is(err, ErrLocalService) || calls.Load() != 0 {
		t.Fatalf("consumed code before local service validation: %v", err)
	}
	local.checkErr = nil
	if err := joinClient(ctx, cfg, s.Client(), local, "１２３４５６"); !errors.Is(err, ErrCode) || calls.Load() != 0 {
		t.Fatal("accepted non-ASCII digits")
	}
	if err := joinClient(ctx, cfg, s.Client(), local, "000123"); err != nil || local.control != "https://coordinator.invalid" || local.key != "hskey-auth-fake" || calls.Load() != 1 {
		t.Fatalf("valid code did not reach the isolated local service: %v", err)
	}
}

func TestClientDoesNotFollowRedirectOrEchoServerError(t *testing.T) {
	var follow atomic.Int32
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { follow.Add(1) }))
	defer dest.Close()
	for _, tc := range []struct {
		status int
		want   error
	}{{307, ErrExchange}, {400, ErrCode}, {429, ErrPaced}, {404, ErrDisabled}, {502, ErrExchange}} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", dest.URL)
			w.WriteHeader(tc.status)
			w.Write([]byte("must not echo credentials"))
		}))
		local := &testLocal{}
		err := joinClient(context.Background(), ClientConfig{s.URL, "https://coordinator.invalid"}, s.Client(), local, "000123")
		s.Close()
		if !errors.Is(err, tc.want) || follow.Load() != 0 || local.key != "" {
			t.Fatalf("status %d: %v", tc.status, err)
		}
	}
}
