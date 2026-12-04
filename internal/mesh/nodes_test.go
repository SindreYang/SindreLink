package mesh

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestManageOnlyDedicatedTags(t *testing.T) {
	const own = `{"id":"1","givenName":"lab-one","ipAddresses":["100.64.0.1"],"online":true,"tags":["tag:sindrelink"],"machineKey":"not-for-client"}`
	const shared = `{"id":"2","givenName":"shared","tags":["tag:sindrelink","tag:shared"]}`
	var deletes atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-only" {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/node":
			fmt.Fprintf(w, `{"nodes":[%s,%s]}`, own, shared)
		case "GET /api/v1/node/1":
			fmt.Fprintf(w, `{"node":%s}`, own)
		case "GET /api/v1/node/2":
			fmt.Fprintf(w, `{"node":%s}`, shared)
		case "DELETE /api/v1/node/1":
			deletes.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	p := x509.NewCertPool()
	p.AddCert(s.Certificate())
	h, err := NewHeadscale(s.URL, "test-only", p)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ds, err := h.ListDevices(ctx)
	if err != nil || len(ds) != 1 || ds[0].ID != "1" || ds[0].Name != "lab-one" || !ds[0].Online || len(ds[0].Addresses) != 1 {
		t.Fatal("dedicated node was not correctly projected")
	}
	for _, id := range []string{"2", "0001", "../1", "0", "9"} {
		if err := h.RevokeDevice(ctx, id); !errors.Is(err, ErrNodeNotManaged) {
			t.Fatalf("unexpected removal outcome for %q: %v", id, err)
		}
	}
	if deletes.Load() != 0 {
		t.Fatal("attempted unauthorized delete")
	}
	if err := h.RevokeDevice(ctx, "1"); err != nil || deletes.Load() != 1 {
		t.Fatalf("dedicated node was not removed: %v", err)
	}
}
