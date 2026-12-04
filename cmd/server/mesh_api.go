package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	l "github.com/SindreYang/SindreLink/internal/link"
	"github.com/SindreYang/SindreLink/internal/mesh"
)

type meshProvider interface {
	ExchangeInvite(context.Context, *mesh.Invites, string) (string, error)
}

type meshEnrollment struct {
	invites  *mesh.Invites
	provider meshProvider
}

func (a *app) meshAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil {
		http.Error(w, "HTTPS required", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/api/mesh/devices" || strings.HasPrefix(r.URL.Path, "/api/mesh/devices/") {
		a.meshDevices(w, r)
		return
	}
	switch r.URL.Path {
	case "/api/mesh/status", "/api/mesh/invite":
		// Do not hold the application lock while creating credentials or writing
		// a response; ordinary FRP/device operations remain independent.
		a.mu.Lock()
		authorized := a.admin(r)
		a.mu.Unlock()
		if !authorized {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/mesh/status" {
			if r.Method != http.MethodGet {
				meshMethod(w, "GET")
				return
			}
			send(w, l.M{"enabled": a.mesh != nil})
			return
		}
		if r.Method != http.MethodPost {
			meshMethod(w, "POST")
			return
		}
		if r.Header.Get("X-Link-Request") != "1" {
			http.Error(w, "invalid request", http.StatusForbidden)
			return
		}
		if a.mesh == nil {
			http.NotFound(w, r)
			return
		}
		code, expires, err := a.mesh.invites.Issue()
		if err != nil {
			http.Error(w, "could not create invite", http.StatusServiceUnavailable)
			return
		}
		send(w, l.M{"code": code, "expires": expires})
	case "/api/mesh/join":
		if a.mesh == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			meshMethod(w, "POST")
			return
		}
		contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || contentType != "application/json" {
			http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
			return
		}
		var input struct {
			Code string `json:"code"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256)
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&input) != nil || d.Decode(new(json.RawMessage)) != io.EOF {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		key, err := a.mesh.provider.ExchangeInvite(r.Context(), a.mesh.invites, input.Code)
		switch {
		case err == nil:
			send(w, l.M{"registrationKey": key})
		case errors.Is(err, mesh.ErrInvalidInvite):
			http.Error(w, "invalid or expired invite", http.StatusBadRequest)
		case errors.Is(err, mesh.ErrTryLater):
			w.Header().Set("Retry-After", "1")
			http.Error(w, "try again shortly", http.StatusTooManyRequests)
		default:
			http.Error(w, "could not complete enrollment; request a new invite", http.StatusBadGateway)
		}
	default:
		http.NotFound(w, r)
	}
}

func meshMethod(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}
