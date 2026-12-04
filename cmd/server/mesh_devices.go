package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	l "github.com/SindreYang/SindreLink/internal/link"
	"github.com/SindreYang/SindreLink/internal/mesh"
)

type meshDirectory interface {
	ListDevices(context.Context) ([]mesh.Device, error)
	RevokeDevice(context.Context, string) error
}

func (a *app) meshDevices(w http.ResponseWriter, r *http.Request) {
	if a.mesh == nil {
		http.NotFound(w, r)
		return
	}
	a.mu.Lock()
	authorized := a.admin(r)
	a.mu.Unlock()
	if !authorized {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	provider, ok := a.mesh.provider.(meshDirectory)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/api/mesh/devices" {
		if r.Method != http.MethodGet {
			meshMethod(w, "GET")
			return
		}
		devices, err := provider.ListDevices(r.Context())
		if err != nil {
			http.Error(w, "could not list mesh devices", http.StatusBadGateway)
			return
		}
		send(w, l.M{"devices": devices})
		return
	}
	if r.Method != http.MethodDelete {
		meshMethod(w, "DELETE")
		return
	}
	if r.Header.Get("X-Link-Request") != "1" {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/mesh/devices/")
	switch err := provider.RevokeDevice(r.Context(), id); {
	case err == nil:
		send(w, l.M{"ok": true})
	case errors.Is(err, mesh.ErrNodeNotManaged):
		http.NotFound(w, r)
	default:
		http.Error(w, "could not remove mesh device", http.StatusBadGateway)
	}
}
