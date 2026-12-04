package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	l "github.com/SindreYang/SindreLink/internal/link"
)

type backupDevice struct {
	Name string
	OS   string
}

type configBackup struct {
	Version int
	Devices map[string]backupDevice
	Tunnels map[string]l.Tunnel
	Sites   map[string]l.Site
}

func (a *app) backup() configBackup {
	b := configBackup{1, map[string]backupDevice{}, a.state.Tunnels, a.state.Sites}
	for _, tunnel := range b.Tunnels {
		for _, id := range []string{tunnel.Device, tunnel.Visitor} {
			if d, ok := a.state.Devices[id]; ok {
				b.Devices[id] = backupDevice{d.Name, d.OS}
			}
		}
	}
	return b
}

// restoreCandidate validates the full candidate before any live configuration
// or stored data changes. Mapping carries identifiers only, never credentials.
func (a *app) restoreCandidate(w http.ResponseWriter, r *http.Request, s l.State) (l.State, error) {
	var in struct {
		configBackup
		DeviceMap map[string]string
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := d.Decode(&in); err != nil {
		return s, err
	}
	var extra json.RawMessage
	if err := d.Decode(&extra); err != io.EOF {
		return s, errors.New("invalid trailing backup data")
	}
	if (in.Version != 0 && in.Version != 1) || in.Tunnels == nil || in.Sites == nil {
		return s, errors.New("invalid or unsupported backup")
	}

	targets := map[string]string{}
	used := map[string]string{}
	resolve := func(src string) (string, error) {
		if dst, ok := targets[src]; ok {
			return dst, nil
		}
		dst, explicit := in.DeviceMap[src]
		if !explicit {
			dst = src
		}
		device, ok := s.Devices[dst]
		if !l.ID(src) || !ok || device.Revoked {
			return "", fmt.Errorf("backup device %q needs an active destination", src)
		}
		if peer, exists := used[dst]; exists && peer != src {
			return "", errors.New("two backup devices cannot share a destination")
		}
		targets[src], used[dst] = dst, src
		return dst, nil
	}
	for id, tunnel := range in.Tunnels {
		if id != tunnel.ID {
			return s, errors.New("invalid tunnel id")
		}
		var err error
		tunnel.Device, err = resolve(tunnel.Device)
		if err != nil {
			return s, err
		}
		if tunnel.Visitor != "" {
			tunnel.Visitor, err = resolve(tunnel.Visitor)
			if err != nil {
				return s, err
			}
		}
		in.Tunnels[id] = tunnel
	}
	for src := range in.DeviceMap {
		if _, ok := targets[src]; !ok {
			return s, errors.New("backup mapping refers to an unused device")
		}
	}
	s.Tunnels, s.Sites = in.Tunnels, in.Sites
	for _, tunnel := range s.Tunnels {
		if err := l.ValidateTunnel(s, tunnel, a.cfg.MinPort, a.cfg.MaxPort); err != nil {
			return s, err
		}
	}
	for id, site := range s.Sites {
		if id != site.ID {
			return s, errors.New("invalid website id")
		}
		if err := l.ValidateSite(s, site); err != nil {
			return s, err
		}
	}
	return s, nil
}
