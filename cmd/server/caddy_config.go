package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	link "github.com/SindreYang/SindreLink/internal/link"
)

// applyCaddyfile validates separately, so a bad candidate never overwrites the
// last applied file. When Caddy is running, it must accept the candidate before
// the file is published.
func (a *app) applyCaddyfile(config []byte) error {
	if err := os.MkdirAll(a.cfg.Data, 0700); err != nil {
		return err
	}
	stable := filepath.Join(a.cfg.Data, "Caddyfile")
	tmp, err := os.CreateTemp(a.cfg.Data, ".Caddyfile-candidate-*")
	if err != nil {
		return err
	}
	candidate := tmp.Name()
	defer os.Remove(candidate)
	if _, err := tmp.Write(config); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := link.Run(a.ctx, a.cfg.Caddy, "validate", "--config", candidate, "--adapter", "caddyfile"); err != nil {
		return fmt.Errorf("validate Caddy candidate: %w", err)
	}
	reload := func(path string) error {
		return link.Run(a.ctx, a.cfg.Caddy, "reload", "--config", path, "--adapter", "caddyfile", "--address", "127.0.0.1:2019")
	}
	if a.caddy.Running() {
		if err := reload(candidate); err != nil {
			return fmt.Errorf("reload Caddy candidate: %w", err)
		}
		if err := link.Write(stable, config); err != nil {
			rollback := reload(stable)
			if rollback != nil {
				return errors.Join(err, fmt.Errorf("restore running Caddy configuration: %w", rollback))
			}
			return err
		}
		return nil
	}
	if err := link.Write(stable, config); err != nil {
		return err
	}
	return a.caddy.Start(a.ctx, a.cfg.Caddy, "run", "--config", stable, "--adapter", "caddyfile")
}
