//go:build linux

package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	meshSocket = "/run/sindrelink/mesh.sock"
	meshCLI    = "/usr/lib/sindrelink/tailscale"
)

func ManagedProfile(exe string) (ClientConfig, error) {
	var cfg ClientConfig
	b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "mesh-client.json"))
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	if _, err := httpsOrigin(cfg.Server); err != nil {
		return cfg, err
	}
	if _, err := httpsOrigin(cfg.Control); err != nil {
		return cfg, err
	}
	return cfg, nil
}

type managedDaemon struct{}

func (managedDaemon) check(ctx context.Context) error {
	st, err := os.Lstat(meshSocket)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return ErrLocalService
	}
	cmd := exec.CommandContext(ctx, meshCLI, "--socket="+meshSocket, "status", "--json")
	b, err := cmd.Output()
	// When logged out, the official status command may exit nonzero while
	// still returning its JSON. Other failure modes cannot pass validation.
	var state struct {
		BackendState string
		TailscaleIPs []string
	}
	if json.Unmarshal(b, &state) != nil {
		return ErrLocalService
	}
	if state.BackendState == "Running" && len(state.TailscaleIPs) > 0 {
		return ErrRegistered
	}
	if state.BackendState != "NeedsLogin" || len(state.TailscaleIPs) != 0 {
		return ErrLocalService
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return ErrLocalService
		}
	}
	return nil
}

func (managedDaemon) join(ctx context.Context, control, key string) error {
	dir, err := os.MkdirTemp("", "sindrelink-join-")
	if err != nil {
		return ErrLocalService
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "key")
	if os.WriteFile(path, []byte(key), 0600) != nil {
		return ErrLocalService
	}
	// Put only the file path in argv. The registration token is never printed.
	cmd := exec.CommandContext(ctx, meshCLI, "--socket="+meshSocket, "up", "--login-server="+control,
		"--auth-key=file:"+path, "--accept-dns=false", "--accept-routes=false", "--netfilter-mode=off", "--timeout=25s")
	if cmd.Run() != nil {
		return ErrExchange
	}
	if err := (managedDaemon{}).check(ctx); err != ErrRegistered {
		return ErrExchange
	}
	return nil
}

func JoinManagedClient(ctx context.Context, cfg ClientConfig, code string) error {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	return joinClient(ctx, cfg, &http.Client{Timeout: 8 * time.Second}, managedDaemon{}, code)
}

// ManagedDiagnostics reads only the dedicated SindreLink service.
func ManagedDiagnostics(ctx context.Context, _ ClientConfig) (Diagnostics, error) {
	st, err := os.Lstat(meshSocket)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return Diagnostics{}, ErrLocalService
	}
	return readDiagnostics(ctx, meshCLI, "--socket="+meshSocket)
}
