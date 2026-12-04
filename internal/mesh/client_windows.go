//go:build windows

package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type windowsReceipt struct {
	ClientConfig
	Version        int
	CLISHA256      string
	ServiceSHA256  string
	ServiceCreated string
}

// Windows has one system Tailscale service. Do not adopt it: only accept a
// protected receipt from a fresh installation specifically owned by SindreLink.
func verifyWindowsBackend(root string) (windowsReceipt, string, error) {
	var r windowsReceipt
	if !filepath.IsAbs(root) {
		return r, "", ErrLocalService
	}
	f, err := os.Open(filepath.Join(root, "SindreLink", "mesh-owner.json"))
	if err != nil {
		return r, "", ErrLocalService
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &r) != nil || r.Version != 1 {
		return r, "", ErrLocalService
	}
	if _, err := httpsOrigin(r.Server); err != nil {
		return r, "", ErrLocalService
	}
	if _, err := httpsOrigin(r.Control); err != nil {
		return r, "", ErrLocalService
	}
	dir := filepath.Join(root, "Tailscale")
	cli, service := filepath.Join(dir, "tailscale.exe"), filepath.Join(dir, "tailscaled.exe")
	if !matchingFile(cli, r.CLISHA256, "") || r.ServiceCreated == "" ||
		!matchingFile(service, r.ServiceSHA256, r.ServiceCreated) {
		return r, "", ErrLocalService
	}
	return r, cli, nil
}

func matchingFile(path, digest, created string) bool {
	if len(digest) != 64 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 256<<20 {
		return false
	}
	if created != "" {
		data, ok := st.Sys().(*syscall.Win32FileAttributeData)
		if !ok {
			return false
		}
		ft := uint64(data.CreationTime.HighDateTime)<<32 | uint64(data.CreationTime.LowDateTime)
		if strconv.FormatUint(ft, 10) != created {
			return false
		}
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, (256<<20)+1)); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), digest)
}

// Check the machine's service registration before asking for a credential.
// An arbitrary daemon at the default LocalAPI endpoint is not sufficient.
func registeredServiceMatches(expected string) bool {
	var h syscall.Handle
	path, _ := syscall.UTF16PtrFromString(`SYSTEM\CurrentControlSet\Services\Tailscale`)
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_QUERY_VALUE, &h) != nil {
		return false
	}
	defer syscall.RegCloseKey(h)
	name, _ := syscall.UTF16PtrFromString("ImagePath")
	data := make([]uint16, 2048)
	length := uint32(len(data) * 2)
	var kind uint32
	if syscall.RegQueryValueEx(h, name, nil, &kind, (*byte)(unsafe.Pointer(&data[0])), &length) != nil ||
		(kind != syscall.REG_SZ && kind != syscall.REG_EXPAND_SZ) || length%2 != 0 {
		return false
	}
	return servicePathMatches(syscall.UTF16ToString(data[:length/2]), expected)
}

func servicePathMatches(value, expected string) bool {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' {
		end := strings.IndexByte(value[1:], '"')
		return end >= 0 && strings.EqualFold(value[1:1+end], expected) &&
			(len(value) == end+2 || value[end+2] == ' ' || value[end+2] == '\t')
	}
	return strings.EqualFold(value, expected) ||
		(len(value) > len(expected) && strings.EqualFold(value[:len(expected)], expected) &&
			(value[len(expected)] == ' ' || value[len(expected)] == '\t'))
}

func ManagedProfile(_ string) (ClientConfig, error) {
	r, _, err := verifyWindowsBackend(os.Getenv("ProgramFiles"))
	return r.ClientConfig, err
}

type managedWindows struct{ cli string }

func (m managedWindows) check(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, m.cli, "status", "--json")
	b, err := cmd.Output()
	var s struct {
		BackendState string
		TailscaleIPs []string
	}
	if json.Unmarshal(b, &s) != nil {
		return ErrLocalService
	}
	if s.BackendState == "Running" && len(s.TailscaleIPs) > 0 {
		return ErrRegistered
	}
	if s.BackendState != "NeedsLogin" || len(s.TailscaleIPs) != 0 {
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
func (m managedWindows) join(ctx context.Context, control, key string) error {
	// The per-user directory is inherited from the Windows user's private
	// temp folder. A real credential never appears in command arguments.
	dir, err := os.MkdirTemp("", "sindrelink-join-")
	if err != nil {
		return ErrLocalService
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "key")
	if os.WriteFile(path, []byte(key), 0600) != nil {
		return ErrLocalService
	}
	cmd := exec.CommandContext(ctx, m.cli, "up", "--login-server="+control, "--auth-key=file:"+path,
		"--accept-dns=false", "--accept-routes=false", "--unattended", "--timeout=25s")
	if cmd.Run() != nil {
		return ErrExchange
	}
	if m.check(ctx) != ErrRegistered {
		return ErrExchange
	}
	return nil
}

func ownedWindowsCLI(cfg ClientConfig) (string, error) {
	r, cli, err := verifyWindowsBackend(os.Getenv("ProgramFiles"))
	if err != nil || r.ClientConfig != cfg || !registeredServiceMatches(filepath.Join(filepath.Dir(cli), "tailscaled.exe")) {
		return "", ErrLocalService
	}
	return cli, nil
}

// ManagedDiagnostics does not contact any unowned Windows service.
func ManagedDiagnostics(ctx context.Context, cfg ClientConfig) (Diagnostics, error) {
	cli, err := ownedWindowsCLI(cfg)
	if err != nil {
		return Diagnostics{}, err
	}
	return readDiagnostics(ctx, cli)
}

func JoinManagedClient(ctx context.Context, cfg ClientConfig, code string) error {
	cli, err := ownedWindowsCLI(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	return joinClient(ctx, cfg, &http.Client{Timeout: 8 * time.Second}, managedWindows{cli}, code)
}
