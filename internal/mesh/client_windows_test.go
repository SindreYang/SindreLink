//go:build windows

package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWindowsBackendRequiresFreshMatchingReceipt(t *testing.T) {
	root := t.TempDir()
	official, owner := filepath.Join(root, "Tailscale"), filepath.Join(root, "SindreLink")
	for _, path := range []string{official, owner} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cli := []byte("test-cli")
	service := []byte("test-service")
	cliFile, svcFile := filepath.Join(official, "tailscale.exe"), filepath.Join(official, "tailscaled.exe")
	if err := os.WriteFile(cliFile, cli, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svcFile, service, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyWindowsBackend(root); err == nil {
		t.Fatal("accepted an unmanaged Windows installation")
	}
	st, err := os.Stat(svcFile)
	if err != nil {
		t.Fatal(err)
	}
	data := st.Sys().(*syscall.Win32FileAttributeData)
	ft := uint64(data.CreationTime.HighDateTime)<<32 | uint64(data.CreationTime.LowDateTime)
	r := windowsReceipt{ClientConfig: ClientConfig{"https://mgr.invalid", "https://control.invalid"}, Version: 1,
		CLISHA256: fmt.Sprintf("%x", sha256.Sum256(cli)), ServiceSHA256: fmt.Sprintf("%x", sha256.Sum256(service)), ServiceCreated: fmt.Sprint(ft)}
	store := func() {
		t.Helper()
		b, _ := json.Marshal(r)
		if err := os.WriteFile(filepath.Join(owner, "mesh-owner.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	store()
	if _, _, err := verifyWindowsBackend(root); err != nil {
		t.Fatalf("rejected matching receipt: %v", err)
	}
	r.ServiceCreated = fmt.Sprint(ft + 1)
	store()
	if _, _, err := verifyWindowsBackend(root); err == nil {
		t.Fatal("accepted an obsolete ownership receipt")
	}
	r.ServiceCreated = fmt.Sprint(ft)
	store()
	if err := os.WriteFile(cliFile, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyWindowsBackend(root); err == nil {
		t.Fatal("accepted a different CLI")
	}
}

func TestWindowsServicePathMatchesOnlyOwnedBinary(t *testing.T) {
	target := `C:\Program Files\Tailscale\tailscaled.exe`
	// Both quoted SCM image paths and exact unquoted paths are supported.
	for _, safe := range []string{target, `"` + target + `" /subproc`} {
		if !servicePathMatches(safe, target) {
			t.Fatal("rejected installed service path")
		}
	}
	for _, bad := range []string{target + ".bak", `"` + target + `"suffix`, `"C:\Elsewhere\tailscaled.exe"`} {
		if servicePathMatches(bad, target) {
			t.Fatal("accepted different service image")
		}
	}
}

func TestWindowsInstalledBackendOwnership(t *testing.T) {
	if os.Getenv("SINDRELINK_TEST_OWNED_WINDOWS") != "yes" {
		t.Skip("signed disposable Windows installation not configured")
	}
	_, cli, err := verifyWindowsBackend(os.Getenv("ProgramFiles"))
	if err != nil || !registeredServiceMatches(filepath.Join(filepath.Dir(cli), "tailscaled.exe")) {
		t.Fatal("fresh installed backend did not match ownership receipt and service configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := (managedWindows{cli}).check(ctx); err != nil {
		t.Fatalf("fresh managed service did not report ready for code: %v", err)
	}
}
