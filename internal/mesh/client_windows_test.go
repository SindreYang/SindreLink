//go:build windows

package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

var labWindowsCodeFile = flag.String("sindrelink.lab-code-file", "", "one-time input file for the disposable lab")
var labWindowsOperatorTemp = flag.String("sindrelink.lab-operator-temp", "", "private writable directory of the temporary lab operator")
var labWindowsOperatorSID = flag.String("sindrelink.lab-operator-sid", "", "expected standard account SID in the disposable lab")

// This is the same entry point the Windows desktop uses, with a signed backend
// and a one-time lab code. It is never enabled by the default unit tests.
func TestWindowsInstalledBackendJoin(t *testing.T) {
	path := *labWindowsCodeFile
	if path == "" {
		t.Skip("real isolated enrollment not configured")
	}
	if *labWindowsOperatorSID == "" {
		t.Fatal("a disposable standard account is required")
	}
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal("could not query the test operator token")
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal("could not query the test operator SID")
	}
	sid, err := user.User.Sid.String()
	if err != nil || sid != *labWindowsOperatorSID {
		t.Fatal("the test is not running under the temporary standard account")
	}
	admins := syscall.NewLazyDLL(filepath.Join(os.Getenv("SystemRoot"), "System32", "shell32.dll")).NewProc("IsUserAnAdmin")
	if err := admins.Find(); err != nil {
		t.Fatal("could not verify standard account privileges")
	}
	isAdmin, _, _ := admins.Call()
	if isAdmin != 0 {
		t.Fatal("enrollment must not require administrator privileges")
	}
	// Alternate-credential CI launches do not necessarily inherit a usable
	// per-user TEMP like a normal Windows desktop session does.
	if !filepath.IsAbs(*labWindowsOperatorTemp) {
		t.Fatal("the lab operator requires a private writable temp directory")
	}
	t.Setenv("TEMP", *labWindowsOperatorTemp)
	t.Setenv("TMP", *labWindowsOperatorTemp)
	probe, err := os.MkdirTemp("", "sindrelink-lab-probe-")
	if err != nil {
		t.Fatal("the lab operator cannot create its own temporary directory")
	}
	if err := os.Remove(probe); err != nil {
		t.Fatal("could not remove the lab operator's temporary probe")
	}
	t.Log("The installer is already finished; enrollment runs under a separate non-admin account with a writable personal temp directory.")
	cfg, err := ManagedProfile("")
	if err != nil {
		t.Fatal("no managed Windows profile")
	}
	for _, endpoint := range []string{cfg.Server, cfg.Control} {
		origin, err := url.Parse(endpoint)
		if err != nil || origin.Scheme != "https" || origin.Hostname() != "127.0.0.1" {
			t.Fatal("the enrollment test accepts only loopback HTTPS")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("could not open the lab code file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 17))
	if err != nil || len(b) > 16 {
		t.Fatal("invalid lab code file")
	}
	code := strings.TrimSpace(string(b))
	if !validCode(code) {
		t.Fatal("invalid lab invitation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	// Reject several wrong entries from the same installed device without
	// rotating the real code or consuming the service's unused registration.
	attempts := 0
	for _, wrong := range []string{"000000", "000001", "000002", "000003"} {
		if wrong == code {
			continue
		}
		if err := JoinManagedClient(ctx, cfg, wrong); !errors.Is(err, ErrCode) {
			t.Fatalf("wrong numeric code did not produce the expected rejection: %v", err)
		}
		attempts++
		if attempts == 3 {
			break
		}
	}
	if err := JoinManagedClient(ctx, cfg, code); err != nil {
		t.Fatalf("real desktop enrollment after the three wrong attempts failed: %v", err)
	}
	diag, err := ManagedDiagnostics(ctx, cfg)
	if err != nil || diag.VirtualIP == "" {
		t.Fatalf("desktop diagnostics did not report the assigned virtual IP: %v", err)
	}
	t.Log("Three wrong numeric entries did not lock the device; its original invitation still worked.")
}
