//go:build sindrelink_setup

package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

//go:embed payload.zip
var payload []byte

var (
	kernel            = syscall.NewLazyDLL("kernel32.dll")
	shell             = syscall.NewLazyDLL("shell32.dll")
	ole               = syscall.NewLazyDLL("ole32.dll")
	advapi            = syscall.NewLazyDLL("advapi32.dll")
	user              = syscall.NewLazyDLL("user32.dll")
	programFilesID    = syscall.GUID{Data1: 0x905e63b6, Data2: 0xc1bf, Data3: 0x494e, Data4: [8]byte{0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a}}
	programFilesX86ID = syscall.GUID{Data1: 0x7c5a40ef, Data2: 0xa0fb, Data3: 0x4bfc, Data4: [8]byte{0x87, 0x4a, 0xc0, 0xf2, 0xe0, 0xb9, 0xfa, 0x8e}}
	programDataID     = syscall.GUID{Data1: 0x62ab5d82, Data2: 0xfdc1, Data3: 0x4dc3, Data4: [8]byte{0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97}}
)

func main() {
	quiet, check := false, false
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--quiet":
			quiet = true
		case "--check-only":
			check = true
		default:
			dialog("无法识别安装参数。", true)
			os.Exit(2)
		}
	}
	if err := install(check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if !quiet {
			dialog("安装未完成。\r\n\r\n"+err.Error(), true)
		}
		os.Exit(1)
	}
	if !quiet {
		message := "安装完成。请打开 Program Files 下 SindreLink 文件夹中的 SindreLinkDesktop.exe。"
		if check {
			message = "安装检查通过。没有修改已安装的应用。"
		}
		dialog(message, false)
	}
}

func install(check bool) (err error) {
	programFiles, err := knownFolder(&programFilesID)
	if err != nil {
		return err
	}
	programFilesX86, err := knownFolder(&programFilesX86ID)
	if err != nil {
		return err
	}
	programData, err := knownFolder(&programDataID)
	if err != nil {
		return err
	}
	var buf [32768]uint16
	n, _, callErr := kernel.NewProc("GetSystemWindowsDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return fmt.Errorf("resolve the Windows system directory: %w", callErr)
	}
	systemRoot := syscall.UTF16ToString(buf[:n])
	dir, err := privateStage(programFiles)
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil && err == nil {
			err = fmt.Errorf("remove installer staging directory: %w", cleanupErr)
		}
	}()
	if err = extractBundle(payload, dir); err != nil {
		return err
	}
	ps := filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	args := []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-File", filepath.Join(dir, "Install-MeshClient.ps1")}
	if check {
		args = append(args, "-CheckOnly")
	}
	cmd := exec.Command(ps, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"SystemRoot="+systemRoot, "windir="+systemRoot, "ProgramFiles="+programFiles,
		"ProgramFiles(x86)="+programFilesX86, "ProgramData="+programData,
		"PATH="+filepath.Join(systemRoot, "System32")+";"+systemRoot,
		"PSModulePath="+filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "Modules"),
		"TEMP="+dir, "TMP="+dir,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, execErr := cmd.CombinedOutput()
	if execErr != nil {
		message := strings.TrimSpace(string(out))
		if len(message) > 1500 {
			message = message[:1500]
		}
		return fmt.Errorf("Windows installer failed (%w): %s", execErr, message)
	}
	return nil
}

func knownFolder(id *syscall.GUID) (string, error) {
	var path *uint16
	hr, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(id)), 0, 0, uintptr(unsafe.Pointer(&path)))
	if hr != 0 || path == nil {
		return "", fmt.Errorf("resolve a Windows known folder: 0x%08x", uint32(hr))
	}
	defer ole.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(path)))
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(path), n*2)) != 0 {
		n++
	}
	result := syscall.UTF16ToString(unsafe.Slice(path, n))
	if !filepath.IsAbs(result) {
		return "", fmt.Errorf("Windows returned a non-absolute known folder")
	}
	return result, nil
}

// Never extract privileged scripts beneath a user-writable temporary directory.
func privateStage(parent string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(parent, ".SindreLink-Setup-"+hex.EncodeToString(nonce[:]))
	name, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	dacl, _ := syscall.UTF16PtrFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	var descriptor uintptr
	ok, _, callErr := advapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(uintptr(unsafe.Pointer(dacl)), 1, uintptr(unsafe.Pointer(&descriptor)), 0)
	if ok == 0 {
		return "", fmt.Errorf("create private installer permissions: %w", callErr)
	}
	defer kernel.NewProc("LocalFree").Call(descriptor)
	attrs := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: descriptor}
	if err := syscall.CreateDirectory(name, &attrs); err != nil {
		return "", fmt.Errorf("create private installer directory: %w", err)
	}
	return dir, nil
}

func dialog(message string, failed bool) {
	title, _ := syscall.UTF16PtrFromString("SindreLink 安装")
	body, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(message, "\x00", ""))
	icon := uintptr(0x40)
	if failed {
		icon = 0x10
	}
	user.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), icon)
}
