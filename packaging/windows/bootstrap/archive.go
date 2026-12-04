//go:build installer_test || (windows && sindrelink_setup)

package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Only these regular files may be placed in the protected installer directory.
var bundleLimits = map[string]uint64{
	"bundle-manifest.json":    8 << 10,
	"mesh-profile.json":       8 << 10,
	"Install-MeshBackend.ps1": 128 << 10,
	"Install-MeshClient.ps1":  128 << 10,
	"SindreLinkDesktop.exe":   128 << 20,
	"tailscale-amd64.msi":     128 << 20,
}

func extractBundle(payload []byte, dir string) error {
	archive, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return fmt.Errorf("open installer archive: %w", err)
	}
	if len(archive.File) != len(bundleLimits) {
		return fmt.Errorf("unexpected installer archive member count")
	}
	seen := make(map[string]bool, len(bundleLimits))
	for _, file := range archive.File {
		limit, ok := bundleLimits[file.Name]
		if !ok || seen[file.Name] || !file.Mode().IsRegular() ||
			file.UncompressedSize64 == 0 || file.UncompressedSize64 > limit {
			return fmt.Errorf("unexpected installer archive member")
		}
		seen[file.Name] = true
	}
	for _, file := range archive.File {
		if err := extractMember(file, dir); err != nil {
			return fmt.Errorf("extract %s: %w", file.Name, err)
		}
	}
	return nil
}

func extractMember(file *zip.File, dir string) error {
	src, err := file.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, file.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	size := int64(file.UncompressedSize64)
	n, copyErr := io.Copy(dst, io.LimitReader(src, size+1))
	closeErr := dst.Close()
	switch {
	case copyErr != nil:
		return copyErr
	case closeErr != nil:
		return closeErr
	case n != size:
		return fmt.Errorf("unexpected extracted size")
	}
	return nil
}
