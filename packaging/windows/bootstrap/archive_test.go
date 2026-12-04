//go:build installer_test || (windows && sindrelink_setup)

package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, wrongName string, mode os.FileMode, dataSize int) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for name := range bundleLimits {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		data := []byte(name)
		if name == "mesh-profile.json" {
			if wrongName != "" {
				header.Name = wrongName
			}
			if mode != 0 {
				header.SetMode(mode)
			}
			if dataSize > 0 {
				data = bytes.Repeat([]byte{'x'}, dataSize)
			}
		}
		out, err := writer.CreateHeader(header)
		if err == nil {
			_, err = out.Write(data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractExactBundle(t *testing.T) {
	dir := t.TempDir()
	bundle := fixture(t, "", 0, 0)
	if err := extractBundle(bundle, dir); err != nil {
		t.Fatal(err)
	}
	for name := range bundleLimits {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != name {
			t.Fatalf("%s: invalid extraction (%v)", name, err)
		}
	}
	if err := extractBundle(bundle, dir); err == nil {
		t.Fatal("overwrote an existing member")
	}
}

func TestRejectUnexpectedBundleBeforeWriting(t *testing.T) {
	for _, candidate := range []struct {
		name string
		path string
		mode os.FileMode
		size int
	}{
		{name: "traversal", path: "../mesh-profile.json"},
		{name: "duplicate", path: "bundle-manifest.json"},
		{name: "alternate stream", path: "mesh-profile.json:stream"},
		{name: "symlink", mode: os.ModeSymlink | 0777},
		{name: "oversize", size: int(bundleLimits["mesh-profile.json"]) + 1},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := extractBundle(fixture(t, candidate.path, candidate.mode, candidate.size), dir); err == nil {
				t.Fatal("invalid member was accepted")
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatalf("invalid bundle modified destination: %v", err)
			}
		})
	}
}
