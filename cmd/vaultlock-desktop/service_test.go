//go:build darwin || windows || desktop

package main

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesktopPreview(t *testing.T) {
	var service Service
	defer service.CloseViewer()
	root := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.WriteFile(filepath.Join(root, "note"), []byte("synthetic"), 0600))
	check(os.WriteFile(filepath.Join(root, "image"), []byte("\x89PNG\r\n\x1a\n"), 0600))
	check(os.WriteFile(filepath.Join(root, "binary"), []byte{0, 1, 2}, 0600))
	password := rand.Text()
	key, err := service.Lock(root, password)
	check(err)
	if len(key) != 39 {
		t.Fatal("missing key")
	}
	status, err := service.Inspect(root)
	check(err)
	if status.State != "Locked" {
		t.Fatal(status.State)
	}
	files, err := service.Browse(root, password)
	check(err)
	if len(files) != 3 {
		t.Fatal("missing headers")
	}
	text, err := service.Preview("note")
	check(err)
	if text.Image || text.Content != "synthetic" {
		t.Fatal("text preview")
	}
	pic, err := service.Preview("image")
	check(err)
	if !pic.Image || !strings.HasPrefix(pic.Content, "data:image/png;base64,") {
		t.Fatal("image preview")
	}
	if _, err := service.Preview("binary"); err == nil {
		t.Fatal("unsafe binary preview")
	}
	for _, path := range files {
		if _, err := os.Stat(filepath.Join(root, path)); !os.IsNotExist(err) {
			t.Fatal("preview exposed a file")
		}
	}
	service.CloseViewer()
	if _, err := service.Preview("note"); err == nil {
		t.Fatal("session was not closed")
	}
	check(service.Unlock(root, password, ""))
}
func TestPreviewLimit(t *testing.T) {
	var b previewBuffer
	if _, err := b.Write(make([]byte, 8<<20+1)); err == nil {
		t.Fatal("unbounded preview")
	}
}
