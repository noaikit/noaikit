package vault

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func noSupport(_ *os.Root, src, dst string) error {
	return &os.LinkError{Op: "unsupported", Old: src, New: dst, Err: errors.ErrUnsupported}
}

func TestRestoreWithoutHardLinks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rename   publishOp
		conflict bool
	}{
		{"exclusive rename", renameExclusive, false},
		{"exclusive create", noSupport, false},
		{"rename collision", renameExclusive, true},
		{"create collision", noSupport, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			r, err := os.OpenRoot(root)
			must(t, err)
			defer r.Close()
			must(t, r.Mkdir("nested", 0700))
			name := filepath.Join("nested", "résumé 1.txt")
			item := restoreFile{name: name, tmp: name + ".nklocktmp"}
			data := bytes.Repeat([]byte("sample"), 18000)
			stream := func(w io.Writer) error { _, err := w.Write(data); return err }
			item.plain, err = writeRestore(r, item.tmp, 0640, stream)
			must(t, err)
			link := func(r *os.Root, from, to string) error {
				if tc.conflict {
					must(t, r.WriteFile(name, []byte("concurrent writer"), 0600))
				}
				return noSupport(r, from, to)
			}
			err = item.publish(r, 0640, stream, link, tc.rename)
			if tc.conflict {
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("expected collision, got %v", err)
				}
				if string(read(t, filepath.Join(root, name))) != "concurrent writer" {
					t.Fatal("overwrote destination")
				}
				if !bytes.Equal(read(t, filepath.Join(root, item.tmp)), data) {
					t.Fatal("changed staged file")
				}
				return
			}
			must(t, err)
			if !bytes.Equal(read(t, filepath.Join(root, name)), data) {
				t.Fatal("wrong content")
			}
			if _, err := r.Stat(item.tmp); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("left temporary file")
			}
			info, err := r.Stat(name)
			must(t, err)
			if !unchanged(item.plain, info) {
				t.Fatal("failed final identity check")
			}
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0640 {
				t.Fatal("lost permissions")
			}
		})
	}
}

func TestRestorePublishFailures(t *testing.T) {
	root := t.TempDir()
	r, err := os.OpenRoot(root)
	must(t, err)
	defer r.Close()
	item := restoreFile{name: "note", tmp: "note.nklocktmp"}
	must(t, r.WriteFile(item.tmp, []byte("staged"), 0600))
	deny := func(*os.Root, string, string) error { return os.ErrPermission }
	fail := func(w io.Writer) error {
		_, err := io.WriteString(w, "partial")
		must(t, err)
		return io.ErrUnexpectedEOF
	}
	for _, ops := range []struct {
		link, rename publishOp
		want         error
	}{
		{deny, noSupport, os.ErrPermission}, {noSupport, deny, os.ErrPermission}, {noSupport, noSupport, io.ErrUnexpectedEOF},
	} {
		if err := item.publish(r, 0600, fail, ops.link, ops.rename); !errors.Is(err, ops.want) {
			t.Fatalf("expected %v, got %v", ops.want, err)
		}
		if _, err := r.Stat(item.name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published incomplete file")
		}
		if string(read(t, filepath.Join(root, item.tmp))) != "staged" {
			t.Fatal("lost staged file")
		}
	}
}

func TestVaultSidecar(t *testing.T) {
	root := t.TempDir()
	name := "._" + metaFile
	path := filepath.Join(root, name)
	header := []byte("\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        ")
	write(t, path, header)
	if vaultSidecar(root, name) {
		t.Fatal("ignored orphan file")
	}
	write(t, filepath.Join(root, metaFile), []byte("fixture"))
	if !vaultSidecar(root, name) {
		t.Fatal("missed metadata companion")
	}
	write(t, path, []byte("ordinary data"))
	if vaultSidecar(root, name) {
		t.Fatal("ignored user file")
	}
}
