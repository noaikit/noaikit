package vault

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// macOS stores extended attributes as AppleDouble companions on FAT volumes.
// Identify the header and its actual sibling, never ignore the prefix alone.
func appleDouble(dir, name string) bool {
	target, ok := strings.CutPrefix(name, "._")
	if !ok || target == "" || target == "." || target == ".." {
		return false
	}
	st, err := os.Lstat(filepath.Join(dir, target))
	if err != nil || (!st.IsDir() && !st.Mode().IsRegular()) {
		return false
	}
	f, err := regular(filepath.Join(dir, name))
	if err != nil {
		return false
	}
	defer f.Close()
	const header = "\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        "
	var b [len(header)]byte
	_, err = io.ReadFull(f, b[:])
	return err == nil && string(b[:]) == header
}

// Only vault-managed siblings can be ignored when determining lock status.
func vaultSidecar(root, name string) bool {
	target, found := strings.CutPrefix(name, "._")
	if !found {
		return false
	}
	if target != metaFile && target != timerFile {
		if !strings.HasSuffix(target, blobExt) {
			return false
		}
		if _, err := parseBlobID(target); err != nil {
			return false
		}
	}
	return appleDouble(root, name)
}
