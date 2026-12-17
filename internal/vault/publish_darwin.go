package vault

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func renameInDir(dir *os.File, from, to string) error {
	fd := int(dir.Fd())
	return unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL)
}

func unsupportedLink(r *os.Root, tmp string, err error) bool {
	if !errors.Is(err, unix.EPERM) {
		return false
	}
	var st unix.Statfs_t
	if err := statRestoreFS(r, tmp, &st); err != nil {
		return false
	}
	return isFAT(&st)
}

func filesystemSidecar(dir, name string) bool {
	if !strings.HasPrefix(name, "._") {
		return false
	}
	var st unix.Statfs_t
	return unix.Statfs(dir, &st) == nil && isFAT(&st) && appleDouble(dir, name)
}

func isFAT(st *unix.Statfs_t) bool {
	switch strings.ToLower(unix.ByteSliceToString(st.Fstypename[:])) {
	case "msdos", "exfat":
		return true
	}
	return false
}
