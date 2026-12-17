package vault

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func renameInDir(dir *os.File, from, to string) error {
	fd := int(dir.Fd())
	err := unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE)
	// These are distinct sibling names. Older filesystems reject this flag.
	if errors.Is(err, unix.EINVAL) {
		return errors.ErrUnsupported
	}
	return err
}

func unsupportedLink(r *os.Root, tmp string, err error) bool {
	if !errors.Is(err, unix.EPERM) {
		return false
	}
	var st unix.Statfs_t
	return statRestoreFS(r, tmp, &st) == nil && (st.Type == unix.MSDOS_SUPER_MAGIC || st.Type == unix.EXFAT_SUPER_MAGIC)
}

func filesystemSidecar(dir, name string) bool { return false }
