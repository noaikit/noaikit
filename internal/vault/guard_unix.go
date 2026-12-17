//go:build darwin || linux

package vault

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func guard(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Some FAT drivers report EPERM when hard links are unavailable.
// Confirm the filesystem before treating a permission error as unsupported.
func statRestoreFS(r *os.Root, tmp string, st *unix.Statfs_t) error {
	dir, err := r.Open(filepath.Dir(tmp))
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.Fstatfs(int(dir.Fd()), st)
}
