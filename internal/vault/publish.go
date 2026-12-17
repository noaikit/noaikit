package vault

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Both names are siblings. Keep the parent open so native rename calls
// stay relative to the directory resolved by os.Root.
func renameExclusive(r *os.Root, tmp, name string) error {
	if filepath.Dir(tmp) != filepath.Dir(name) {
		return ErrConflict
	}
	dir, err := r.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer dir.Close()
	err = renameInDir(dir, filepath.Base(tmp), filepath.Base(name))
	if err != nil {
		return &os.LinkError{Op: "rename exclusive", Old: tmp, New: name, Err: err}
	}
	return nil
}

// Writing directly to the final name is a last resort. O_EXCL makes the
// existence test and creation indivisible. Never remove a replacement
// installed by someone else after a write failure.
func writeRestore(r *os.Root, path string, mode os.FileMode, stream func(io.Writer) error) (os.FileInfo, error) {
	dst, err := r.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	err = stream(dst)
	if err == nil {
		err = dst.Chmod(mode)
	}
	if err == nil {
		err = dst.Sync()
	}
	info, statErr := dst.Stat()
	if err == nil {
		err = statErr
	}
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		if current, e := r.Lstat(path); e == nil && info != nil && os.SameFile(info, current) {
			_ = r.Remove(path)
		}
		return nil, err
	}
	return info, nil
}

type publishOp func(*os.Root, string, string) error

func (file *restoreFile) publish(r *os.Root, mode os.FileMode, stream func(io.Writer) error, link, rename publishOp) error {
	tmp, name := file.tmp, file.name
	err := link(r, tmp, name)
	if err == nil {
		return r.Remove(tmp)
	}
	if !errors.Is(err, errors.ErrUnsupported) && !unsupportedLink(r, tmp, err) {
		return err
	}

	// A check followed by ordinary Rename could overwrite a concurrent writer.
	err = rename(r, tmp, name)
	if err == nil {
		current, err := r.Lstat(name)
		if err != nil {
			return err
		}
		// Some removable filesystems assign a new file ID on rename. Verify
		// the bytes before recording the new identity for the final recheck.
		if !unchanged(file.plain, current) {
			ok, err := match(r, name, false, stream)
			if err != nil {
				return err
			}
			if !ok {
				return ErrConflict
			}
			file.plain = current
		}
		return nil
	}
	if !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	// Re-authenticate from the blob, never copy from a replaceable temp.
	file.plain, err = writeRestore(r, name, mode, stream)
	if err != nil {
		return err
	}
	return r.Remove(tmp)
}
