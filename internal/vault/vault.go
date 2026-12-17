// Package vault implements the VLK2 folder format. Callers own and must
// clear credential buffers. Close an open Vault as soon as the operation ends.
package vault

import (
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrCredential = errors.New("invalid credential or damaged key wrap")
	ErrFormat     = errors.New("invalid VLK2 metadata")
	ErrConflict   = errors.New("refusing to overwrite existing data")
	ErrIntegrity  = errors.New("vault integrity check failed")
	ErrActive     = errors.New("timed unlock in progress")
)

type Error struct {
	Op, Path string
	Err      error
}

func (e *Error) Error() string { return fmt.Sprintf("%s %q: %v", e.Op, e.Path, e.Err) }
func (e *Error) Unwrap() error { return e.Err }

type Progress func(done, total int)

func (p Progress) report(n, total int) {
	if p != nil {
		p(n, total)
	}
}

type Vault struct {
	root     string
	key      []byte
	meta     *VaultMeta
	tempMeta bool
	lock     *os.File
}

func acquire(root string) (*Vault, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	path, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || filepath.Dir(path) == path {
		return nil, errors.New("choose a folder below the filesystem root")
	}
	lock, err := guard(path)
	if err != nil {
		return nil, &Error{"lock directory", path, err}
	}
	return &Vault{root: path, lock: lock}, nil
}
func (v *Vault) Close() {
	clear(v.key)
	v.key = nil
	if v.lock != nil {
		v.lock.Close()
		v.lock = nil
	}
}

func regular(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, &Error{"expected regular file", path, ErrConflict}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	now, err := f.Stat()
	if err != nil || !os.SameFile(st, now) {
		f.Close()
		return nil, ErrConflict
	}
	return f, nil
}

func Open(root string, secret []byte, recovery bool) (*Vault, error) {
	v, err := acquire(root)
	if err != nil {
		return nil, err
	}
	if err = v.checkInactive(); err != nil {
		v.Close()
		return nil, err
	}
	if err = v.authenticate(secret, recovery); err != nil {
		v.Close()
		return nil, &Error{"open", root, err}
	}
	return v, nil
}
func (v *Vault) authenticate(secret []byte, recovery bool) error {
	m, err := loadVaultMeta(v.root)
	if errors.Is(err, os.ErrNotExist) {
		m, err = readMeta(filepath.Join(v.root, metaFile+".tmp"))
		v.tempMeta = true
	}
	if err != nil {
		return err
	}
	wrapped, salt, aad := m.WrappedByPass, m.PassSalt, aadWrapPass
	if recovery {
		raw, err := parseRecoveryKey(string(secret))
		if err != nil {
			return ErrCredential
		}
		defer clear(raw)
		secret = raw
		wrapped, salt, aad = m.WrappedByRecovery, m.RecoverySalt, aadWrapRecovery
	}
	key, err := unwrapMasterKey(wrapped, secret, salt, m.Time, m.Memory, m.Threads, aad)
	if err != nil {
		return ErrCredential
	}
	v.key, v.meta = key, m
	return nil
}

// Lock returns a new recovery key once. During a timed unlock, Lock instead
// authenticates with the existing passphrase and retains both key wraps.
func Lock(root string, password []byte, p Progress) (string, error) {
	v, err := acquire(root)
	if err != nil {
		return "", err
	}
	defer v.Close()
	if _, err = os.Lstat(filepath.Join(v.root, metaFile)); err == nil {
		if v.checkInactive() != ErrActive {
			return "", errors.New("already locked or interrupted (run unlock to restore)")
		}
		if err = v.authenticate(password, false); err != nil {
			return "", err
		}
		return "", v.relock(p)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	files, dirs, err := v.scan(false)
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", errors.New("no files to lock")
	}
	var recovery string
	v.key, recovery, err = create(v.root, password)
	if err != nil {
		return "", err
	}
	return recovery, v.encrypt(files, dirs, p)
}

func (v *Vault) scan(timed bool) (files, dirs []string, err error) {
	err = filepath.WalkDir(v.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == v.root {
			return nil
		}
		name := d.Name()
		// On macOS the filesystem removes these when removing the base file.
		if filesystemSidecar(filepath.Dir(path), name) {
			return nil
		}
		if !utf8.ValidString(name) {
			return &Error{"invalid UTF-8 filename", path, ErrFormat}
		}
		if filepath.Dir(path) == v.root {
			if name == metaFile || name == timerFile {
				if timed {
					return nil
				}
				return &Error{"reserved name", name, ErrConflict}
			}
			if name == metaFile+".tmp" || name == timerFile+".tmp" || strings.HasSuffix(name, blobExt) || strings.HasSuffix(name, blobExt+".tmp") {
				return &Error{"reserved or interrupted file", name, ErrConflict}
			}
		}
		if d.IsDir() {
			dirs = append(dirs, path)
			return nil
		}
		if !d.Type().IsRegular() {
			return &Error{"symlink or special file", path, ErrConflict}
		}
		files = append(files, path)
		return nil
	})
	return
}
func (v *Vault) encrypt(files, dirs []string, p Progress) error {
	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return err
	}
	meta, err := os.Lstat(filepath.Join(v.root, metaFile))
	if err != nil {
		return err
	}
	for i, path := range files {
		if err := v.encryptOne(aead, path, meta); err != nil {
			return &Error{"lock interrupted, run unlock", path, err}
		}
		p.report(i+1, len(files))
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Remove(dirs[i]); err != nil {
			return err
		}
	}
	if err := syncDir(v.root); err != nil {
		return err
	}
	// WalkDir captured a snapshot. An editor can create a new file while
	// encryption is in progress, even with a cooperative vault lock.
	state, _, err := Status(v.root)
	if err != nil {
		return err
	}
	if state != "Locked" {
		return &Error{"folder changed during lock, inspect it before retrying", v.root, ErrConflict}
	}
	return nil
}

func unchanged(before, after os.FileInfo) bool {
	return before != nil && after != nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func (v *Vault) encryptOne(aead cipher.AEAD, path string, meta os.FileInfo) error {
	rel, err := filepath.Rel(v.root, path)
	if err != nil {
		return err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return ErrConflict
	}
	id, err := randomBytes(16)
	if err != nil {
		return err
	}
	blob := filepath.Join(v.root, hex.EncodeToString(id)+blobExt)
	if len(filepath.ToSlash(rel))+8+aead.Overhead() > maxHeaderSize {
		return ErrFormat
	}
	if err = encryptFileStreaming(aead, path, blob, id, filepath.ToSlash(rel), before.Mode().Perm()); err != nil {
		return err
	}
	if err = syncDir(v.root); err != nil {
		return err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return err
	}
	current, err := os.Lstat(filepath.Join(v.root, metaFile))
	if err != nil || !unchanged(meta, current) || !unchanged(before, after) {
		return ErrConflict
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

type blob struct {
	name, path string
	id, prefix []byte
	mode       fs.FileMode
}

func (v *Vault) each(fn func(cipher.AEAD, blob, *os.File) error, p Progress) (int, error) {
	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(v.root)
	if err != nil {
		return 0, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), blobExt) && !vaultSidecar(v.root, e.Name()) {
			names = append(names, e.Name())
		}
	}
	seen := make(map[string]bool)
	for i, name := range names {
		b := blob{name: name}
		b.id, err = parseBlobID(name)
		if err != nil {
			return i, err
		}
		f, err := regular(filepath.Join(v.root, name))
		if err != nil {
			return i, err
		}
		b.path, b.mode, b.prefix, err = readAndDecryptHeader(aead, f, b.id)
		if err == nil {
			if !fs.ValidPath(b.path) || b.path == "." || !filepath.IsLocal(filepath.FromSlash(b.path)) || seen[b.path] || b.path == metaFile || b.path == timerFile {
				err = ErrFormat
			} else {
				seen[b.path] = true
				err = fn(aead, b, f)
			}
		}
		f.Close()
		if err != nil {
			return i, &Error{"read", name, err}
		}
		p.report(i+1, len(names))
	}
	return len(names), nil
}

func (v *Vault) List() ([]string, error) {
	paths := []string{}
	_, err := v.each(func(_ cipher.AEAD, b blob, _ *os.File) error { paths = append(paths, b.path); return nil }, nil)
	sort.Strings(paths)
	return paths, err
}
func (v *Vault) View(path string, out io.Writer) error {
	found := errors.New("done")
	_, err := v.each(func(a cipher.AEAD, b blob, f *os.File) error {
		if b.path != path {
			return nil
		}
		if err := decryptChunks(a, f, out, b.id, b.prefix); err != nil {
			return err
		}
		return found
	}, nil)
	if errors.Is(err, found) {
		return nil
	}
	if err != nil {
		return err
	}
	return &Error{"view", path, fs.ErrNotExist}
}
func (v *Vault) Verify(p Progress) (int, error) {
	n, err := v.each(func(a cipher.AEAD, b blob, f *os.File) error {
		return decryptChunks(a, f, io.Discard, b.id, b.prefix)
	}, p)
	if err != nil {
		return n, fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	return n, nil
}
