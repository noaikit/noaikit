package vault

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// compareWriter checks an existing output without buffering the entire file.
// An interrupted temporary file may be a prefix. A final file must match fully.
type compareWriter struct {
	f       *os.File
	partial bool
}

func (c compareWriter) Write(p []byte) (int, error) {
	buf := make([]byte, len(p))
	defer clear(buf)
	n, err := io.ReadFull(c.f, buf)
	if c.partial && (err == io.EOF || err == io.ErrUnexpectedEOF) {
		err = nil
	}
	if err != nil || !bytes.Equal(p[:n], buf[:n]) {
		return 0, ErrConflict
	}
	return len(p), nil
}

func match(r *os.Root, name string, partial bool, stream func(io.Writer) error) (bool, error) {
	st, err := r.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, ErrConflict
	}
	existing, err := r.Open(name)
	if err != nil {
		return false, err
	}
	defer existing.Close()
	if err = stream(compareWriter{existing, partial}); err != nil {
		return false, err
	}
	var end [1]byte
	if _, err = existing.Read(end[:]); err != io.EOF {
		return false, ErrConflict
	}
	return true, nil
}

// A restore must preflight all outputs before creating plaintext, and
// recheck them before deleting the encrypted originals.
type restoreFile struct {
	name, tmp        string
	encrypted, plain os.FileInfo
}

func (file *restoreFile) check(r *os.Root, a cipher.AEAD, b blob, f *os.File, write bool) error {
	name, tmp := file.name, file.tmp
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		st, err := r.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return &Error{"restore directory", dir, ErrConflict}
		}
	}
	offset, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	stream := func(w io.Writer) error {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return err
		}
		return decryptChunks(a, f, w, b.id, b.prefix)
	}
	complete, err := match(r, name, false, stream)
	if err != nil {
		return &Error{"restore", name, err}
	}
	stale, err := match(r, tmp, true, stream)
	if err != nil {
		return &Error{"inspect", tmp, err}
	}
	// After a crash during blob removal, a real sibling named
	// name.nklocktmp may no longer have a matching blob. A completed
	// publication leaves a temp only if both names link to the same file.
	if complete && stale {
		dst, err := r.Lstat(name)
		if err != nil {
			return err
		}
		other, err := r.Lstat(tmp)
		if err != nil {
			return err
		}
		if !os.SameFile(dst, other) {
			return &Error{"ambiguous temporary file", tmp, ErrConflict}
		}
	}
	if !write {
		if !complete && !stale {
			return stream(io.Discard)
		}
		return nil
	}
	if err := r.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return err
	}
	if stale {
		if err = r.Remove(tmp); err != nil {
			return err
		}
	}
	if complete {
		file.plain, err = r.Lstat(name)
		return err
	}
	file.plain, err = writeRestore(r, tmp, b.mode, stream)
	if err != nil {
		return err
	}
	if err = file.publish(r, b.mode, stream, (*os.Root).Link, renameExclusive); err != nil {
		return err
	}
	return syncDir(filepath.Join(r.Name(), filepath.Dir(name)))
}

// Interrupted encryption keeps the source until the final blob is durable.
// A complete temp with no source can be promoted. Unknown fragments stay
// untouched with metadata intact so an operator can recover them.
func (v *Vault) recoverTemps(r *os.Root) error {
	if err := v.promoteMeta(); err != nil {
		return err
	}
	if err := v.cleanMetaTemp(); err != nil {
		return err
	}
	// A staged timer has no running owner. Only clean up a valid marker.
	staged := filepath.Join(v.root, timerFile+".tmp")
	if _, err := readMarker(staged); err == nil {
		if err = os.Remove(staged); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return &Error{"inspect timer fragment", staged, ErrConflict}
	}
	entries, err := os.ReadDir(v.root)
	if err != nil {
		return err
	}
	a, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, blobExt+".tmp") {
			continue
		}
		final := strings.TrimSuffix(name, ".tmp")
		id, err := parseBlobID(final)
		if err != nil {
			continue
		}
		f, err := regular(filepath.Join(v.root, name))
		if err != nil {
			return err
		}
		path, _, nonce, err := readAndDecryptHeader(a, f, id)
		if err != nil {
			f.Close()
			return &Error{"inspect interrupted header", name, err}
		}
		// Only discard a truncated temp when the source still contains all
		// authenticated chunks. Never discard a temp on an authentication failure.
		var dest io.Writer = io.Discard
		source, srcErr := r.Open(filepath.FromSlash(path))
		if srcErr == nil {
			st, statErr := source.Stat()
			if statErr != nil || !st.Mode().IsRegular() {
				source.Close()
				f.Close()
				return ErrConflict
			}
			dest = compareWriter{source, false}
		}
		err = decryptChunks(a, f, dest, id, nonce)
		f.Close()
		if source != nil {
			source.Close()
		}
		if err != nil {
			if srcErr == nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				if err = r.Remove(name); err != nil {
					return err
				}
				continue
			}
			return &Error{"inspect interrupted encryption", name, err}
		}
		if _, err = r.Lstat(final); !errors.Is(err, os.ErrNotExist) {
			return ErrConflict
		}
		if err = r.Rename(name, final); err != nil {
			return err
		}
	}
	return syncDir(v.root)
}

func (v *Vault) Unlock(p Progress) error {
	if err := v.checkInactive(); err != nil {
		return err
	}
	if err := v.restoreAll(p, nil); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(v.root, metaFile)); err != nil {
		return err
	}
	return syncDir(v.root)
}
func (v *Vault) restoreAll(p Progress, beforeRemove func() error) error {
	if len(v.key) == 0 {
		return ErrCredential
	}
	r, err := os.OpenRoot(v.root)
	if err != nil {
		return err
	}
	defer r.Close()
	if err = v.recoverTemps(r); err != nil {
		return err
	}
	paths, err := v.List()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	outputs := make(map[string]bool)
	for _, path := range paths {
		for name := filepath.FromSlash(path); name != "." && !outputs[name]; name = filepath.Dir(name) {
			outputs[name] = true
		}
	}
	plan := make(map[string]*restoreFile, len(paths))
	_, err = v.each(func(a cipher.AEAD, b blob, f *os.File) error {
		name := filepath.FromSlash(b.path)
		const restoreExt = blobExt + "tmp"
		tmp := name + restoreExt
		// An original filename can itself end in .nklocktmp or exhaust NAME_MAX.
		if outputs[tmp] || len(filepath.Base(tmp)) > 255 {
			tmp = filepath.Join(filepath.Dir(name), b.name+restoreExt)
		}
		if !outputs[name] || outputs[tmp] {
			return ErrConflict
		}
		info, err := f.Stat()
		if err != nil {
			return err
		}
		item := &restoreFile{name: name, tmp: tmp, encrypted: info}
		plan[b.name] = item
		return item.check(r, a, b, f, false)
	}, nil)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	if len(plan) != len(paths) {
		return ErrConflict
	}
	n, err := v.each(func(a cipher.AEAD, b blob, f *os.File) error {
		item := plan[b.name]
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if item == nil || item.name != filepath.FromSlash(b.path) || !unchanged(item.encrypted, info) {
			return ErrConflict
		}
		return item.check(r, a, b, f, true)
	}, p)
	if err != nil {
		return fmt.Errorf("unlock interrupted, original blobs retained: %w", err)
	}
	if n != len(plan) {
		return ErrConflict
	}
	for blob, item := range plan {
		plain, err := r.Lstat(item.name)
		if err != nil || !unchanged(item.plain, plain) {
			return &Error{"restored file changed", item.name, ErrConflict}
		}
		source, err := r.Lstat(blob)
		if err != nil || !unchanged(item.encrypted, source) {
			return &Error{"encrypted file changed", blob, ErrConflict}
		}
	}
	if beforeRemove != nil {
		if err := beforeRemove(); err != nil {
			return err
		}
	}
	for name := range plan {
		if err = r.Remove(name); err != nil {
			return err
		}
	}
	return syncDir(v.root)
}
