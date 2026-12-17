package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
)

func create(root string, password []byte) (key []byte, recovery string, err error) {
	if len(password) == 0 {
		return nil, "", ErrCredential
	}
	masterKey, err := randomBytes(chacha20poly1305.KeySize)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err != nil {
			clear(masterKey)
		}
	}()

	passSalt, err := randomBytes(32)
	if err != nil {
		return nil, "", err
	}
	recSalt, err := randomBytes(32)
	if err != nil {
		return nil, "", err
	}
	recRaw, err := randomBytes(20) // 160 bits of entropy -> 32 base32 chars
	if err != nil {
		return nil, "", err
	}
	defer clear(recRaw)

	wrappedPass, err := wrapMasterKey(masterKey, password, passSalt, argonTime, argonMemory, argonThreads, aadWrapPass)
	if err != nil {
		return nil, "", err
	}
	wrappedRec, err := wrapMasterKey(masterKey, recRaw, recSalt, argonTime, argonMemory, argonThreads, aadWrapRecovery)
	if err != nil {
		return nil, "", err
	}

	meta := VaultMeta{
		Version:           2,
		Time:              argonTime,
		Memory:            argonMemory,
		Threads:           argonThreads,
		PassSalt:          passSalt,
		WrappedByPass:     wrappedPass,
		RecoverySalt:      recSalt,
		WrappedByRecovery: wrappedRec,
	}

	if err = saveMeta(root, &meta); err != nil {
		return nil, "", err
	}
	return masterKey, formatRecoveryKey(recRaw), nil
}

func loadVaultMeta(root string) (*VaultMeta, error) {
	return readMeta(filepath.Join(root, metaFile))
}

func readMeta(path string) (*VaultMeta, error) {
	f, err := regular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if len(raw) > 8192 {
		return nil, ErrFormat
	}
	if err != nil {
		return nil, errors.New("folder is not locked (.vaultlock not found)")
	}
	var meta VaultMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("invalid .vaultlock file: %w", err)
	}
	if meta.Version != 2 {
		return nil, fmt.Errorf("unsupported vault version: %d", meta.Version)
	}
	if meta.Time != argonTime || meta.Memory != argonMemory || meta.Threads != argonThreads ||
		len(meta.PassSalt) != 32 || len(meta.RecoverySalt) != 32 || len(meta.WrappedByPass) != 72 || len(meta.WrappedByRecovery) != 72 {
		return nil, ErrFormat
	}
	return &meta, nil
}

func atomicWriteFile(path string, data []byte, perm fs.FileMode) error {
	tmp := path + ".tmp"
	if err := writeSynced(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeSynced reserves a new file without clobbering an interrupted write.
func writeSynced(tmp string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// A failed rename may have left a complete copy. Only discard it if
// both copies wrap the same master key for the same recovery credential.
func (v *Vault) cleanMetaTemp() error {
	path := filepath.Join(v.root, metaFile+".tmp")
	f, err := regular(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	f.Close()
	var other VaultMeta
	if err != nil || len(raw) > 8192 || json.Unmarshal(raw, &other) != nil ||
		!bytes.Equal(other.WrappedByRecovery, v.meta.WrappedByRecovery) || !bytes.Equal(other.RecoverySalt, v.meta.RecoverySalt) {
		return fmt.Errorf("%w: inspect %s before retrying", ErrConflict, path)
	}
	return os.Remove(path)
}

func saveMeta(root string, meta *VaultMeta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err = atomicWriteFile(filepath.Join(root, metaFile), raw, 0600); err != nil {
		return err
	}
	return syncDir(root)
}

func (v *Vault) Passwd(password []byte) error {
	if len(password) == 0 || len(v.key) == 0 {
		return ErrCredential
	}
	if err := v.checkInactive(); err != nil {
		return err
	}
	if err := v.promoteMeta(); err != nil {
		return err
	}
	if err := v.cleanMetaTemp(); err != nil {
		return err
	}
	next := *v.meta
	salt, err := randomBytes(32)
	if err != nil {
		return err
	}
	wrapped, err := wrapMasterKey(v.key, password, salt, argonTime, argonMemory, argonThreads, aadWrapPass)
	if err != nil {
		return err
	}
	next.PassSalt, next.WrappedByPass = salt, wrapped
	if err = saveMeta(v.root, &next); err != nil {
		return err
	}
	v.meta = &next
	return nil
}

// A crash before the very first metadata rename leaves no final .vaultlock.
// Only a successful authentication can promote this temporary file, and
// read-only operations must never change it.
func (v *Vault) promoteMeta() error {
	if !v.tempMeta {
		return nil
	}
	if len(v.key) == 0 {
		return ErrCredential
	}
	final := filepath.Join(v.root, metaFile)
	if _, err := os.Lstat(final); !errors.Is(err, os.ErrNotExist) {
		return ErrConflict
	}
	if err := os.Rename(final+".tmp", final); err != nil {
		return err
	}
	v.tempMeta = false
	return syncDir(v.root)
}
