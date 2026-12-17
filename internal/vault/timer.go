package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

const timerFile = metaFile + ".ttl"

type timer struct {
	Until int64
	ID    []byte
}

func readTimer(root string) (timer, error) {
	return readMarker(filepath.Join(root, timerFile))
}
func readMarker(path string) (timer, error) {
	var t timer
	f, err := regular(path)
	if err != nil {
		return t, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return t, err
	}
	if len(raw) > 1024 || json.Unmarshal(raw, &t) != nil || len(t.ID) != 16 || t.Until <= 0 {
		return t, ErrFormat
	}
	return t, nil
}

func (v *Vault) checkInactive() error {
	_, err := readTimer(v.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrActive
}

// Status inspects only public state. A mix of blobs and plaintext requires attention.
func Status(root string) (state string, until int64, err error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", 0, err
	}
	var meta, plain, blobs bool
	for _, e := range entries {
		if vaultSidecar(root, e.Name()) {
			continue
		}
		switch e.Name() {
		case metaFile + ".tmp":
			return "Interrupted", 0, nil
		case metaFile:
			meta = true
		case timerFile:
			t, err := readTimer(root)
			if err != nil {
				return "", 0, err
			}
			until = t.Until
		default:
			if _, err := parseBlobID(e.Name()); filepath.Ext(e.Name()) == blobExt && err == nil {
				blobs = true
			} else {
				plain = true
			}
		}
	}
	switch {
	case until != 0 && meta && !blobs:
		return "Timed", until, nil
	case until != 0 || (!meta && blobs) || (meta && plain):
		return "Interrupted", 0, nil
	case meta:
		return "Locked", 0, nil
	default:
		return "Unlocked", 0, nil
	}
}

func (v *Vault) relock(p Progress) error {
	files, dirs, err := v.scan(true)
	if err != nil {
		return err
	}
	// Once the marker is gone a crash is recoverable via ordinary unlock.
	if err = os.Remove(filepath.Join(v.root, timerFile)); err != nil {
		return err
	}
	if err = syncDir(v.root); err != nil {
		return err
	}
	return v.encrypt(files, dirs, p)
}

// TimedUnlock runs in the detached helper. It takes ownership of password.
// A fresh marker and unchanged wrapped keys identify this specific session.
func TimedUnlock(root string, password []byte, ttl time.Duration, ready func()) error {
	v, err := Open(root, password, false)
	clear(password)
	if err != nil {
		return err
	}
	defer v.Close()
	if ttl <= 0 {
		return errors.New("TTL must be positive")
	}
	if err = v.checkInactive(); err != nil {
		return err
	}
	// A timer must not pick up unrelated files or encounter a stale
	// marker after the encrypted originals have been removed.
	state, _, err := Status(v.root)
	if err != nil {
		return err
	}
	if state != "Locked" {
		return &Error{"timed unlock requires a fully locked folder", v.root, ErrConflict}
	}
	id, err := randomBytes(16)
	if err != nil {
		return err
	}
	// Persist the planned deadline before retiring any encrypted original.
	// The temporary marker remains recoverable if the helper exits mid-commit.
	marker := filepath.Join(v.root, timerFile)
	var token timer
	err = v.restoreAll(nil, func() error {
		token = timer{time.Now().Add(ttl).UnixMilli(), id}
		raw, err := json.Marshal(token)
		if err != nil {
			return err
		}
		return writeSynced(marker+".tmp", raw, 0600)
	})
	if err != nil {
		return fmt.Errorf("timer not armed, check for partially restored files: %w", err)
	}
	if err = os.Rename(marker+".tmp", marker); err != nil {
		return fmt.Errorf("files restored but timer not armed, run unlock then lock: %w", err)
	}
	if err = syncDir(v.root); err != nil {
		return fmt.Errorf("files restored but timer not armed, run lock: %w", err)
	}
	v.lock.Close()
	v.lock = nil
	ready()
	// Check wall time on wake, including platforms where sleep pauses the monotonic clock.
	for {
		left := time.Until(time.UnixMilli(token.Until))
		if left <= 0 {
			break
		}
		time.Sleep(min(left, time.Second))
		// Release the in-memory key promptly when the user locks early.
		if current, err := readTimer(v.root); errors.Is(err, os.ErrNotExist) || (err == nil && !reflect.DeepEqual(token, current)) {
			return nil
		}
	}
	for i := 0; i < 30; i++ {
		v.lock, err = guard(v.root)
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return err
	}
	current, err := readTimer(v.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	meta, err := loadVaultMeta(v.root)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(token, current) || !reflect.DeepEqual(v.meta, meta) {
		return ErrConflict
	}
	return v.relock(nil)
}
