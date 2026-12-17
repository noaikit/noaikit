package relock

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/noaikit/noaikit/internal/vault"
)

// Start re-execs the test binary through the same pipe as the real CLI.
func TestMain(m *testing.M) {
	Handle()
	os.Exit(m.Run())
}

func TestDetachedTimer(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "note")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.WriteFile(path, []byte("before"), 0600))
	pass := make([]byte, 32)
	defer clear(pass)
	_, err := rand.Read(pass)
	check(err)
	_, err = vault.Lock(root, pass, nil)
	check(err)
	wrong := bytes.Clone(pass)
	wrong[0] ^= 1
	err = Start(root, wrong, time.Second)
	clear(wrong)
	if err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("restored with wrong passphrase")
	}
	check(Start(root, pass, time.Second))
	for _, name := range []string{".noaikit", ".noaikit.ttl"} {
		_, err := os.Stat(filepath.Join(root, name))
		check(err)
	}
	state, _, err := vault.Status(root)
	check(err)
	if state != "Timed" {
		t.Fatal("early acknowledgement", state)
	}
	if v, err := vault.Open(root, pass, false); !errors.Is(err, vault.ErrActive) {
		if v != nil {
			v.Close()
		}
		t.Fatal("timer could be blocked by another session")
	}
	check(os.WriteFile(path, []byte("after"), 0600))
	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("timer did not relock")
		}
		state, _, err = vault.Status(root)
		if err == nil && state == "Locked" {
			v, err := vault.Open(root, pass, false)
			if err == nil {
				defer v.Close()
				var out bytes.Buffer
				check(v.View("note", &out))
				if out.String() != "after" {
					t.Fatal("edit was lost")
				}
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}
