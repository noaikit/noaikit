// Package relock launches the same executable as a detached, one-shot timer.
// Only a private anonymous pipe carries the passphrase.
package relock

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/noaikit/noaikit/internal/vault"
)

const action = "__noaikit_timer"
const limit = 64 * 1024

func Start(root string, password []byte, ttl time.Duration) error {
	if len(password) == 0 || len(password) > limit || ttl <= 0 {
		return errors.New("invalid password length or duration")
	}
	path, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, action, path, ttl.String())
	detach(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	_, writeErr := stdin.Write(password)
	stdin.Close()
	if writeErr != nil {
		_ = cmd.Wait()
		return writeErr
	}
	// The child closes stdout as soon as it has restored the files and armed the timer.
	reply, err := io.ReadAll(io.LimitReader(stdout, 4096))
	stdout.Close()
	go func() { _ = cmd.Wait() }()
	if err != nil {
		return err
	}
	if string(reply) != "ready" {
		if len(reply) == 0 {
			return errors.New("timer exited before acknowledgement, inspect folder")
		}
		return errors.New(string(reply))
	}
	return nil
}

// Handle is called before starting the CLI or native UI.
func Handle() {
	if len(os.Args) != 4 || os.Args[1] != action {
		return
	}
	ttl, err := time.ParseDuration(os.Args[3])
	if err != nil || ttl <= 0 {
		os.Exit(1)
	}
	pw := make([]byte, limit+1)
	n, err := io.ReadFull(os.Stdin, pw)
	if n == 0 || n > limit || err != io.ErrUnexpectedEOF {
		clear(pw)
		os.Exit(1)
	}
	armed := false
	err = vault.TimedUnlock(os.Args[2], pw[:n], ttl, func() {
		armed = true
		fmt.Fprint(os.Stdout, "ready")
		os.Stdout.Close()
	})
	clear(pw)
	if err != nil {
		if !armed {
			fmt.Fprint(os.Stdout, err)
		}
		os.Exit(1)
	}
	os.Exit(0)
}
