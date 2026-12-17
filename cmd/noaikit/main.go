package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/noaikit/noaikit/internal/relock"
	"github.com/noaikit/noaikit/internal/vault"
)

var usage = errors.New(`usage: noaikit lock|recover|list|verify <folder>
       noaikit unlock <folder> [--ttl 15m]
       noaikit passwd <folder> [--recovery]
       noaikit view <folder> <relative-path>`)

func main() {
	relock.Handle()
	args := os.Args[1:]
	pause := len(args) == 3 && (args[0] == "lock" || args[0] == "unlock") && args[2] == "--pause"
	if pause {
		args = args[:2]
	}
	err := run(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	if pause {
		fmt.Fprint(os.Stderr, "Press Enter to close.")
		var line string
		_, _ = fmt.Scanln(&line)
	}
	if err != nil {
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Println(usage)
		return nil
	case "lock", "unlock", "list", "view", "verify", "recover", "passwd":
		return runVault(args)
	default:
		return usage
	}
}

func runVault(args []string) error {
	if len(args) < 2 {
		return usage
	}
	op, root := args[0], args[1]
	rec := op == "recover"
	var ttl time.Duration
	switch op {
	case "lock":
		if len(args) != 2 {
			return usage
		}
		state, _, err := vault.Status(root)
		if err != nil {
			return err
		}
		var pw []byte
		if state == "Locked" || state == "Interrupted" {
			return errors.New("already locked or interrupted (run unlock to restore)")
		}
		if state == "Timed" {
			pw, err = promptPassword("Current passphrase: ")
		} else {
			pw, err = promptNewPassword()
		}
		if err != nil {
			return err
		}
		defer clear(pw)
		key, err := vault.Lock(root, pw, nil)
		if key != "" {
			fmt.Println("Save this recovery key offline (shown once):", key)
		}
		if err == nil {
			fmt.Println("Folder locked.")
		}
		return err
	case "unlock":
		if len(args) > 2 {
			var raw string
			switch {
			case len(args) == 4 && args[2] == "--ttl":
				raw = args[3]
			case len(args) == 3 && strings.HasPrefix(args[2], "--ttl="):
				raw = args[2][6:]
			default:
				return usage
			}
			var err error
			ttl, err = time.ParseDuration(raw)
			if err != nil || ttl <= 0 {
				return errors.New("expected a positive duration such as 15m")
			}
		}
	case "passwd":
		if len(args) == 3 && args[2] == "--recovery" {
			rec = true
		} else if len(args) == 3 && root == "--recovery" {
			root = args[2]
			rec = true
		} else if len(args) != 2 {
			return usage
		}
	case "view":
		if len(args) != 3 {
			return usage
		}
	case "recover", "list", "verify":
		if len(args) != 2 {
			return usage
		}
	default:
		return usage
	}
	prompt := "Enter passphrase: "
	if rec {
		prompt = "Enter recovery key: "
	}
	pw, err := promptPassword(prompt)
	if err != nil {
		return err
	}
	defer clear(pw)
	if ttl > 0 {
		if err = relock.Start(root, pw, ttl); err != nil {
			return err
		}
		fmt.Println("Folder unlocked. Relocking in", ttl)
		return nil
	}
	v, err := vault.Open(root, pw, rec)
	clear(pw)
	if err != nil {
		return err
	}
	defer v.Close()
	switch op {
	case "unlock", "recover":
		if err = v.Unlock(nil); err == nil {
			fmt.Println("Folder unlocked.")
		}
	case "passwd":
		next, e := promptNewPassword()
		if e != nil {
			return e
		}
		defer clear(next)
		if err = v.Passwd(next); err == nil {
			fmt.Println("Passphrase changed. Recovery key unchanged.")
		}
	case "list":
		names, e := v.List()
		if e != nil {
			return e
		}
		for _, name := range names {
			fmt.Println(name)
		}
	case "view":
		return v.View(filepath.ToSlash(filepath.Clean(args[2])), os.Stdout)
	case "verify":
		var n int
		if n, err = v.Verify(nil); err == nil {
			fmt.Printf("Verified %d encrypted file(s).\n", n)
		}
	}
	return err
}

func promptPassword(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		clear(pw)
		return nil, err
	}
	if len(pw) == 0 {
		return nil, errors.New("passphrase cannot be empty")
	}
	return pw, nil
}

func promptNewPassword() ([]byte, error) {
	pw, err := promptPassword("Set passphrase: ")
	if err != nil {
		return nil, err
	}
	confirm, err := promptPassword("Confirm passphrase: ")
	if err != nil {
		clear(pw)
		return nil, err
	}
	if !bytes.Equal(pw, confirm) {
		clear(pw)
		clear(confirm)
		return nil, errors.New("passphrases do not match")
	}
	clear(confirm)
	return pw, nil
}
