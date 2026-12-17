package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"lock"}, {"unknown", "folder"}, {"view", "folder"}, {"verify", "folder", "extra"},
		{"passwd", "folder", "--invalid"}, {"unlock", "folder", "--ttl"},
		{"recover", "folder", "--ttl", "1m"}, {"lock", "folder", "--ttl=1h"},
	} {
		if err := run(args); !errors.Is(err, usage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, duration := range []string{"", "0", "-1m", "15", "soon", "999999999999999h"} {
		for _, args := range [][]string{{"unlock", "folder", "--ttl", duration}, {"unlock", "folder", "--ttl=" + duration}} {
			if err := run(args); err == nil || !strings.Contains(err.Error(), "positive duration") {
				t.Errorf("%q: %v", args, err)
			}
		}
	}
}

func TestAlreadyLockedDoesNotPrompt(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".vaultlock"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"lock", root}); err == nil || !strings.Contains(err.Error(), "already locked") {
		t.Fatal(err)
	}
}
