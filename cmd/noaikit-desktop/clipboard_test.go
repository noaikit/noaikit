//go:build darwin || windows || desktop

package main

import (
	"strings"
	"testing"
	"time"
)

type memoryClipboard struct {
	value                 string
	readFails, writeFails bool
}

func (m *memoryClipboard) Text() (string, bool) { return m.value, !m.readFails }
func (m *memoryClipboard) SetText(s string) bool {
	if m.writeFails {
		return false
	}
	m.value = s
	return true
}

func TestRecoveryClipboard(t *testing.T) {
	var board memoryClipboard
	var fire func()
	var status string
	c := recoveryClipboard{
		board: &board,
		schedule: func(delay time.Duration, fn func()) *time.Timer {
			if delay != 30*time.Second {
				t.Fatalf("unexpected delay %v", delay)
			}
			fire = fn
			return time.NewTimer(time.Hour)
		},
		notify: func(s string) { status = s },
	}
	defer c.cancel()
	if !c.copy("first", true) || board.value != "first" {
		t.Fatal("copy failed")
	}
	stale := fire
	c.copy("first", true)
	stale()
	if board.value != "first" || status != "" {
		t.Fatal("old timer cleared a newer copy")
	}
	fire()
	if board.value != "" || c.timer != nil || !strings.Contains(status, "cleared") {
		t.Fatal("did not expire")
	}

	c.copy("second", true)
	board.value = "new user content"
	fire()
	if board.value != "new user content" {
		t.Fatal("cleared unrelated clipboard")
	}

	c.copy("third", true)
	stale = fire
	c.copy("fourth", false)
	stale()
	c.clearIfCurrent()
	if c.timer != nil || board.value != "fourth" {
		t.Fatal("opt-out ignored")
	}

	c.copy("fifth", true)
	c.clearIfCurrent()
	if board.value != "" {
		t.Fatal("pending key survived shutdown")
	}
}

func TestClipboardUnavailable(t *testing.T) {
	board := &memoryClipboard{writeFails: true}
	var fire func()
	var status string
	c := recoveryClipboard{board: board,
		schedule: func(_ time.Duration, fn func()) *time.Timer { fire = fn; return time.NewTimer(time.Hour) },
		notify:   func(s string) { status = s },
	}
	defer c.cancel()
	if c.copy("one", true) || fire != nil {
		t.Fatal("scheduled failed copy")
	}
	board.writeFails = false
	c.copy("two", true)
	board.readFails = true
	fire()
	if board.value != "two" || !strings.Contains(status, "manually") {
		t.Fatal("unexpected clear or missing warning")
	}
	board.readFails = false
	c.copy("three", true)
	board.writeFails = true
	status = ""
	fire()
	if board.value != "three" || !strings.Contains(status, "manually") {
		t.Fatal("failed clear reported success")
	}
}
