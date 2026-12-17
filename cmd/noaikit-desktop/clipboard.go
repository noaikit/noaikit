//go:build darwin || windows || desktop

package main

import (
	"crypto/sha256"
	"time"
)

const clearAfter = 30 * time.Second

type clipboard interface {
	Text() (string, bool)
	SetText(string) bool
}

// All access, including expiry and shutdown, runs on the Wails UI thread.
// The timer retains a fingerprint instead of keeping the recovery key alive.
type recoveryClipboard struct {
	board       clipboard
	schedule    func(time.Duration, func()) *time.Timer
	notify      func(string)
	timer       *time.Timer
	fingerprint [sha256.Size]byte
}

func (c *recoveryClipboard) cancel() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	clear(c.fingerprint[:])
}

func (c *recoveryClipboard) copy(key string, autoClear bool) bool {
	if key == "" || !c.board.SetText(key) {
		return false
	}
	c.cancel()
	if autoClear {
		c.fingerprint = sha256.Sum256([]byte(key))
		var timer *time.Timer
		timer = c.schedule(clearAfter, func() {
			// A stopped timer may already have queued work on the UI thread.
			if c.timer == timer {
				c.notify(c.clearIfCurrent())
			}
		})
		c.timer = timer
	}
	return true
}

func (c *recoveryClipboard) clearIfCurrent() string {
	if c.timer == nil {
		return ""
	}
	defer c.cancel()
	current, ok := c.board.Text()
	if ok && sha256.Sum256([]byte(current)) != c.fingerprint {
		return "Clipboard changed. New contents kept."
	}
	if !ok || !c.board.SetText("") {
		return "Couldn’t clear the clipboard. Clear it manually."
	}
	return "Recovery key cleared from the clipboard."
}
