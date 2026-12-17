//go:build darwin || windows || desktop

package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/noaikit/noaikit/internal/relock"
	"github.com/noaikit/noaikit/internal/vault"
)

type Service struct {
	mu       sync.Mutex
	viewer   *vault.Vault
	timeout  *time.Timer
	progress vault.Progress
	expired  func()
}

type Folder struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	State string `json:"state"`
	Until int64  `json:"until"`
}

func (s *Service) Inspect(path string) (Folder, error) {
	state, until, err := vault.Status(path)
	return Folder{path, filepath.Base(path), state, until}, err
}

func (s *Service) Lock(path, password string) (string, error) {
	pw := []byte(password)
	defer clear(pw)
	return vault.Lock(path, pw, s.progress)
}
func (s *Service) Unlock(path, password, duration string) error {
	pw := []byte(password)
	defer clear(pw)
	if duration != "" {
		ttl, err := time.ParseDuration(duration)
		if err != nil {
			return err
		}
		return relock.Start(path, pw, ttl)
	}
	v, err := vault.Open(path, pw, false)
	if err != nil {
		return err
	}
	defer v.Close()
	return v.Unlock(s.progress)
}

func (s *Service) closeLocked() {
	if s.timeout != nil {
		s.timeout.Stop()
		s.timeout = nil
	}
	if s.viewer != nil {
		s.viewer.Close()
		s.viewer = nil
	}
}
func (s *Service) CloseViewer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *Service) Browse(path, password string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
	pw := []byte(password)
	defer clear(pw)
	v, err := vault.Open(path, pw, false)
	if err != nil {
		return nil, err
	}
	names, err := v.List()
	if err != nil {
		v.Close()
		return nil, err
	}
	s.viewer = v
	s.timeout = time.AfterFunc(5*time.Minute, func() {
		s.mu.Lock()
		if s.viewer != v {
			s.mu.Unlock()
			return
		}
		s.closeLocked()
		s.mu.Unlock()
		if s.expired != nil {
			s.expired()
		}
	})
	return names, nil
}

type previewBuffer struct{ buf bytes.Buffer }

func (w *previewBuffer) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > 8<<20 {
		return 0, errors.New("preview is limited to 8 MiB")
	}
	return w.buf.Write(p)
}

type Preview struct {
	Image   bool   `json:"image"`
	Content string `json:"content"`
}

func (s *Service) Preview(path string) (Preview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.viewer == nil {
		return Preview{}, errors.New("open the browser again")
	}
	var dst previewBuffer
	defer func() { clear(dst.buf.Bytes()) }()
	if err := s.viewer.View(path, &dst); err != nil {
		return Preview{}, err
	}
	raw := dst.buf.Bytes()
	mime := http.DetectContentType(raw)
	switch mime {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return Preview{true, "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)}, nil
	default:
		if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
			return Preview{}, errors.New("preview supports UTF-8 text, PNG, JPEG, GIF and WebP")
		}
		return Preview{false, string(raw)}, nil
	}
}
