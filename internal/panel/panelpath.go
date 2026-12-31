package panel

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	// SettingPanelSlug stores the secret path segment for the admin panel.
	SettingPanelSlug = "panel_slug"
	panelSlugLen     = 24
)

var panelSlugRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

func newPanelSlug() (string, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func validPanelSlug(slug string) bool {
	return panelSlugRe.MatchString(slug)
}

func (s *Service) ensurePanelSlugLocked() string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingPanelSlug).Scan(&v)
	v = strings.TrimSpace(v)
	if validPanelSlug(v) {
		return v
	}
	slug, err := newPanelSlug()
	if err != nil || !validPanelSlug(slug) {
		slug = fmt.Sprintf("panel%x", time.Now().UnixNano())
	}
	_, _ = s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingPanelSlug, slug)
	return slug
}

// PanelSlug returns the persistent secret path segment for the admin panel,
// generating and storing one on first access.
func (s *Service) PanelSlug() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensurePanelSlugLocked()
}

// SetPanelSlug validates and stores a custom secret path segment.
func (s *Service) SetPanelSlug(slug string) (string, error) {
	slug = strings.TrimSpace(slug)
	if !validPanelSlug(slug) {
		return "", errors.New("код панели должен содержать 8–64 символа: латиница, цифры, - и _")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingPanelSlug, slug); err != nil {
		return "", err
	}
	return slug, nil
}

// RotatePanelSlug generates and stores a new random secret path segment.
func (s *Service) RotatePanelSlug() (string, error) {
	slug, err := newPanelSlug()
	if err != nil {
		return "", err
	}
	return s.SetPanelSlug(slug)
}
