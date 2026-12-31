package panel

import (
	"database/sql"
	"errors"
	"strings"

	"nori/web"
)

const (
	SettingStubHTML = "stub_html"
	MaxStubHTML     = 512 << 10
)

type StubSettings struct {
	HTML   string `json:"html"`
	Custom bool   `json:"custom"`
}

func (s *Service) stubHTMLLocked() string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingStubHTML).Scan(&v); err == nil && strings.TrimSpace(v) != "" {
		return v
	}
	return string(web.Stub)
}

// StubHTML returns the page served at the root domain: custom HTML when configured,
// otherwise the built-in decoy site.
func (s *Service) StubHTML() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubHTMLLocked()
}

func (s *Service) GetStubSettings() StubSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingStubHTML).Scan(&v)
	custom := err == nil && strings.TrimSpace(v) != ""
	html := v
	if !custom {
		html = string(web.Stub)
	}
	return StubSettings{HTML: html, Custom: custom}
}

// SaveStubHTML stores custom root-page HTML; an empty value resets to the built-in stub.
func (s *Service) SaveStubHTML(html string) error {
	if len(html) > MaxStubHTML {
		return errors.New("HTML-код заглушки слишком большой (максимум 512 КБ)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(html) == "" {
		_, err := s.db.Exec(`DELETE FROM settings WHERE key = ?`, SettingStubHTML)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return err
	}
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingStubHTML, html)
	return err
}
