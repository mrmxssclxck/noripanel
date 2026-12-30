package panel

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const SettingPanelTLSDomain = "panel_tls_domain"

// PanelTLS returns the configured panel certificate domain and its PEM paths.
// Empty domain means HTTPS for the panel is disabled.
func (s *Service) PanelTLS() (domain, certPath, keyPath string, err error) {
	err = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingPanelTLSDomain).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", nil
	}
	if err != nil {
		return "", "", "", err
	}
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return "", "", "", nil
	}
	err = s.db.QueryRow(`SELECT cert_path, key_path FROM certificates WHERE domain = ? ORDER BY id LIMIT 1`, domain).Scan(&certPath, &keyPath)
	if errors.Is(err, sql.ErrNoRows) {
		return domain, "", "", fmt.Errorf("сертификат для %q не найден", domain)
	}
	if err != nil {
		return "", "", "", err
	}
	return domain, certPath, keyPath, nil
}

// SetPanelTLS enables HTTPS for the panel with the stored certificate for domain, or disables it when domain is empty.
func (s *Service) SetPanelTLS(domain string) error {
	domain = strings.TrimSpace(domain)
	if domain != "" {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM certificates WHERE domain = ?`, domain).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("для %q не выпущен сертификат", domain)
		}
	}
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingPanelTLSDomain, domain)
	return err
}
