package panel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// SettingServerCountry is the two-letter country code of the server where the panel is deployed.
// It is detected from the public IP once and cached in settings.
const SettingServerCountry = "server_country"

// flagEmoji converts a two-letter country code (e.g. "fi") to a regional indicator flag emoji.
func flagEmoji(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	if !geoCodeRe.MatchString(code) {
		return ""
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		b.WriteRune(rune(0x1F1E6 + (r - 'A')))
	}
	return b.String()
}

func (s *Service) serverCountryLocked() string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingServerCountry).Scan(&v)
	return strings.ToLower(strings.TrimSpace(v))
}

// countryLoop detects the server country once at startup and keeps retrying in the background
// if the lookup failed (e.g. network was not ready yet).
func (s *Service) countryLoop(ctx context.Context) {
	if s.EnsureServerCountry(ctx) != "" {
		return
	}
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.EnsureServerCountry(ctx) != "" {
				return
			}
		}
	}
}

// EnsureServerCountry returns the cached country code, detecting it from the public IP if missing.
func (s *Service) EnsureServerCountry(ctx context.Context) string {
	s.countryMu.Lock()
	defer s.countryMu.Unlock()
	if code := s.serverCountryLocked(); geoCodeRe.MatchString(code) {
		return code
	}
	client := &http.Client{Timeout: 5 * time.Second}
	endpoints := []string{
		"https://api.country.is/",
		"https://ipinfo.io/country",
		"https://ifconfig.co/country-iso",
		"https://ipapi.co/country/",
	}
	for _, endpoint := range endpoints {
		if code := fetchCountryCode(ctx, client, endpoint); code != "" {
			_, _ = s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingServerCountry, code)
			return code
		}
	}
	return ""
}

func fetchCountryCode(ctx context.Context, client *http.Client, endpoint string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "NoriPanel/1.0")
	req.Header.Set("Accept", "application/json, text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(string(body))
	if strings.HasPrefix(raw, "{") {
		var payload struct {
			Country string `json:"country"`
		}
		if json.Unmarshal([]byte(raw), &payload) == nil {
			raw = payload.Country
		}
	}
	code := strings.ToLower(strings.TrimSpace(raw))
	if !geoCodeRe.MatchString(code) {
		return ""
	}
	return code
}
