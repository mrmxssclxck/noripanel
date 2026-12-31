package panel

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	SettingBlockPrivateIPs = "block_private_ips"
	SettingBlockAds        = "block_ads"
	SettingDirectGeoIP     = "direct_geoip"
)

var geoCodeRe = regexp.MustCompile(`^[a-z]{2}$`)

func (s *Service) boolSettingLocked(key string, def bool) bool {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return def
	}
	v = strings.ToLower(strings.TrimSpace(v))
	return v != "0" && v != "false" && v != "off" && v != "no"
}

func (s *Service) blockPrivateIPsLocked() bool {
	return s.boolSettingLocked(SettingBlockPrivateIPs, true)
}
func (s *Service) blockAdsLocked() bool { return s.boolSettingLocked(SettingBlockAds, false) }

func (s *Service) directGeoIPLocked() string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingDirectGeoIP).Scan(&v)
	return strings.ToLower(strings.TrimSpace(v))
}

// effectiveDirectGeoIPLocked returns the direct GeoIP code for client profiles.
// With a cascade configured, Russian destinations always go directly from the client
// while blocked/foreign traffic goes through the RU relay to Finland; without a
// cascade the admin routing setting is used as-is.
func (s *Service) effectiveDirectGeoIPLocked() string {
	if s.entryHostLocked() != "" {
		return "ru"
	}
	return s.directGeoIPLocked()
}

type RoutingSettings struct {
	BlockPrivateIPs bool   `json:"block_private_ips"`
	BlockAds        bool   `json:"block_ads"`
	DirectGeoIP     string `json:"direct_geoip"`
}

func (s *Service) GetRoutingSettings() RoutingSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return RoutingSettings{
		BlockPrivateIPs: s.blockPrivateIPsLocked(),
		BlockAds:        s.blockAdsLocked(),
		DirectGeoIP:     s.directGeoIPLocked(),
	}
}

func (s *Service) setBoolSettingLocked(key string, v bool) error {
	val := "0"
	if v {
		val = "1"
	}
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val)
	return err
}

// SaveRoutingSettings validates and stores routing rules. GeoIP/GeoSite rules require
// geoip.dat/geosite.dat in the core bin directory (installed with Xray).
func (s *Service) SaveRoutingSettings(ctx context.Context, rs RoutingSettings) error {
	rs.DirectGeoIP = strings.ToLower(strings.TrimSpace(rs.DirectGeoIP))
	if rs.DirectGeoIP != "" && !geoCodeRe.MatchString(rs.DirectGeoIP) {
		return errors.New("код страны для GeoIP должен быть из двух латинских букв (например, ru)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs.BlockAds || rs.DirectGeoIP != "" {
		binDir := s.cores.BinDir
		for _, name := range []string{"geoip.dat", "geosite.dat"} {
			if _, err := os.Stat(filepath.Join(binDir, name)); err != nil {
				return errors.New("файлы geoip.dat/geosite.dat не найдены: выполните `nori core install xray`")
			}
		}
	}
	if err := s.setBoolSettingLocked(SettingBlockPrivateIPs, rs.BlockPrivateIPs); err != nil {
		return err
	}
	if err := s.setBoolSettingLocked(SettingBlockAds, rs.BlockAds); err != nil {
		return err
	}
	if _, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingDirectGeoIP, rs.DirectGeoIP); err != nil {
		return err
	}
	if s.cores.Installed("xray") {
		return s.applyXrayLocked(ctx)
	}
	return nil
}
