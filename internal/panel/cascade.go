package panel

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

const SettingEntryHost = "entry_host"

// CascadeSettings describes the RU entry VPS relay that forwards traffic to this panel.
type CascadeSettings struct {
	EntryHost  string `json:"entry_host"`
	TargetHost string `json:"target_host"`
	Ports      []int  `json:"ports"`
	RelayCmd   string `json:"relay_cmd,omitempty"`
}

func (s *Service) entryHostLocked() string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingEntryHost).Scan(&v)
	return strings.TrimSpace(v)
}

func validateEntryHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if strings.ContainsAny(host, " \t\r\n/\\") || strings.Contains(host, "://") {
		return errors.New("укажите только домен или IP входного узла без схемы и пути")
	}
	return nil
}

// CascadeSettings returns the entry host and the relay command for the RU relay server.
func (s *Service) CascadeSettings() CascadeSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := CascadeSettings{
		EntryHost:  s.entryHostLocked(),
		TargetHost: s.serverAddressLocked(),
		Ports:      []int{},
	}
	seen := map[int]bool{}
	all, err := s.enabledInboundsLocked()
	if err == nil {
		for _, ib := range all {
			if ib.Port > 0 && !seen[ib.Port] {
				seen[ib.Port] = true
				out.Ports = append(out.Ports, ib.Port)
			}
		}
	}
	sort.Ints(out.Ports)
	if out.TargetHost != "" && len(out.Ports) > 0 {
		parts := make([]string, len(out.Ports))
		for i, p := range out.Ports {
			parts[i] = strconv.Itoa(p)
		}
		out.RelayCmd = "nori relay --target " + out.TargetHost + " --ports " + strings.Join(parts, ",")
	}
	return out
}

// SaveCascadeSettings stores the entry host (empty disables host override in subscriptions).
func (s *Service) SaveCascadeSettings(entryHost string) error {
	entryHost = strings.TrimSpace(entryHost)
	if err := validateEntryHost(entryHost); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingEntryHost, entryHost)
	return err
}
