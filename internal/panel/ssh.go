package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"nori/internal/sshtunnel"
	"nori/internal/xray"
)

const (
	SettingSSHCascade   = "ssh_cascade"
	DefaultSSHLocalAddr = "127.0.0.1:10808"
	SSHModeFallback     = "fallback"
	SSHModeStrict       = "strict"
	DefaultSSHPort      = 22
	DefaultSSHUser      = "root"
)

// SSHConfig is stored as JSON in the settings table under SettingSSHCascade.
type SSHConfig struct {
	Enabled   bool   `json:"enabled"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Mode      string `json:"mode"` // fallback | strict
	LocalAddr string `json:"local_addr"`
}

type SSHInput SSHConfig

type SSHView struct {
	Enabled     bool             `json:"enabled"`
	Host        string           `json:"host"`
	Port        int              `json:"port"`
	User        string           `json:"user"`
	Mode        string           `json:"mode"`
	LocalAddr   string           `json:"local_addr"`
	PublicKey   string           `json:"public_key"`
	Fingerprint string           `json:"fingerprint"`
	Status      sshtunnel.Status `json:"status"`
}

func (s *Service) sshKeyPath() string {
	return filepath.Join(s.configDir, "ssh", "id_ed25519")
}

func (s *Service) sshKnownHostsPath() string {
	return filepath.Join(s.configDir, "ssh", "known_hosts")
}

func normalizeSSHConfig(c SSHConfig) SSHConfig {
	c.Host = strings.TrimSpace(c.Host)
	c.User = strings.TrimSpace(c.User)
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode == "" {
		c.Mode = SSHModeFallback
	}
	if c.LocalAddr == "" {
		c.LocalAddr = DefaultSSHLocalAddr
	}
	if c.User == "" {
		c.User = DefaultSSHUser
	}
	if c.Port == 0 {
		c.Port = DefaultSSHPort
	}
	return c
}

func validateSSHConfig(c SSHConfig) error {
	if !c.Enabled {
		return nil
	}
	if c.Host == "" {
		return errors.New("укажите адрес Exit-узла")
	}
	if strings.ContainsAny(c.Host, " \t\r\n/") {
		return errors.New("некорректный адрес Exit-узла")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("порт SSH должен быть от 1 до 65535")
	}
	if c.User == "" || strings.ContainsAny(c.User, " \t\r\n") {
		return errors.New("укажите пользователя SSH")
	}
	if c.Mode != SSHModeFallback && c.Mode != SSHModeStrict {
		return errors.New("режим каскада должен быть fallback или strict")
	}
	host, port, err := net.SplitHostPort(c.LocalAddr)
	if err != nil || host == "" {
		return fmt.Errorf("локальный адрес SOCKS5 должен быть host:port, получено %q", c.LocalAddr)
	}
	// The local SOCKS5 proxy has no authentication and forwards through the SSH exit;
	// bind it to loopback only so it is never exposed to the network.
	if !strings.EqualFold(host, "localhost") {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return errors.New("локальный SOCKS5 должен слушать только loopback (127.0.0.1 или ::1)")
		}
	}
	if p, err := net.LookupPort("tcp", port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("некорректный порт локального SOCKS5 %q", port)
	}
	return nil
}

func (s *Service) loadSSHConfigLocked() SSHConfig {
	var raw string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingSSHCascade).Scan(&raw)
	var c SSHConfig
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return normalizeSSHConfig(c)
}

func (s *Service) saveSSHConfigLocked(c SSHConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingSSHCascade, string(b))
	return err
}

func (s *Service) stopSSHLocked() {
	if s.sshTun != nil {
		s.sshTun.Stop()
		s.sshTun = nil
	}
}

func (s *Service) startSSHLocked() error {
	s.stopSSHLocked()
	if !s.sshCfg.Enabled {
		return nil
	}
	if _, _, err := sshtunnel.EnsureKey(s.sshKeyPath()); err != nil {
		return err
	}
	tun := sshtunnel.New(sshtunnel.Config{
		Host: s.sshCfg.Host, Port: s.sshCfg.Port, User: s.sshCfg.User,
		KeyPath: s.sshKeyPath(), KnownHostsPath: s.sshKnownHostsPath(), LocalAddr: s.sshCfg.LocalAddr,
	})
	if err := tun.Start(); err != nil {
		return err
	}
	s.sshTun = tun
	return nil
}

func (s *Service) startSSHFromSettingsLocked() {
	s.sshCfg = s.loadSSHConfigLocked()
	if err := s.startSSHLocked(); err != nil {
		fmt.Fprintln(os.Stderr, "предупреждение: SSH-каскад не запущен:", err)
	}
}

func (s *Service) sshViewLocked() SSHView {
	cfg := s.loadSSHConfigLocked()
	pub, _, _ := sshtunnel.EnsureKey(s.sshKeyPath())
	v := SSHView{
		Enabled: cfg.Enabled, Host: cfg.Host, Port: cfg.Port, User: cfg.User, Mode: cfg.Mode, LocalAddr: cfg.LocalAddr,
		PublicKey: pub, Fingerprint: sshtunnel.Fingerprint(pub),
		Status: sshtunnel.Status{Exit: cfg.User + "@" + net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))},
	}
	if s.sshTun != nil {
		v.Status = s.sshTun.Status()
	}
	return v
}

// SSH returns the SSH cascade settings, public key and live tunnel status.
func (s *Service) SSH() SSHView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sshViewLocked()
}

// SaveSSH validates and stores the cascade settings, restarts the tunnel and applies the Xray config.
func (s *Service) SaveSSH(ctx context.Context, in SSHInput) (*SSHView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := normalizeSSHConfig(SSHConfig(in))
	if err := validateSSHConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.Enabled {
		if _, _, err := sshtunnel.EnsureKey(s.sshKeyPath()); err != nil {
			return nil, err
		}
	}
	prev := s.loadSSHConfigLocked()
	if err := s.saveSSHConfigLocked(cfg); err != nil {
		return nil, err
	}
	s.sshCfg = cfg
	if err := s.startSSHLocked(); err != nil {
		// Roll back if the tunnel cannot start (e.g. the local port is busy).
		_ = s.saveSSHConfigLocked(prev)
		s.sshCfg = prev
		_ = s.startSSHLocked()
		return nil, fmt.Errorf("не удалось запустить SSH-туннель: %w", err)
	}
	if s.cores.Installed("xray") {
		if err := s.applyXrayLocked(ctx); err != nil {
			return nil, fmt.Errorf("настройки SSH сохранены, но применить конфиг xray не удалось: %w", err)
		}
	}
	v := s.sshViewLocked()
	return &v, nil
}

// SaveSSHConfig stores the cascade settings without starting the tunnel (used by the CLI; requires a panel restart).
func (s *Service) SaveSSHConfig(in SSHInput) error {
	cfg := normalizeSSHConfig(SSHConfig(in))
	if err := validateSSHConfig(cfg); err != nil {
		return err
	}
	if cfg.Enabled {
		if _, _, err := sshtunnel.EnsureKey(s.sshKeyPath()); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveSSHConfigLocked(cfg)
}

func (s *Service) sshCascadeLocked() *xray.Cascade {
	cfg := s.loadSSHConfigLocked()
	if !cfg.Enabled || cfg.Host == "" {
		return nil
	}
	return &xray.Cascade{LocalAddr: cfg.LocalAddr, Fallback: cfg.Mode != SSHModeStrict}
}
