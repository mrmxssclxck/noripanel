package panel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"nori/internal/mita"
	"nori/internal/xray"
)

var ErrMitaMissing = errors.New("ядро mita не установлено (установите: nori core install mita)")

func (s *Service) mitaConfigPath() string {
	return filepath.Join(s.configDir, "mita", "config.json")
}

func (s *Service) hasEnabledMitaInboundsLocked() bool {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return false
	}
	for _, ib := range all {
		if ib.Enabled && mita.ValidProtocol(ib.Protocol) {
			return true
		}
	}
	return false
}

// applyMitaLocked writes one shared mita JSON config for all enabled mieru inbounds and
// active users, then (re)starts or stops the single supervised mita process.
func (s *Service) applyMitaLocked(ctx context.Context) error {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return err
	}
	now := time.Now()
	var bindings []mita.Binding
	for _, ib := range all {
		if !ib.Enabled || !mita.ValidProtocol(ib.Protocol) {
			continue
		}
		cfg, err := mita.DecodeConfig(ib.Config)
		if err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		bindings = append(bindings, mita.Binding{Port: ib.Port, Config: cfg})
	}
	if len(bindings) == 0 {
		_ = s.sup.Stop("mita")
		return nil
	}
	if !s.cores.Installed("mita") {
		return ErrMitaMissing
	}
	users, err := s.loadUsersLocked()
	if err != nil {
		return err
	}
	mitaUsers := make([]mita.ServerUser, 0, len(users))
	for _, u := range users {
		if !xray.ActiveUser(u, now) || u.Password == "" {
			continue
		}
		mitaUsers = append(mitaUsers, mita.ServerUser{Name: mita.UserName(u.ID), Password: u.Password})
	}
	data, err := mita.RenderServerConfig(bindings, mitaUsers)
	if err != nil {
		return err
	}
	path := s.mitaConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	// mita run reads the full config from MITA_CONFIG_JSON_FILE and opens a control socket at MITA_UDS_PATH.
	s.sup.SetEnv("mita", []string{
		"MITA_CONFIG_JSON_FILE=" + path,
		"MITA_UDS_PATH=" + filepath.Join(s.configDir, "mita", "mita.sock"),
		"MITA_INSECURE_UDS=1",
	})
	return s.sup.Run("mita", s.cores.Path("mita"), "run")
}

// applyMitaOnStart starts mita for already-enabled mieru inbounds when the panel boots without Xray.
func (s *Service) applyMitaOnStart(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyMitaLocked(ctx)
}
