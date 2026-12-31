package panel

import (
	"context"
	"fmt"
	"os"
	"sort"

	"nori/internal/cores"
)

type CoreView struct {
	Name          string `json:"name"`
	Installed     bool   `json:"installed"`
	Version       string `json:"version"`
	BackupVersion string `json:"backup_version,omitempty"`
	Running       bool   `json:"running"`
	PID           int    `json:"pid"`
	Restarts      int    `json:"restarts"`
	LastError     string `json:"last_error,omitempty"`
}

func (s *Service) ListCores() []CoreView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CoreView, 0, len(cores.ListSpecs()))
	for _, name := range cores.ListSpecs() {
		st := s.sup.Status(name)
		if name == "mtg" {
			// mtg runs one supervised process per mtproto inbound (mtg-<id>).
			for id := range s.mtgProcs {
				ps := s.sup.Status(mtgProcName(id))
				st.Restarts += ps.Restarts
				if ps.Running && !st.Running {
					st.Running, st.PID = true, ps.PID
				}
				if ps.LastError != "" {
					st.LastError = ps.LastError
				}
			}
		}
		out = append(out, CoreView{
			Name:          name,
			Installed:     s.cores.Installed(name),
			Version:       s.cores.Version(name),
			BackupVersion: s.cores.BackupVersion(name),
			Running:       st.Running,
			PID:           st.PID,
			Restarts:      st.Restarts,
			LastError:     st.LastError,
		})
	}
	return out
}

// InstallCoreOnly downloads and verifies the latest release of a core without applying
// configs or starting any process (used by install.sh before the service starts).
func (s *Service) InstallCoreOnly(ctx context.Context, name string) (*cores.Installed, error) {
	if _, ok := cores.GetSpec(name); !ok {
		return nil, fmt.Errorf("неизвестное ядро %q", name)
	}
	return s.cores.Install(ctx, name)
}

// CoreVersions lists published releases of a core available for the current platform.
func (s *Service) CoreVersions(ctx context.Context, name string) ([]cores.VersionInfo, error) {
	return s.cores.Versions(ctx, name, 30)
}

// InstallCore downloads and verifies the latest release of a core.
// For xray it also validates the current config and (re)starts Xray with the new binary.
func (s *Service) InstallCore(ctx context.Context, name string) (*cores.Installed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := cores.GetSpec(name); !ok {
		return nil, fmt.Errorf("неизвестное ядро %q", name)
	}
	return s.installWithApplyLocked(ctx, name, func() (*cores.Installed, error) {
		return s.cores.Install(ctx, name)
	})
}

// InstallCoreVersion downloads and installs a specific release of a core.
func (s *Service) InstallCoreVersion(ctx context.Context, name, version string) (*cores.Installed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := cores.GetSpec(name); !ok {
		return nil, fmt.Errorf("неизвестное ядро %q", name)
	}
	return s.installWithApplyLocked(ctx, name, func() (*cores.Installed, error) {
		return s.cores.InstallVersion(ctx, name, version)
	})
}

// RollbackCore swaps a core binary with the saved previous version and re-applies configs.
func (s *Service) RollbackCore(ctx context.Context, name string) (*cores.Installed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := cores.GetSpec(name); !ok {
		return nil, fmt.Errorf("неизвестное ядро %q", name)
	}
	restored, err := s.cores.Rollback(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := s.applyInstalledCoreLocked(ctx, name); err != nil {
		// Rollback failed to start: swap binaries back to the previously working version.
		if prev, rerr := s.cores.Rollback(ctx, name); rerr == nil {
			_ = s.applyInstalledCoreLocked(ctx, name)
			return nil, fmt.Errorf("не удалось запустить %s %s (%v); возвращена версия %s", name, restored.Version, err, prev.Version)
		}
		return restored, err
	}
	return restored, nil
}

func (s *Service) installWithApplyLocked(ctx context.Context, name string, install func() (*cores.Installed, error)) (*cores.Installed, error) {
	oldVersion := s.cores.Version(name)
	installed, err := install()
	if err != nil {
		return nil, err
	}
	if err := s.applyInstalledCoreLocked(ctx, name); err != nil {
		if oldVersion != "" && installed.Version != oldVersion {
			if prev, rerr := s.cores.Rollback(ctx, name); rerr == nil {
				_ = s.applyInstalledCoreLocked(ctx, name)
				return nil, fmt.Errorf("не удалось запустить %s %s (%v); выполнен откат к %s", name, installed.Version, err, prev.Version)
			}
		}
		return installed, err
	}
	return installed, nil
}

func (s *Service) applyInstalledCoreLocked(ctx context.Context, name string) error {
	if name == "xray" {
		if _, err := os.Stat(s.xrayCfgPath); err == nil {
			if err := s.applyXrayLocked(ctx); err != nil {
				return fmt.Errorf("ядро установлено, но запустить xray не удалось: %w", err)
			}
		}
	}
	if name == "sing-box" && s.hasEnabledSingBoxInboundsLocked() {
		if err := s.applySingBoxLocked(ctx); err != nil {
			return fmt.Errorf("ядро установлено, но запустить sing-box не удалось: %w", err)
		}
	}
	if name == "mtg" && s.hasEnabledMTGInboundsLocked() {
		if err := s.applyMTGLocked(ctx); err != nil {
			return fmt.Errorf("ядро установлено, но запустить mtg не удалось: %w", err)
		}
	}
	if name == "mita" && s.hasEnabledMitaInboundsLocked() {
		if err := s.applyMitaLocked(ctx); err != nil {
			return fmt.Errorf("ядро установлено, но запустить mita не удалось: %w", err)
		}
	}
	return nil
}

func (s *Service) CoreLog(name string, lines int) (string, error) {
	if _, ok := cores.GetSpec(name); !ok {
		return "", fmt.Errorf("неизвестное ядро %q", name)
	}
	if name == "mtg" {
		s.mu.Lock()
		ids := make([]int64, 0, len(s.mtgProcs))
		for id := range s.mtgProcs {
			ids = append(ids, id)
		}
		s.mu.Unlock()
		if len(ids) == 0 {
			return "", fmt.Errorf("mtg не запущен")
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		return s.sup.Tail(mtgProcName(ids[0]), lines)
	}
	return s.sup.Tail(name, lines)
}
