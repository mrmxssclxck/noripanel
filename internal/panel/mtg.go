package panel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"nori/internal/mtg"
)

var ErrMTGMissing = errors.New("ядро mtg не установлено (установите: nori core install mtg)")

func mtgProcName(inboundID int64) string {
	return "mtg-" + strconv.FormatInt(inboundID, 10)
}

func (s *Service) mtgConfigPath(inboundID int64) string {
	return filepath.Join(s.configDir, "mtg", fmt.Sprintf("%d.toml", inboundID))
}

// applyMTGLocked writes mtg configs and (re)starts one mtg process per enabled mtproto inbound,
// stopping processes of removed or disabled inbounds.
func (s *Service) applyMTGLocked(ctx context.Context) error {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return err
	}
	wanted := map[int64]bool{}
	for _, ib := range all {
		if !mtg.ValidProtocol(ib.Protocol) || !ib.Enabled {
			continue
		}
		if !s.cores.Installed("mtg") {
			return ErrMTGMissing
		}
		cfg, err := mtg.DecodeConfig(ib.Config)
		if err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		data, err := mtg.RenderConfig(cfg, ib.Port)
		if err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		path := s.mtgConfigPath(ib.ID)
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
		if err := s.sup.Run(mtgProcName(ib.ID), s.cores.Path("mtg"), "run", path); err != nil {
			return err
		}
		wanted[ib.ID] = true
	}
	for id := range s.mtgProcs {
		if !wanted[id] {
			_ = s.sup.Stop(mtgProcName(id))
			delete(s.mtgProcs, id)
		}
	}
	for id := range wanted {
		s.mtgProcs[id] = true
	}
	return nil
}

func (s *Service) hasEnabledMTGInboundsLocked() bool {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return false
	}
	for _, ib := range all {
		if ib.Enabled && mtg.ValidProtocol(ib.Protocol) {
			return true
		}
	}
	return false
}

// applyMTGOnStart starts processes for already-enabled mtproto inbounds when the panel boots.
func (s *Service) applyMTGOnStart(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyMTGLocked(ctx)
}
