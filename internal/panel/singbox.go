package panel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nori/internal/models"
	"nori/internal/singbox"
	"nori/internal/xray"
)

const singBoxClashListen = singbox.DefaultClashListen

var ErrSingBoxMissing = errors.New("ядро sing-box не установлено (установите: nori core install sing-box)")

func (s *Service) singBoxCfgPath() string {
	return filepath.Join(s.configDir, "sing-box", "config.json")
}

// singboxVersionSupportsMASQUE reports whether the installed sing-box version includes
// the masque-server endpoint (sing-box 1.15+). An empty version is allowed: sing-box check
// will validate the config when the core is applied.
func singboxVersionSupportsMASQUE(version string) bool {
	v := strings.TrimSpace(strings.TrimPrefix(version, "v"))
	if v == "" {
		return true
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return true
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.SplitN(parts[1], "-", 2)[0])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 1 || (major == 1 && minor >= 15)
}

func (s *Service) singBoxInboundsLocked() ([]models.Inbound, error) {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return nil, err
	}
	var out []models.Inbound
	for _, ib := range all {
		if singbox.ValidProtocol(ib.Protocol) {
			out = append(out, ib)
		}
	}
	return out, nil
}

func (s *Service) hasEnabledSingBoxInboundsLocked() bool {
	all, err := s.enabledInboundsLocked()
	if err != nil {
		return false
	}
	for _, ib := range all {
		if singbox.ValidProtocol(ib.Protocol) {
			return true
		}
	}
	return false
}

// inboundCertDomain returns the TLS domain required by an inbound (Xray or sing-box).
func inboundCertDomain(ib models.Inbound) (string, bool) {
	if singbox.ValidProtocol(ib.Protocol) {
		cfg, err := singbox.DecodeConfig(ib.Config)
		return cfg.Domain, err == nil && cfg.Domain != ""
	}
	if !xray.UsesCertificate(ib.Protocol) {
		return "", false
	}
	cfg, err := xray.DecodeInboundConfig(ib.Config)
	return cfg.Domain, err == nil && cfg.Domain != ""
}

// xrayInbounds filters out inbounds served by other cores (sing-box).
func xrayInbounds(inbounds []models.Inbound) []models.Inbound {
	var out []models.Inbound
	for _, ib := range inbounds {
		if xray.ValidProtocol(ib.Protocol) {
			out = append(out, ib)
		}
	}
	return out
}

func (s *Service) buildSingBoxConfigLocked(now time.Time) ([]byte, error) {
	inbounds, err := s.singBoxInboundsLocked()
	if err != nil {
		return nil, err
	}
	users, err := s.loadUsersLocked()
	if err != nil {
		return nil, err
	}
	cf, err := s.certFilesLocked()
	if err != nil {
		return nil, err
	}
	certs := make(map[string]singbox.CertPair, len(cf))
	for domain, c := range cf {
		certs[domain] = singbox.CertPair{CertPath: c.CertPath, KeyPath: c.KeyPath}
	}
	return singbox.BuildConfig(singbox.BuildInput{
		Inbounds: inbounds, Users: users, Certs: certs, ClashListen: singBoxClashListen, ClashSecret: s.clashSecret, Now: now,
	})
}

func runSingBoxCheck(ctx context.Context, bin, cfgPath string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "check", "-c", cfgPath).CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	if len(msg) > 800 {
		msg = msg[len(msg)-800:]
	}
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, msg)
}

// applySingBoxLocked validates and writes the sing-box config, then (re)starts or stops sing-box.
func (s *Service) applySingBoxLocked(ctx context.Context) error {
	if !s.hasEnabledSingBoxInboundsLocked() {
		_ = s.sup.Stop("sing-box")
		return nil
	}
	bin := s.cores.Path("sing-box")
	if _, err := os.Stat(bin); err != nil {
		return ErrSingBoxMissing
	}
	data, err := s.buildSingBoxConfigLocked(time.Now())
	if err != nil {
		return err
	}
	cfgPath := s.singBoxCfgPath()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return err
	}
	tmp := cfgPath + ".tmp.json"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := runSingBoxCheck(ctx, bin, tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("проверка конфига sing-box: %w", err)
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return s.sup.Run("sing-box", bin, "run", "-c", cfgPath)
}
