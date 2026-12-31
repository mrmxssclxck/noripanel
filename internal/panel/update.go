package panel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"nori/internal/config"
	"nori/internal/selfupdate"
)

// UpdateRepo is the default GitHub repository for panel self-updates (override with -ldflags).
var UpdateRepo = "mrmxssclxck/noripanel"

const SettingUpdateRepo = "update_repo"

type UpdateInfo struct {
	Current    string `json:"current"`
	Latest     string `json:"latest"`
	Available  bool   `json:"available"`
	NoRelease  bool   `json:"no_release,omitempty"`
	Updated    bool   `json:"updated,omitempty"`
	Restarting bool   `json:"restarting,omitempty"`
}

func (s *Service) updateClient() *selfupdate.Client {
	repo := ""
	if s.db != nil {
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingUpdateRepo).Scan(&repo)
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		repo = strings.TrimSpace(os.Getenv("NORI_REPO"))
	}
	if repo == "" {
		repo = UpdateRepo
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		if b, err := os.ReadFile(filepath.Join(s.configDir, "github-token")); err == nil {
			token = strings.TrimSpace(string(b))
		}
	}
	return selfupdate.NewClient(repo, token)
}

// CheckUpdate compares the running version with the latest GitHub release.
func (s *Service) CheckUpdate(ctx context.Context) (*UpdateInfo, error) {
	client := s.updateClient()
	rel, err := client.Latest(ctx)
	if err != nil {
		if errors.Is(err, selfupdate.ErrNoReleases) {
			tag, _ := client.LatestTag(ctx)
			return &UpdateInfo{
				Current:   config.Version,
				Latest:    tag,
				Available: false,
				NoRelease: true,
			}, nil
		}
		return nil, err
	}
	return &UpdateInfo{
		Current: config.Version, Latest: rel.TagName,
		Available: !selfupdate.SameVersion(rel.TagName, config.Version),
	}, nil
}

// ApplyUpdate replaces the nori binary with the latest release and restarts the systemd service.
func (s *Service) ApplyUpdate(ctx context.Context) (*UpdateInfo, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("обновление из панели поддерживается только на Linux")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	res, err := s.updateClient().Update(ctx, config.Version, exe, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	info := &UpdateInfo{
		Current: config.Version, Latest: res.Version,
		Available: res.Updated, Updated: res.Updated, Restarting: res.Updated,
	}
	if res.Updated {
		if _, err := exec.LookPath("systemctl"); err == nil {
			go func() {
				time.Sleep(800 * time.Millisecond)
				_ = exec.Command("systemctl", "restart", "nori").Run()
			}()
		} else {
			info.Restarting = false
		}
	}
	return info, nil
}
