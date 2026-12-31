package cores

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Manager struct {
	BinDir  string
	Client  *http.Client
	APIBase string
	Token   string
	GOOS    string
	GOARCH  string
}

type Installed struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path"`
}

// VersionInfo is one published GitHub release available for installation.
type VersionInfo struct {
	Version     string `json:"version"`
	Prerelease  bool   `json:"prerelease,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
}

type release struct {
	TagName     string         `json:"tag_name"`
	Draft       bool           `json:"draft"`
	Prerelease  bool           `json:"prerelease"`
	PublishedAt string         `json:"published_at"`
	Assets      []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

func NewManager(binDir string) *Manager {
	return &Manager{
		BinDir:  binDir,
		Client:  &http.Client{Timeout: 10 * time.Minute},
		APIBase: "https://api.github.com",
		Token:   os.Getenv("GITHUB_TOKEN"),
		GOOS:    runtime.GOOS,
		GOARCH:  runtime.GOARCH,
	}
}

func (m *Manager) exeSuffix() string {
	goos := m.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "windows" {
		return ".exe"
	}
	return ""
}

func (m *Manager) Path(name string) string {
	return filepath.Join(m.BinDir, name+m.exeSuffix())
}

func (m *Manager) Version(name string) string {
	b, err := os.ReadFile(m.Path(name) + ".version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (m *Manager) Installed(name string) bool {
	_, err := os.Stat(m.Path(name))
	return err == nil
}

func (m *Manager) platform() (string, string) {
	goos := m.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := m.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos, goarch
}

// Install downloads the latest release of a core, verifies its SHA-256 digest and installs the binary.
func (m *Manager) Install(ctx context.Context, name string) (*Installed, error) {
	spec, ok := GetSpec(name)
	if !ok {
		return nil, fmt.Errorf("unknown core %q (available: %s)", name, strings.Join(ListSpecs(), ", "))
	}
	rel, err := m.latestRelease(ctx, spec.Repo, spec.PreferPrerelease)
	if err != nil {
		return nil, fmt.Errorf("%s: fetch release: %w", name, err)
	}
	return m.installRelease(ctx, name, spec, rel)
}

// Versions lists published releases of a core that contain an asset for the current platform.
func (m *Manager) Versions(ctx context.Context, name string, limit int) ([]VersionInfo, error) {
	spec, ok := GetSpec(name)
	if !ok {
		return nil, fmt.Errorf("unknown core %q (available: %s)", name, strings.Join(ListSpecs(), ", "))
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	goos, goarch := m.platform()
	base := strings.TrimRight(m.APIBase, "/")
	body, _, err := m.githubGet(ctx, base+"/repos/"+spec.Repo+"/releases?per_page=100")
	if err != nil {
		return nil, err
	}
	var list []release
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	out := make([]VersionInfo, 0, limit)
	for i := range list {
		rel := &list[i]
		if rel.Draft || rel.TagName == "" {
			continue
		}
		assetName, err := spec.AssetName(rel.TagName, goos, goarch)
		if err != nil {
			continue
		}
		hasAsset := false
		for _, a := range rel.Assets {
			if a.Name == assetName {
				hasAsset = true
				break
			}
		}
		if !hasAsset {
			continue
		}
		out = append(out, VersionInfo{Version: rel.TagName, Prerelease: rel.Prerelease, PublishedAt: rel.PublishedAt})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// InstallVersion downloads and installs a specific release tag (for example v26.10.0 or 26.10.0).
func (m *Manager) InstallVersion(ctx context.Context, name, version string) (*Installed, error) {
	spec, ok := GetSpec(name)
	if !ok {
		return nil, fmt.Errorf("unknown core %q (available: %s)", name, strings.Join(ListSpecs(), ", "))
	}
	version = strings.TrimSpace(version)
	if version == "" {
		return nil, errors.New("version is required")
	}
	base := strings.TrimRight(m.APIBase, "/")
	body, _, err := m.githubGet(ctx, base+"/repos/"+spec.Repo+"/releases?per_page=100")
	if err != nil {
		return nil, err
	}
	var list []release
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	for i := range list {
		rel := &list[i]
		if rel.Draft || rel.TagName == "" || normalizeVersion(rel.TagName) != normalizeVersion(version) {
			continue
		}
		return m.installRelease(ctx, name, spec, rel)
	}
	return nil, fmt.Errorf("%s: release %q not found on GitHub", name, version)
}

func (m *Manager) installRelease(ctx context.Context, name string, spec Spec, rel *release) (*Installed, error) {
	goos, goarch := m.platform()
	assetName, err := spec.AssetName(rel.TagName, goos, goarch)
	if err != nil {
		return nil, err
	}
	var asset *releaseAsset
	for i := range rel.Assets {
		if rel.Assets[i].Name == assetName {
			asset = &rel.Assets[i]
			break
		}
	}
	if asset == nil {
		return nil, fmt.Errorf("%s: asset %q not found in release %s", name, assetName, rel.TagName)
	}
	if !strings.HasPrefix(asset.Digest, "sha256:") {
		return nil, fmt.Errorf("%s: release asset %q has no sha256 digest", name, assetName)
	}
	want := strings.TrimPrefix(asset.Digest, "sha256:")

	tmpDir, err := os.MkdirTemp("", "nori-core-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	archivePath := filepath.Join(tmpDir, "archive")
	got, err := m.download(ctx, asset.BrowserDownloadURL, archivePath)
	if err != nil {
		return nil, fmt.Errorf("%s: download: %w", name, err)
	}
	if !strings.EqualFold(got, want) {
		return nil, fmt.Errorf("%s: sha256 mismatch: got %s, want %s", name, got, want)
	}
	if err := os.MkdirAll(m.BinDir, 0o755); err != nil {
		return nil, err
	}
	dst := m.Path(name)
	tmpBin, err := os.CreateTemp(m.BinDir, ".install-*")
	if err != nil {
		return nil, err
	}
	tmpBinPath := tmpBin.Name()
	tmpBin.Close()
	defer os.Remove(tmpBinPath)
	if err := extractBinary(archivePath, spec, tmpBinPath); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := os.Chmod(tmpBinPath, 0o755); err != nil {
		return nil, err
	}
	// Keep the previous binary (different version) as a rollback backup.
	if oldVer := m.Version(name); oldVer != "" && normalizeVersion(oldVer) != normalizeVersion(rel.TagName) {
		if _, statErr := os.Stat(dst); statErr == nil {
			if err := backupFile(dst, dst+".bak"); err != nil {
				return nil, fmt.Errorf("%s: backup previous binary: %w", name, err)
			}
			_ = os.WriteFile(dst+".bak.version", []byte(oldVer+"\n"), 0o644)
		}
	}
	if err := os.Rename(tmpBinPath, dst); err != nil {
		return nil, err
	}
	// Xray archives also ship GeoIP/GeoSite databases; install them next to the binary for XRAY_LOCATION_ASSET.
	if name == "xray" {
		for _, dataName := range []string{"geoip.dat", "geosite.dat"} {
			_ = extractZipFile(archivePath, dataName, filepath.Join(m.BinDir, dataName))
		}
	}
	if err := os.WriteFile(dst+".version", []byte(rel.TagName+"\n"), 0o644); err != nil {
		return nil, err
	}
	return &Installed{Name: name, Version: rel.TagName, Path: dst}, nil
}

func backupFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bak-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// BackupVersion returns the version saved for rollback, or "" when there is no backup.
func (m *Manager) BackupVersion(name string) string {
	if _, err := os.Stat(m.Path(name) + ".bak"); err != nil {
		return ""
	}
	b, err := os.ReadFile(m.Path(name) + ".bak.version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Rollback swaps the installed core binary with the saved previous version (and keeps
// the replaced binary as the new backup, so rollback can be undone).
func (m *Manager) Rollback(ctx context.Context, name string) (*Installed, error) {
	if _, ok := GetSpec(name); !ok {
		return nil, fmt.Errorf("unknown core %q (available: %s)", name, strings.Join(ListSpecs(), ", "))
	}
	dst := m.Path(name)
	bak := dst + ".bak"
	if _, err := os.Stat(bak); err != nil {
		return nil, fmt.Errorf("%s: резервная копия для отката не найдена", name)
	}
	readVersion := func(path string) string {
		b, err := os.ReadFile(path + ".version")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	backupVer := readVersion(bak)
	currentVer := readVersion(dst)
	tmp := dst + ".rollback"
	_ = os.Remove(tmp)
	hadCurrent := false
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, tmp); err != nil {
			return nil, err
		}
		hadCurrent = true
	}
	if err := os.Rename(bak, dst); err != nil {
		if hadCurrent {
			_ = os.Rename(tmp, dst)
		}
		return nil, err
	}
	if hadCurrent {
		if err := os.Rename(tmp, bak); err != nil {
			_ = os.Rename(dst, bak)
			return nil, err
		}
	}
	writeVersion := func(path, ver string) {
		if ver == "" {
			_ = os.Remove(path + ".version")
			return
		}
		_ = os.WriteFile(path+".version", []byte(ver+"\n"), 0o644)
	}
	writeVersion(dst, backupVer)
	if hadCurrent {
		writeVersion(bak, currentVer)
	} else {
		_ = os.Remove(bak + ".version")
	}
	return &Installed{Name: name, Version: m.Version(name), Path: dst}, nil
}

func (m *Manager) githubGet(ctx context.Context, url string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "NoriPanel")
	if m.Token != "" {
		req.Header.Set("Authorization", "Bearer "+m.Token)
	}
	resp, err := m.httpClient().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	// The releases list with 100 entries (including long release notes) can exceed 10 MB.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return nil, resp.StatusCode, fmt.Errorf("github api: %s: %s", resp.Status, msg)
	}
	return body, resp.StatusCode, nil
}

func (m *Manager) releaseList(ctx context.Context, repo string, includePrerelease bool) (*release, error) {
	base := strings.TrimRight(m.APIBase, "/")
	body, _, err := m.githubGet(ctx, base+"/repos/"+repo+"/releases?per_page=30")
	if err != nil {
		return nil, err
	}
	var list []release
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Draft || list[i].TagName == "" {
			continue
		}
		if list[i].Prerelease && !includePrerelease {
			continue
		}
		return &list[i], nil
	}
	return nil, errors.New("github api: no published releases found")
}

func (m *Manager) latestRelease(ctx context.Context, repo string, includePrerelease bool) (*release, error) {
	base := strings.TrimRight(m.APIBase, "/")
	if includePrerelease {
		// GitHub returns releases (including prereleases) newest first; skip drafts.
		return m.releaseList(ctx, repo, true)
	}
	body, status, err := m.githubGet(ctx, base+"/repos/"+repo+"/releases/latest")
	if err != nil {
		// The /releases/latest endpoint occasionally returns a transient 404; fall back to the releases list.
		if status == http.StatusNotFound {
			return m.releaseList(ctx, repo, false)
		}
		return nil, err
	}
	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, err
	}
	if rel.TagName == "" {
		return nil, errors.New("github api: release has no tag")
	}
	return &rel, nil
}

func (m *Manager) download(ctx context.Context, url, dst string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "NoriPanel")
	if m.Token != "" && strings.Contains(url, "github") {
		req.Header.Set("Authorization", "Bearer "+m.Token)
	}
	resp, err := m.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download: %s", resp.Status)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) httpClient() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return http.DefaultClient
}
