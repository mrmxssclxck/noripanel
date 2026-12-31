package selfupdate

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
	"strings"
	"time"
)

type Release struct {
	TagName string  `json:"tag_name"`
	Assets  []Asset `json:"assets"`
}

type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

type Result struct {
	Updated bool
	Version string
	Path    string
}

// ErrNoReleases is returned when the repository has no published GitHub releases.
var ErrNoReleases = errors.New("github: no releases published")

type Client struct {
	Repo    string
	Token   string
	APIBase string
	HTTP    *http.Client
}

func NewClient(repo, token string) *Client {
	return &Client{
		Repo:    repo,
		Token:   token,
		APIBase: "https://api.github.com",
		HTTP:    &http.Client{Timeout: 10 * time.Minute},
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// SameVersion compares release tags like "v0.2.0" with the binary version "0.2.0".
func SameVersion(tag, current string) bool {
	return strings.TrimPrefix(strings.TrimSpace(tag), "v") == strings.TrimPrefix(strings.TrimSpace(current), "v")
}

// AssetName returns the release asset name for a platform (nori-linux-amd64, nori-linux-arm64).
func AssetName(goos, goarch string) (string, error) {
	if goos != "linux" {
		return "", fmt.Errorf("self-update is supported on linux only (current OS: %s)", goos)
	}
	switch goarch {
	case "amd64", "arm64":
		return "nori-linux-" + goarch, nil
	}
	return "", fmt.Errorf("unsupported architecture %q", goarch)
}

func (c *Client) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "NoriPanel")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	return c.httpClient().Do(req)
}

func httpError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("github api: %s: %s", resp.Status, strings.TrimSpace(string(body)))
}

// Latest returns the latest published release. When /releases/latest returns 404
// (for example, the repository has only prereleases or no releases at all), it falls
// back to the releases list and returns ErrNoReleases if there are none.
func (c *Client) Latest(ctx context.Context) (*Release, error) {
	base := strings.TrimRight(c.APIBase, "/")
	resp, err := c.get(ctx, base+"/repos/"+c.Repo+"/releases/latest")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return c.latestFromList(ctx)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, httpError(resp)
	}
	var rel Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	if rel.TagName == "" {
		return nil, errors.New("github api: release has no tag")
	}
	return &rel, nil
}

func (c *Client) latestFromList(ctx context.Context) (*Release, error) {
	base := strings.TrimRight(c.APIBase, "/")
	resp, err := c.get(ctx, base+"/repos/"+c.Repo+"/releases?per_page=1")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, httpError(resp)
	}
	var list []Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list); err != nil {
		return nil, err
	}
	if len(list) == 0 || list[0].TagName == "" {
		return nil, ErrNoReleases
	}
	return &list[0], nil
}

// LatestTag returns the newest git tag name (or "" when the repository has no tags).
func (c *Client) LatestTag(ctx context.Context) (string, error) {
	base := strings.TrimRight(c.APIBase, "/")
	resp, err := c.get(ctx, base+"/repos/"+c.Repo+"/tags?per_page=1")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", httpError(resp)
	}
	var tags []struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tags); err != nil {
		return "", err
	}
	if len(tags) == 0 {
		return "", nil
	}
	return tags[0].Name, nil
}

func (c *Client) AssetFor(rel *Release, goos, goarch string) (*Asset, error) {
	name, err := AssetName(goos, goarch)
	if err != nil {
		return nil, err
	}
	for i := range rel.Assets {
		if rel.Assets[i].Name == name {
			return &rel.Assets[i], nil
		}
	}
	return nil, fmt.Errorf("release %s has no asset %q", rel.TagName, name)
}

// Update downloads the latest release asset, verifies its SHA-256 digest and atomically replaces targetPath.
func (c *Client) Update(ctx context.Context, currentVersion, targetPath, goos, goarch string) (*Result, error) {
	rel, err := c.Latest(ctx)
	if err != nil {
		return nil, err
	}
	if SameVersion(rel.TagName, currentVersion) {
		return &Result{Updated: false, Version: rel.TagName, Path: targetPath}, nil
	}
	asset, err := c.AssetFor(rel, goos, goarch)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(asset.Digest, "sha256:") {
		return nil, fmt.Errorf("release asset %q has no sha256 digest", asset.Name)
	}
	want := strings.TrimPrefix(asset.Digest, "sha256:")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.BrowserDownloadURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NoriPanel")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: %s", resp.Status)
	}

	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".nori-update-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
		return nil, fmt.Errorf("sha256 mismatch: got %s, want %s", got, want)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return nil, err
	}
	cleanup = false
	return &Result{Updated: true, Version: rel.TagName, Path: targetPath}, nil
}
