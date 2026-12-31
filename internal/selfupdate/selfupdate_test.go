package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetNameAndSameVersion(t *testing.T) {
	if n, err := AssetName("linux", "amd64"); err != nil || n != "nori-linux-amd64" {
		t.Errorf("AssetName linux/amd64 = %q, %v", n, err)
	}
	if n, err := AssetName("linux", "arm64"); err != nil || n != "nori-linux-arm64" {
		t.Errorf("AssetName linux/arm64 = %q, %v", n, err)
	}
	if _, err := AssetName("windows", "amd64"); err == nil {
		t.Error("windows must be rejected")
	}
	if _, err := AssetName("linux", "386"); err == nil {
		t.Error("386 must be rejected")
	}
	if !SameVersion("v0.2.0", "0.2.0") || SameVersion("v0.2.0", "0.1.0") {
		t.Error("SameVersion mismatch")
	}
}

type updateServer struct {
	tag        string
	binary     []byte
	digest     string // override digest
	serveAsset bool
	downloads  int
}

func (u *updateServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/test/nori/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		type asset struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest             string `json:"digest"`
		}
		rel := struct {
			TagName string  `json:"tag_name"`
			Assets  []asset `json:"assets"`
		}{TagName: u.tag}
		if u.serveAsset {
			d := u.digest
			if d == "" {
				sum := sha256.Sum256(u.binary)
				d = "sha256:" + hex.EncodeToString(sum[:])
			}
			rel.Assets = append(rel.Assets, asset{
				Name:               "nori-linux-amd64",
				BrowserDownloadURL: srv.URL + "/download/nori-linux-amd64",
				Digest:             d,
			})
		}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/download/nori-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		u.downloads++
		_, _ = w.Write(u.binary)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestLatestFallsBackWhenNoLatestRelease(t *testing.T) {
	var mode string
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/test/nori/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	})
	mux.HandleFunc("/repos/test/nori/releases", func(w http.ResponseWriter, r *http.Request) {
		if mode == "empty" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		_, _ = w.Write([]byte(`[{"tag_name":"v0.2.0","assets":[{"name":"nori-linux-amd64"}]}]`))
	})
	mux.HandleFunc("/repos/test/nori/tags", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"v0.2.0"}]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{Repo: "test/nori", APIBase: srv.URL, HTTP: srv.Client()}

	rel, err := c.Latest(context.Background())
	if err != nil || rel.TagName != "v0.2.0" || len(rel.Assets) != 1 {
		t.Fatalf("fallback Latest = %+v, err=%v", rel, err)
	}
	mode = "empty"
	if _, err := c.Latest(context.Background()); !errors.Is(err, ErrNoReleases) {
		t.Fatalf("empty releases error = %v, want ErrNoReleases", err)
	}
	tag, err := c.LatestTag(context.Background())
	if err != nil || tag != "v0.2.0" {
		t.Fatalf("LatestTag = %q, err=%v", tag, err)
	}
}

func TestUpdateReplacesBinary(t *testing.T) {
	us := &updateServer{tag: "v0.9.0", binary: []byte("new-binary-content"), serveAsset: true}
	srv := us.start(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "nori")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &Client{Repo: "test/nori", APIBase: srv.URL, HTTP: srv.Client()}
	res, err := c.Update(context.Background(), "0.1.0", target, "linux", "amd64")
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !res.Updated || res.Version != "v0.9.0" {
		t.Errorf("unexpected result: %+v", res)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "new-binary-content" {
		t.Errorf("binary content = %q", got)
	}
	// No temporary files left behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("leftover files in target dir: %v", entries)
	}
}

func TestUpdateSkipsSameVersionAndRejectsBadDigest(t *testing.T) {
	us := &updateServer{tag: "v0.1.0", binary: []byte("same"), serveAsset: true}
	srv := us.start(t)
	target := filepath.Join(t.TempDir(), "nori")
	_ = os.WriteFile(target, []byte("old"), 0o755)
	c := &Client{Repo: "test/nori", APIBase: srv.URL, HTTP: srv.Client()}
	res, err := c.Update(context.Background(), "0.1.0", target, "linux", "amd64")
	if err != nil || res.Updated {
		t.Errorf("same version: res=%+v err=%v", res, err)
	}
	if us.downloads != 0 {
		t.Errorf("same version must not download anything, downloads=%d", us.downloads)
	}

	us2 := &updateServer{tag: "v0.9.0", binary: []byte("tampered"), serveAsset: true, digest: "sha256:" + strings.Repeat("0", 64)}
	srv2 := us2.start(t)
	c2 := &Client{Repo: "test/nori", APIBase: srv2.URL, HTTP: srv2.Client()}
	orig := filepath.Join(t.TempDir(), "nori")
	_ = os.WriteFile(orig, []byte("old"), 0o755)
	if _, err := c2.Update(context.Background(), "0.1.0", orig, "linux", "amd64"); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("wrong digest: got %v", err)
	}
	if got, _ := os.ReadFile(orig); string(got) != "old" {
		t.Errorf("target must not be replaced on digest mismatch, got %q", got)
	}

	us3 := &updateServer{tag: "v0.9.0", serveAsset: false}
	srv3 := us3.start(t)
	c3 := &Client{Repo: "test/nori", APIBase: srv3.URL, HTTP: srv3.Client()}
	if _, err := c3.Update(context.Background(), "0.1.0", orig, "linux", "amd64"); err == nil || !strings.Contains(err.Error(), "has no asset") {
		t.Errorf("missing asset: got %v", err)
	}
	if _, err := c3.AssetFor(&Release{TagName: "v0.9.0"}, "windows", "amd64"); err == nil {
		t.Error("windows asset must fail")
	}
}
