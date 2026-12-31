package cores

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type releaseServer struct {
	assets map[string][]byte
	digest map[string]string // override digest
}

func (rs *releaseServer) handler(t *testing.T) http.Handler {
	t.Helper()
	assets := rs.assets
	digest := rs.digest
	tag := "v1.2.3"
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/XTLS/Xray-core/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		type asset struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest             string `json:"digest"`
		}
		rel := struct {
			TagName string  `json:"tag_name"`
			Assets  []asset `json:"assets"`
		}{TagName: tag}
		for name, data := range assets {
			d := "sha256:" + sha256Hex(data)
			if o, ok := digest[name]; ok {
				d = o
			}
			rel.Assets = append(rel.Assets, asset{
				Name:               name,
				BrowserDownloadURL: "http://" + r.Host + "/download/" + name,
				Digest:             d,
			})
		}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/download/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/download/")
		data, ok := assets[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	return mux
}

func newTestManager(t *testing.T, rs *releaseServer) *Manager {
	t.Helper()
	srv := httptest.NewServer(rs.handler(t))
	t.Cleanup(srv.Close)
	return &Manager{
		BinDir: t.TempDir(), Client: srv.Client(), APIBase: srv.URL,
		GOOS: "linux", GOARCH: "amd64",
	}
}

func TestInstallXrayZip(t *testing.T) {
	zipData := makeZip(t, map[string][]byte{
		"xray":        []byte("#!/bin/sh\necho xray\n"),
		"geoip.dat":   []byte("geo"),
		"geosite.dat": []byte("site"),
		"README.md":   []byte("readme"),
		"nested/skip": []byte("x"),
	})
	m := newTestManager(t, &releaseServer{assets: map[string][]byte{"Xray-linux-64.zip": zipData}})
	inst, err := m.Install(context.Background(), "xray")
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if inst.Version != "v1.2.3" || inst.Name != "xray" {
		t.Errorf("unexpected installed info: %+v", inst)
	}
	if m.Version("xray") != "v1.2.3" {
		t.Errorf("Version file = %q", m.Version("xray"))
	}
	got, err := os.ReadFile(inst.Path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#!/bin/sh\necho xray\n" {
		t.Errorf("binary content = %q", got)
	}
	for _, f := range []string{"geoip.dat", "geosite.dat"} {
		if b, err := os.ReadFile(filepath.Join(m.BinDir, f)); err != nil || len(b) == 0 {
			t.Errorf("geo file %s was not extracted: %v", f, err)
		}
	}
}

func TestInstallRejectsWrongDigestAndMissingAsset(t *testing.T) {
	zipData := makeZip(t, map[string][]byte{"xray": []byte("bin")})
	m := newTestManager(t, &releaseServer{
		assets: map[string][]byte{"Xray-linux-64.zip": zipData},
		digest: map[string]string{"Xray-linux-64.zip": "sha256:" + strings.Repeat("0", 64)},
	})
	if _, err := m.Install(context.Background(), "xray"); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("wrong digest: got %v, want sha256 mismatch", err)
	}
	if m.Installed("xray") {
		t.Error("binary must not be installed after digest mismatch")
	}

	m2 := newTestManager(t, &releaseServer{assets: map[string][]byte{"other.zip": zipData}})
	if _, err := m2.Install(context.Background(), "xray"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing asset: got %v, want not found", err)
	}

	m3 := newTestManager(t, &releaseServer{assets: map[string][]byte{"Xray-linux-64.zip": zipData}, digest: map[string]string{"Xray-linux-64.zip": ""}})
	if _, err := m3.Install(context.Background(), "xray"); err == nil || !strings.Contains(err.Error(), "no sha256 digest") {
		t.Errorf("missing digest: got %v, want no sha256 digest", err)
	}

	if _, err := m2.Install(context.Background(), "nope"); err == nil {
		t.Error("unknown core must fail")
	}
}

func TestLatestReleaseFallsBackOn404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/XTLS/Xray-core/releases/latest":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		case "/repos/XTLS/Xray-core/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v2.0.0-beta.1", "prerelease": true, "draft": false, "assets": []any{}},
				{"tag_name": "v1.9.0", "prerelease": false, "draft": false, "assets": []any{}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m := &Manager{BinDir: t.TempDir(), Client: srv.Client(), APIBase: srv.URL}
	rel, err := m.latestRelease(context.Background(), "XTLS/Xray-core", false)
	if err != nil {
		t.Fatalf("latestRelease fallback: %v", err)
	}
	if rel.TagName != "v1.9.0" {
		t.Errorf("tag = %q, want stable v1.9.0", rel.TagName)
	}
}

func TestInstallSingBoxPrefersPrerelease(t *testing.T) {
	tg := makeTarGz(t, map[string][]byte{
		"sing-box-1.15.0-beta.7-linux-amd64/sing-box": []byte("beta-binary"),
	})
	var sawList bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/SagerNet/sing-box/releases":
			sawList = true
			rels := []map[string]any{
				{"tag_name": "v1.15.0-beta.9", "draft": true, "assets": []any{}},
				{"tag_name": "v1.15.0-beta.7", "draft": false, "assets": []map[string]any{{
					"name":                 "sing-box-1.15.0-beta.7-linux-amd64.tar.gz",
					"browser_download_url": "http://" + r.Host + "/download/sb.tar.gz",
					"digest":               "sha256:" + sha256Hex(tg),
				}}},
			}
			_ = json.NewEncoder(w).Encode(rels)
		case strings.HasPrefix(r.URL.Path, "/download/"):
			_, _ = w.Write(tg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m := &Manager{BinDir: t.TempDir(), Client: srv.Client(), APIBase: srv.URL, GOOS: "linux", GOARCH: "amd64"}
	inst, err := m.Install(context.Background(), "sing-box")
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !sawList {
		t.Error("expected the releases list endpoint to be used for sing-box")
	}
	if inst.Version != "v1.15.0-beta.7" {
		t.Errorf("version = %q, want v1.15.0-beta.7", inst.Version)
	}
	got, _ := os.ReadFile(inst.Path)
	if string(got) != "beta-binary" {
		t.Errorf("binary = %q", got)
	}
}

func TestVersionsInstallVersionAndRollback(t *testing.T) {
	z1 := makeZip(t, map[string][]byte{"xray": []byte("xray-v1.0.0")})
	z2 := makeZip(t, map[string][]byte{"xray": []byte("xray-v1.1.0")})
	byTag := map[string][]byte{"v1.0.0": z1, "v1.1.0": z2}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/XTLS/Xray-core/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v1.2.0", "draft": true, "assets": []any{}},
				{"tag_name": "v1.1.0", "draft": false, "published_at": "2026-02-01T00:00:00Z", "assets": []map[string]any{{
					"name": "Xray-linux-64.zip", "browser_download_url": srv.URL + "/download/v1.1.0", "digest": "sha256:" + sha256Hex(z2),
				}}},
				{"tag_name": "v1.0.0", "draft": false, "published_at": "2026-01-01T00:00:00Z", "assets": []map[string]any{{
					"name": "Xray-linux-64.zip", "browser_download_url": srv.URL + "/download/v1.0.0", "digest": "sha256:" + sha256Hex(z1),
				}}},
				{"tag_name": "v0.9.0", "draft": false, "assets": []map[string]any{{"name": "Xray-linux-arm64-v8a.zip"}}},
			})
		case strings.HasPrefix(r.URL.Path, "/download/"):
			tag := strings.TrimPrefix(r.URL.Path, "/download/")
			_, _ = w.Write(byTag[tag])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m := &Manager{BinDir: t.TempDir(), Client: srv.Client(), APIBase: srv.URL, GOOS: "linux", GOARCH: "amd64"}

	versions, err := m.Versions(context.Background(), "xray", 10)
	if err != nil {
		t.Fatalf("Versions: %v", err)
	}
	if len(versions) != 2 || versions[0].Version != "v1.1.0" || versions[1].Version != "v1.0.0" {
		t.Fatalf("versions = %+v", versions)
	}
	if _, err := m.InstallVersion(context.Background(), "xray", "v9.9.9"); err == nil {
		t.Error("unknown version must fail")
	}

	first, err := m.InstallVersion(context.Background(), "xray", "1.0.0")
	if err != nil || first.Version != "v1.0.0" {
		t.Fatalf("install v1.0.0: %+v, %v", first, err)
	}
	if got, _ := os.ReadFile(m.Path("xray")); string(got) != "xray-v1.0.0" {
		t.Fatalf("binary after v1.0.0 = %q", got)
	}
	second, err := m.InstallVersion(context.Background(), "xray", "v1.1.0")
	if err != nil || second.Version != "v1.1.0" {
		t.Fatalf("install v1.1.0: %+v, %v", second, err)
	}
	if m.Version("xray") != "v1.1.0" || m.BackupVersion("xray") != "v1.0.0" {
		t.Fatalf("current=%q backup=%q", m.Version("xray"), m.BackupVersion("xray"))
	}
	rb, err := m.Rollback(context.Background(), "xray")
	if err != nil || rb.Version != "v1.0.0" {
		t.Fatalf("rollback: %+v, %v", rb, err)
	}
	if got, _ := os.ReadFile(m.Path("xray")); string(got) != "xray-v1.0.0" {
		t.Fatalf("binary after rollback = %q", got)
	}
	if m.Version("xray") != "v1.0.0" || m.BackupVersion("xray") != "v1.1.0" {
		t.Fatalf("after rollback current=%q backup=%q", m.Version("xray"), m.BackupVersion("xray"))
	}
	// Second rollback swaps back to v1.1.0.
	if again, err := m.Rollback(context.Background(), "xray"); err != nil || again.Version != "v1.1.0" {
		t.Fatalf("rollback back: %+v, %v", again, err)
	}
}

func TestExtractTarGz(t *testing.T) {
	tg := makeTarGz(t, map[string][]byte{
		"sing-box-1.2.3-linux-amd64/sing-box": []byte("sing-box-binary"),
		"sing-box-1.2.3-linux-amd64/LICENSE":  []byte("license"),
	})
	spec, _ := GetSpec("sing-box")
	dst := t.TempDir() + "/out"
	if err := extractBinaryBytes(tg, spec, dst); err != nil {
		t.Fatalf("extract: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "sing-box-binary" {
		t.Errorf("content = %q", got)
	}
	if err := extractBinaryBytes(tg, Spec{Archive: "zip"}, dst); err == nil {
		t.Error("invalid archive must fail")
	}
}

func extractBinaryBytes(data []byte, spec Spec, dst string) error {
	tmp := dst + ".archive"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	return extractBinary(tmp, spec, dst)
}
