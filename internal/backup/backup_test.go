package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEncryptDecryptRestore(t *testing.T) {
	src := t.TempDir()
	files := map[string]string{
		"nori.db":                    "database-bytes",
		"certs/example.com/cert.pem": "CERT",
		"ssh/id_ed25519":             "PRIVATE-KEY",
		"junk.tmp":                   "must-be-skipped",
	}
	for name, content := range files {
		p := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := Encrypt(src, "master-pass-123")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !bytes.HasPrefix(data, []byte(magic)) {
		t.Fatal("backup has no magic header")
	}
	if bytes.Contains(data, []byte("database-bytes")) {
		t.Fatal("backup must be encrypted")
	}
	// Encrypting twice produces different ciphertexts (random salt/nonce).
	data2, _ := Encrypt(src, "master-pass-123")
	if bytes.Equal(data, data2) {
		t.Error("ciphertext must differ because of random salt/nonce")
	}

	dst := filepath.Join(t.TempDir(), "restored")
	if err := Restore(data, "master-pass-123", dst); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for name, content := range files {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if name == "junk.tmp" {
			if err == nil {
				t.Errorf("temporary file %s should not be archived", name)
			}
			continue
		}
		if err != nil || string(got) != content {
			t.Errorf("restored %s = %q, err=%v", name, got, err)
		}
	}
	if runtime.GOOS == "linux" {
		st, _ := os.Stat(filepath.Join(dst, "nori.db"))
		if st.Mode().Perm() != 0o600 {
			t.Errorf("restored file mode = %o, want 0600", st.Mode().Perm())
		}
	}

	if _, err := Decrypt(data, "wrong-password"); err == nil {
		t.Error("wrong password must fail")
	}
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] ^= 0xff
	if _, err := Decrypt(bad, "master-pass-123"); err == nil {
		t.Error("tampered ciphertext must fail")
	}
	if _, err := Decrypt([]byte("not a backup"), "x"); err == nil {
		t.Error("garbage input must fail")
	}
	if _, err := Encrypt(src, ""); err == nil {
		t.Error("empty password must fail")
	}
}

func TestRestoreRejectsUnsafePaths(t *testing.T) {
	// Build a malicious archive containing ../escape and encrypt it directly.
	var plain bytes.Buffer
	gz := gzip.NewWriter(&plain)
	tw := tar.NewWriter(gz)
	payload := []byte("evil")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(payload)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()
	blob, err := encryptBytes(plain.Bytes(), "pw")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "out")
	err = Restore(blob, "pw", dst)
	if err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("expected unsafe path error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(filepath.Dir(dst), "escape.txt")); statErr == nil {
		t.Error("malicious file escaped the destination directory")
	}
	_ = rand.Reader
}
