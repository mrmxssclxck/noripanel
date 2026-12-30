package certs

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"
)

// Reloader serves a certificate from disk and reloads it when the files change,
// so renewed certificates are picked up without restarting the server.
type Reloader struct {
	certPath string
	keyPath  string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time // latest mtime of the cert and key files
}

func NewReloader(certPath, keyPath string) *Reloader {
	return &Reloader{certPath: certPath, keyPath: keyPath}
}

func (r *Reloader) Check() error {
	_, err := r.load()
	return err
}

func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.load()
}

func (r *Reloader) load() (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	modTime, err := latestModTime(r.certPath, r.keyPath)
	if err != nil {
		// Keep serving the last good certificate if the files are briefly unavailable.
		if r.cert != nil {
			return r.cert, nil
		}
		return nil, err
	}
	if r.cert != nil && !modTime.After(r.modTime) {
		return r.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil
		}
		return nil, fmt.Errorf("load certificate: %w", err)
	}
	r.cert = &cert
	r.modTime = modTime
	return r.cert, nil
}

func latestModTime(paths ...string) (time.Time, error) {
	var latest time.Time
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return time.Time{}, err
		}
		if m := st.ModTime(); m.After(latest) {
			latest = m
		}
	}
	return latest, nil
}
