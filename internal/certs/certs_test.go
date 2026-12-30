package certs

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSelfSignedDomainAndIP(t *testing.T) {
	m := NewManager(t.TempDir())
	m.Now = func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) }

	issued, err := m.IssueSelfSigned("example.com")
	if err != nil {
		t.Fatalf("self-signed domain: %v", err)
	}
	if !issued.SelfSigned || issued.Domain != "example.com" {
		t.Errorf("unexpected issue result: %+v", issued)
	}
	if !issued.ExpiresAt.After(m.Now().Add(300 * 24 * time.Hour)) {
		t.Errorf("expiry too early: %v", issued.ExpiresAt)
	}
	certPEM, err := os.ReadFile(issued.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM in cert")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "example.com" {
		t.Errorf("DNSNames = %v", leaf.DNSNames)
	}
	if err := leaf.VerifyHostname("example.com"); err != nil {
		t.Errorf("VerifyHostname: %v", err)
	}

	// ParseExpiry must read the same expiry.
	exp, err := ParseExpiry(issued.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	if !exp.Equal(issued.ExpiresAt) {
		t.Errorf("ParseExpiry = %v, want %v", exp, issued.ExpiresAt)
	}

	// IP addresses are allowed and encoded as IP SANs.
	ipIssued, err := m.IssueSelfSigned("203.0.113.7")
	if err != nil {
		t.Fatalf("self-signed IP: %v", err)
	}
	certPEM, _ = os.ReadFile(ipIssued.CertPath)
	block, _ = pem.Decode(certPEM)
	ipLeaf, _ := x509.ParseCertificate(block.Bytes)
	if len(ipLeaf.IPAddresses) != 1 || ipLeaf.IPAddresses[0].String() != "203.0.113.7" {
		t.Errorf("IPAddresses = %v", ipLeaf.IPAddresses)
	}
	if err := ipLeaf.VerifyHostname("203.0.113.7"); err != nil {
		t.Errorf("IP VerifyHostname: %v", err)
	}

	if runtime.GOOS == "linux" {
		st, err := os.Stat(issued.KeyPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Errorf("key permissions = %o, want 0600", perm)
		}
	}

	if _, err := m.IssueSelfSigned("bad domain"); err == nil {
		t.Error("invalid domain must fail")
	}
	if _, err := m.IssueSelfSigned("../escape"); err == nil {
		t.Error("path traversal must fail")
	}
}

func TestNeedsRenewal(t *testing.T) {
	m := NewManager(t.TempDir())
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	if m.NeedsRenewal("example.com", now.Add(40*24*time.Hour)) {
		t.Error("domain with 40 days left must not need renewal")
	}
	if !m.NeedsRenewal("example.com", now.Add(10*24*time.Hour)) {
		t.Error("domain with 10 days left must need renewal")
	}
	// Shortlived IP certificates are renewed within 48 hours of expiry.
	if m.RenewWindow("203.0.113.7") != ShortlivedCertRenewBefore {
		t.Errorf("IP renew window = %v, want %v", m.RenewWindow("203.0.113.7"), ShortlivedCertRenewBefore)
	}
	if m.NeedsRenewal("203.0.113.7", now.Add(60*time.Hour)) {
		t.Error("IP with 60 hours left must not need renewal yet")
	}
	if !m.NeedsRenewal("203.0.113.7", now.Add(24*time.Hour)) {
		t.Error("IP with 24 hours left must need renewal")
	}
}

func TestIssueFallbackAndEmailValidation(t *testing.T) {
	m := NewManager(t.TempDir())
	// Without email ACME cannot start; fallback yields a self-signed certificate.
	issued, err := m.Issue(context.Background(), "198.51.100.1", "", true)
	if err != nil {
		t.Fatalf("Issue IP fallback: %v", err)
	}
	if !issued.SelfSigned {
		t.Error("fallback IP certificate must be self-signed")
	}
	issued, err = m.Issue(context.Background(), "example.org", "", true)
	if err != nil {
		t.Fatalf("Issue fallback: %v", err)
	}
	if !issued.SelfSigned {
		t.Error("fallback without email must be self-signed")
	}
	// Empty email without fallback must fail before touching the network.
	if _, err := m.Issue(context.Background(), "example.org", "", false); err == nil {
		t.Error("ACME without email must fail")
	}
	if _, err := m.Issue(context.Background(), "*.example.org", "", false); err == nil {
		t.Error("wildcard without fallback must fail")
	}
	// Wildcard with fallback produces a self-signed certificate.
	wild, err := m.Issue(context.Background(), "*.example.org", "", true)
	if err != nil || !wild.SelfSigned {
		t.Errorf("wildcard fallback: issued=%+v err=%v", wild, err)
	}
	// Unreachable ACME directory with fallback must still produce a certificate.
	m.CADirURL = "http://127.0.0.1:1/directory"
	issued, err = m.Issue(context.Background(), "example.net", "a@example.net", true)
	if err != nil || !issued.SelfSigned {
		t.Errorf("ACME failure fallback: issued=%+v err=%v", issued, err)
	}
	// Without fallback the ACME error is returned and no cert files are written.
	if _, err := m.Issue(context.Background(), "example.net", "a@example.net", false); err == nil {
		t.Error("ACME failure without fallback must return an error")
	}
}

func TestHubServesChallengesWithoutBinding(t *testing.T) {
	hub := NewHub()
	m := NewManager(t.TempDir())
	m.HTTPPort = "1" // privileged/unused port: must not be bound when a Hub is set
	m.Hub = hub
	cs, err := m.startChallengeServer()
	if err != nil {
		t.Fatalf("startChallengeServer with hub: %v", err)
	}
	cs.set("/.well-known/acme-challenge/token1", "keyauth1")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/.well-known/acme-challenge/token1", nil)
	if !hub.Handle(rec, req) || rec.Body.String() != "keyauth1" {
		t.Errorf("Hub.Handle token1: handled body=%q", rec.Body.String())
	}
	if hub.Handle(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/health", nil)) {
		t.Error("Hub must not handle unrelated paths")
	}
	// A direct challenge server (Hub == nil) keeps working on its own listener.
	cs.close()
	if hub.Handle(httptest.NewRecorder(), req) {
		t.Error("Hub responses must be removed after close")
	}
}

func TestReloaderReloadsChangedFiles(t *testing.T) {
	m := NewManager(t.TempDir())
	first, err := m.IssueSelfSigned("panel.example")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReloader(first.CertPath, first.KeyPath)
	c1, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	if err := r.Check(); err != nil {
		t.Errorf("Check: %v", err)
	}
	// Make sure the files get a newer mtime even on coarse filesystems.
	time.Sleep(20 * time.Millisecond)
	second, err := m.IssueSelfSigned("panel.example")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Error("renewed certificate was not reloaded")
	}
	// Missing files keep serving the last good certificate.
	_ = os.Remove(second.CertPath)
	c3, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c3 == nil || !bytes.Equal(c3.Certificate[0], c2.Certificate[0]) {
		t.Errorf("cached certificate must survive missing files: cert=%v err=%v", c3 != nil, err)
	}
	// No certificate at all and no files -> error.
	bad := NewReloader(filepath.Join(t.TempDir(), "missing.pem"), filepath.Join(t.TempDir(), "missing.key"))
	if err := bad.Check(); err == nil {
		t.Error("Check with missing files must fail")
	}
}

func TestRenewSelfSigned(t *testing.T) {
	m := NewManager(t.TempDir())
	issued, err := m.Renew(context.Background(), "example.net", "", true)
	if err != nil {
		t.Fatalf("Renew self-signed: %v", err)
	}
	if !issued.SelfSigned || filepath.Base(issued.CertPath) != "cert.pem" {
		t.Errorf("unexpected renew result: %+v", issued)
	}
}
