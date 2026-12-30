package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	DefaultDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"
	DefaultRenewBefore  = 30 * 24 * time.Hour
	// ShortlivedCertRenewBefore is used for IP certificates (Let's Encrypt shortlived profile, ~6 days).
	ShortlivedCertRenewBefore = 48 * time.Hour
	selfSignedLifetime        = 365 * 24 * time.Hour
	shortlivedProfile         = "shortlived"
)

type Issued struct {
	Domain     string
	CertPath   string
	KeyPath    string
	ExpiresAt  time.Time
	SelfSigned bool
}

type Manager struct {
	Dir         string
	HTTPPort    string // port for the ACME HTTP-01 challenge server (default "80")
	CADirURL    string
	Email       string
	RenewBefore time.Duration
	Now         func() time.Time

	// Hub, when set, receives HTTP-01 responses instead of binding HTTPPort.
	// Used by the panel's HTTP→HTTPS redirect listener (shared port 80).
	Hub *Hub
}

// Hub shares HTTP-01 challenge responses with an HTTP server that already owns a listener.
type Hub struct {
	mu        sync.Mutex
	responses map[string]string
}

func NewHub() *Hub {
	return &Hub{responses: map[string]string{}}
}

func (h *Hub) set(path, keyAuth string) {
	h.mu.Lock()
	h.responses[path] = keyAuth
	h.mu.Unlock()
}

func (h *Hub) remove(paths ...string) {
	h.mu.Lock()
	for _, p := range paths {
		delete(h.responses, p)
	}
	h.mu.Unlock()
}

// Handle writes the challenge response when the request path belongs to an active token.
func (h *Hub) Handle(w http.ResponseWriter, r *http.Request) bool {
	h.mu.Lock()
	keyAuth, ok := h.responses[r.URL.Path]
	h.mu.Unlock()
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(keyAuth))
	return true
}

func NewManager(dir string) *Manager {
	return &Manager{
		Dir:         dir,
		HTTPPort:    "80",
		CADirURL:    DefaultDirectoryURL,
		RenewBefore: DefaultRenewBefore,
		Now:         time.Now,
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// RenewWindow returns the renewal threshold: 48h for IP (shortlived) certificates, RenewBefore otherwise.
func (m *Manager) RenewWindow(domain string) time.Duration {
	if net.ParseIP(strings.TrimSpace(domain)) != nil {
		return ShortlivedCertRenewBefore
	}
	if m.RenewBefore > 0 {
		return m.RenewBefore
	}
	return DefaultRenewBefore
}

func (m *Manager) NeedsRenewal(domain string, notAfter time.Time) bool {
	return notAfter.Sub(m.now()) < m.RenewWindow(domain)
}

func (m *Manager) Paths(domain string) (certPath, keyPath string) {
	dir := filepath.Join(m.Dir, certDirName(domain))
	return filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
}

func certDirName(domain string) string {
	return strings.NewReplacer(":", "_", "*", "_", "/", "_", "\\", "_").Replace(strings.ToLower(strings.TrimSpace(domain)))
}

func validateDomain(domain string) error {
	d := strings.TrimSpace(domain)
	if d == "" {
		return errors.New("domain is required")
	}
	if strings.Contains(d, "..") {
		return fmt.Errorf("invalid domain %q", domain)
	}
	for _, r := range d {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_' || r == ':' || r == '*':
		default:
			return fmt.Errorf("invalid domain %q", domain)
		}
	}
	return nil
}

// Issue obtains an ACME HTTP-01 certificate (Let's Encrypt) for a domain name or a public IP address.
// IP addresses use the ACME "ip" identifier with the shortlived profile.
// With allowSelfSigned, failures and wildcard names fall back to a self-signed certificate.
func (m *Manager) Issue(ctx context.Context, domain, email string, allowSelfSigned bool) (*Issued, error) {
	domain = strings.TrimSpace(domain)
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	email = strings.TrimSpace(email)
	if email == "" {
		email = strings.TrimSpace(m.Email)
	}
	if strings.Contains(domain, "*") {
		if allowSelfSigned {
			return m.IssueSelfSigned(domain)
		}
		return nil, errors.New("wildcard certificates are not supported by HTTP-01")
	}
	if email == "" {
		if allowSelfSigned {
			return m.IssueSelfSigned(domain)
		}
		return nil, errors.New("email is required for ACME issuance")
	}
	issued, err := m.obtainACME(ctx, domain, email)
	if err == nil {
		return issued, nil
	}
	if allowSelfSigned {
		return m.IssueSelfSigned(domain)
	}
	return nil, err
}

// Renew re-issues an existing certificate of any kind (ACME for domains and IPs, or self-signed).
func (m *Manager) Renew(ctx context.Context, domain, email string, selfSigned bool) (*Issued, error) {
	domain = strings.TrimSpace(domain)
	if selfSigned || strings.Contains(domain, "*") {
		return m.IssueSelfSigned(domain)
	}
	if email == "" {
		email = m.Email
	}
	if email == "" {
		return nil, errors.New("email is required for ACME renewal")
	}
	return m.obtainACME(ctx, domain, email)
}

func (m *Manager) accountKey() (*ecdsa.PrivateKey, error) {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(m.Dir, "account.key")
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("account key %s: invalid PEM", path)
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("account key %s: %w", path, err)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// challengeServer answers ACME HTTP-01 requests for the tokens registered while an order is in flight.
type challengeServer struct {
	mu        sync.Mutex
	responses map[string]string
	paths     []string
	srv       *http.Server
	hub       *Hub
}

func (c *challengeServer) set(path, keyAuth string) {
	c.mu.Lock()
	c.responses[path] = keyAuth
	c.paths = append(c.paths, path)
	c.mu.Unlock()
	if c.hub != nil {
		c.hub.set(path, keyAuth)
	}
}

func (c *challengeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	keyAuth, ok := c.responses[r.URL.Path]
	c.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(keyAuth))
}

func (c *challengeServer) close() {
	if c.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.srv.Shutdown(ctx)
	}
	if c.hub != nil {
		c.mu.Lock()
		paths := append([]string(nil), c.paths...)
		c.mu.Unlock()
		c.hub.remove(paths...)
	}
}

func (m *Manager) startChallengeServer() (*challengeServer, error) {
	if m.Hub != nil {
		return &challengeServer{responses: map[string]string{}, hub: m.Hub}, nil
	}
	port := strings.TrimSpace(m.HTTPPort)
	if port == "" {
		port = "80"
	}
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return nil, fmt.Errorf("не удалось занять порт %s для HTTP-01 (порт должен быть свободен и доступен извне): %w", port, err)
	}
	cs := &challengeServer{responses: map[string]string{}, srv: &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}}
	cs.srv.Handler = cs
	go func() { _ = cs.srv.Serve(ln) }()
	return cs, nil
}

func (m *Manager) obtainACME(ctx context.Context, domain, email string) (*Issued, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, err := m.accountKey()
	if err != nil {
		return nil, err
	}
	dirURL := m.CADirURL
	if dirURL == "" {
		dirURL = DefaultDirectoryURL
	}
	client := &acme.Client{Key: key, DirectoryURL: dirURL, UserAgent: "NoriPanel"}
	if _, err := client.Register(ctx, &acme.Account{Contact: []string{"mailto:" + email}}, acme.AcceptTOS); err != nil {
		return nil, fmt.Errorf("acme register: %w", err)
	}

	isIP := net.ParseIP(domain) != nil
	var ids []acme.AuthzID
	var opts []acme.OrderOption
	if isIP {
		ids = acme.IPIDs(domain)
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(shortlivedProfile)))
	} else {
		ids = acme.DomainIDs(domain)
	}
	order, err := client.AuthorizeOrder(ctx, ids, opts...)
	if err != nil {
		return nil, fmt.Errorf("acme order: %w", err)
	}

	cs, err := m.startChallengeServer()
	if err != nil {
		return nil, err
	}
	defer cs.close()

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, fmt.Errorf("acme authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		if authz.Status != acme.StatusPending {
			return nil, fmt.Errorf("acme authorization for %s is %s", domain, authz.Status)
		}
		var chal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				chal = ch
				break
			}
		}
		if chal == nil {
			return nil, errors.New("ACME server offered no http-01 challenge")
		}
		keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, err
		}
		cs.set(client.HTTP01ChallengePath(chal.Token), keyAuth)
		if _, err := client.Accept(ctx, chal); err != nil {
			return nil, fmt.Errorf("acme accept challenge: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
			return nil, fmt.Errorf("acme validate http-01 for %s: %w", domain, err)
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("acme order not ready: %w", err)
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrTmpl := &x509.CertificateRequest{}
	if len(domain) <= 64 {
		csrTmpl.Subject = pkix.Name{CommonName: domain}
	}
	if isIP {
		csrTmpl.IPAddresses = []net.IP{net.ParseIP(domain)}
	} else {
		csrTmpl.DNSNames = []string{domain}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, certKey)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, csrDER, true)
	if err != nil {
		return nil, fmt.Errorf("acme finalize: %w", err)
	}
	if len(chain) == 0 {
		return nil, errors.New("acme returned an empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return nil, err
	}
	certPath, keyPath := m.Paths(domain)
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	return &Issued{Domain: domain, CertPath: certPath, KeyPath: keyPath, ExpiresAt: leaf.NotAfter.UTC(), SelfSigned: false}, nil
}

// IssueSelfSigned creates a self-signed ECDSA P-256 certificate (fallback / private networks).
func (m *Manager) IssueSelfSigned(domain string) (*Issued, error) {
	domain = strings.TrimSpace(domain)
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := m.now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: domain},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(domain); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{domain}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPath, keyPath := m.Paths(domain)
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileAtomic(certPath, certPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	leaf, err := parseLeaf(certPEM)
	if err != nil {
		return nil, err
	}
	return &Issued{Domain: domain, CertPath: certPath, KeyPath: keyPath, ExpiresAt: leaf.NotAfter.UTC(), SelfSigned: true}, nil
}

func ParseExpiry(certPath string) (time.Time, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return time.Time{}, err
	}
	leaf, err := parseLeaf(b)
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter.UTC(), nil
}

func parseLeaf(certPEM []byte) (*x509.Certificate, error) {
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no certificate found in PEM")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
