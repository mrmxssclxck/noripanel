package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"nori/internal/certs"
	"nori/internal/models"
)

type CertInput struct {
	Domain     string `json:"domain"`
	Email      string `json:"email"`
	SelfSigned bool   `json:"self_signed"`
	Fallback   bool   `json:"fallback"`
}

type CertView struct {
	ID           int64      `json:"id"`
	Domain       string     `json:"domain"`
	Email        string     `json:"email"`
	SelfSigned   bool       `json:"self_signed"`
	CertPath     string     `json:"cert_path"`
	KeyPath      string     `json:"key_path"`
	ExpiresAt    *time.Time `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
	NeedsRenewal bool       `json:"needs_renewal"`
}

const certCols = `id, domain, email, cert_path, key_path, expires_at, self_signed, created_at`

func scanCert(sc interface{ Scan(...any) error }) (models.Certificate, error) {
	var c models.Certificate
	var expire sql.NullString
	var selfSigned int
	var created string
	err := sc.Scan(&c.ID, &c.Domain, &c.Email, &c.CertPath, &c.KeyPath, &expire, &selfSigned, &created)
	if err != nil {
		return c, err
	}
	if expire.Valid {
		if t, err := time.Parse(time.RFC3339, expire.String); err == nil {
			c.ExpiresAt = &t
		}
	}
	c.SelfSigned = selfSigned != 0
	c.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return c, nil
}

func (s *Service) toCertView(c models.Certificate) CertView {
	v := CertView{
		ID: c.ID, Domain: c.Domain, Email: c.Email, SelfSigned: c.SelfSigned,
		CertPath: c.CertPath, KeyPath: c.KeyPath, ExpiresAt: c.ExpiresAt, CreatedAt: c.CreatedAt,
	}
	if c.ExpiresAt != nil {
		v.NeedsRenewal = s.certs.NeedsRenewal(c.Domain, *c.ExpiresAt)
	}
	return v
}

func (s *Service) ListCerts() ([]CertView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadCertsLocked()
}

func (s *Service) loadCertsLocked() ([]CertView, error) {
	rows, err := s.db.Query(`SELECT ` + certCols + ` FROM certificates ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CertView, 0)
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s.toCertView(c))
	}
	return out, rows.Err()
}

func (s *Service) certByDomainLocked(domain string) (*CertView, error) {
	c, err := scanCert(s.db.QueryRow(`SELECT `+certCols+` FROM certificates WHERE domain = ? ORDER BY id LIMIT 1`, domain))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v := s.toCertView(c)
	return &v, nil
}

func (s *Service) upsertCertLocked(issued *certs.Issued, email string) error {
	selfSigned := boolInt(issued.SelfSigned)
	expires := ts(issued.ExpiresAt)
	var id int64
	err := s.db.QueryRow(`SELECT id FROM certificates WHERE domain = ? ORDER BY id LIMIT 1`, issued.Domain).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = s.db.Exec(`INSERT INTO certificates(domain, email, cert_path, key_path, expires_at, self_signed, created_at) VALUES(?,?,?,?,?,?,?)`,
			issued.Domain, email, issued.CertPath, issued.KeyPath, expires, selfSigned, ts(time.Now()))
		return err
	}
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE certificates SET email = ?, cert_path = ?, key_path = ?, expires_at = ?, self_signed = ? WHERE id = ?`,
		email, issued.CertPath, issued.KeyPath, expires, selfSigned, id)
	return err
}

func (s *Service) certUsedByInboundLocked(domain string) bool {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return false
	}
	for _, ib := range all {
		if d, ok := inboundCertDomain(ib); ok && d == domain {
			return true
		}
	}
	return false
}

func (s *Service) certUsedByEnabledInboundLocked(domain string) bool {
	all, err := s.enabledInboundsLocked()
	if err != nil {
		return false
	}
	for _, ib := range all {
		if d, ok := inboundCertDomain(ib); ok && d == domain {
			return true
		}
	}
	return false
}

func (s *Service) IssueCert(ctx context.Context, in CertInput) (*CertView, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	var issued *certs.Issued
	var err error
	if in.SelfSigned {
		issued, err = s.certs.IssueSelfSigned(in.Domain)
	} else {
		issued, err = s.certs.Issue(ctx, in.Domain, in.Email, in.Fallback)
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.upsertCertLocked(issued, strings.TrimSpace(in.Email)); err != nil {
		return nil, err
	}
	if s.certUsedByEnabledInboundLocked(issued.Domain) && s.cores.Installed("xray") {
		if err := s.applyXrayLocked(ctx); err != nil {
			return nil, fmt.Errorf("сертификат сохранён, но применить конфиг xray не удалось: %w", err)
		}
	}
	return s.certByDomainLocked(issued.Domain)
}

func (s *Service) DeleteCert(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := scanCert(s.db.QueryRow(`SELECT `+certCols+` FROM certificates WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if s.certUsedByInboundLocked(c.Domain) {
		return fmt.Errorf("сертификат для %q используется инбаундом и не может быть удалён", c.Domain)
	}
	if _, err := s.db.Exec(`DELETE FROM certificates WHERE id = ?`, id); err != nil {
		return err
	}
	_ = os.Remove(c.CertPath)
	_ = os.Remove(c.KeyPath)
	return nil
}

// RenewCerts re-issues certificates that expire within the renewal window.
func (s *Service) RenewCerts(ctx context.Context) (int, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	list, err := s.ListCerts()
	if err != nil {
		return 0, err
	}
	renewed := 0
	var errs []string
	affected := map[string]bool{}
	for _, c := range list {
		if c.ExpiresAt == nil || !s.certs.NeedsRenewal(c.Domain, *c.ExpiresAt) {
			continue
		}
		issued, err := s.certs.Renew(ctx, c.Domain, c.Email, c.SelfSigned)
		if err != nil {
			errs = append(errs, c.Domain+": "+err.Error())
			continue
		}
		s.mu.Lock()
		err = s.upsertCertLocked(issued, c.Email)
		s.mu.Unlock()
		if err != nil {
			errs = append(errs, c.Domain+": "+err.Error())
			continue
		}
		renewed++
		affected[c.Domain] = true
	}
	if renewed > 0 {
		s.mu.Lock()
		needApply := false
		for domain := range affected {
			if s.certUsedByEnabledInboundLocked(domain) {
				needApply = true
				break
			}
		}
		if needApply && s.cores.Installed("xray") {
			if err := s.applyXrayLocked(ctx); err != nil {
				errs = append(errs, "xray: "+err.Error())
			}
		}
		s.mu.Unlock()
	}
	if len(errs) > 0 {
		return renewed, errors.New(strings.Join(errs, "; "))
	}
	return renewed, nil
}
