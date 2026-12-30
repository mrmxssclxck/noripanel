package auth

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"nori/internal/db"
)

func newService(t *testing.T) *Service {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "nori.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	s, err := New(d)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return s
}

func TestBootstrapAndAuthenticate(t *testing.T) {
	s := newService(t)

	username, password, created, err := s.Bootstrap()
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if !created || username != "admin" || len(password) != 16 {
		t.Fatalf("unexpected bootstrap result: created=%v username=%q passwordLen=%d", created, username, len(password))
	}
	if _, _, created, err = s.Bootstrap(); err != nil || created {
		t.Fatalf("second bootstrap must be a no-op, got created=%v err=%v", created, err)
	}

	a, err := s.Authenticate("admin", password)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if !a.MustChangePassword {
		t.Error("bootstrap admin must be forced to change password")
	}
	if _, err := s.Authenticate("admin", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password: got %v, want ErrInvalidCredentials", err)
	}
	if _, err := s.Authenticate("ghost", password); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown user: got %v, want ErrInvalidCredentials", err)
	}
}

func TestChangePasswordInvalidatesOldTokens(t *testing.T) {
	s := newService(t)
	_, password, _, err := s.Bootstrap()
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Authenticate("admin", password)
	if err != nil {
		t.Fatal(err)
	}
	oldToken, _, err := s.IssueToken(a, PurposePasswordChange, PasswordTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AdminFromToken(oldToken, PurposePasswordChange); err != nil {
		t.Fatalf("token should be valid before change: %v", err)
	}

	if _, err := s.ChangePassword(a.ID, password, "short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("weak password: got %v, want ErrWeakPassword", err)
	}
	if _, err := s.ChangePassword(a.ID, "bad-current", "new-password-1"); !errors.Is(err, ErrPasswordMismatch) {
		t.Errorf("wrong current password: got %v, want ErrPasswordMismatch", err)
	}
	if _, err := s.ChangePassword(a.ID, password, password); !errors.Is(err, ErrSamePassword) {
		t.Errorf("same password: got %v, want ErrSamePassword", err)
	}

	updated, err := s.ChangePassword(a.ID, password, "new-password-1")
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	if updated.MustChangePassword {
		t.Error("must_change_password should be cleared")
	}
	if _, _, err := s.AdminFromToken(oldToken, PurposePasswordChange); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("old token must be invalid after password change, got %v", err)
	}

	newToken, _, err := s.IssueToken(updated, PurposeSession, SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AdminFromToken(newToken, PurposeSession); err != nil {
		t.Fatalf("new session token: %v", err)
	}
	if _, _, err := s.AdminFromToken(newToken, PurposeTwoFactor); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("purpose must be enforced, got %v", err)
	}
}

func TestTokenTamperingAndExpiry(t *testing.T) {
	s := newService(t)
	_, password, _, _ := s.Bootstrap()
	a, _ := s.Authenticate("admin", password)

	tok, _, err := s.IssueToken(a, PurposeSession, SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ParseToken(tok + "x"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("tampered token: got %v, want ErrInvalidToken", err)
	}
	expired, _, err := s.IssueToken(a, PurposeSession, -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ParseToken(expired); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("expired token: got %v, want ErrInvalidToken", err)
	}
	if _, _, err := s.AdminFromToken("", PurposeSession); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("empty token: got %v, want ErrInvalidToken", err)
	}
}

func TestTOTPAndBackupCodes(t *testing.T) {
	s := newService(t)
	_, password, _, _ := s.Bootstrap()
	a, _ := s.Authenticate("admin", password)

	if _, err := s.EnableTOTP(a.ID, "123456"); !errors.Is(err, ErrTOTPNotSetup) {
		t.Errorf("enable before setup: got %v, want ErrTOTPNotSetup", err)
	}

	url, qr, err := s.SetupTOTP(a.ID)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !strings.HasPrefix(url, "otpauth://totp/") || !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("unexpected setup result: url=%q qrPrefix=%q", url, qr[:min(len(qr), 32)])
	}
	a, _ = s.AdminByID(a.ID)

	code, err := totp.GenerateCode(a.TOTPSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := s.EnableTOTP(a.ID, code)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if len(codes) != backupCodeCount {
		t.Fatalf("backup codes = %d, want %d", len(codes), backupCodeCount)
	}
	if _, _, err := s.SetupTOTP(a.ID); !errors.Is(err, ErrTOTPAlreadyEnabled) {
		t.Errorf("setup while enabled: got %v, want ErrTOTPAlreadyEnabled", err)
	}

	fresh, err := totp.GenerateCode(a.TOTPSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifySecondFactor(a.ID, fresh); err != nil {
		t.Fatalf("verify totp: %v", err)
	}
	if err := s.VerifySecondFactor(a.ID, codes[0]); err != nil {
		t.Fatalf("verify backup code: %v", err)
	}
	if err := s.VerifySecondFactor(a.ID, codes[0]); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("reused backup code: got %v, want ErrInvalidCode", err)
	}
	if err := s.VerifySecondFactor(a.ID, strings.ToUpper(codes[1])); err != nil {
		t.Errorf("backup code must be case-insensitive: %v", err)
	}
	if err := s.VerifySecondFactor(a.ID, "bad-code"); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("bad code: got %v, want ErrInvalidCode", err)
	}

	if err := s.DisableTOTP(a.ID, "wrong-password"); !errors.Is(err, ErrPasswordMismatch) {
		t.Errorf("disable with wrong password: got %v, want ErrPasswordMismatch", err)
	}
	if err := s.DisableTOTP(a.ID, password); err != nil {
		t.Fatalf("disable: %v", err)
	}
	a, _ = s.AdminByID(a.ID)
	if a.TOTPEnabled || a.TOTPSecret != "" || len(a.BackupCodes) != 0 {
		t.Errorf("2FA state not cleared: %+v", a)
	}
}

func TestResetPasswordAnd2FA(t *testing.T) {
	s := newService(t)
	_, password, _, _ := s.Bootstrap()
	a, _ := s.Authenticate("admin", password)
	oldToken, _, _ := s.IssueToken(a, PurposeSession, SessionTTL)

	newPassword, err := s.ResetPassword("admin", "")
	if err != nil {
		t.Fatalf("reset password: %v", err)
	}
	if len(newPassword) != 16 || newPassword == password {
		t.Errorf("expected a fresh generated 16-char password")
	}
	if _, _, err := s.AdminFromToken(oldToken, PurposeSession); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("reset password must invalidate sessions, got %v", err)
	}
	a, err = s.Authenticate("admin", newPassword)
	if err != nil || !a.MustChangePassword {
		t.Fatalf("authenticate after reset: err=%v mustChange=%v", err, a != nil && a.MustChangePassword)
	}

	if _, err := s.ResetPassword("admin", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("short reset password: got %v, want ErrWeakPassword", err)
	}
	if _, err := s.ResetPassword("ghost", "some-password"); !errors.Is(err, ErrAdminNotFound) {
		t.Errorf("unknown admin: got %v, want ErrAdminNotFound", err)
	}
	if _, err := s.ResetPassword("admin", "custom-pass-1"); err != nil {
		t.Fatalf("reset with explicit password: %v", err)
	}
	if _, err := s.Authenticate("admin", "custom-pass-1"); err != nil {
		t.Fatalf("authenticate with custom password: %v", err)
	}

	if err := s.Reset2FA("admin"); err != nil {
		t.Fatalf("reset 2fa: %v", err)
	}
	if err := s.Reset2FA("ghost"); !errors.Is(err, ErrAdminNotFound) {
		t.Errorf("reset 2fa unknown admin: got %v, want ErrAdminNotFound", err)
	}
}
