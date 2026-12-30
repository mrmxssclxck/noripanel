package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"

	"nori/internal/models"
)

const (
	PurposeSession        = "session"
	PurposePasswordChange = "pwd_change"
	PurposeTwoFactor      = "2fa"

	Issuer = "NoriPanel"

	SessionTTL      = 24 * time.Hour
	PasswordTTL     = 15 * time.Minute
	TwoFactorTTL    = 5 * time.Minute
	backupCodeCount = 10
	minPasswordLen  = 8
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidToken       = errors.New("invalid token")
	ErrInvalidCode        = errors.New("invalid code")
	ErrTOTPAlreadyEnabled = errors.New("2FA already enabled")
	ErrTOTPNotSetup       = errors.New("2FA is not initialized")
	ErrAdminNotFound      = errors.New("admin not found")
	ErrWeakPassword       = fmt.Errorf("password must be at least %d characters", minPasswordLen)
	ErrSamePassword       = errors.New("new password must differ from current password")
	ErrPasswordMismatch   = errors.New("current password is incorrect")
)

type Claims struct {
	Username string `json:"username"`
	Purpose  string `json:"purpose"`
	Version  int    `json:"ver"`
	jwt.RegisteredClaims
}

type Service struct {
	db     *sql.DB
	secret []byte
	now    func() time.Time
}

func New(d *sql.DB) (*Service, error) {
	s := &Service{db: d, now: time.Now}
	var secretHex string
	err := d.QueryRow(`SELECT value FROM settings WHERE key = 'jwt_secret'`).Scan(&secretHex)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		secretHex = hex.EncodeToString(buf)
		if _, err := d.Exec(`INSERT OR IGNORE INTO settings(key, value) VALUES('jwt_secret', ?)`, secretHex); err != nil {
			return nil, err
		}
		if err := d.QueryRow(`SELECT value FROM settings WHERE key = 'jwt_secret'`).Scan(&secretHex); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	}
	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		return nil, err
	}
	s.secret = secret
	return s, nil
}

// Bootstrap creates the default admin with a random password when no admins exist.
func (s *Service) Bootstrap() (username, password string, created bool, err error) {
	n, err := s.CountAdmins()
	if err != nil {
		return "", "", false, err
	}
	if n > 0 {
		return "", "", false, nil
	}
	password, err = GeneratePassword(16)
	if err != nil {
		return "", "", false, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", "", false, err
	}
	now := s.now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(`INSERT INTO admins(username, password_hash, must_change_password, created_at, updated_at) VALUES(?, ?, 1, ?, ?)`,
		"admin", string(hash), now, now)
	if err != nil {
		return "", "", false, err
	}
	return "admin", password, true, nil
}

func (s *Service) CountAdmins() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

func (s *Service) adminByUsername(username string) (*models.Admin, error) {
	return s.scanAdmin(s.db.QueryRow(`SELECT id, username, password_hash, must_change_password, totp_secret, totp_enabled, backup_codes, session_version, created_at, updated_at FROM admins WHERE username = ?`, username))
}

func (s *Service) AdminByID(id int64) (*models.Admin, error) {
	return s.scanAdmin(s.db.QueryRow(`SELECT id, username, password_hash, must_change_password, totp_secret, totp_enabled, backup_codes, session_version, created_at, updated_at FROM admins WHERE id = ?`, id))
}

func (s *Service) scanAdmin(row *sql.Row) (*models.Admin, error) {
	a := &models.Admin{}
	var must, enabled int
	var codes, created, updated string
	err := row.Scan(&a.ID, &a.Username, &a.PasswordHash, &must, &a.TOTPSecret, &enabled, &codes, &a.SessionVersion, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAdminNotFound
	}
	if err != nil {
		return nil, err
	}
	a.MustChangePassword = must != 0
	a.TOTPEnabled = enabled != 0
	_ = json.Unmarshal([]byte(codes), &a.BackupCodes)
	a.CreatedAt, _ = time.Parse(time.RFC3339, created)
	a.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return a, nil
}

// dummyHash keeps unknown-username logins as slow as wrong-password ones.
const dummyHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

func (s *Service) Authenticate(username, password string) (*models.Admin, error) {
	a, err := s.adminByUsername(username)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
		if errors.Is(err, ErrAdminNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(a.PasswordHash), []byte(password)) != nil {
		return nil, ErrInvalidCredentials
	}
	return a, nil
}

func (s *Service) ChangePassword(adminID int64, current, next string) (*models.Admin, error) {
	if len(next) < minPasswordLen {
		return nil, ErrWeakPassword
	}
	a, err := s.AdminByID(adminID)
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(a.PasswordHash), []byte(current)) != nil {
		return nil, ErrPasswordMismatch
	}
	if current == next {
		return nil, ErrSamePassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(next), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(`UPDATE admins SET password_hash = ?, must_change_password = 0, session_version = session_version + 1, updated_at = ? WHERE id = ?`,
		string(hash), now, adminID)
	if err != nil {
		return nil, err
	}
	return s.AdminByID(adminID)
}

// ResetPassword sets a new password (generating one when empty) and returns the plain password.
func (s *Service) ResetPassword(username, password string) (string, error) {
	a, err := s.adminByUsername(username)
	if err != nil {
		return "", err
	}
	if password == "" {
		password, err = GeneratePassword(16)
		if err != nil {
			return "", err
		}
	}
	if len(password) < minPasswordLen {
		return "", ErrWeakPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	now := s.now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(`UPDATE admins SET password_hash = ?, must_change_password = 1, session_version = session_version + 1, updated_at = ? WHERE id = ?`,
		string(hash), now, a.ID)
	if err != nil {
		return "", err
	}
	return password, nil
}

// RevokeSessions invalidates all issued session tokens for the admin by bumping session_version.
func (s *Service) RevokeSessions(adminID int64) error {
	_, err := s.db.Exec(`UPDATE admins SET session_version = session_version + 1, updated_at = ? WHERE id = ?`,
		s.now().UTC().Format(time.RFC3339), adminID)
	return err
}

func (s *Service) Reset2FA(username string) error {
	a, err := s.adminByUsername(username)
	if err != nil {
		return err
	}
	now := s.now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(`UPDATE admins SET totp_secret = '', totp_enabled = 0, backup_codes = '[]', session_version = session_version + 1, updated_at = ? WHERE id = ?`, now, a.ID)
	return err
}

func (s *Service) SetupTOTP(adminID int64) (otpauthURL, qrDataURL string, err error) {
	a, err := s.AdminByID(adminID)
	if err != nil {
		return "", "", err
	}
	if a.TOTPEnabled {
		return "", "", ErrTOTPAlreadyEnabled
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: Issuer, AccountName: a.Username})
	if err != nil {
		return "", "", err
	}
	now := s.now().UTC().Format(time.RFC3339)
	if _, err := s.db.Exec(`UPDATE admins SET totp_secret = ?, totp_enabled = 0, updated_at = ? WHERE id = ?`, key.Secret(), now, adminID); err != nil {
		return "", "", err
	}
	img, err := key.Image(256, 256)
	if err != nil {
		return "", "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", "", err
	}
	return key.URL(), "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// EnableTOTP verifies the first code, turns 2FA on and returns one-time backup codes.
func (s *Service) EnableTOTP(adminID int64, code string) ([]string, error) {
	a, err := s.AdminByID(adminID)
	if err != nil {
		return nil, err
	}
	if a.TOTPEnabled {
		return nil, ErrTOTPAlreadyEnabled
	}
	if a.TOTPSecret == "" {
		return nil, ErrTOTPNotSetup
	}
	if !totp.Validate(strings.TrimSpace(code), a.TOTPSecret) {
		return nil, ErrInvalidCode
	}
	codes := make([]string, 0, backupCodeCount)
	hashes := make([]string, 0, backupCodeCount)
	for i := 0; i < backupCodeCount; i++ {
		c, err := randomFrom(backupAlphabet, 8)
		if err != nil {
			return nil, err
		}
		c = c[:4] + "-" + c[4:]
		codes = append(codes, c)
		hashes = append(hashes, hashBackupCode(c))
	}
	raw, _ := json.Marshal(hashes)
	now := s.now().UTC().Format(time.RFC3339)
	if _, err := s.db.Exec(`UPDATE admins SET totp_enabled = 1, backup_codes = ?, updated_at = ? WHERE id = ?`, string(raw), now, adminID); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) DisableTOTP(adminID int64, password string) error {
	a, err := s.AdminByID(adminID)
	if err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(a.PasswordHash), []byte(password)) != nil {
		return ErrPasswordMismatch
	}
	now := s.now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(`UPDATE admins SET totp_secret = '', totp_enabled = 0, backup_codes = '[]', updated_at = ? WHERE id = ?`, now, adminID)
	return err
}

// VerifySecondFactor accepts a TOTP code or a single-use backup code.
func (s *Service) VerifySecondFactor(adminID int64, code string) error {
	a, err := s.AdminByID(adminID)
	if err != nil {
		return err
	}
	if !a.TOTPEnabled {
		return ErrTOTPNotSetup
	}
	code = strings.TrimSpace(code)
	if totp.Validate(code, a.TOTPSecret) {
		return nil
	}
	if len(a.BackupCodes) == 0 {
		return ErrInvalidCode
	}
	h := hashBackupCode(code)
	for i, stored := range a.BackupCodes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(stored)) != 1 {
			continue
		}
		remaining := make([]string, 0, len(a.BackupCodes)-1)
		remaining = append(remaining, a.BackupCodes[:i]...)
		remaining = append(remaining, a.BackupCodes[i+1:]...)
		raw, _ := json.Marshal(remaining)
		if _, err := s.db.Exec(`UPDATE admins SET backup_codes = ?, updated_at = ? WHERE id = ?`, string(raw), s.now().UTC().Format(time.RFC3339), adminID); err != nil {
			return err
		}
		return nil
	}
	return ErrInvalidCode
}

func hashBackupCode(code string) string {
	norm := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func (s *Service) IssueToken(a *models.Admin, purpose string, ttl time.Duration) (string, time.Time, error) {
	now := s.now().UTC()
	exp := now.Add(ttl)
	claims := Claims{
		Username: a.Username,
		Purpose:  purpose,
		Version:  a.SessionVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   strconv.FormatInt(a.ID, 10),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.secret)
	return signed, exp, err
}

func (s *Service) ParseToken(tokenStr string) (*Claims, error) {
	claims := &Claims{}
	_, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		return s.secret, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	if err != nil {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// AdminFromToken validates the token, its purpose allow-list and the admin's session version.
func (s *Service) AdminFromToken(tokenStr string, allowed ...string) (*models.Admin, *Claims, error) {
	if tokenStr == "" {
		return nil, nil, ErrInvalidToken
	}
	claims, err := s.ParseToken(tokenStr)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	for _, p := range allowed {
		if claims.Purpose == p {
			ok = true
			break
		}
	}
	if !ok {
		return nil, nil, ErrInvalidToken
	}
	id, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	a, err := s.AdminByID(id)
	if err != nil || a.SessionVersion != claims.Version {
		return nil, nil, ErrInvalidToken
	}
	return a, claims, nil
}

const (
	passwordAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	backupAlphabet   = "abcdefghjkmnpqrstuvwxyz23456789"
)

func randomFrom(alphabet string, n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(alphabet)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out), nil
}

func GeneratePassword(n int) (string, error) {
	return randomFrom(passwordAlphabet, n)
}
