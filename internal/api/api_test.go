package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"nori/internal/auth"
	"nori/internal/db"
	"nori/internal/panel"
)

const (
	testPanelSlug = "testpanel"
	testPanelBase = "/panel/" + testPanelSlug
)

func newTestEnv(t *testing.T) (http.Handler, *auth.Service, *panel.Service, string) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "nori.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, panel.SettingPanelSlug, testPanelSlug); err != nil {
		t.Fatalf("set panel slug: %v", err)
	}
	a, err := auth.New(d)
	if err != nil {
		t.Fatalf("new auth: %v", err)
	}
	_, password, _, err := a.Bootstrap()
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	dir := t.TempDir()
	p := panel.New(d, filepath.Join(dir, "bin"), filepath.Join(dir, "config"), filepath.Join(dir, "logs"))
	t.Cleanup(p.Close)
	return New(d, a, p), a, p, password
}

func do(t *testing.T, h http.Handler, method, path string, body any, token string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	if strings.HasPrefix(path, "/api") {
		path = testPanelBase + path
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

type nextResp struct {
	Next  string `json:"next"`
	Token string `json:"token"`
	User  struct {
		Username    string `json:"username"`
		TOTPEnabled bool   `json:"totp_enabled"`
	} `json:"user"`
	Error string `json:"error"`
}

func sessionCookieFrom(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session cookie in response: %s", rec.Body.String())
	return nil
}

func TestAuthFlow(t *testing.T) {
	h, authSvc, _, password := newTestEnv(t)

	if rec := do(t, h, http.MethodGet, "/api/health", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("health = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/api/auth/me", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("me without cookie = %d, want 401", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "nope"}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password login = %d, want 401", rec.Code)
	}

	rec := do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": password}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d: %s", rec.Code, rec.Body.String())
	}
	login := decode[nextResp](t, rec)
	if login.Next != "change_password" || login.Token == "" {
		t.Fatalf("expected forced password change, got %+v", login)
	}
	if strings.Contains(rec.Body.String(), sessionCookie) {
		t.Error("no session cookie should be issued before password change")
	}

	// A password-change token must not work as a session.
	if rec := do(t, h, http.MethodGet, "/api/auth/me", nil, login.Token); rec.Code != http.StatusUnauthorized {
		t.Errorf("me with pwd_change token = %d, want 401", rec.Code)
	}

	if rec := do(t, h, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": password, "new_password": "short",
	}, login.Token); rec.Code != http.StatusBadRequest {
		t.Errorf("weak password change = %d, want 400", rec.Code)
	}

	rec = do(t, h, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": password, "new_password": "admin-pass-123",
	}, login.Token)
	if rec.Code != http.StatusOK {
		t.Fatalf("change password = %d: %s", rec.Code, rec.Body.String())
	}
	changed := decode[nextResp](t, rec)
	if changed.Next != "done" || changed.User.Username != "admin" {
		t.Fatalf("unexpected change-password response: %+v", changed)
	}
	cookie := sessionCookieFrom(t, rec)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("session cookie flags: HttpOnly=%v SameSite=%v", cookie.HttpOnly, cookie.SameSite)
	}

	rec = do(t, h, http.MethodGet, "/api/auth/me", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("me = %d: %s", rec.Code, rec.Body.String())
	}
	if me := decode[nextResp](t, rec); me.User.Username != "admin" || me.User.TOTPEnabled {
		t.Errorf("unexpected me: %+v", me)
	}

	rec = do(t, h, http.MethodGet, "/api/status", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	status := decode[map[string]any](t, rec)
	if status["version"] == nil || status["hostname"] == nil {
		t.Errorf("status missing fields: %v", status)
	}

	// Enable TOTP.
	if rec := do(t, h, http.MethodPost, "/api/auth/totp/setup", nil, "", cookie); rec.Code != http.StatusOK {
		t.Fatalf("totp setup = %d: %s", rec.Code, rec.Body.String())
	}
	admin, err := authSvc.AdminByID(1)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(admin.TOTPSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(t, h, http.MethodPost, "/api/auth/totp/enable", map[string]string{"code": "bad-code"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("totp enable with bad code = %d, want 400", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/auth/totp/enable", map[string]string{"code": code}, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp enable = %d: %s", rec.Code, rec.Body.String())
	}
	enabled := decode[struct {
		BackupCodes []string `json:"backup_codes"`
	}](t, rec)
	if len(enabled.BackupCodes) != 10 {
		t.Fatalf("backup codes = %d, want 10", len(enabled.BackupCodes))
	}

	if rec := do(t, h, http.MethodPost, "/api/auth/logout", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("logout = %d", rec.Code)
	}

	// Login now requires the second factor.
	rec = do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "admin-pass-123"}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login with 2FA = %d: %s", rec.Code, rec.Body.String())
	}
	stage2 := decode[nextResp](t, rec)
	if stage2.Next != "2fa" || stage2.Token == "" {
		t.Fatalf("expected 2fa step, got %+v", stage2)
	}
	// Temp 2FA token must not grant session access.
	if rec := do(t, h, http.MethodGet, "/api/auth/me", nil, stage2.Token); rec.Code != http.StatusUnauthorized {
		t.Errorf("me with 2fa token = %d, want 401", rec.Code)
	}
	// Rate limiting after repeated bad codes.
	for i := 0; i < 10; i++ {
		if rec := do(t, h, http.MethodPost, "/api/auth/2fa", map[string]string{"token": stage2.Token, "code": "bad-code"}, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad 2fa attempt %d = %d, want 401", i, rec.Code)
		}
	}
	code, _ = totp.GenerateCode(admin.TOTPSecret, time.Now())
	if rec := do(t, h, http.MethodPost, "/api/auth/2fa", map[string]string{"token": stage2.Token, "code": code}, ""); rec.Code != http.StatusTooManyRequests {
		t.Errorf("2fa after lockout = %d, want 429", rec.Code)
	}
}

func TestTwoFactorLoginWithBackupCode(t *testing.T) {
	h, authSvc, _, password := newTestEnv(t)
	rec := do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": password}, "")
	login := decode[nextResp](t, rec)
	rec = do(t, h, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": password, "new_password": "admin-pass-123",
	}, login.Token)
	cookie := sessionCookieFrom(t, rec)

	do(t, h, http.MethodPost, "/api/auth/totp/setup", nil, "", cookie)
	admin, _ := authSvc.AdminByID(1)
	code, _ := totp.GenerateCode(admin.TOTPSecret, time.Now())
	rec = do(t, h, http.MethodPost, "/api/auth/totp/enable", map[string]string{"code": code}, "", cookie)
	enabled := decode[struct {
		BackupCodes []string `json:"backup_codes"`
	}](t, rec)

	rec = do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "admin-pass-123"}, "")
	stage2 := decode[nextResp](t, rec)
	rec = do(t, h, http.MethodPost, "/api/auth/2fa", map[string]string{"token": stage2.Token, "code": enabled.BackupCodes[0]}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("2fa with backup code = %d: %s", rec.Code, rec.Body.String())
	}
	final := decode[nextResp](t, rec)
	if final.Next != "done" || !final.User.TOTPEnabled {
		t.Fatalf("unexpected final response: %+v", final)
	}
	cookie2 := sessionCookieFrom(t, rec)

	// Disable 2FA through the API.
	if rec := do(t, h, http.MethodPost, "/api/auth/totp/disable", map[string]string{"password": "wrong"}, "", cookie2); rec.Code != http.StatusBadRequest {
		t.Errorf("disable 2fa with wrong password = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/auth/totp/disable", map[string]string{"password": "admin-pass-123"}, "", cookie2); rec.Code != http.StatusOK {
		t.Errorf("disable 2fa = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestChangePasswordFromActiveSession(t *testing.T) {
	h, _, _, password := newTestEnv(t)
	rec := do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": password}, "")
	stage := decode[nextResp](t, rec)
	rec = do(t, h, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": password, "new_password": "admin-pass-123",
	}, stage.Token)
	session := sessionCookieFrom(t, rec)

	// Change password again using only the session cookie (as the dashboard form does).
	rec = do(t, h, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": "admin-pass-123", "new_password": "new-admin-pass-456",
	}, "", session)
	if rec.Code != http.StatusOK {
		t.Fatalf("session password change = %d: %s", rec.Code, rec.Body.String())
	}
	changed := decode[nextResp](t, rec)
	if changed.Next != "done" || changed.User.Username != "admin" {
		t.Fatalf("unexpected response: %+v", changed)
	}
	newSession := sessionCookieFrom(t, rec)
	if rec := do(t, h, http.MethodGet, "/api/auth/me", nil, "", session); rec.Code != http.StatusUnauthorized {
		t.Errorf("old session after password change = %d, want 401", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/api/auth/me", nil, "", newSession); rec.Code != http.StatusOK {
		t.Errorf("new session after password change = %d: %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "new-admin-pass-456"}, "")
	if rec.Code != http.StatusOK {
		t.Errorf("login with new password = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSecurityHardening(t *testing.T) {
	h, _, _, password := newTestEnv(t)

	// Hardening headers and no-store for API responses.
	rec := do(t, h, http.MethodGet, "/api/health", nil, "")
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("missing security headers: %v", rec.Header())
	}
	rec = do(t, h, http.MethodGet, "/api/health", nil, "")
	req := httptest.NewRequest(http.MethodGet, testPanelBase+"/api/health", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS header missing for https request")
	}

	// Cross-origin state-changing requests are rejected.
	req = httptest.NewRequest(http.MethodPost, testPanelBase+"/api/auth/logout", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST = %d, want 403", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, testPanelBase+"/api/auth/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site cross-site POST = %d, want 403", rec.Code)
	}

	// Oversized JSON bodies are rejected.
	big := bytes.Repeat([]byte("a"), int(maxAPIBody)+10)
	req = httptest.NewRequest(http.MethodPost, testPanelBase+"/api/auth/login", bytes.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized request = %d, want 413", rec.Code)
	}

	// X-Forwarded-For must not bypass the login rate limiter (Gin trusted proxies are disabled).
	for i := 0; i < 10; i++ {
		if rec := do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "wrong"}, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad login %d = %d, want 401", i, rec.Code)
		}
	}
	req = httptest.NewRequest(http.MethodPost, testPanelBase+"/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("login with spoofed X-Forwarded-For = %d, want 429", rec.Code)
	}

	// Logout revokes the session token server-side.
	h2, _, _, pw := newTestEnv(t)
	rec = do(t, h2, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": pw}, "")
	stage := decode[nextResp](t, rec)
	rec = do(t, h2, http.MethodPost, "/api/auth/change-password", map[string]string{"current_password": pw, "new_password": "admin-pass-123"}, stage.Token)
	cookie := sessionCookieFrom(t, rec)
	if rec := do(t, h2, http.MethodGet, "/api/auth/me", nil, "", cookie); rec.Code != http.StatusOK {
		t.Fatalf("me before logout = %d", rec.Code)
	}
	if rec := do(t, h2, http.MethodPost, "/api/auth/logout", nil, "", cookie); rec.Code != http.StatusOK {
		t.Fatalf("logout = %d", rec.Code)
	}
	if rec := do(t, h2, http.MethodGet, "/api/auth/me", nil, "", cookie); rec.Code != http.StatusUnauthorized {
		t.Errorf("old session cookie after logout = %d, want 401", rec.Code)
	}
	// A cross-origin form POST with matching Host is still allowed by Origin check only when same-host;
	// verify no Origin (CLI/curl) still works.
	if rec := do(t, h2, http.MethodPost, "/api/auth/logout", nil, ""); rec.Code != http.StatusOK {
		t.Errorf("logout without Origin = %d", rec.Code)
	}
}

func TestStaticServing(t *testing.T) {
	h, _, _, _ := newTestEnv(t)

	// Root domain serves a decoy site, not the panel.
	rec := do(t, h, http.MethodGet, "/", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Nori Digital") || strings.Contains(rec.Body.String(), "<title>NoriPanel</title>") {
		t.Errorf("GET / = %d, body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `/webrtc-guard.js`) {
		t.Errorf("decoy page must include WebRTC guard script")
	}
	rec = do(t, h, http.MethodGet, "/webrtc-guard.js", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "RTCPeerConnection") {
		t.Errorf("webrtc guard script = %d, body=%.80q", rec.Code, rec.Body.String())
	}
	// Unknown site paths also fall back to the decoy site.
	rec = do(t, h, http.MethodGet, "/some/client/route", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Nori Digital") {
		t.Errorf("decoy fallback = %d", rec.Code)
	}

	// The panel lives under the secret path with SPA assets relative to it.
	rec = do(t, h, http.MethodGet, testPanelBase+"/", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>NoriPanel</title>") || !strings.Contains(rec.Body.String(), `src="./assets/`) {
		t.Errorf("panel index = %d, body=%q", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodGet, testPanelBase, nil, "")
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != testPanelBase+"/" {
		t.Errorf("panel redirect = %d, location=%q", rec.Code, rec.Header().Get("Location"))
	}
	// Wrong code and unknown panel files must look like 404.
	rec = do(t, h, http.MethodGet, "/panel/wrong-code/", nil, "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("wrong panel code = %d, want 404", rec.Code)
	}
	rec = do(t, h, http.MethodGet, testPanelBase+"/assets/missing.js", nil, "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("missing panel asset = %d, want 404", rec.Code)
	}
	rec = do(t, h, http.MethodGet, "/api/unknown", nil, "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown API route = %d, want 404", rec.Code)
	}
	// The old non-secret /api prefix must not exist.
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("public /api/health = %d, want 404", rec.Code)
	}
	// The secret panel API must be hidden from the decoy site.
	rec = do(t, h, http.MethodGet, testPanelBase+"/api/health", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Errorf("panel API health = %d, body=%q", rec.Code, rec.Body.String())
	}
}
