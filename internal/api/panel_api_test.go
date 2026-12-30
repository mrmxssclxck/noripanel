package api

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

func freeAPIAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// authCookie runs login + forced password change and returns the session cookie.
func authCookie(t *testing.T, h http.Handler, password string) *http.Cookie {
	t.Helper()
	rec := do(t, h, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": password}, "")
	login := decode[nextResp](t, rec)
	if login.Next == "done" {
		return sessionCookieFrom(t, rec)
	}
	rec = do(t, h, http.MethodPost, "/api/auth/change-password", map[string]string{
		"current_password": password, "new_password": "admin-pass-123",
	}, login.Token)
	if rec.Code != http.StatusOK {
		t.Fatalf("change password = %d: %s", rec.Code, rec.Body.String())
	}
	return sessionCookieFrom(t, rec)
}

func TestPanelEndpointsRequireAuth(t *testing.T) {
	h, _, _, _ := newTestEnv(t)
	for _, path := range []string{"/api/cores", "/api/inbounds", "/api/users", "/api/certs", "/api/update", "/api/checks"} {
		if rec := do(t, h, http.MethodGet, path, nil, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want 401", path, rec.Code)
		}
	}
}

func TestPanelEndpointsBasic(t *testing.T) {
	h, _, _, password := newTestEnv(t)
	cookie := authCookie(t, h, password)

	// Cores list.
	rec := do(t, h, http.MethodGet, "/api/cores", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("cores = %d: %s", rec.Code, rec.Body.String())
	}
	cores := decode[struct {
		Cores []struct {
			Name      string `json:"name"`
			Installed bool   `json:"installed"`
		} `json:"cores"`
	}](t, rec)
	if len(cores.Cores) != 4 || cores.Cores[0].Name != "xray" || cores.Cores[0].Installed {
		t.Errorf("unexpected cores: %+v", cores.Cores)
	}
	// Inbound creation without the core must fail with a readable error.
	rec = do(t, h, http.MethodPost, "/api/inbounds", map[string]any{
		"name": "reality", "protocol": "vless-reality", "port": 443,
	}, "", cookie)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "не установлено") {
		t.Errorf("create inbound without core = %d: %s", rec.Code, rec.Body.String())
	}
	// Install unknown core and log unknown core.
	if rec := do(t, h, http.MethodPost, "/api/cores/nope/install", nil, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("install unknown core = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/api/cores/nope/log", nil, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("log unknown core = %d, want 400", rec.Code)
	}

	// Users CRUD.
	rec = do(t, h, http.MethodPost, "/api/users", map[string]any{"name": "alice", "traffic_limit": 1073741824}, "", cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user = %d: %s", rec.Code, rec.Body.String())
	}
	created := decode[struct {
		User struct {
			ID     int64 `json:"id"`
			Active bool  `json:"active"`
		} `json:"user"`
	}](t, rec)
	if created.User.ID == 0 || !created.User.Active {
		t.Errorf("unexpected created user: %+v", created.User)
	}
	rec = do(t, h, http.MethodGet, "/api/users", nil, "", cookie)
	users := decode[struct {
		Users []map[string]any `json:"users"`
	}](t, rec)
	if len(users.Users) != 1 {
		t.Fatalf("users = %d, want 1", len(users.Users))
	}
	if _, hasSecret := users.Users[0]["uuid"]; hasSecret {
		t.Error("user list must not expose secrets")
	}
	rec = do(t, h, http.MethodPost, "/api/users", map[string]any{"name": ""}, "", cookie)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("create invalid user = %d, want 400", rec.Code)
	}
	// Subscription settings, sub links, public subscription endpoint and traffic reset.
	if rec := do(t, h, http.MethodGet, "/api/settings/subscription", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("get subscription settings = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodPut, "/api/settings/subscription", map[string]any{"server_address": "https://bad"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid server address = %d, want 400", rec.Code)
	}
	rec = do(t, h, http.MethodPut, "/api/settings/subscription", map[string]any{"server_address": "203.0.113.9"}, "", cookie)
	if rec.Code != http.StatusOK || decode[struct {
		ServerAddress string `json:"server_address"`
	}](t, rec).ServerAddress != "203.0.113.9" {
		t.Fatalf("put subscription settings = %d: %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodGet, "/api/users/1/links", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("user links = %d: %s", rec.Code, rec.Body.String())
	}
	linksResp := decode[struct {
		SubscriptionPath string `json:"subscription_path"`
		SubscriptionURL  string `json:"subscription_url"`
		Links            []any  `json:"links"`
		Active           bool   `json:"active"`
	}](t, rec)
	if !strings.HasPrefix(linksResp.SubscriptionPath, "/sub/") || !strings.HasSuffix(linksResp.SubscriptionURL, linksResp.SubscriptionPath) || linksResp.Links == nil || !linksResp.Active {
		t.Errorf("unexpected links response: %+v", linksResp)
	}
	rec = do(t, h, http.MethodGet, linksResp.SubscriptionPath, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("subscription = %d: %s", rec.Code, rec.Body.String())
	}
	if ui := rec.Header().Get("Subscription-Userinfo"); !strings.Contains(ui, "total=1073741824") || !strings.Contains(ui, "download=0") {
		t.Errorf("Subscription-Userinfo = %q", ui)
	}
	if rec.Header().Get("Profile-Update-Interval") != "12" {
		t.Errorf("Profile-Update-Interval = %q", rec.Header().Get("Profile-Update-Interval"))
	}
	rec = do(t, h, http.MethodGet, linksResp.SubscriptionPath+"?format=sing-box", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"outbounds"`) {
		t.Errorf("sing-box subscription = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodGet, "/sub/missing-token", nil, ""); rec.Code != http.StatusNotFound {
		t.Errorf("missing subscription = %d, want 404", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, linksResp.SubscriptionPath+"?format=nope", nil, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad format = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/users/1/reset-traffic", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("reset traffic = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodPost, "/api/users/99/reset-traffic", nil, "", cookie); rec.Code != http.StatusNotFound {
		t.Errorf("reset missing traffic = %d, want 404", rec.Code)
	}

	rec = do(t, h, http.MethodPatch, "/api/users/1", map[string]any{"enabled": false}, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch user = %d: %s", rec.Code, rec.Body.String())
	}
	patched := decode[struct {
		User struct {
			Enabled bool `json:"enabled"`
			Active  bool `json:"active"`
		} `json:"user"`
	}](t, rec)
	if patched.User.Enabled || patched.User.Active {
		t.Errorf("disabled user is still active: %+v", patched.User)
	}
	if rec := do(t, h, http.MethodPatch, "/api/users/99", map[string]any{"enabled": true}, "", cookie); rec.Code != http.StatusNotFound {
		t.Errorf("patch missing user = %d, want 404", rec.Code)
	}
	if rec := do(t, h, http.MethodPatch, "/api/users/abc", map[string]any{"enabled": true}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("patch bad id = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodDelete, "/api/users/1", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("delete user = %d: %s", rec.Code, rec.Body.String())
	}

	// Certs: self-signed issue, list, delete.
	rec = do(t, h, http.MethodPost, "/api/certs", map[string]any{"domain": "example.test", "self_signed": true}, "", cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue cert = %d: %s", rec.Code, rec.Body.String())
	}
	cert := decode[struct {
		Cert struct {
			ID         int64 `json:"id"`
			SelfSigned bool  `json:"self_signed"`
		} `json:"cert"`
	}](t, rec)
	if cert.Cert.ID == 0 || !cert.Cert.SelfSigned {
		t.Errorf("unexpected cert: %+v", cert.Cert)
	}
	rec = do(t, h, http.MethodGet, "/api/certs", nil, "", cookie)
	certs := decode[struct {
		Certs []map[string]any `json:"certs"`
	}](t, rec)
	if len(certs.Certs) != 1 {
		t.Errorf("certs = %d, want 1", len(certs.Certs))
	}
	if _, leakedKey := certs.Certs[0]["private_key"]; leakedKey {
		t.Error("cert list must not contain private keys")
	}
	if rec := do(t, h, http.MethodPost, "/api/certs/renew", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("renew certs = %d: %s", rec.Code, rec.Body.String())
	}

	// Panel HTTPS setting.
	if rec := do(t, h, http.MethodGet, "/api/https", nil, "", cookie); rec.Code != http.StatusOK {
		t.Fatalf("get https = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/https", map[string]any{"domain": "missing.test"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("enable https with missing cert = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/https", map[string]any{"domain": ""}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("enable https without domain = %d, want 400", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/https", map[string]any{"domain": "example.test"}, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable https = %d: %s", rec.Code, rec.Body.String())
	}
	httpsState := decode[struct {
		Enabled bool   `json:"enabled"`
		Domain  string `json:"domain"`
	}](t, rec)
	if !httpsState.Enabled || httpsState.Domain != "example.test" {
		t.Errorf("unexpected https state: %+v", httpsState)
	}
	rec = do(t, h, http.MethodGet, "/api/https", nil, "", cookie)
	if got := decode[struct {
		Enabled bool   `json:"enabled"`
		Domain  string `json:"domain"`
	}](t, rec); !got.Enabled || got.Domain != "example.test" {
		t.Errorf("get https after enable: %+v", got)
	}
	if rec := do(t, h, http.MethodDelete, "/api/https", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("disable https = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/api/https", nil, "", cookie); decode[struct {
		Enabled bool `json:"enabled"`
	}](t, rec).Enabled {
		t.Error("https must be disabled")
	}

	if rec := do(t, h, http.MethodDelete, "/api/certs/1", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("delete cert = %d: %s", rec.Code, rec.Body.String())
	}

	// SSH cascade settings.
	rec = do(t, h, http.MethodGet, "/api/ssh", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("get ssh = %d: %s", rec.Code, rec.Body.String())
	}
	sshView := decode[struct {
		Enabled   bool   `json:"enabled"`
		PublicKey string `json:"public_key"`
		Status    struct {
			Running    bool   `json:"running"`
			ListenAddr string `json:"listen_addr"`
		} `json:"status"`
	}](t, rec)
	if sshView.Enabled || !strings.HasPrefix(sshView.PublicKey, "ssh-ed25519 ") {
		t.Errorf("unexpected initial ssh view: %+v", sshView)
	}
	if rec := do(t, h, http.MethodPut, "/api/ssh", map[string]any{"enabled": true, "host": "", "port": 22, "user": "root"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("put invalid ssh = %d, want 400", rec.Code)
	}
	addr := freeAPIAddr(t)
	rec = do(t, h, http.MethodPut, "/api/ssh", map[string]any{
		"enabled": true, "host": "127.0.0.1", "port": 22, "user": "exit", "mode": "fallback", "local_addr": addr,
	}, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable ssh = %d: %s", rec.Code, rec.Body.String())
	}
	enabledSSH := decode[struct {
		Enabled bool `json:"enabled"`
		Status  struct {
			Running    bool   `json:"running"`
			ListenAddr string `json:"listen_addr"`
			Exit       string `json:"exit"`
		} `json:"status"`
	}](t, rec)
	if !enabledSSH.Enabled || !enabledSSH.Status.Running || enabledSSH.Status.ListenAddr != addr || enabledSSH.Status.Exit != "exit@127.0.0.1:22" {
		t.Errorf("unexpected enabled ssh view: %+v", enabledSSH)
	}
	rec = do(t, h, http.MethodPut, "/api/ssh", map[string]any{
		"enabled": false, "host": "127.0.0.1", "port": 22, "user": "exit", "mode": "fallback", "local_addr": addr,
	}, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable ssh = %d: %s", rec.Code, rec.Body.String())
	}
	if disabled := decode[struct {
		Enabled bool `json:"enabled"`
		Status  struct {
			Running bool `json:"running"`
		} `json:"status"`
	}](t, rec); disabled.Enabled || disabled.Status.Running {
		t.Errorf("ssh cascade must be disabled: %+v", disabled)
	}

	// Groups CRUD.
	rec = do(t, h, http.MethodPost, "/api/groups", map[string]any{"name": "Family", "description": "test"}, "", cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodPost, "/api/groups", map[string]any{"name": "Family"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("duplicate group = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/api/groups", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("list groups = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodDelete, "/api/groups/1", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("delete group = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodDelete, "/api/groups/1", nil, "", cookie); rec.Code != http.StatusNotFound {
		t.Errorf("delete missing group = %d, want 404", rec.Code)
	}

	// Telegram settings (without calling the real Bot API).
	if rec := do(t, h, http.MethodGet, "/api/settings/telegram", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("get telegram = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodPut, "/api/settings/telegram", map[string]any{"enabled": true, "token": "", "chat_ids": []string{}}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("enable telegram without token = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPut, "/api/settings/telegram", map[string]any{"enabled": true, "token": "t", "chat_ids": []string{"abc"}}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("bad chat id = %d, want 400", rec.Code)
	}
	rec = do(t, h, http.MethodPut, "/api/settings/telegram", map[string]any{"enabled": false, "token": "test", "chat_ids": []string{"123"}}, "", cookie)
	if rec.Code != http.StatusOK || len(decode[struct {
		ChatIDs []string `json:"chat_ids"`
	}](t, rec).ChatIDs) != 1 {
		t.Errorf("put telegram = %d: %s", rec.Code, rec.Body.String())
	}
	// Encrypted backup download via API.
	if rec := do(t, h, http.MethodPost, "/api/backup", map[string]any{"password": "short"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("short backup password = %d, want 400", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/backup", map[string]any{"password": "backup-pass-1"}, "", cookie)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(rec.Body.String(), "NORI-BACKUP-1\n") {
		t.Errorf("backup = %d type=%q len=%d", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}

	// Routing settings: defaults and validation.
	rec = do(t, h, http.MethodGet, "/api/settings/routing", nil, "", cookie)
	if rec.Code != http.StatusOK || !decode[struct {
		BlockPrivateIPs bool `json:"block_private_ips"`
	}](t, rec).BlockPrivateIPs {
		t.Errorf("get routing = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodPut, "/api/settings/routing", map[string]any{"block_private_ips": true, "block_ads": false, "direct_geoip": "r1"}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("bad geo code = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPut, "/api/settings/routing", map[string]any{"block_private_ips": true, "block_ads": true, "direct_geoip": ""}, "", cookie); rec.Code != http.StatusBadRequest {
		t.Errorf("ads without geo files = %d, want 400", rec.Code)
	}

	// Diagnostics checks: history and run (no enabled inbounds -> empty list).
	if rec := do(t, h, http.MethodGet, "/api/checks", nil, "", cookie); rec.Code != http.StatusOK {
		t.Errorf("get checks = %d", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/checks/run", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("run checks = %d: %s", rec.Code, rec.Body.String())
	}
	if checks := decode[struct {
		Checks []map[string]any `json:"checks"`
	}](t, rec).Checks; checks == nil || len(checks) != 0 {
		t.Errorf("run checks on empty panel = %v, want empty list", checks)
	}

	// Host resource metrics.
	rec = do(t, h, http.MethodGet, "/api/system", nil, "", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("system metrics = %d", rec.Code)
	}
	metrics := decode[struct {
		Hostname string `json:"hostname"`
		OS       string `json:"os"`
		CPUCores int    `json:"cpu_cores"`
	}](t, rec)
	if metrics.Hostname == "" || metrics.OS == "" || metrics.CPUCores == 0 {
		t.Errorf("unexpected system metrics: %+v", metrics)
	}

	// Status exposes xray state.
	rec = do(t, h, http.MethodGet, "/api/status", nil, "", cookie)
	status := decode[map[string]any](t, rec)
	xr, ok := status["xray"].(map[string]any)
	if !ok || xr["installed"] != false {
		t.Errorf("status.xray = %v", status["xray"])
	}
}
