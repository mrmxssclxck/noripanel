package singbox

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nori/internal/models"
)

func enc(t *testing.T, proto string, opts InboundOptions) string {
	t.Helper()
	cfg, err := BuildInboundConfig(proto, opts)
	if err != nil {
		t.Fatalf("BuildInboundConfig(%s): %v", proto, err)
	}
	raw, err := EncodeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBuildInboundConfig(t *testing.T) {
	if _, err := BuildInboundConfig(ProtocolTUICV5, InboundOptions{}); err == nil {
		t.Error("tuic without domain must fail")
	}
	if _, err := BuildInboundConfig(ProtocolTUICV5, InboundOptions{Domain: "d.example", Congestion: "reno"}); err == nil {
		t.Error("invalid congestion must fail")
	}
	tuic, err := BuildInboundConfig(ProtocolTUICV5, InboundOptions{Domain: "d.example"})
	if err != nil || tuic.Congestion != "bbr" || tuic.ObfsPassword != "" {
		t.Errorf("unexpected tuic cfg: %+v err=%v", tuic, err)
	}
	hy, err := BuildInboundConfig(ProtocolHysteria2, InboundOptions{Domain: "d.example", UpMbps: 100, DownMbps: 200})
	if err != nil || len(hy.ObfsPassword) != 16 || hy.UpMbps != 100 || hy.DownMbps != 200 {
		t.Errorf("unexpected hysteria2 cfg: %+v err=%v", hy, err)
	}
	if _, err := BuildInboundConfig(ProtocolHysteria2, InboundOptions{Domain: "d.example", UpMbps: 99999}); err == nil {
		t.Error("too large up_mbps must fail")
	}
	if _, err := BuildInboundConfig(ProtocolNaive, InboundOptions{}); err == nil {
		t.Error("naive without domain must fail")
	}
	naive, err := BuildInboundConfig(ProtocolNaive, InboundOptions{Domain: "cdn.example.com"})
	if err != nil || naive.Domain != "cdn.example.com" {
		t.Errorf("unexpected naive cfg: %+v err=%v", naive, err)
	}
	if !ValidProtocol(ProtocolTUICV5) || !ValidProtocol(ProtocolHysteria2) || !ValidProtocol(ProtocolNaive) || ValidProtocol("x") {
		t.Error("ValidProtocol mismatch")
	}
}

func TestBuildConfigNaive(t *testing.T) {
	now := time.Now()
	users := []models.User{
		{ID: 1, Password: "pw1", Enabled: true},
		{ID: 2, Password: "pw2", Enabled: false},
	}
	inbounds := []models.Inbound{
		{ID: 20, Protocol: ProtocolNaive, Port: 20443, Enabled: true, Config: enc(t, ProtocolNaive, InboundOptions{Domain: "cdn.example.com"})},
	}
	certs := map[string]CertPair{"cdn.example.com": {CertPath: "/c.pem", KeyPath: "/k.pem"}}
	raw, err := BuildConfig(BuildInput{Inbounds: inbounds, Users: users, Certs: certs, Now: now})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var parsed struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Inbounds) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(parsed.Inbounds))
	}
	ib := parsed.Inbounds[0]
	if ib["type"] != "naive" || ib["listen_port"] != float64(20443) {
		t.Errorf("unexpected naive inbound: %v", ib)
	}
	u, _ := ib["users"].([]any)
	if len(u) != 1 {
		t.Fatalf("naive users = %v", ib["users"])
	}
	u0, _ := u[0].(map[string]any)
	if u0["username"] != "u1" || u0["password"] != "pw1" {
		t.Errorf("unexpected naive user: %v", u0)
	}
	tls, _ := ib["tls"].(map[string]any)
	if tls["server_name"] != "cdn.example.com" || tls["certificate_path"] != "/c.pem" {
		t.Errorf("unexpected naive tls: %v", tls)
	}
	if strings.Contains(string(raw), "u2") {
		t.Error("disabled user must not be present in naive inbound")
	}
}

func TestBuildConfigTUICAndHysteria2(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Hour)
	users := []models.User{
		{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", Password: "pw1", Enabled: true},
		{ID: 2, UUID: "22222222-2222-4222-8222-222222222222", Password: "pw2", Enabled: false},
		{ID: 3, UUID: "33333333-3333-4333-8333-333333333333", Password: "pw3", Enabled: true, ExpireAt: &expired},
	}
	inbounds := []models.Inbound{
		{ID: 10, Protocol: ProtocolTUICV5, Port: 18443, Enabled: true, Config: enc(t, ProtocolTUICV5, InboundOptions{Domain: "example.com", Congestion: "cubic"})},
		{ID: 11, Protocol: ProtocolHysteria2, Port: 19443, Enabled: true, Config: enc(t, ProtocolHysteria2, InboundOptions{Domain: "example.com", UpMbps: 50, DownMbps: 100})},
		{ID: 12, Protocol: ProtocolTUICV5, Port: 18444, Enabled: false, Config: enc(t, ProtocolTUICV5, InboundOptions{Domain: "example.com"})},
	}
	certs := map[string]CertPair{"example.com": {CertPath: "/c.pem", KeyPath: "/k.pem"}}
	raw, err := BuildConfig(BuildInput{Inbounds: inbounds, Users: users, Certs: certs, Now: now})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var parsed struct {
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
			} `json:"clash_api"`
		} `json:"experimental"`
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(parsed.Inbounds) != 2 {
		t.Fatalf("inbounds = %d, want 2", len(parsed.Inbounds))
	}
	if parsed.Experimental.ClashAPI.ExternalController != DefaultClashListen {
		t.Errorf("clash_api controller = %q, want %q", parsed.Experimental.ClashAPI.ExternalController, DefaultClashListen)
	}
	tuic := parsed.Inbounds[0]
	if tuic["type"] != "tuic" || tuic["congestion_control"] != "cubic" || tuic["listen_port"] != float64(18443) {
		t.Errorf("unexpected tuic inbound: %v", tuic)
	}
	tuicUsers, _ := tuic["users"].([]any)
	if len(tuicUsers) != 1 {
		t.Fatalf("tuic users = %v", tuic["users"])
	}
	u0, _ := tuicUsers[0].(map[string]any)
	if u0["uuid"] != users[0].UUID || u0["password"] != "pw1" || u0["name"] != "u1" {
		t.Errorf("unexpected tuic user: %v", u0)
	}
	// Per-user outbounds and route rules let the Clash API sampler attribute traffic to users.
	for _, want := range []string{`"tag": "user-u1"`, `"outbound": "user-u1"`, `"auth_user": [`, `"final": "direct"`, `"ip_is_private": true`, `"action": "reject"`, `"action": "resolve"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("sing-box config is missing %q", want)
		}
	}
	tls, _ := tuic["tls"].(map[string]any)
	if tls["server_name"] != "example.com" || tls["certificate_path"] != "/c.pem" || tls["key_path"] != "/k.pem" {
		t.Errorf("unexpected tuic tls: %v", tls)
	}
	hy := parsed.Inbounds[1]
	if hy["type"] != "hysteria2" || hy["up_mbps"] != float64(50) || hy["down_mbps"] != float64(100) {
		t.Errorf("unexpected hysteria2 inbound: %v", hy)
	}
	obfs, _ := hy["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || len(obfs["password"].(string)) != 16 {
		t.Errorf("unexpected hysteria2 obfs: %v", obfs)
	}
	hyUsers, _ := hy["users"].([]any)
	h0, _ := hyUsers[0].(map[string]any)
	if len(hyUsers) != 1 || h0["name"] != "u1" || h0["password"] != "pw1" {
		t.Errorf("unexpected hysteria2 users: %v", hyUsers)
	}
	if strings.Contains(string(raw), "22222222") || strings.Contains(string(raw), "33333333") {
		t.Error("inactive users must not be present in sing-box config")
	}
}

func TestBuildConfigErrors(t *testing.T) {
	users := []models.User{{ID: 1, UUID: "u", Password: "p", Enabled: true}}
	tuic := enc(t, ProtocolTUICV5, InboundOptions{Domain: "example.com"})
	if _, err := BuildConfig(BuildInput{Inbounds: []models.Inbound{{ID: 1, Protocol: ProtocolTUICV5, Port: 443, Enabled: true, Config: tuic}}, Users: users}); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("missing cert: got %v", err)
	}
	certs := map[string]CertPair{"example.com": {CertPath: "/c", KeyPath: "/k"}}
	dup := []models.Inbound{
		{ID: 1, Protocol: ProtocolTUICV5, Port: 443, Enabled: true, Config: tuic},
		{ID: 2, Protocol: ProtocolHysteria2, Port: 443, Enabled: true, Config: enc(t, ProtocolHysteria2, InboundOptions{Domain: "example.com"})},
	}
	if _, err := BuildConfig(BuildInput{Inbounds: dup, Users: users, Certs: certs}); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("duplicate port: got %v", err)
	}
	conflict := []models.Inbound{{ID: 1, Protocol: ProtocolTUICV5, Port: 10087, Enabled: true, Config: tuic}}
	if _, err := BuildConfig(BuildInput{Inbounds: conflict, Users: users, Certs: certs}); err == nil {
		t.Error("port conflict with clash API must fail")
	}
}
