package singbox

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nori/internal/models"
)

func TestBuildInboundConfigMASQUE(t *testing.T) {
	if _, err := BuildInboundConfig(ProtocolMASQUE, InboundOptions{}); err == nil {
		t.Error("masque without domain must fail")
	}
	cfg, err := BuildInboundConfig(ProtocolMASQUE, InboundOptions{Domain: "cdn.example.com"})
	if err != nil || cfg.Address != "10.77.1.1/24" || cfg.Domain != "cdn.example.com" {
		t.Errorf("default masque cfg = %+v err=%v", cfg, err)
	}
	cfg, err = BuildInboundConfig(ProtocolMASQUE, InboundOptions{Domain: "cdn.example.com", Address: "10.77.9.1/24"})
	if err != nil || cfg.Address != "10.77.9.1/24" {
		t.Errorf("custom address: %+v err=%v", cfg, err)
	}
	for _, bad := range []string{"10.77.1.1/32", "10.77.1.1/8", "fd00::1/64", "bad"} {
		if _, err := BuildInboundConfig(ProtocolMASQUE, InboundOptions{Domain: "cdn.example.com", Address: bad}); err == nil {
			t.Errorf("address %q must fail", bad)
		}
	}
	if !ValidProtocol(ProtocolMASQUE) {
		t.Error("masque must be a valid protocol")
	}
	next, err := NextMASQUESubnet([]string{"10.77.1.1/24", "10.77.2.1/24", "garbage"})
	if err != nil || next != "10.77.3.1/24" {
		t.Errorf("NextMASQUESubnet = %q, %v", next, err)
	}
}

func TestBuildConfigMASQUE(t *testing.T) {
	now := time.Now()
	users := []models.User{
		{ID: 1, Password: "pw1", Enabled: true},
		{ID: 2, Password: "pw2", Enabled: false},
	}
	cfg := enc(t, ProtocolMASQUE, InboundOptions{Domain: "cdn.example.com", Address: "10.77.5.1/24"})
	inbounds := []models.Inbound{
		{ID: 30, Protocol: ProtocolMASQUE, Port: 24443, Enabled: true, Config: cfg},
	}
	certs := map[string]CertPair{"cdn.example.com": {CertPath: "/c.pem", KeyPath: "/k.pem"}}
	raw, err := BuildConfig(BuildInput{Inbounds: inbounds, Users: users, Certs: certs, Now: now})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var parsed struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Endpoints []map[string]any `json:"endpoints"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Inbounds) != 0 {
		t.Errorf("masque must be an endpoint, not an inbound: %+v", parsed.Inbounds)
	}
	if len(parsed.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v", parsed.Endpoints)
	}
	ep := parsed.Endpoints[0]
	if ep["type"] != "masque-server" || ep["listen_port"] != float64(24443) || ep["tag"] != "inbound-30" {
		t.Errorf("unexpected masque endpoint: %v", ep)
	}
	epUsers, _ := ep["users"].([]any)
	if len(epUsers) != 1 {
		t.Fatalf("masque users = %v", ep["users"])
	}
	u0, _ := epUsers[0].(map[string]any)
	if u0["username"] != "u1" || u0["password"] != "pw1" {
		t.Errorf("unexpected masque user: %v", u0)
	}
	addrs, _ := ep["address"].([]any)
	if len(addrs) != 1 || addrs[0] != "10.77.5.1/24" {
		t.Errorf("masque address = %v", ep["address"])
	}
	versions, _ := ep["version"].([]any)
	if len(versions) != 3 {
		t.Errorf("masque versions = %v, want [1 2 3]", ep["version"])
	}
	tls, _ := ep["tls"].(map[string]any)
	if tls["server_name"] != "cdn.example.com" || tls["certificate_path"] != "/c.pem" || tls["key_path"] != "/k.pem" {
		t.Errorf("masque tls = %v", tls)
	}
	body := string(raw)
	for _, want := range []string{`"tag": "user-u1"`, `"outbound": "user-u1"`, `"auth_user": [`, `"final": "direct"`} {
		if !strings.Contains(body, want) {
			t.Errorf("sing-box config missing %q", want)
		}
	}
	if strings.Contains(body, "pw2") {
		t.Error("disabled user must not be present in masque config")
	}
	// Missing certificate must fail.
	if _, err := BuildConfig(BuildInput{Inbounds: inbounds, Users: users}); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("missing cert: got %v", err)
	}
	// Port conflicts between endpoint and inbound must fail.
	naive := enc(t, ProtocolNaive, InboundOptions{Domain: "cdn.example.com"})
	dup := []models.Inbound{
		{ID: 1, Protocol: ProtocolNaive, Port: 24443, Enabled: true, Config: naive},
		{ID: 2, Protocol: ProtocolMASQUE, Port: 24443, Enabled: true, Config: cfg},
	}
	if _, err := BuildConfig(BuildInput{Inbounds: dup, Users: users, Certs: certs}); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("duplicate port: got %v", err)
	}
}

func TestMASQUEClientConfig(t *testing.T) {
	cfg := InboundConfig{Domain: "cdn.example.com", Address: "10.77.5.1/24"}
	raw, err := ClientConfig(cfg, "vpn.example.com", 24443, "u7", "secret")
	if err != nil {
		t.Fatalf("ClientConfig: %v", err)
	}
	var parsed struct {
		Endpoints []map[string]any `json:"endpoints"`
		Inbounds  []map[string]any `json:"inbounds"`
		Route     map[string]any   `json:"route"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(parsed.Endpoints) != 1 || len(parsed.Inbounds) != 1 {
		t.Fatalf("client config: %s", raw)
	}
	ep := parsed.Endpoints[0]
	if ep["type"] != "masque-client" || ep["server"] != "vpn.example.com" || ep["server_port"] != float64(24443) ||
		ep["username"] != "u7" || ep["password"] != "secret" || ep["version"] != float64(3) {
		t.Errorf("unexpected client endpoint: %v", ep)
	}
	tls, _ := ep["tls"].(map[string]any)
	if tls["enabled"] != true || tls["server_name"] != "cdn.example.com" {
		t.Errorf("unexpected client tls: %v", tls)
	}
	if parsed.Inbounds[0]["type"] != "mixed" || parsed.Inbounds[0]["listen_port"] != float64(2080) {
		t.Errorf("unexpected client inbound: %v", parsed.Inbounds[0])
	}
	if parsed.Route["final"] != "masque-out" {
		t.Errorf("route final = %v", parsed.Route["final"])
	}
	for _, tc := range []struct {
		host, username, password string
		port                     int
	}{
		{"", "u1", "p", 443},
		{"host", "", "p", 443},
		{"host", "u1", "", 443},
		{"host", "u1", "p", 0},
	} {
		if _, err := ClientConfig(cfg, tc.host, tc.port, tc.username, tc.password); err == nil {
			t.Errorf("ClientConfig(%q,%d,%q,%q) must fail", tc.host, tc.port, tc.username, tc.password)
		}
	}
}
