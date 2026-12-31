package xray

import (
	"encoding/base64"
	"strings"
	"testing"

	"nori/internal/models"
)

func TestBuildInboundConfigReality(t *testing.T) {
	cfg, err := BuildInboundConfig(ProtocolVLESSReality, InboundOptions{})
	if err != nil {
		t.Fatalf("build reality: %v", err)
	}
	if cfg.SNI != DefaultSNI || cfg.Dest != DefaultDest || cfg.Flow != DefaultFlow {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	priv, err := base64.RawURLEncoding.DecodeString(cfg.PrivateKey)
	if err != nil || len(priv) != 32 {
		t.Errorf("private key must be 32-byte base64url, got %q (err=%v)", cfg.PrivateKey, err)
	}
	pub, err := base64.RawURLEncoding.DecodeString(cfg.PublicKey)
	if err != nil || len(pub) != 32 {
		t.Errorf("public key must be 32-byte base64url, got %q (err=%v)", cfg.PublicKey, err)
	}
	if len(cfg.ShortIDs) != 4 || cfg.ShortIDs[0] != "" {
		t.Errorf("short ids = %v, want [\"\" + 3 random]", cfg.ShortIDs)
	}

	xhttp, err := BuildInboundConfig(ProtocolVLESSXHTTPReality, InboundOptions{Path: "/custom"})
	if err != nil {
		t.Fatalf("build xhttp: %v", err)
	}
	if xhttp.Path != "/custom" || xhttp.Flow != "" {
		t.Errorf("unexpected xhttp config: %+v", xhttp)
	}
	if _, err := BuildInboundConfig(ProtocolVLESSXHTTPReality, InboundOptions{Path: "no-slash"}); err == nil {
		t.Error("path without leading slash must fail")
	}
	if _, err := BuildInboundConfig(ProtocolVLESSReality, InboundOptions{ShortIDs: []string{"zz"}}); err == nil {
		t.Error("non-hex short id must fail")
	}
	if _, err := BuildInboundConfig(ProtocolVLESSReality, InboundOptions{Dest: "no-port"}); err == nil {
		t.Error("dest without port must fail")
	}
	if _, err := BuildInboundConfig("unknown", InboundOptions{}); err == nil {
		t.Error("unknown protocol must fail")
	}
}

func TestBuildInboundConfigWSTLS(t *testing.T) {
	if _, err := BuildInboundConfig(ProtocolVLESSWSTLS, InboundOptions{}); err == nil {
		t.Error("ws-tls without domain must fail")
	}
	cfg, err := BuildInboundConfig(ProtocolVLESSWSTLS, InboundOptions{Domain: "example.com"})
	if err != nil {
		t.Fatalf("build ws-tls: %v", err)
	}
	if cfg.Domain != "example.com" || cfg.Path != DefaultWSPath {
		t.Errorf("unexpected ws-tls config: %+v", cfg)
	}
}

func TestBuildInboundConfigVMessWSTLS(t *testing.T) {
	cfg, err := BuildInboundConfig(ProtocolVMessWSTLS, InboundOptions{Domain: "example.com"})
	if err != nil {
		t.Fatalf("BuildInboundConfig vmess-ws-tls: %v", err)
	}
	if cfg.Domain != "example.com" || cfg.Path != DefaultWSPath {
		t.Errorf("vmess-ws-tls default path = %q, want %q", cfg.Path, DefaultWSPath)
	}
	custom, err := BuildInboundConfig(ProtocolVMessWSTLS, InboundOptions{Domain: "example.com", Path: "/vm"})
	if err != nil || custom.Path != "/vm" {
		t.Errorf("vmess-ws-tls custom path = %q, err=%v", custom.Path, err)
	}
}

func TestBuildInboundConfigXHTTPTLS(t *testing.T) {
	if _, err := BuildInboundConfig(ProtocolVLESSXHTTPTLS, InboundOptions{}); err == nil {
		t.Error("xhttp-tls without domain must fail")
	}
	cfg, err := BuildInboundConfig(ProtocolVLESSXHTTPTLS, InboundOptions{Domain: "cdn.example.com"})
	if err != nil {
		t.Fatalf("build xhttp-tls: %v", err)
	}
	if cfg.Domain != "cdn.example.com" || cfg.Path != DefaultXHTTPPath || cfg.Mode != "auto" {
		t.Errorf("unexpected xhttp-tls config: %+v", cfg)
	}
	custom, err := BuildInboundConfig(ProtocolVLESSXHTTPTLS, InboundOptions{Domain: "cdn.example.com", Path: "/cdn"})
	if err != nil || custom.Path != "/cdn" {
		t.Errorf("custom path: cfg=%+v err=%v", custom, err)
	}
	if !UsesCertificate(ProtocolVLESSXHTTPTLS) || !UsesCertificate(ProtocolVLESSWSTLS) || UsesCertificate(ProtocolVLESSReality) {
		t.Error("UsesCertificate mismatch")
	}
}

func TestBuildInboundConfigShadowsocks2022(t *testing.T) {
	cfg, err := BuildInboundConfig(ProtocolShadowsocks2022, InboundOptions{})
	if err != nil {
		t.Fatalf("build ss: %v", err)
	}
	if cfg.Method != MethodSS2022AES128 {
		t.Errorf("method = %q, want %q", cfg.Method, MethodSS2022AES128)
	}
	if err := ValidateSSKey(cfg.Method, cfg.Password); err != nil {
		t.Errorf("generated key invalid: %v", err)
	}
	if _, err := BuildInboundConfig(ProtocolShadowsocks2022, InboundOptions{Method: "chacha20"}); err == nil {
		t.Error("unsupported method must fail")
	}
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	if _, err := BuildInboundConfig(ProtocolShadowsocks2022, InboundOptions{Method: MethodSS2022AES256, Password: short}); err == nil {
		t.Error("16-byte key for aes-256 must fail")
	}
}

func TestUserSSKeyDerivation(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	userKey := base64.StdEncoding.EncodeToString(raw)

	k128, err := UserSSKey(userKey, MethodSS2022AES128)
	if err != nil {
		t.Fatal(err)
	}
	got16, _ := base64.StdEncoding.DecodeString(k128)
	if len(got16) != 16 || got16[0] != 1 || got16[15] != 16 {
		t.Errorf("unexpected 128-bit key: %v", got16)
	}
	k256, err := UserSSKey(userKey, MethodSS2022AES256)
	if err != nil {
		t.Fatal(err)
	}
	got32, _ := base64.StdEncoding.DecodeString(k256)
	if len(got32) != 32 || got32[31] != 32 {
		t.Errorf("unexpected 256-bit key: %v", got32)
	}
	if _, err := UserSSKey(base64.StdEncoding.EncodeToString([]byte("short")), MethodSS2022AES128); err == nil {
		t.Error("short user key must fail")
	}
	if Email(models.User{ID: 5}) != "u5" {
		t.Error("unexpected email format")
	}
	if id, ok := UserIDFromEmail("u5"); !ok || id != 5 {
		t.Errorf("UserIDFromEmail(u5) = %d, %v", id, ok)
	}
	if !strings.HasPrefix(Email(models.User{ID: 5}), "u") {
		t.Error("unexpected email format")
	}
}
