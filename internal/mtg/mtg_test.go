package mtg

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestBuildInboundConfigDefaults(t *testing.T) {
	cfg, err := BuildInboundConfig(InboundOptions{})
	if err != nil {
		t.Fatalf("BuildInboundConfig: %v", err)
	}
	if cfg.Domain != DefaultDomain {
		t.Errorf("domain = %q, want %q", cfg.Domain, DefaultDomain)
	}
	if !strings.HasPrefix(cfg.Secret, "ee") || len(cfg.Secret) != 2+32+len(hex.EncodeToString([]byte(DefaultDomain))) {
		t.Errorf("unexpected secret %q", cfg.Secret)
	}
	if err := ValidateSecret(cfg.Secret, cfg.Domain); err != nil {
		t.Errorf("ValidateSecret: %v", err)
	}
	a, err := BuildInboundConfig(InboundOptions{Domain: "Example.COM"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildInboundConfig(InboundOptions{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Domain != "example.com" || b.Domain != "example.com" {
		t.Errorf("domain normalization failed: %q %q", a.Domain, b.Domain)
	}
	if a.Secret == b.Secret {
		t.Error("secrets must be random per inbound")
	}
	for _, bad := range []string{"", "localhost", "http://example.com", "exa mple.com", "a..b.com"} {
		if bad == "" {
			continue
		}
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("NormalizeDomain(%q) must fail", bad)
		}
	}
}

func TestSecretBase64MatchesMTG(t *testing.T) {
	// Value produced by `mtg generate-secret --hex google.com` and `mtg access` for the same secret.
	const secretHex = "ee495b6defe5411c2a92b3b995e4198c69676f6f676c652e636f6d"
	const want = "7klbbe_lQRwqkrO5leQZjGlnb29nbGUuY29t"
	got, err := SecretBase64(secretHex)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("SecretBase64 = %q, want %q", got, want)
	}
	if err := ValidateSecret(secretHex, "google.com"); err != nil {
		t.Fatalf("ValidateSecret: %v", err)
	}
	if err := ValidateSecret(secretHex, "other.com"); err == nil {
		t.Error("domain mismatch must fail")
	}
	if _, err := SecretBase64("not-hex"); err == nil {
		t.Error("invalid hex must fail")
	}
}

func TestRenderConfig(t *testing.T) {
	cfg, err := BuildInboundConfig(InboundOptions{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := RenderConfig(cfg, 443)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	body := string(raw)
	for _, want := range []string{
		`secret = "` + cfg.Secret + `"`,
		`bind-to = "0.0.0.0:443"`,
		"[defense.blocklist]\nenabled = false",
		"[stats.prometheus]\nenabled = false",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("config missing %q:\n%s", want, body)
		}
	}
	if _, err := RenderConfig(cfg, 0); err == nil {
		t.Error("port 0 must fail")
	}
	if _, err := RenderConfig(InboundConfig{Domain: "example.com", Secret: "ee00"}, 443); err == nil {
		t.Error("short secret must fail")
	}
}

func TestProxyURL(t *testing.T) {
	cfg, err := BuildInboundConfig(InboundOptions{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	link, err := ProxyURL("203.0.113.5", 443, cfg.Secret)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := SecretBase64(cfg.Secret)
	want := "tg://proxy?port=443&secret=" + secret + "&server=203.0.113.5"
	if link != want {
		t.Errorf("ProxyURL = %q, want %q", link, want)
	}
	tme, err := TmeURL("203.0.113.5", 443, cfg.Secret)
	if err != nil || !strings.HasPrefix(tme, "https://t.me/proxy?") {
		t.Errorf("TmeURL = %q, %v", tme, err)
	}
}
