// Package mtg builds configuration and client links for the mtg MTProto proxy core.
package mtg

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	ProtocolMTProto = "mtproto"

	// DefaultDomain is the FakeTLS domain-fronting hostname used when none is specified.
	DefaultDomain = "www.cloudflare.com"
)

var domainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$`)

// InboundConfig is stored as JSON in inbounds.config for mtproto inbounds.
type InboundConfig struct {
	Domain string `json:"domain,omitempty"` // FakeTLS domain-fronting hostname
	Secret string `json:"secret,omitempty"` // hex FakeTLS secret (ee... + hostname hex)
}

// InboundOptions are the user-supplied fields for creating an mtproto inbound.
type InboundOptions struct {
	Domain string `json:"domain,omitempty"`
}

func ValidProtocol(p string) bool { return p == ProtocolMTProto }

func DecodeConfig(raw string) (InboundConfig, error) {
	var c InboundConfig
	if raw == "" {
		return c, nil
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return c, fmt.Errorf("inbound config: %w", err)
	}
	return c, nil
}

func EncodeConfig(c InboundConfig) (string, error) {
	b, err := json.Marshal(c)
	return string(b), err
}

func NormalizeDomain(domain string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		d = DefaultDomain
	}
	if len(d) > 253 || !strings.Contains(d, ".") || !domainRe.MatchString(d) || strings.Contains(d, "..") {
		return "", errors.New("домен для FakeTLS должен быть корректным доменом (например, example.com)")
	}
	return d, nil
}

// GenerateSecret returns an mtg FakeTLS secret in hex: "ee" + 16 random bytes + hex(domain).
func GenerateSecret(domain string) (string, error) {
	d, err := NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return "ee" + hex.EncodeToString(key) + hex.EncodeToString([]byte(d)), nil
}

// ValidateSecret checks that secret is a hex FakeTLS secret pointing at the given domain.
func ValidateSecret(secret, domain string) error {
	raw, err := hex.DecodeString(secret)
	if err != nil {
		return errors.New("secret must be hex")
	}
	if len(raw) < 17 || raw[0] != 0xee {
		return errors.New("secret must be a FakeTLS secret starting with ee")
	}
	if string(raw[17:]) != domain {
		return fmt.Errorf("secret domain %q does not match %q", string(raw[17:]), domain)
	}
	return nil
}

// SecretBase64 returns the URL-safe base64 form of the hex secret used in tg://proxy links.
func SecretBase64(secretHex string) (string, error) {
	raw, err := hex.DecodeString(secretHex)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func BuildInboundConfig(opts InboundOptions) (InboundConfig, error) {
	domain, err := NormalizeDomain(opts.Domain)
	if err != nil {
		return InboundConfig{}, err
	}
	secret, err := GenerateSecret(domain)
	if err != nil {
		return InboundConfig{}, err
	}
	return InboundConfig{Domain: domain, Secret: secret}, nil
}

// RenderConfig returns the mtg TOML configuration bound to 0.0.0.0:<port>.
// Prometheus and blocklist endpoints are disabled so multiple mtproto inbounds do not collide.
func RenderConfig(cfg InboundConfig, port int) ([]byte, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	domain, err := NormalizeDomain(cfg.Domain)
	if err != nil {
		return nil, err
	}
	if err := ValidateSecret(cfg.Secret, domain); err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("secret = \"" + cfg.Secret + "\"\n")
	b.WriteString("bind-to = \"0.0.0.0:" + strconv.Itoa(port) + "\"\n")
	b.WriteString("[defense.blocklist]\nenabled = false\n")
	b.WriteString("[stats.prometheus]\nenabled = false\n")
	return []byte(b.String()), nil
}

// ProxyURL builds the tg://proxy link for a client.
func ProxyURL(host string, port int, secretHex string) (string, error) {
	secret, err := SecretBase64(secretHex)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("server", host)
	q.Set("port", strconv.Itoa(port))
	q.Set("secret", secret)
	return "tg://proxy?" + q.Encode(), nil
}

// TmeURL builds the https://t.me/proxy link for a client.
func TmeURL(host string, port int, secretHex string) (string, error) {
	secret, err := SecretBase64(secretHex)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("server", host)
	q.Set("port", strconv.Itoa(port))
	q.Set("secret", secret)
	return "https://t.me/proxy?" + q.Encode(), nil
}

// ValidHostPort checks that addr is a host:port pair (used by tests and callers).
func ValidHostPort(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n < 65536
}
