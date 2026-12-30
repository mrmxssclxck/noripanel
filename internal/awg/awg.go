// Package awg builds AmneziaWG / AmneziaWG 3.1 server interfaces, peer configs and client profiles.
package awg

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	ProtocolAmneziaWG   = "amneziawg"
	ProtocolAmneziaWG31 = "amneziawg-3.1"

	DefaultMTU = 1420
	// BaseSubnetPrefix is the first two octets of auto-assigned /24 client subnets.
	BaseSubnetPrefix = "10.66"
)

// InboundConfig is stored as JSON in inbounds.config for AmneziaWG inbounds.
type InboundConfig struct {
	PrivateKey string `json:"private_key,omitempty"`
	PublicKey  string `json:"public_key,omitempty"`
	Address    string `json:"address,omitempty"` // server CIDR, e.g. 10.66.1.1/24
	MTU        int    `json:"mtu,omitempty"`
	// Classic AmneziaWG obfuscation parameters.
	Jc   int    `json:"jc"`
	Jmin int    `json:"jmin"`
	Jmax int    `json:"jmax"`
	S1   int    `json:"s1"`
	S2   int    `json:"s2"`
	H1   uint32 `json:"h1"`
	H2   uint32 `json:"h2"`
	H3   uint32 `json:"h3"`
	H4   uint32 `json:"h4"`
	// AmneziaWG 3.1 extensions.
	S3                     int    `json:"s3,omitempty"`
	S4                     int    `json:"s4,omitempty"`
	I1                     string `json:"i1,omitempty"`
	I2                     string `json:"i2,omitempty"`
	I3                     string `json:"i3,omitempty"`
	I4                     string `json:"i4,omitempty"`
	I5                     string `json:"i5,omitempty"`
	HeaderProtectionKey    string `json:"header_protection_key,omitempty"` // base64 (32 bytes)
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
	RandomTrailers         bool   `json:"random_trailers,omitempty"`
	DisableCookies         bool   `json:"disable_cookies,omitempty"`
}

// InboundOptions are the optional user-supplied fields for creating an AmneziaWG inbound.
type InboundOptions struct {
	Address string `json:"address,omitempty"` // optional explicit server CIDR
	MTU     int    `json:"mtu,omitempty"`
}

func Protocols() []string { return []string{ProtocolAmneziaWG, ProtocolAmneziaWG31} }

func ValidProtocol(p string) bool {
	return p == ProtocolAmneziaWG || p == ProtocolAmneziaWG31
}

func Is31(c InboundConfig) bool {
	return c.S3 != 0 || c.S4 != 0 || c.I1 != "" || c.I2 != "" || c.I3 != "" || c.I4 != "" || c.I5 != "" ||
		c.HeaderProtectionKey != "" || c.ContentPaddingAddition != "" || c.RandomTrailers || c.DisableCookies
}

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

func randInt(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return lo
	}
	n := binary.BigEndian.Uint64(b)
	return lo + int(n%uint64(hi-lo+1))
}

func clampScalar(k []byte) {
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
}

func publicKey(private []byte) ([]byte, error) {
	pk, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	return pk.PublicKey().Bytes(), nil
}

// GenerateKeyPair returns a WireGuard-compatible base64 private/public key pair.
func GenerateKeyPair() (privateKey, pubKey string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	clampScalar(raw)
	pub, err := publicKey(raw)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(pub), nil
}

// ValidateKey checks that s is a base64-encoded 32-byte WireGuard key.
func ValidateKey(s string) error {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return errors.New("ключ должен быть base64 из 32 байт")
	}
	return nil
}

func parseServerCIDR(address string) (ip net.IP, mask net.IPMask, err error) {
	addr := strings.TrimSpace(address)
	if addr == "" {
		return nil, nil, errors.New("не задан адрес интерфейса AmneziaWG")
	}
	parsed, ipNet, err := net.ParseCIDR(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("некорректный адрес интерфейса %q", address)
	}
	v4 := parsed.To4()
	if v4 == nil {
		return nil, nil, errors.New("AmneziaWG поддерживает только IPv4-подсети")
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 24 || ones > 30 {
		return nil, nil, errors.New("маска подсети AmneziaWG должна быть от /24 до /30")
	}
	return v4, ipNet.Mask, nil
}

// ValidateAddress checks the server CIDR format used by an inbound.
func ValidateAddress(address string) error {
	if strings.TrimSpace(address) == "" {
		return nil
	}
	_, _, err := parseServerCIDR(address)
	return err
}

// NextSubnet returns the first free 10.66.X.1/24 subnet not used by existing addresses.
func NextSubnet(existing []string) (string, error) {
	used := map[int]bool{}
	for _, addr := range existing {
		ip, mask, err := parseServerCIDR(addr)
		if err != nil {
			continue
		}
		ones, _ := mask.Size()
		if ones >= 24 && ip[0] == 10 && ip[1] == 66 {
			used[int(ip[2])] = true
		}
	}
	for third := 1; third <= 254; third++ {
		if !used[third] {
			return fmt.Sprintf("%s.%d.1/24", BaseSubnetPrefix, third), nil
		}
	}
	return "", errors.New("свободные подсети 10.66.0.0/16 для AmneziaWG закончились")
}

// BuildInboundConfig validates options, generates keys and obfuscation parameters.
func BuildInboundConfig(protocol string, opts InboundOptions) (InboundConfig, error) {
	if !ValidProtocol(protocol) {
		return InboundConfig{}, fmt.Errorf("unsupported protocol %q", protocol)
	}
	address := strings.TrimSpace(opts.Address)
	if address == "" {
		address = BaseSubnetPrefix + ".1.1/24"
	}
	ip, _, err := parseServerCIDR(address)
	if err != nil {
		return InboundConfig{}, err
	}
	_, ipNet, _ := net.ParseCIDR(address)
	ones, _ := ipNet.Mask.Size()
	address = fmt.Sprintf("%d.%d.%d.%d/%d", ip[0], ip[1], ip[2], ip[3], ones)
	mtu := opts.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < 1280 || mtu > 1500 {
		return InboundConfig{}, errors.New("MTU должен быть от 1280 до 1500")
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return InboundConfig{}, err
	}
	c := InboundConfig{
		PrivateKey: priv,
		PublicKey:  pub,
		Address:    address,
		MTU:        mtu,
		Jc:         randInt(4, 12),
		Jmin:       randInt(40, 80),
		S1:         randInt(15, 60),
		S2:         randInt(15, 60),
	}
	c.Jmax = randInt(300, 900)
	if c.Jmax <= c.Jmin {
		c.Jmax = c.Jmin + 250
	}
	for _, h := range []*uint32{&c.H1, &c.H2, &c.H3, &c.H4} {
		*h = 0x10000000 + uint32(randInt(0, 0x60000000))
	}
	if protocol == ProtocolAmneziaWG31 {
		c.S3 = randInt(8, 40)
		c.S4 = randInt(8, 40)
		for i, dst := range []*string{&c.I1, &c.I2, &c.I3, &c.I4, &c.I5} {
			*dst = fmt.Sprintf("<r %d>", 16+i*4+randInt(0, 8))
		}
		hk := make([]byte, 32)
		if _, err := rand.Read(hk); err != nil {
			return InboundConfig{}, err
		}
		c.HeaderProtectionKey = base64.StdEncoding.EncodeToString(hk)
		lo := randInt(8, 24)
		c.ContentPaddingAddition = fmt.Sprintf("%d-%d", lo, lo+randInt(16, 48))
		c.RandomTrailers = true
	}
	return c, nil
}

// ClientIP returns the deterministic tunnel IPv4 for a panel user ID.
func ClientIP(address string, userID int64) (string, error) {
	ip, _, err := parseServerCIDR(address)
	if err != nil {
		return "", err
	}
	if userID < 1 {
		return "", errors.New("invalid user id")
	}
	host := 2 + int((userID-1)%253)
	return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], host), nil
}

// SubnetCIDR returns the network address of the inbound subnet (for NAT/forward rules).
func SubnetCIDR(address string) (string, error) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(address))
	if err != nil {
		return "", fmt.Errorf("некорректный адрес интерфейса %q", address)
	}
	if _, _, err := parseServerCIDR(address); err != nil {
		return "", err
	}
	return ipNet.String(), nil
}

// DerivePeerKeys deterministically derives a client key pair and preshared key
// from the user's stored 32-byte secret, inbound ID and user ID.
func DerivePeerKeys(userSecret []byte, inboundID, userID int64) (privKey, pubKey, psk string, err error) {
	if len(userSecret) < 32 {
		return "", "", "", errors.New("user secret must be at least 32 bytes")
	}
	macPriv := hmac.New(sha256.New, userSecret[:32])
	fmt.Fprintf(macPriv, "nori-awg:%d:%d:private", inboundID, userID)
	raw := macPriv.Sum(nil)
	clampScalar(raw)
	pub, err := publicKey(raw)
	if err != nil {
		return "", "", "", err
	}
	macPSK := hmac.New(sha256.New, userSecret[:32])
	fmt.Fprintf(macPSK, "nori-awg:%d:%d:psk", inboundID, userID)
	return base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(macPSK.Sum(nil)), nil
}

// Endpoint renders host:port for client configs (brackets IPv6 literals).
func Endpoint(host string, port int) string {
	h := strings.TrimSpace(host)
	if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
		return "[" + h + "]:" + strconv.Itoa(port)
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

func obfuscationLines(c InboundConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\n", c.Jc, c.Jmin, c.Jmax, c.S1, c.S2)
	if c.S3 != 0 {
		fmt.Fprintf(&b, "S3 = %d\n", c.S3)
	}
	if c.S4 != 0 {
		fmt.Fprintf(&b, "S4 = %d\n", c.S4)
	}
	fmt.Fprintf(&b, "H1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n", c.H1, c.H2, c.H3, c.H4)
	for i, spec := range []string{c.I1, c.I2, c.I3, c.I4, c.I5} {
		if spec != "" {
			fmt.Fprintf(&b, "I%d = %s\n", i+1, spec)
		}
	}
	if c.HeaderProtectionKey != "" {
		fmt.Fprintf(&b, "HeaderProtectionKey = %s\n", c.HeaderProtectionKey)
	}
	if c.ContentPaddingAddition != "" {
		fmt.Fprintf(&b, "ContentPaddingAddition = %s\n", c.ContentPaddingAddition)
	}
	if c.RandomTrailers {
		b.WriteString("RandomTrailers = on\n")
	}
	if c.DisableCookies {
		b.WriteString("DisableCookies = on\n")
	}
	return b.String()
}

// ClientConfig renders an AmneziaWG .conf for AmneziaVPN / Keenetic OS / awg-quick.
func ClientConfig(cfg InboundConfig, host string, port int, clientIP, clientPrivateKey, psk string) (string, error) {
	if err := ValidateKey(cfg.PublicKey); err != nil {
		return "", fmt.Errorf("server public key: %w", err)
	}
	if err := ValidateKey(clientPrivateKey); err != nil {
		return "", fmt.Errorf("client private key: %w", err)
	}
	if err := ValidateKey(psk); err != nil {
		return "", fmt.Errorf("preshared key: %w", err)
	}
	if net.ParseIP(clientIP) == nil {
		return "", fmt.Errorf("invalid client ip %q", clientIP)
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %d", port)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", clientPrivateKey)
	fmt.Fprintf(&b, "Address = %s/32\n", clientIP)
	b.WriteString("DNS = 1.1.1.1, 1.0.0.1\n")
	fmt.Fprintf(&b, "MTU = %d\n", mtu)
	b.WriteString(obfuscationLines(cfg))
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", cfg.PublicKey)
	fmt.Fprintf(&b, "PresharedKey = %s\n", psk)
	fmt.Fprintf(&b, "Endpoint = %s\n", Endpoint(host, port))
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String(), nil
}

func yamlQuote(s string) string { return strconv.Quote(s) }

// MihomoYAML renders a Mihomo (Clash.Meta) wireguard proxy entry with amnezia-wg-option.
func MihomoYAML(name, host string, port int, cfg InboundConfig, clientIP, clientPrivateKey, psk string) (string, error) {
	if err := ValidateKey(cfg.PublicKey); err != nil {
		return "", fmt.Errorf("server public key: %w", err)
	}
	if err := ValidateKey(clientPrivateKey); err != nil {
		return "", fmt.Errorf("client private key: %w", err)
	}
	if err := ValidateKey(psk); err != nil {
		return "", fmt.Errorf("preshared key: %w", err)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	var b strings.Builder
	b.WriteString("proxies:\n")
	b.WriteString("  - name: " + yamlQuote(name) + "\n")
	b.WriteString("    type: wireguard\n")
	b.WriteString("    server: " + yamlQuote(strings.TrimSpace(host)) + "\n")
	fmt.Fprintf(&b, "    port: %d\n", port)
	b.WriteString("    ip: " + yamlQuote(clientIP) + "\n")
	b.WriteString("    private-key: " + yamlQuote(clientPrivateKey) + "\n")
	b.WriteString("    public-key: " + yamlQuote(cfg.PublicKey) + "\n")
	b.WriteString("    preshared-key: " + yamlQuote(psk) + "\n")
	fmt.Fprintf(&b, "    mtu: %d\n", mtu)
	b.WriteString("    udp: true\n")
	b.WriteString("    amnezia-wg-option:\n")
	fmt.Fprintf(&b, "      jc: %d\n      jmin: %d\n      jmax: %d\n      s1: %d\n      s2: %d\n", cfg.Jc, cfg.Jmin, cfg.Jmax, cfg.S1, cfg.S2)
	fmt.Fprintf(&b, "      h1: %d\n      h2: %d\n      h3: %d\n      h4: %d\n", cfg.H1, cfg.H2, cfg.H3, cfg.H4)
	return b.String(), nil
}
