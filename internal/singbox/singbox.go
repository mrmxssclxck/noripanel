package singbox

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"nori/internal/models"
)

const (
	ProtocolTUICV5    = "tuic-v5"
	ProtocolHysteria2 = "hysteria2"
	ProtocolNaive     = "naive"
	ProtocolMASQUE    = "masque"

	// DefaultClashListen is the local Clash API controller exposed by sing-box (official builds have no v2ray_api).
	DefaultClashListen = "127.0.0.1:10087"
	DefaultCongestion  = "bbr"
	InboundTagPrefix   = "inbound-"
	emailPrefix        = "u"
)

func Protocols() []string {
	return []string{ProtocolTUICV5, ProtocolHysteria2, ProtocolNaive, ProtocolMASQUE}
}

func ValidProtocol(p string) bool {
	return p == ProtocolTUICV5 || p == ProtocolHysteria2 || p == ProtocolNaive || p == ProtocolMASQUE
}

func InboundTag(id int64) string {
	return InboundTagPrefix + strconv.FormatInt(id, 10)
}

func Email(u models.User) string {
	return emailPrefix + strconv.FormatInt(u.ID, 10)
}

func UserIDFromEmail(email string) (int64, bool) {
	if !strings.HasPrefix(email, emailPrefix) {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(email, emailPrefix), 10, 64)
	return id, err == nil && id > 0
}

// UserOutboundTag is the per-user direct outbound tag; Clash API connection chains expose it,
// which lets the panel attribute sing-box traffic to a user.
func UserOutboundTag(u models.User) string {
	return "user-" + Email(u)
}

func UserIDFromTag(tag string) (int64, bool) {
	if !strings.HasPrefix(tag, "user-") {
		return 0, false
	}
	return UserIDFromEmail(strings.TrimPrefix(tag, "user-"))
}

// InboundConfig is stored as JSON in inbounds.config for sing-box protocols.
type InboundConfig struct {
	Domain       string `json:"domain,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"` // Hysteria 2 salamander password
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	Congestion   string `json:"congestion,omitempty"` // TUIC: bbr | cubic | new_reno
	Address      string `json:"address,omitempty"`    // MASQUE: server tunnel pool CIDR (e.g. 10.77.1.1/24)
}

type InboundOptions struct {
	Domain     string `json:"domain,omitempty"`
	UpMbps     int    `json:"up_mbps,omitempty"`
	DownMbps   int    `json:"down_mbps,omitempty"`
	Congestion string `json:"congestion,omitempty"`
	Address    string `json:"address,omitempty"` // MASQUE: optional server pool CIDR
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

func validDomain(domain string) (string, error) {
	d := strings.TrimSpace(domain)
	if d == "" || strings.ContainsAny(d, " /\\") {
		return "", errors.New("укажите корректный домен с выпущенным сертификатом")
	}
	return d, nil
}

func BuildInboundConfig(protocol string, opts InboundOptions) (InboundConfig, error) {
	domain, err := validDomain(opts.Domain)
	if err != nil {
		return InboundConfig{}, err
	}
	if opts.UpMbps < 0 || opts.UpMbps > 10000 || opts.DownMbps < 0 || opts.DownMbps > 10000 {
		return InboundConfig{}, errors.New("up_mbps/down_mbps должны быть от 0 до 10000")
	}
	switch protocol {
	case ProtocolTUICV5:
		cc := strings.ToLower(strings.TrimSpace(opts.Congestion))
		if cc == "" {
			cc = DefaultCongestion
		}
		switch cc {
		case "bbr", "cubic", "new_reno":
		default:
			return InboundConfig{}, errors.New("congestion_control для TUIC: bbr, cubic или new_reno")
		}
		return InboundConfig{Domain: domain, Congestion: cc}, nil
	case ProtocolHysteria2:
		raw := make([]byte, 8)
		if _, err := rand.Read(raw); err != nil {
			return InboundConfig{}, err
		}
		return InboundConfig{Domain: domain, ObfsPassword: hex.EncodeToString(raw), UpMbps: opts.UpMbps, DownMbps: opts.DownMbps}, nil
	case ProtocolNaive:
		return InboundConfig{Domain: domain}, nil
	case ProtocolMASQUE:
		address, err := masqueAddress(opts.Address)
		if err != nil {
			return InboundConfig{}, err
		}
		return InboundConfig{Domain: domain, Address: address}, nil
	}
	return InboundConfig{}, fmt.Errorf("unsupported protocol %q", protocol)
}

type CertPair struct {
	CertPath string
	KeyPath  string
}

type BuildInput struct {
	Inbounds    []models.Inbound // all sing-box inbounds; disabled ones are skipped
	Users       []models.User
	Certs       map[string]CertPair
	ClashListen string
	ClashSecret string
	Now         time.Time
}

func activeUser(u models.User, now time.Time) bool {
	if !u.Enabled {
		return false
	}
	if u.ExpireAt != nil && !u.ExpireAt.After(now) {
		return false
	}
	if u.TrafficLimit > 0 && u.TrafficUsed >= u.TrafficLimit {
		return false
	}
	return true
}

// BuildConfig renders a sing-box server config with V2Ray API stats for the active users.
func BuildConfig(in BuildInput) ([]byte, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	clashListen := in.ClashListen
	if clashListen == "" {
		clashListen = DefaultClashListen
	}
	_, clashPortStr, err := splitHostPort(clashListen)
	if err != nil {
		return nil, fmt.Errorf("clash api listen: %w", err)
	}
	clashPort, err := strconv.Atoi(clashPortStr)
	if err != nil || clashPort <= 0 || clashPort > 65535 {
		return nil, fmt.Errorf("invalid clash api port %q", clashPortStr)
	}

	users := make([]models.User, 0, len(in.Users))
	for _, u := range in.Users {
		if activeUser(u, now) {
			users = append(users, u)
		}
	}
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })

	usedPorts := map[int]int64{clashPort: 0}
	sorted := append([]models.Inbound(nil), in.Inbounds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	inbounds := make([]map[string]any, 0, len(sorted))
	endpoints := make([]map[string]any, 0)
	for _, ib := range sorted {
		if !ib.Enabled {
			continue
		}
		if ib.Port <= 0 || ib.Port > 65535 {
			return nil, fmt.Errorf("inbound %d: invalid port %d", ib.ID, ib.Port)
		}
		if owner, dup := usedPorts[ib.Port]; dup {
			if owner == 0 {
				return nil, fmt.Errorf("inbound %d: port %d conflicts with the stats API", ib.ID, ib.Port)
			}
			return nil, fmt.Errorf("inbound %d: port %d already used by inbound %d", ib.ID, ib.Port, owner)
		}
		usedPorts[ib.Port] = ib.ID
		cfg, err := DecodeConfig(ib.Config)
		if err != nil {
			return nil, fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		if ib.Protocol == ProtocolMASQUE {
			built, err := buildMasqueEndpoint(ib, cfg, users, in.Certs)
			if err != nil {
				return nil, fmt.Errorf("inbound %d (%s): %w", ib.ID, ib.Protocol, err)
			}
			endpoints = append(endpoints, built)
			continue
		}
		built, err := buildInbound(ib, cfg, users, in.Certs)
		if err != nil {
			return nil, fmt.Errorf("inbound %d (%s): %w", ib.ID, ib.Protocol, err)
		}
		inbounds = append(inbounds, built)
	}

	outbounds := []map[string]any{{"type": "direct", "tag": "direct"}}
	// Block SSRF/LAN pivoting for all sing-box protocols (TUIC/Hysteria2/NaiveProxy/MASQUE).
	// Resolve domain destinations first so domains pointing to private IPs are rejected too.
	rules := []map[string]any{
		{"action": "resolve"},
		{"ip_is_private": true, "action": "reject"},
	}
	for _, u := range users {
		tag := UserOutboundTag(u)
		outbounds = append(outbounds, map[string]any{"type": "direct", "tag": tag})
		// "auth_user" matches the authenticated inbound user (username/password or UUID);
		// the "user" rule key matches the OS process user and must not be used here.
		rules = append(rules, map[string]any{"auth_user": []string{Email(u)}, "outbound": tag})
	}
	clashAPI := map[string]any{"external_controller": clashListen}
	if in.ClashSecret != "" {
		clashAPI["secret"] = in.ClashSecret
	}
	top := map[string]any{
		"log": map[string]any{"level": "warn"},
		"experimental": map[string]any{
			"clash_api": clashAPI,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": "direct"},
	}
	if len(endpoints) > 0 {
		top["endpoints"] = endpoints
	}
	return json.MarshalIndent(top, "", "  ")
}

func splitHostPort(addr string) (host, port string, err error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", "", errors.New("missing port")
	}
	return addr[:i], addr[i+1:], nil
}

func buildInbound(ib models.Inbound, cfg InboundConfig, users []models.User, certs map[string]CertPair) (map[string]any, error) {
	if cfg.Domain == "" {
		return nil, errors.New("config has no domain")
	}
	cert, ok := certs[cfg.Domain]
	if !ok || cert.CertPath == "" || cert.KeyPath == "" {
		return nil, fmt.Errorf("no certificate found for domain %q", cfg.Domain)
	}
	base := map[string]any{
		"tag":         InboundTag(ib.ID),
		"listen":      "0.0.0.0",
		"listen_port": ib.Port,
		"tls": map[string]any{
			"enabled":          true,
			"server_name":      cfg.Domain,
			"certificate_path": cert.CertPath,
			"key_path":         cert.KeyPath,
		},
	}
	switch ib.Protocol {
	case ProtocolTUICV5:
		cc := cfg.Congestion
		if cc == "" {
			cc = DefaultCongestion
		}
		tuicUsers := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.UUID == "" || u.Password == "" {
				return nil, fmt.Errorf("user %d has no uuid/password", u.ID)
			}
			tuicUsers = append(tuicUsers, map[string]any{"name": Email(u), "uuid": u.UUID, "password": u.Password})
		}
		base["type"] = "tuic"
		base["users"] = tuicUsers
		base["congestion_control"] = cc
		base["auth_timeout"] = "3s"
		base["zero_rtt_handshake"] = false
		base["tls"].(map[string]any)["alpn"] = []string{"h3"}
	case ProtocolNaive:
		naiveUsers := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.Password == "" {
				return nil, fmt.Errorf("user %d has no password", u.ID)
			}
			naiveUsers = append(naiveUsers, map[string]any{"username": Email(u), "password": u.Password})
		}
		base["type"] = "naive"
		base["users"] = naiveUsers
		base["tls"].(map[string]any)["alpn"] = []string{"h2", "http/1.1"}
	case ProtocolHysteria2:
		hyUsers := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.Password == "" {
				return nil, fmt.Errorf("user %d has no password", u.ID)
			}
			hyUsers = append(hyUsers, map[string]any{"name": Email(u), "password": u.Password})
		}
		base["type"] = "hysteria2"
		base["users"] = hyUsers
		if cfg.ObfsPassword != "" {
			base["obfs"] = map[string]any{"type": "salamander", "password": cfg.ObfsPassword}
		}
		if cfg.UpMbps > 0 {
			base["up_mbps"] = cfg.UpMbps
		}
		if cfg.DownMbps > 0 {
			base["down_mbps"] = cfg.DownMbps
		}
	default:
		return nil, fmt.Errorf("unsupported protocol %q", ib.Protocol)
	}
	return base, nil
}
