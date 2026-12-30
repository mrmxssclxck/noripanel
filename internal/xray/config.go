package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"nori/internal/models"
)

const (
	APITag             = "api"
	DefaultStatsListen = "127.0.0.1:10085"
	InboundTagPrefix   = "inbound-"
	emailPrefix        = "u"

	CascadeOutboundTag = "ssh-exit"
	CascadeBalancerTag = "ssh-cascade"
)

type CertFiles struct {
	CertPath string
	KeyPath  string
}

// Cascade routes inbound traffic through an SSH tunnel SOCKS5 proxy on the entry node.
type Cascade struct {
	LocalAddr string // SOCKS5 address of the SSH tunnel, e.g. 127.0.0.1:10808
	Fallback  bool   // fall back to the direct outbound while the tunnel is unhealthy
}

type BuildInput struct {
	Inbounds    []models.Inbound // all inbounds; disabled ones are skipped
	Users       []models.User    // all users; inactive ones are skipped
	Certs       map[string]CertFiles
	StatsListen string
	Cascade     *Cascade
	// BlockPrivateIPs blocks clients from reaching LAN/loopback/link-local/metadata addresses (anti-SSRF).
	BlockPrivateIPs bool
	// BlockAds blocks domains from geosite:category-ads-all (requires geosite.dat).
	BlockAds bool
	// DirectGeoIP routes IPs of the given two-letter country code directly (requires geoip.dat), e.g. "ru".
	DirectGeoIP string
	Now         time.Time
}

// privateCIDRs are blocked for client traffic when BlockPrivateIPs is on (no geoip.dat required).
var privateCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
}

func InboundTag(id int64) string {
	return InboundTagPrefix + strconv.FormatInt(id, 10)
}

func InboundIDFromTag(tag string) (int64, bool) {
	if !strings.HasPrefix(tag, InboundTagPrefix) {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(tag, InboundTagPrefix), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// Email is the Xray identity of a user; stats and HandlerService calls use it.
func Email(u models.User) string {
	return emailPrefix + strconv.FormatInt(u.ID, 10)
}

func UserIDFromEmail(email string) (int64, bool) {
	if !strings.HasPrefix(email, emailPrefix) || len(email) < 2 {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(email, emailPrefix), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// ActiveUser reports whether the user may be present in the Xray config.
func ActiveUser(u models.User, now time.Time) bool {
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

type Config struct {
	Log         LogConfig          `json:"log"`
	API         APIConfig          `json:"api"`
	Stats       struct{}           `json:"stats"`
	Policy      PolicyConfig       `json:"policy"`
	Inbounds    []map[string]any   `json:"inbounds"`
	Outbounds   []map[string]any   `json:"outbounds"`
	Routing     RoutingConfig      `json:"routing"`
	Observatory *ObservatoryConfig `json:"observatory,omitempty"`
}

type ObservatoryConfig struct {
	SubjectSelector []string `json:"subjectSelector"`
	ProbeURL        string   `json:"probeURL"`
	ProbeInterval   string   `json:"probeInterval"`
}

type LogConfig struct {
	LogLevel string `json:"loglevel"`
}

type APIConfig struct {
	Tag      string   `json:"tag"`
	Services []string `json:"services"`
}

type PolicyConfig struct {
	Levels map[string]map[string]bool `json:"levels"`
	System map[string]bool            `json:"system"`
}

type RoutingConfig struct {
	DomainStrategy string           `json:"domainStrategy,omitempty"`
	Rules          []map[string]any `json:"rules"`
	Balancers      []map[string]any `json:"balancers,omitempty"`
}

// BuildConfig renders a full Xray server config for the given state.
func BuildConfig(in BuildInput) ([]byte, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	statsListen := in.StatsListen
	if statsListen == "" {
		statsListen = DefaultStatsListen
	}
	statsHost, statsPortStr, err := net.SplitHostPort(statsListen)
	if err != nil {
		return nil, fmt.Errorf("stats listen: %w", err)
	}
	if statsHost == "" {
		statsHost = "127.0.0.1"
	}
	statsPort, err := strconv.Atoi(statsPortStr)
	if err != nil || statsPort <= 0 || statsPort > 65535 {
		return nil, fmt.Errorf("invalid stats port %q", statsPortStr)
	}

	active := make([]models.User, 0, len(in.Users))
	for _, u := range in.Users {
		if ActiveUser(u, now) {
			active = append(active, u)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].ID < active[j].ID })

	usedPorts := map[int]int64{statsPort: 0}
	inbounds := make([]map[string]any, 0, len(in.Inbounds)+1)
	inbounds = append(inbounds, map[string]any{
		"tag":      APITag,
		"listen":   statsHost,
		"port":     statsPort,
		"protocol": "dokodemo-door",
		"settings": map[string]any{"address": statsHost},
	})

	var inboundTags []string
	sorted := append([]models.Inbound(nil), in.Inbounds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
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
		cfg, err := DecodeInboundConfig(ib.Config)
		if err != nil {
			return nil, fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		built, err := buildInbound(ib, cfg, active, in.Certs)
		if err != nil {
			return nil, fmt.Errorf("inbound %d (%s): %w", ib.ID, ib.Protocol, err)
		}
		inbounds = append(inbounds, built)
		inboundTags = append(inboundTags, InboundTag(ib.ID))
	}

	outbounds := []map[string]any{
		{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
	}
	if in.BlockPrivateIPs || in.BlockAds {
		outbounds = append(outbounds, map[string]any{"tag": "block", "protocol": "blackhole", "settings": map[string]any{}})
	}
	routing := RoutingConfig{Rules: []map[string]any{
		{"type": "field", "inboundTag": []string{APITag}, "outboundTag": APITag},
	}}
	if in.BlockPrivateIPs || strings.TrimSpace(in.DirectGeoIP) != "" {
		// Resolve domain destinations for IP rules so domain->private-IP (DNS rebinding) is blocked too.
		routing.DomainStrategy = "IPIfNonMatch"
	}
	if in.BlockPrivateIPs {
		routing.Rules = append(routing.Rules, map[string]any{
			"type": "field", "ip": privateCIDRs, "outboundTag": "block",
		})
	}
	if in.BlockAds {
		routing.Rules = append(routing.Rules, map[string]any{
			"type": "field", "domain": []string{"geosite:category-ads-all"}, "outboundTag": "block",
		})
	}
	if code := strings.ToLower(strings.TrimSpace(in.DirectGeoIP)); code != "" {
		if len(code) != 2 || code[0] < 'a' || code[0] > 'z' || code[1] < 'a' || code[1] > 'z' {
			return nil, fmt.Errorf("invalid direct geoip country code %q", in.DirectGeoIP)
		}
		routing.Rules = append(routing.Rules, map[string]any{
			"type": "field", "ip": []string{"geoip:" + code}, "outboundTag": "direct",
		})
	}
	cfg := Config{
		Log:       LogConfig{LogLevel: "warning"},
		API:       APIConfig{Tag: APITag, Services: []string{"HandlerService", "LoggerService", "StatsService"}},
		Stats:     struct{}{},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing:   routing,
		Policy: PolicyConfig{
			Levels: map[string]map[string]bool{
				"0": {"statsUserUplink": true, "statsUserDownlink": true},
			},
			System: map[string]bool{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
	}

	if in.Cascade != nil {
		host, portStr, err := net.SplitHostPort(in.Cascade.LocalAddr)
		if err != nil {
			return nil, fmt.Errorf("ssh cascade local addr: %w", err)
		}
		if host == "" {
			host = "127.0.0.1"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("ssh cascade: invalid local port %q", portStr)
		}
		outbounds = append(outbounds, map[string]any{
			"tag":      CascadeOutboundTag,
			"protocol": "socks",
			// Xray v26 uses flat SOCKS outbound settings ("servers" was removed).
			"settings": map[string]any{"address": host, "port": port},
		})
		cfg.Outbounds = outbounds

		if len(inboundTags) > 0 {
			if in.Cascade.Fallback {
				// The balancer sends traffic direct while observatory reports the SSH outbound as unhealthy.
				cfg.Routing.Rules = append(cfg.Routing.Rules, map[string]any{
					"type": "field", "inboundTag": inboundTags, "balancerTag": CascadeBalancerTag,
				})
				cfg.Routing.Balancers = []map[string]any{{
					"tag":         CascadeBalancerTag,
					"selector":    []string{CascadeOutboundTag},
					"fallbackTag": "direct",
					"strategy":    map[string]any{"type": "leastPing"},
				}}
				cfg.Observatory = &ObservatoryConfig{
					SubjectSelector: []string{CascadeOutboundTag},
					ProbeURL:        "https://www.gstatic.com/generate_204",
					ProbeInterval:   "30s",
				}
			} else {
				cfg.Routing.Rules = append(cfg.Routing.Rules, map[string]any{
					"type": "field", "inboundTag": inboundTags, "outboundTag": CascadeOutboundTag,
				})
			}
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func buildInbound(ib models.Inbound, cfg InboundConfig, users []models.User, certs map[string]CertFiles) (map[string]any, error) {
	listen := cfg.Listen
	if listen == "" {
		listen = DefaultListen
	}
	base := map[string]any{
		"tag":    InboundTag(ib.ID),
		"listen": listen,
		"port":   ib.Port,
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
		},
	}

	switch ib.Protocol {
	case ProtocolVLESSReality, ProtocolVLESSXHTTPReality:
		if cfg.SNI == "" || cfg.PrivateKey == "" {
			return nil, errors.New("reality config is incomplete (sni/private_key)")
		}
		dest := cfg.Dest
		if dest == "" {
			dest = cfg.SNI + ":443"
		}
		flow := ""
		if ib.Protocol == ProtocolVLESSReality {
			flow = cfg.Flow
			if flow == "" {
				flow = DefaultFlow
			}
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.UUID == "" {
				return nil, fmt.Errorf("user %d has no uuid", u.ID)
			}
			clients = append(clients, map[string]any{"id": u.UUID, "email": Email(u), "flow": flow})
		}
		base["protocol"] = "vless"
		base["settings"] = map[string]any{"clients": clients, "decryption": "none"}
		serverNames := cfg.ServerNames
		if len(serverNames) == 0 {
			serverNames = []string{cfg.SNI}
		}
		stream := map[string]any{
			"security": "reality",
			"realitySettings": map[string]any{
				"show":        false,
				"target":      dest,
				"xver":        0,
				"serverNames": serverNames,
				"privateKey":  cfg.PrivateKey,
				"shortIds":    cfg.ShortIDs,
			},
		}
		if ib.Protocol == ProtocolVLESSReality {
			stream["network"] = "raw"
		} else {
			path := cfg.Path
			if path == "" {
				path = DefaultXHTTPPath
			}
			mode := cfg.Mode
			if mode == "" {
				mode = "auto"
			}
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": path, "mode": mode}
		}
		base["streamSettings"] = stream

	case ProtocolVLESSXHTTPTLS:
		if cfg.Domain == "" {
			return nil, errors.New("xhttp-tls config has no domain")
		}
		cert, ok := certs[cfg.Domain]
		if !ok || cert.CertPath == "" || cert.KeyPath == "" {
			return nil, fmt.Errorf("no certificate found for domain %q", cfg.Domain)
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.UUID == "" {
				return nil, fmt.Errorf("user %d has no uuid", u.ID)
			}
			clients = append(clients, map[string]any{"id": u.UUID, "email": Email(u)})
		}
		path := cfg.Path
		if path == "" {
			path = DefaultXHTTPPath
		}
		mode := cfg.Mode
		if mode == "" {
			mode = "auto"
		}
		base["protocol"] = "vless"
		base["settings"] = map[string]any{"clients": clients, "decryption": "none"}
		// CDN mode: XHTTP over plain TLS (CDN terminates or passes TLS; no REALITY).
		base["streamSettings"] = map[string]any{
			"network":  "xhttp",
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName": cfg.Domain,
				"certificates": []map[string]any{
					{"certificateFile": cert.CertPath, "keyFile": cert.KeyPath},
				},
			},
			"xhttpSettings": map[string]any{"path": path, "host": cfg.Domain, "mode": mode},
		}

	case ProtocolVLESSWSTLS:
		if cfg.Domain == "" {
			return nil, errors.New("ws-tls config has no domain")
		}
		cert, ok := certs[cfg.Domain]
		if !ok || cert.CertPath == "" || cert.KeyPath == "" {
			return nil, fmt.Errorf("no certificate found for domain %q", cfg.Domain)
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.UUID == "" {
				return nil, fmt.Errorf("user %d has no uuid", u.ID)
			}
			clients = append(clients, map[string]any{"id": u.UUID, "email": Email(u)})
		}
		path := cfg.Path
		if path == "" {
			path = DefaultWSPath
		}
		base["protocol"] = "vless"
		base["settings"] = map[string]any{"clients": clients, "decryption": "none"}
		base["streamSettings"] = map[string]any{
			"network":  "ws",
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName": cfg.Domain,
				"certificates": []map[string]any{
					{"certificateFile": cert.CertPath, "keyFile": cert.KeyPath},
				},
			},
			"wsSettings": map[string]any{"path": path, "host": cfg.Domain},
		}

	case ProtocolTrojanGRPCTLS:
		if cfg.Domain == "" {
			return nil, errors.New("trojan-grpc-tls config has no domain")
		}
		cert, ok := certs[cfg.Domain]
		if !ok || cert.CertPath == "" || cert.KeyPath == "" {
			return nil, fmt.Errorf("no certificate found for domain %q", cfg.Domain)
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.Password == "" {
				return nil, fmt.Errorf("user %d has no password", u.ID)
			}
			clients = append(clients, map[string]any{"password": u.Password, "email": Email(u)})
		}
		service := cfg.ServiceName
		if service == "" {
			service = "trojan"
		}
		base["protocol"] = "trojan"
		base["settings"] = map[string]any{"clients": clients}
		base["streamSettings"] = map[string]any{
			"network":  "grpc",
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName": cfg.Domain,
				"certificates": []map[string]any{
					{"certificateFile": cert.CertPath, "keyFile": cert.KeyPath},
				},
			},
			"grpcSettings": map[string]any{"serviceName": service},
		}

	case ProtocolVMessWSTLS:
		if cfg.Domain == "" {
			return nil, errors.New("vmess-ws-tls config has no domain")
		}
		cert, ok := certs[cfg.Domain]
		if !ok || cert.CertPath == "" || cert.KeyPath == "" {
			return nil, fmt.Errorf("no certificate found for domain %q", cfg.Domain)
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			if u.UUID == "" {
				return nil, fmt.Errorf("user %d has no uuid", u.ID)
			}
			clients = append(clients, map[string]any{"id": u.UUID, "email": Email(u)})
		}
		path := cfg.Path
		if path == "" {
			path = DefaultWSPath
		}
		base["protocol"] = "vmess"
		base["settings"] = map[string]any{"clients": clients}
		base["streamSettings"] = map[string]any{
			"network":  "ws",
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName": cfg.Domain,
				"certificates": []map[string]any{
					{"certificateFile": cert.CertPath, "keyFile": cert.KeyPath},
				},
			},
			"wsSettings": map[string]any{"path": path, "host": cfg.Domain},
		}

	case ProtocolShadowsocks2022:
		if err := ValidateSSKey(cfg.Method, cfg.Password); err != nil {
			return nil, fmt.Errorf("server key: %w", err)
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			key, err := UserSSKey(u.SSKey, cfg.Method)
			if err != nil {
				return nil, fmt.Errorf("user %d: %w", u.ID, err)
			}
			clients = append(clients, map[string]any{"email": Email(u), "password": key})
		}
		settings := map[string]any{
			"method":   cfg.Method,
			"password": cfg.Password,
			"network":  "tcp,udp",
		}
		if len(clients) > 0 {
			settings["clients"] = clients
		}
		base["protocol"] = "shadowsocks"
		base["settings"] = settings

	default:
		return nil, fmt.Errorf("unsupported protocol %q", ib.Protocol)
	}
	return base, nil
}
