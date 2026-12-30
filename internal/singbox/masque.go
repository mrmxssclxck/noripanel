package singbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"nori/internal/models"
)

const masqueSubnetPrefix = "10.77"

// masqueAddress validates/normalizes the server tunnel address pool CIDR for MASQUE.
func masqueAddress(address string) (string, error) {
	addr := strings.TrimSpace(address)
	if addr == "" {
		addr = masqueSubnetPrefix + ".1.1/24"
	}
	ip := net.ParseIP(strings.SplitN(addr, "/", 2)[0])
	parsed, ipNet, err := net.ParseCIDR(addr)
	if err != nil || ip == nil || ip.To4() == nil || parsed.To4() == nil {
		return "", fmt.Errorf("некорректный адрес пула MASQUE %q (ожидается IPv4 CIDR, например 10.77.1.1/24)", address)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 16 || ones > 30 {
		return "", errors.New("маска пула MASQUE должна быть от /16 до /30")
	}
	v4 := parsed.To4()
	return fmt.Sprintf("%d.%d.%d.%d/%d", v4[0], v4[1], v4[2], v4[3], ones), nil
}

// NextMASQUESubnet returns the first free 10.77.X.1/24 pool not used by existing MASQUE inbounds.
func NextMASQUESubnet(existing []string) (string, error) {
	used := map[int]bool{}
	for _, addr := range existing {
		normalized, err := masqueAddress(addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.SplitN(normalized, "/", 2)[0]).To4()
		if ip != nil && ip[0] == 10 && ip[1] == 77 {
			used[int(ip[2])] = true
		}
	}
	for third := 1; third <= 254; third++ {
		if !used[third] {
			return fmt.Sprintf("%s.%d.1/24", masqueSubnetPrefix, third), nil
		}
	}
	return "", errors.New("свободные подсети 10.77.0.0/16 для MASQUE закончились")
}

func buildMasqueEndpoint(ib models.Inbound, cfg InboundConfig, users []models.User, certs map[string]CertPair) (map[string]any, error) {
	if cfg.Domain == "" {
		return nil, errors.New("config has no domain")
	}
	cert, ok := certs[cfg.Domain]
	if !ok || cert.CertPath == "" || cert.KeyPath == "" {
		return nil, fmt.Errorf("no certificate found for domain %q", cfg.Domain)
	}
	address, err := masqueAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	masqueUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		if u.Password == "" {
			return nil, fmt.Errorf("user %d has no password", u.ID)
		}
		masqueUsers = append(masqueUsers, map[string]any{"username": Email(u), "password": u.Password})
	}
	return map[string]any{
		"type":        "masque-server",
		"tag":         InboundTag(ib.ID),
		"listen":      "0.0.0.0",
		"listen_port": ib.Port,
		"users":       masqueUsers,
		"address":     []string{address},
		"version":     []int{1, 2, 3}, // HTTP/1.1 + HTTP/2 over TCP and HTTP/3 over UDP
		"tls": map[string]any{
			"enabled":          true,
			"server_name":      cfg.Domain,
			"certificate_path": cert.CertPath,
			"key_path":         cert.KeyPath,
		},
	}, nil
}

// ClientConfig renders a ready-to-use sing-box client JSON for one MASQUE user.
// It exposes a local mixed proxy (HTTP/SOCKS5) on 127.0.0.1:2080 routed through MASQUE.
func ClientConfig(cfg InboundConfig, host string, port int, username, password string) ([]byte, error) {
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " /\\") || strings.Contains(host, "://") {
		return nil, errors.New("укажите домен или IP сервера")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	if username == "" || password == "" {
		return nil, errors.New("MASQUE user must have a username and password")
	}
	if _, err := validDomain(cfg.Domain); err != nil {
		return nil, err
	}
	client := map[string]any{
		"log": map[string]any{"level": "info"},
		"endpoints": []map[string]any{{
			"type":        "masque-client",
			"tag":         "masque-out",
			"server":      host,
			"server_port": port,
			"username":    username,
			"password":    password,
			"version":     3, // HTTP/3 (UDP) with automatic fallback to HTTP/2 over TCP
			"tls": map[string]any{
				"enabled":     true,
				"server_name": cfg.Domain,
			},
		}},
		"inbounds": []map[string]any{{
			"type":        "mixed",
			"listen":      "127.0.0.1",
			"listen_port": 2080,
		}},
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "masque-out"},
	}
	return json.MarshalIndent(client, "", "  ")
}
