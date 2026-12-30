// Package mita builds server configuration and client links for the mita (Mieru) proxy core.
package mita

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	ProtocolMieru = "mieru"

	TransportBoth = "both"
	TransportTCP  = "tcp"
	TransportUDP  = "udp"
)

// InboundConfig is stored as JSON in inbounds.config for mieru inbounds.
type InboundConfig struct {
	Transport string `json:"transport,omitempty"` // both | tcp | udp
}

// InboundOptions are the user-supplied fields for creating a mieru inbound.
type InboundOptions struct {
	Transport string `json:"transport,omitempty"`
}

func ValidProtocol(p string) bool { return p == ProtocolMieru }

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

func NormalizeTransport(t string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "", TransportBoth:
		return TransportBoth, nil
	case TransportTCP:
		return TransportTCP, nil
	case TransportUDP:
		return TransportUDP, nil
	}
	return "", fmt.Errorf("неизвестный транспорт mieru %q (используйте both, tcp или udp)", t)
}

// TransportProtocols returns the mieru protocol names ("TCP"/"UDP") for a transport setting.
func TransportProtocols(t string) []string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TransportTCP:
		return []string{"TCP"}
	case TransportUDP:
		return []string{"UDP"}
	default:
		return []string{"TCP", "UDP"}
	}
}

func BuildInboundConfig(opts InboundOptions) (InboundConfig, error) {
	t, err := NormalizeTransport(opts.Transport)
	if err != nil {
		return InboundConfig{}, err
	}
	return InboundConfig{Transport: t}, nil
}

// UserName maps a panel user ID to a mieru user name.
func UserName(id int64) string {
	return "u" + strconv.FormatInt(id, 10)
}

type ServerUser struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

type PortBinding struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type ServerConfig struct {
	PortBindings []PortBinding `json:"portBindings"`
	Users        []ServerUser  `json:"users"`
	LoggingLevel string        `json:"loggingLevel"`
	Mtu          int           `json:"mtu"`
	DNS          DNSConfig     `json:"dns"`
}

type DNSConfig struct {
	DualStack string `json:"dualStack"`
}

// Binding is an enabled mieru inbound passed to RenderServerConfig.
type Binding struct {
	Port   int
	Config InboundConfig
}

// RenderServerConfig builds the complete server JSON for a single `mita run` process.
// Users are plain active panel users; mita hashes credentials itself when loading JSON.
func RenderServerConfig(inbounds []Binding, users []ServerUser) ([]byte, error) {
	if len(inbounds) == 0 {
		return nil, errors.New("no mieru inbounds")
	}
	cfg := ServerConfig{
		PortBindings: make([]PortBinding, 0, len(inbounds)*2),
		Users:        append([]ServerUser{}, users...),
		LoggingLevel: "INFO",
		Mtu:          1400,
		DNS:          DNSConfig{DualStack: "PREFER_IPv4"},
	}
	for _, ib := range inbounds {
		if ib.Port < 1 || ib.Port > 65535 {
			return nil, fmt.Errorf("invalid port %d", ib.Port)
		}
		if _, err := NormalizeTransport(ib.Config.Transport); err != nil {
			return nil, err
		}
		for _, proto := range TransportProtocols(ib.Config.Transport) {
			cfg.PortBindings = append(cfg.PortBindings, PortBinding{Port: ib.Port, Protocol: proto})
		}
	}
	for _, u := range cfg.Users {
		if u.Name == "" || u.Password == "" {
			return nil, errors.New("mieru user must have a name and password")
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// Link builds a Mieru simple sharing link: mierus://user:password@host?port=..&protocol=..&profile=default
func Link(host string, port int, userName, password, transport string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " /\\") || strings.Contains(host, "://") {
		return "", errors.New("укажите домен или IP сервера")
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %d", port)
	}
	if userName == "" || password == "" {
		return "", errors.New("mieru user must have a name and password")
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	u := &url.URL{Scheme: "mierus", User: url.UserPassword(userName, password), Host: host}
	q := url.Values{}
	q.Add("profile", "default")
	for _, proto := range TransportProtocols(transport) {
		q.Add("port", strconv.Itoa(port))
		q.Add("protocol", proto)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
