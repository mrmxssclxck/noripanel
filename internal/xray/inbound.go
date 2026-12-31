package xray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	ProtocolVLESSReality      = "vless-reality"
	ProtocolVLESSXHTTPReality = "vless-xhttp-reality"
	ProtocolVLESSXHTTPTLS     = "vless-xhttp-tls"
	ProtocolVLESSWSTLS        = "vless-ws-tls"
	ProtocolTrojanGRPCTLS     = "trojan-grpc-tls"
	ProtocolVMessWSTLS        = "vmess-ws-tls"
	ProtocolShadowsocks2022   = "shadowsocks-2022"

	DefaultListen    = "0.0.0.0"
	DefaultFlow      = "xtls-rprx-vision"
	DefaultSNI       = "www.microsoft.com"
	DefaultDest      = "www.microsoft.com:443"
	DefaultWSPath    = "/ws"
	DefaultXHTTPPath = "/xhttp"

	MethodSS2022AES128 = "2022-blake3-aes-128-gcm"
	MethodSS2022AES256 = "2022-blake3-aes-256-gcm"
)

func Protocols() []string {
	return []string{ProtocolVLESSReality, ProtocolVLESSXHTTPReality, ProtocolVLESSXHTTPTLS, ProtocolVLESSWSTLS, ProtocolTrojanGRPCTLS, ProtocolVMessWSTLS, ProtocolShadowsocks2022}
}

func ValidProtocol(p string) bool {
	for _, known := range Protocols() {
		if p == known {
			return true
		}
	}
	return false
}

// UsesCertificate reports whether the protocol needs a TLS certificate for a domain name.
func UsesCertificate(protocol string) bool {
	switch protocol {
	case ProtocolVLESSWSTLS, ProtocolVLESSXHTTPTLS, ProtocolTrojanGRPCTLS, ProtocolVMessWSTLS:
		return true
	}
	return false
}

// InboundConfig is stored as JSON in inbounds.config.
type InboundConfig struct {
	Listen      string   `json:"listen,omitempty"`
	Flow        string   `json:"flow,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	Dest        string   `json:"dest,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
	PrivateKey  string   `json:"private_key,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortIDs    []string `json:"short_ids,omitempty"`
	Path        string   `json:"path,omitempty"`
	Domain      string   `json:"domain,omitempty"`
	Method      string   `json:"method,omitempty"`
	Password    string   `json:"password,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	ServiceName string   `json:"service_name,omitempty"`
	CDNHost     string   `json:"cdn_host,omitempty"` // CDN edge hostname used in client links instead of the origin domain
	CDNPort     int      `json:"cdn_port,omitempty"` // CDN edge port (default 443)
}

// InboundOptions are the user-supplied fields for creating an inbound.
type InboundOptions struct {
	SNI         string   `json:"sni,omitempty"`
	Dest        string   `json:"dest,omitempty"`
	ShortIDs    []string `json:"short_ids,omitempty"`
	Flow        string   `json:"flow,omitempty"`
	Path        string   `json:"path,omitempty"`
	Domain      string   `json:"domain,omitempty"`
	Method      string   `json:"method,omitempty"`
	Password    string   `json:"password,omitempty"`
	ServiceName string   `json:"service_name,omitempty"`
	CDNHost     string   `json:"cdn_host,omitempty"`
	CDNPort     int      `json:"cdn_port,omitempty"`
}

func DecodeInboundConfig(raw string) (InboundConfig, error) {
	var c InboundConfig
	if raw == "" {
		return c, nil
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return c, fmt.Errorf("inbound config: %w", err)
	}
	return c, nil
}

func EncodeInboundConfig(c InboundConfig) (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// BuildInboundConfig validates options and fills generated defaults/secrets.
func BuildInboundConfig(protocol string, opts InboundOptions) (InboundConfig, error) {
	c := InboundConfig{Listen: DefaultListen}
	switch protocol {
	case ProtocolVLESSReality, ProtocolVLESSXHTTPReality:
		sni := strings.TrimSpace(opts.SNI)
		if sni == "" {
			sni = DefaultSNI
		}
		if strings.ContainsAny(sni, " /\\") {
			return c, errors.New("sni must be a hostname without scheme or path")
		}
		dest := strings.TrimSpace(opts.Dest)
		if dest == "" {
			dest = sni + ":443"
		}
		if _, _, err := net.SplitHostPort(dest); err != nil {
			return c, fmt.Errorf("dest must be host:port, got %q", dest)
		}
		var err error
		c.PrivateKey, c.PublicKey, err = GenerateRealityKeys()
		if err != nil {
			return c, err
		}
		c.SNI = sni
		c.Dest = dest
		c.ServerNames = []string{sni}
		if len(opts.ShortIDs) > 0 {
			for _, id := range opts.ShortIDs {
				if err := validateShortID(id); err != nil {
					return c, err
				}
			}
			c.ShortIDs = opts.ShortIDs
		} else {
			c.ShortIDs, err = GenerateShortIDs()
			if err != nil {
				return c, err
			}
		}
		if protocol == ProtocolVLESSReality {
			flow := strings.TrimSpace(opts.Flow)
			if flow == "" {
				flow = DefaultFlow
			}
			if flow != DefaultFlow && flow != "none" {
				return c, fmt.Errorf("unsupported flow %q (use %q or empty)", flow, DefaultFlow)
			}
			if flow == "none" {
				flow = ""
			}
			c.Flow = flow
		} else {
			path := strings.TrimSpace(opts.Path)
			if path == "" {
				path = DefaultXHTTPPath
			}
			if !strings.HasPrefix(path, "/") {
				return c, errors.New("path must start with /")
			}
			c.Path = path
			c.Mode = "auto"
		}
	case ProtocolVLESSXHTTPTLS:
		domain, path, err := tlsDomainPath(opts, DefaultXHTTPPath)
		if err != nil {
			return c, err
		}
		c.Domain, c.Path = domain, path
		c.Mode = "auto"
		if err := fillCDN(&c, opts); err != nil {
			return c, err
		}
	case ProtocolVMessWSTLS:
		domain, path, err := tlsDomainPath(opts, DefaultWSPath)
		if err != nil {
			return c, err
		}
		c.Domain, c.Path = domain, path
	case ProtocolVLESSWSTLS:
		domain, path, err := tlsDomainPath(opts, DefaultWSPath)
		if err != nil {
			return c, err
		}
		c.Domain, c.Path = domain, path
		if err := fillCDN(&c, opts); err != nil {
			return c, err
		}
	case ProtocolTrojanGRPCTLS:
		domain, _, err := tlsDomainPath(opts, "/")
		if err != nil {
			return c, err
		}
		service := strings.TrimSpace(opts.ServiceName)
		if service == "" {
			service = "trojan"
		}
		if strings.ContainsAny(service, " /\\") {
			return c, errors.New("некорректное имя gRPC-сервиса")
		}
		c.Domain = domain
		c.ServiceName = service
	case ProtocolShadowsocks2022:
		method := strings.ToLower(strings.TrimSpace(opts.Method))
		if method == "" {
			method = MethodSS2022AES128
		}
		if _, err := SSKeyLen(method); err != nil {
			return c, err
		}
		password := strings.TrimSpace(opts.Password)
		if password == "" {
			var err error
			password, err = GenerateSSKey(method)
			if err != nil {
				return c, err
			}
		} else if err := ValidateSSKey(method, password); err != nil {
			return c, err
		}
		c.Method = method
		c.Password = password
	default:
		return c, fmt.Errorf("unsupported protocol %q", protocol)
	}
	return c, nil
}

// fillCDN validates optional CDN edge hostname/port for VLESS CDN inbounds.
func fillCDN(c *InboundConfig, opts InboundOptions) error {
	host := strings.ToLower(strings.TrimSpace(opts.CDNHost))
	if host == "" {
		return nil
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, " /\\?#@") {
		return errors.New("CDN-домен должен быть указан без схемы, пути и порта")
	}
	port := opts.CDNPort
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return errors.New("CDN-порт должен быть от 1 до 65535")
	}
	c.CDNHost = host
	c.CDNPort = port
	return nil
}

// tlsDomainPath validates the domain and path for TLS-based TCP inbounds.
func tlsDomainPath(opts InboundOptions, defPath string) (domain, path string, err error) {
	domain = strings.TrimSpace(opts.Domain)
	if domain == "" || strings.ContainsAny(domain, " /\\") {
		return "", "", errors.New("укажите корректный домен с выпущенным сертификатом")
	}
	path = strings.TrimSpace(opts.Path)
	if path == "" {
		path = defPath
	}
	if !strings.HasPrefix(path, "/") {
		return "", "", errors.New("path must start with /")
	}
	return domain, path, nil
}

func validateShortID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 16 || len(id)%2 != 0 {
		return fmt.Errorf("short_id %q must be hex with even length up to 16", id)
	}
	if _, err := hex.DecodeString(id); err != nil {
		return fmt.Errorf("short_id %q must be hex", id)
	}
	return nil
}

// GenerateRealityKeys returns base64url (raw) X25519 keys in Xray's format.
func GenerateRealityKeys() (privateKey, publicKey string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func GenerateShortIDs() ([]string, error) {
	out := []string{""}
	for i := 0; i < 3; i++ {
		b := make([]byte, 4)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		out = append(out, hex.EncodeToString(b))
	}
	return out, nil
}

// SSKeyLen returns the PSK length for a supported Shadowsocks 2022 method.
// Xray supports multi-user mode only for the AES methods.
func SSKeyLen(method string) (int, error) {
	switch strings.ToLower(method) {
	case MethodSS2022AES128:
		return 16, nil
	case MethodSS2022AES256:
		return 32, nil
	default:
		return 0, fmt.Errorf("unsupported shadowsocks 2022 method %q (use %s or %s)", method, MethodSS2022AES128, MethodSS2022AES256)
	}
}

func GenerateSSKey(method string) (string, error) {
	n, err := SSKeyLen(method)
	if err != nil {
		return "", err
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func ValidateSSKey(method, key string) error {
	n, err := SSKeyLen(method)
	if err != nil {
		return err
	}
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != n {
		return fmt.Errorf("shadowsocks 2022 key must be base64 of %d bytes", n)
	}
	return nil
}

// UserSSKey derives the per-user PSK from the user's stored 32-byte key for the given method.
func UserSSKey(userKey32, method string) (string, error) {
	n, err := SSKeyLen(method)
	if err != nil {
		return "", err
	}
	b, err := base64.StdEncoding.DecodeString(userKey32)
	if err != nil || len(b) < n {
		return "", fmt.Errorf("user ss key must be base64 of at least %d bytes", n)
	}
	return base64.StdEncoding.EncodeToString(b[:n]), nil
}
