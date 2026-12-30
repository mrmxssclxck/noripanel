package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"nori/internal/mita"
	"nori/internal/models"
	"nori/internal/mtg"
	"nori/internal/singbox"
	"nori/internal/xray"
)

const (
	FormatV2Ray   = "v2ray"
	FormatSingBox = "sing-box"
	FormatClash   = "clash"
	FormatLinks   = "links"
	FormatXray    = "xray" // Xray client config for routers (Keenetic/XKeen, OpenWrt/Nikki)
)

// Node is one inbound rendered for one user.
type Node struct {
	ID       int64
	Name     string
	Protocol string
	Host     string
	Port     int
	Config   xray.InboundConfig
	SB       singbox.InboundConfig // config for sing-box protocols (TUIC, Hysteria 2)
	MTG      mtg.InboundConfig     // config for mtproto (mtg)
	Mita     mita.InboundConfig    // config for mieru (mita)
	User     models.User
}

type Link struct {
	NodeID   int64  `json:"node_id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	URI      string `json:"uri"`
}

// DetectFormat picks the subscription format from the User-Agent header.
func DetectFormat(ua string) string {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "sing-box"), strings.Contains(u, "singbox"),
		strings.Contains(u, "hiddify"), strings.Contains(u, "nekobox"), strings.Contains(u, "nekoray"):
		return FormatSingBox
	case strings.Contains(u, "clash"), strings.Contains(u, "mihomo"), strings.Contains(u, "stash"):
		return FormatClash
	default:
		return FormatV2Ray
	}
}

func ValidFormat(f string) bool {
	switch f {
	case FormatV2Ray, FormatSingBox, FormatClash, FormatLinks, FormatXray:
		return true
	}
	return false
}

// NodeNames returns unique display names for nodes (duplicates get " #<id>").
func NodeNames(nodes []Node) []string {
	seen := map[string]int{}
	names := make([]string, len(nodes))
	for i, n := range nodes {
		name := strings.TrimSpace(n.Name)
		if name == "" {
			name = fmt.Sprintf("node-%d", n.ID)
		}
		if _, dup := seen[name]; dup {
			name = fmt.Sprintf("%s #%d", name, n.ID)
		}
		seen[name] = i
		names[i] = name
	}
	return names
}

func fragEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func shortID(ids []string) string {
	for _, id := range ids {
		if id != "" {
			return id
		}
	}
	return ""
}

func pathOr(p, def string) string {
	if p == "" {
		return def
	}
	return p
}

func modeOr(m string) string {
	if m == "" {
		return "auto"
	}
	return m
}

func vlessURI(n Node, q url.Values) string {
	host := n.Host
	if host == "" {
		host = n.Config.Domain
	}
	return "vless://" + url.User(n.User.UUID).String() + "@" + net.JoinHostPort(host, strconv.Itoa(n.Port)) + "?" + q.Encode() + "#" + fragEscape(n.Name)
}

// NodeURI builds the share URI for one node.
func NodeURI(n Node) (string, error) {
	cfg := n.Config
	switch n.Protocol {
	case xray.ProtocolVLESSReality, xray.ProtocolVLESSXHTTPReality, xray.ProtocolVLESSXHTTPTLS, xray.ProtocolVLESSWSTLS:
		if n.User.UUID == "" {
			return "", fmt.Errorf("node %d: user %d has no uuid", n.ID, n.User.ID)
		}
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("fp", "chrome")
		switch n.Protocol {
		case xray.ProtocolVLESSReality:
			flow := cfg.Flow
			if flow == "" {
				flow = xray.DefaultFlow
			}
			q.Set("flow", flow)
			q.Set("security", "reality")
			q.Set("sni", cfg.SNI)
			q.Set("pbk", cfg.PublicKey)
			q.Set("sid", shortID(cfg.ShortIDs))
			q.Set("type", "tcp")
			q.Set("headerType", "none")
		case xray.ProtocolVLESSXHTTPReality:
			q.Set("security", "reality")
			q.Set("sni", cfg.SNI)
			q.Set("pbk", cfg.PublicKey)
			q.Set("sid", shortID(cfg.ShortIDs))
			q.Set("type", "xhttp")
			q.Set("path", pathOr(cfg.Path, xray.DefaultXHTTPPath))
			q.Set("mode", modeOr(cfg.Mode))
		case xray.ProtocolVLESSXHTTPTLS:
			tlsHost := cfg.Domain
			if cfg.CDNHost != "" {
				tlsHost = cfg.CDNHost
			}
			q.Set("security", "tls")
			q.Set("sni", tlsHost)
			q.Set("type", "xhttp")
			q.Set("path", pathOr(cfg.Path, xray.DefaultXHTTPPath))
			q.Set("mode", modeOr(cfg.Mode))
			q.Set("host", tlsHost)
		case xray.ProtocolVLESSWSTLS:
			tlsHost := cfg.Domain
			if cfg.CDNHost != "" {
				tlsHost = cfg.CDNHost
			}
			q.Set("security", "tls")
			q.Set("sni", tlsHost)
			q.Set("type", "ws")
			q.Set("path", pathOr(cfg.Path, xray.DefaultWSPath))
			q.Set("host", tlsHost)
		}
		return vlessURI(n, q), nil

	case xray.ProtocolTrojanGRPCTLS:
		if n.User.Password == "" {
			return "", fmt.Errorf("node %d: user %d has no password", n.ID, n.User.ID)
		}
		host := n.Host
		if host == "" {
			host = cfg.Domain
		}
		q := url.Values{}
		q.Set("security", "tls")
		q.Set("sni", cfg.Domain)
		q.Set("fp", "chrome")
		q.Set("type", "grpc")
		service := cfg.ServiceName
		if service == "" {
			service = "trojan"
		}
		q.Set("serviceName", service)
		return "trojan://" + url.User(n.User.Password).String() + "@" + net.JoinHostPort(host, strconv.Itoa(n.Port)) + "?" + q.Encode() + "#" + fragEscape(n.Name), nil

	case xray.ProtocolVMessWSTLS:
		if n.User.UUID == "" {
			return "", fmt.Errorf("node %d: user %d has no uuid", n.ID, n.User.ID)
		}
		host := n.Host
		if host == "" {
			host = cfg.Domain
		}
		payload, err := json.Marshal(map[string]string{
			"v": "2", "ps": n.Name, "add": host, "port": strconv.Itoa(n.Port), "id": n.User.UUID,
			"aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": cfg.Domain,
			"path": pathOr(cfg.Path, xray.DefaultWSPath), "tls": "tls", "sni": cfg.Domain, "fp": "chrome",
		})
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(payload), nil

	case xray.ProtocolShadowsocks2022:
		key, err := xray.UserSSKey(n.User.SSKey, cfg.Method)
		if err != nil {
			return "", fmt.Errorf("node %d: %w", n.ID, err)
		}
		auth := base64.StdEncoding.EncodeToString([]byte(cfg.Method + ":" + key))
		host := n.Host
		return "ss://" + auth + "@" + net.JoinHostPort(host, strconv.Itoa(n.Port)) + "#" + fragEscape(n.Name), nil

	case singbox.ProtocolNaive:
		if n.User.Password == "" {
			return "", fmt.Errorf("node %d: user %d has no password", n.ID, n.User.ID)
		}
		host := n.Host
		if host == "" {
			host = n.SB.Domain
		}
		return "naive+https://" + url.UserPassword(singbox.Email(n.User), n.User.Password).String() + "@" +
			net.JoinHostPort(host, strconv.Itoa(n.Port)) + "#" + fragEscape(n.Name), nil
	case singbox.ProtocolTUICV5:
		if n.User.UUID == "" || n.User.Password == "" {
			return "", fmt.Errorf("node %d: user %d has no uuid/password", n.ID, n.User.ID)
		}
		host := n.Host
		if host == "" {
			host = n.SB.Domain
		}
		cc := n.SB.Congestion
		if cc == "" {
			cc = singbox.DefaultCongestion
		}
		q := url.Values{}
		q.Set("congestion_control", cc)
		q.Set("alpn", "h3")
		q.Set("sni", n.SB.Domain)
		q.Set("udp_relay_mode", "native")
		return "tuic://" + url.UserPassword(n.User.UUID, n.User.Password).String() + "@" + net.JoinHostPort(host, strconv.Itoa(n.Port)) + "?" + q.Encode() + "#" + fragEscape(n.Name), nil

	case mtg.ProtocolMTProto:
		if n.Host == "" {
			return "", fmt.Errorf("node %d: server address is not configured", n.ID)
		}
		return mtg.ProxyURL(n.Host, n.Port, n.MTG.Secret)
	case mita.ProtocolMieru:
		if n.Host == "" {
			return "", fmt.Errorf("node %d: server address is not configured", n.ID)
		}
		if n.User.Password == "" {
			return "", fmt.Errorf("node %d: user %d has no password", n.ID, n.User.ID)
		}
		return mita.Link(n.Host, n.Port, mita.UserName(n.User.ID), n.User.Password, n.Mita.Transport)
	case singbox.ProtocolHysteria2:
		if n.User.Password == "" {
			return "", fmt.Errorf("node %d: user %d has no password", n.ID, n.User.ID)
		}
		host := n.Host
		if host == "" {
			host = n.SB.Domain
		}
		q := url.Values{}
		q.Set("sni", n.SB.Domain)
		q.Set("insecure", "0")
		if n.SB.ObfsPassword != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", n.SB.ObfsPassword)
		}
		return "hysteria2://" + url.User(n.User.Password).String() + "@" + net.JoinHostPort(host, strconv.Itoa(n.Port)) + "?" + q.Encode() + "#" + fragEscape(n.Name), nil
	}
	return "", fmt.Errorf("node %d: unsupported protocol %q", n.ID, n.Protocol)
}

// Links returns share URIs for all nodes.
func Links(nodes []Node) ([]Link, error) {
	names := NodeNames(nodes)
	out := make([]Link, 0, len(nodes))
	for i, n := range nodes {
		uri, err := NodeURI(n)
		if err != nil {
			return nil, err
		}
		host := n.Host
		if host == "" {
			host = n.Config.Domain
		}
		if singbox.ValidProtocol(n.Protocol) {
			host = n.Host
			if host == "" {
				host = n.SB.Domain
			}
		}
		out = append(out, Link{NodeID: n.ID, Name: names[i], Protocol: n.Protocol, Host: host, Port: n.Port, URI: uri})
	}
	return out, nil
}

// UserinfoHeader renders the Subscription-Userinfo header value.
func UserinfoHeader(u models.User) string {
	parts := []string{
		"upload=0",
		fmt.Sprintf("download=%d", u.TrafficUsed),
		fmt.Sprintf("total=%d", u.TrafficLimit),
	}
	if u.ExpireAt != nil {
		parts = append(parts, fmt.Sprintf("expire=%d", u.ExpireAt.Unix()))
	}
	return strings.Join(parts, "; ")
}
