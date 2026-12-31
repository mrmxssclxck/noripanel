package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"nori/internal/mita"
	"nori/internal/mtg"
	"nori/internal/singbox"
	"nori/internal/xray"
)

type Result struct {
	Body        []byte
	ContentType string
}

// RenderOptions carries routing preferences from the panel into client profiles.
type RenderOptions struct {
	DirectGeoIP string // two-letter country code routed directly on the client
	BlockAds    bool   // block geosite:category-ads-all on the client
}

// Render builds the subscription payload for the requested format.
func Render(format string, nodes []Node) (*Result, error) {
	return RenderWithOptions(format, nodes, RenderOptions{})
}

// RenderWithOptions builds the subscription payload using client-side routing options.
func RenderWithOptions(format string, nodes []Node, opts RenderOptions) (*Result, error) {
	switch format {
	case FormatLinks:
		links, err := Links(nodes)
		if err != nil {
			return nil, err
		}
		lines := make([]string, 0, len(links))
		for _, l := range links {
			lines = append(lines, l.URI)
		}
		return &Result{Body: []byte(strings.Join(lines, "\n") + "\n"), ContentType: "text/plain; charset=utf-8"}, nil
	case FormatV2Ray:
		links, err := Links(nodes)
		if err != nil {
			return nil, err
		}
		lines := make([]string, 0, len(links))
		for _, l := range links {
			lines = append(lines, l.URI)
		}
		body := base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
		return &Result{Body: []byte(body), ContentType: "text/plain; charset=utf-8"}, nil
	case FormatSingBox:
		body, err := renderSingBox(nodes)
		if err != nil {
			return nil, err
		}
		return &Result{Body: body, ContentType: "application/json; charset=utf-8"}, nil
	case FormatClash:
		body, err := renderClash(nodes, opts)
		if err != nil {
			return nil, err
		}
		return &Result{Body: body, ContentType: "text/yaml; charset=utf-8"}, nil
	case FormatXray:
		body, err := renderXray(nodes, opts)
		if err != nil {
			return nil, err
		}
		return &Result{Body: body, ContentType: "application/json; charset=utf-8"}, nil
	}
	return nil, fmt.Errorf("unknown subscription format %q", format)
}

func singBoxSupported(protocol string) bool {
	// sing-box 1.14 has no XHTTP transport; those nodes are omitted from its JSON profile.
	switch protocol {
	case xray.ProtocolVLESSReality, xray.ProtocolVLESSWSTLS, xray.ProtocolShadowsocks2022,
		xray.ProtocolTrojanGRPCTLS, xray.ProtocolVMessWSTLS,
		singbox.ProtocolTUICV5, singbox.ProtocolHysteria2, singbox.ProtocolNaive:
		return true
	}
	return false
}

func renderSingBox(nodes []Node) ([]byte, error) {
	names := NodeNames(nodes)
	outbounds := make([]map[string]any, 0, len(nodes))
	for i, n := range nodes {
		if !singBoxSupported(n.Protocol) {
			continue
		}
		cfg := n.Config
		server := n.Host
		if server == "" {
			server = cfg.Domain
		}
		tag := names[i]
		switch n.Protocol {
		case xray.ProtocolVLESSReality:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			flow := cfg.Flow
			if flow == "" {
				flow = xray.DefaultFlow
			}
			outbounds = append(outbounds, map[string]any{
				"type": "vless", "tag": tag, "server": server, "server_port": n.Port,
				"uuid": n.User.UUID, "flow": flow,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": cfg.SNI,
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
					"reality":     map[string]any{"enabled": true, "public_key": cfg.PublicKey, "short_id": shortID(cfg.ShortIDs)},
				},
			})
		case xray.ProtocolVLESSWSTLS:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			tlsHost := cfg.Domain
			if cfg.CDNHost != "" {
				tlsHost = cfg.CDNHost
			}
			outbounds = append(outbounds, map[string]any{
				"type": "vless", "tag": tag, "server": server, "server_port": n.Port, "uuid": n.User.UUID,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": tlsHost,
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				},
				"transport": map[string]any{
					"type":    "ws",
					"path":    pathOr(cfg.Path, xray.DefaultWSPath),
					"headers": map[string]any{"Host": tlsHost},
				},
			})
		case singbox.ProtocolTUICV5:
			if n.User.UUID == "" || n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no uuid/password", n.ID)
			}
			cc := n.SB.Congestion
			if cc == "" {
				cc = singbox.DefaultCongestion
			}
			outbounds = append(outbounds, map[string]any{
				"type": "tuic", "tag": tag, "server": server, "server_port": n.Port,
				"uuid": n.User.UUID, "password": n.User.Password,
				"congestion_control": cc, "udp_relay_mode": "native",
				"tls": map[string]any{"enabled": true, "server_name": n.SB.Domain, "alpn": []string{"h3"}},
			})
		case singbox.ProtocolNaive:
			if n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no password", n.ID)
			}
			outbounds = append(outbounds, map[string]any{
				"type": "naive", "tag": tag, "server": server, "server_port": n.Port,
				"username": singbox.Email(n.User), "password": n.User.Password,
				"tls": map[string]any{"enabled": true, "server_name": n.SB.Domain},
			})
		case singbox.ProtocolHysteria2:
			if n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no password", n.ID)
			}
			hy := map[string]any{
				"type": "hysteria2", "tag": tag, "server": server, "server_port": n.Port, "password": n.User.Password,
				"tls": map[string]any{"enabled": true, "server_name": n.SB.Domain},
			}
			if n.SB.ObfsPassword != "" {
				hy["obfs"] = map[string]any{"type": "salamander", "password": n.SB.ObfsPassword}
			}
			outbounds = append(outbounds, hy)
		case xray.ProtocolTrojanGRPCTLS:
			if n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no password", n.ID)
			}
			service := cfg.ServiceName
			if service == "" {
				service = "trojan"
			}
			outbounds = append(outbounds, map[string]any{
				"type": "trojan", "tag": tag, "server": server, "server_port": n.Port, "password": n.User.Password,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": cfg.Domain,
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				},
				"transport": map[string]any{"type": "grpc", "service_name": service},
			})
		case xray.ProtocolVMessWSTLS:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			outbounds = append(outbounds, map[string]any{
				"type": "vmess", "tag": tag, "server": server, "server_port": n.Port, "uuid": n.User.UUID, "security": "auto",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": cfg.Domain,
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				},
				"transport": map[string]any{
					"type":    "ws",
					"path":    pathOr(cfg.Path, xray.DefaultWSPath),
					"headers": map[string]any{"Host": cfg.Domain},
				},
			})
		case xray.ProtocolShadowsocks2022:
			key, err := xray.UserSSKey(n.User.SSKey, cfg.Method)
			if err != nil {
				return nil, fmt.Errorf("node %d: %w", n.ID, err)
			}
			outbounds = append(outbounds, map[string]any{
				"type": "shadowsocks", "tag": tag, "server": server, "server_port": n.Port,
				"method": cfg.Method, "password": key,
			})
		}
	}
	body, err := json.MarshalIndent(map[string]any{"outbounds": outbounds}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

func yamlStr(s string) string {
	return strconv.Quote(s)
}

func renderClash(nodes []Node, opts RenderOptions) ([]byte, error) {
	// Clash/Mihomo has no MTProto proxy type; such nodes are Telegram-only links.
	filtered := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		if !mtg.ValidProtocol(n.Protocol) && !mita.ValidProtocol(n.Protocol) && n.Protocol != singbox.ProtocolNaive {
			filtered = append(filtered, n)
		}
	}
	nodes = filtered
	names := NodeNames(nodes)
	var b strings.Builder
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\n")
	b.WriteString("proxies:\n")
	for i, n := range nodes {
		cfg := n.Config
		server := n.Host
		if server == "" {
			server = cfg.Domain
		}
		b.WriteString("  - name: " + yamlStr(names[i]) + "\n")
		switch n.Protocol {
		case xray.ProtocolVLESSReality, xray.ProtocolVLESSXHTTPReality, xray.ProtocolVLESSXHTTPTLS, xray.ProtocolVLESSWSTLS:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			b.WriteString("    type: vless\n")
			b.WriteString("    server: " + yamlStr(server) + "\n")
			b.WriteString("    port: " + strconv.Itoa(n.Port) + "\n")
			b.WriteString("    uuid: " + yamlStr(n.User.UUID) + "\n")
			b.WriteString("    udp: true\n")
			switch n.Protocol {
			case xray.ProtocolVLESSReality:
				flow := cfg.Flow
				if flow == "" {
					flow = xray.DefaultFlow
				}
				b.WriteString("    network: tcp\n    tls: true\n")
				b.WriteString("    flow: " + yamlStr(flow) + "\n")
				b.WriteString("    servername: " + yamlStr(cfg.SNI) + "\n")
				b.WriteString("    client-fingerprint: chrome\n")
				b.WriteString("    reality-opts:\n")
				b.WriteString("      public-key: " + yamlStr(cfg.PublicKey) + "\n")
				b.WriteString("      short-id: " + yamlStr(shortID(cfg.ShortIDs)) + "\n")
			case xray.ProtocolVLESSXHTTPReality:
				b.WriteString("    network: xhttp\n    tls: true\n")
				b.WriteString("    servername: " + yamlStr(cfg.SNI) + "\n")
				b.WriteString("    client-fingerprint: chrome\n")
				b.WriteString("    reality-opts:\n")
				b.WriteString("      public-key: " + yamlStr(cfg.PublicKey) + "\n")
				b.WriteString("      short-id: " + yamlStr(shortID(cfg.ShortIDs)) + "\n")
				b.WriteString("    xhttp-opts:\n")
				b.WriteString("      path: " + yamlStr(pathOr(cfg.Path, xray.DefaultXHTTPPath)) + "\n")
				b.WriteString("      mode: " + modeOr(cfg.Mode) + "\n")
			case xray.ProtocolVLESSXHTTPTLS:
				tlsHost := cfg.Domain
				if cfg.CDNHost != "" {
					tlsHost = cfg.CDNHost
				}
				b.WriteString("    network: xhttp\n    tls: true\n")
				b.WriteString("    servername: " + yamlStr(tlsHost) + "\n")
				b.WriteString("    client-fingerprint: chrome\n")
				b.WriteString("    xhttp-opts:\n")
				b.WriteString("      path: " + yamlStr(pathOr(cfg.Path, xray.DefaultXHTTPPath)) + "\n")
				b.WriteString("      host: " + yamlStr(tlsHost) + "\n")
				b.WriteString("      mode: " + modeOr(cfg.Mode) + "\n")
			case xray.ProtocolVLESSWSTLS:
				tlsHost := cfg.Domain
				if cfg.CDNHost != "" {
					tlsHost = cfg.CDNHost
				}
				b.WriteString("    network: ws\n    tls: true\n")
				b.WriteString("    servername: " + yamlStr(tlsHost) + "\n")
				b.WriteString("    client-fingerprint: chrome\n")
				b.WriteString("    ws-opts:\n")
				b.WriteString("      path: " + yamlStr(pathOr(cfg.Path, xray.DefaultWSPath)) + "\n")
				b.WriteString("      headers:\n        Host: " + yamlStr(tlsHost) + "\n")
			}
		case xray.ProtocolTrojanGRPCTLS:
			if n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no password", n.ID)
			}
			service := cfg.ServiceName
			if service == "" {
				service = "trojan"
			}
			b.WriteString("    type: trojan\n")
			b.WriteString("    server: " + yamlStr(server) + "\n")
			b.WriteString("    port: " + strconv.Itoa(n.Port) + "\n")
			b.WriteString("    password: " + yamlStr(n.User.Password) + "\n")
			b.WriteString("    udp: true\n")
			b.WriteString("    sni: " + yamlStr(cfg.Domain) + "\n")
			b.WriteString("    network: grpc\n")
			b.WriteString("    client-fingerprint: chrome\n")
			b.WriteString("    grpc-opts:\n      grpc-service-name: " + yamlStr(service) + "\n")
		case xray.ProtocolVMessWSTLS:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			b.WriteString("    type: vmess\n")
			b.WriteString("    server: " + yamlStr(server) + "\n")
			b.WriteString("    port: " + strconv.Itoa(n.Port) + "\n")
			b.WriteString("    uuid: " + yamlStr(n.User.UUID) + "\n")
			b.WriteString("    alterId: 0\n    cipher: auto\n    udp: true\n")
			b.WriteString("    network: ws\n    tls: true\n")
			b.WriteString("    servername: " + yamlStr(cfg.Domain) + "\n")
			b.WriteString("    client-fingerprint: chrome\n")
			b.WriteString("    ws-opts:\n")
			b.WriteString("      path: " + yamlStr(pathOr(cfg.Path, xray.DefaultWSPath)) + "\n")
			b.WriteString("      headers:\n        Host: " + yamlStr(cfg.Domain) + "\n")
		case singbox.ProtocolTUICV5:
			if n.User.UUID == "" || n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no uuid/password", n.ID)
			}
			host := n.Host
			if host == "" {
				host = n.SB.Domain
			}
			cc := n.SB.Congestion
			if cc == "" {
				cc = singbox.DefaultCongestion
			}
			b.WriteString("    type: tuic\n")
			b.WriteString("    server: " + yamlStr(host) + "\n")
			b.WriteString("    port: " + strconv.Itoa(n.Port) + "\n")
			b.WriteString("    uuid: " + yamlStr(n.User.UUID) + "\n")
			b.WriteString("    password: " + yamlStr(n.User.Password) + "\n")
			b.WriteString("    sni: " + yamlStr(n.SB.Domain) + "\n")
			b.WriteString("    alpn:\n      - h3\n")
			b.WriteString("    congestion-controller: " + cc + "\n")
			b.WriteString("    udp-relay-mode: native\n")
		case singbox.ProtocolHysteria2:
			if n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no password", n.ID)
			}
			host := n.Host
			if host == "" {
				host = n.SB.Domain
			}
			b.WriteString("    type: hysteria2\n")
			b.WriteString("    server: " + yamlStr(host) + "\n")
			b.WriteString("    port: " + strconv.Itoa(n.Port) + "\n")
			b.WriteString("    password: " + yamlStr(n.User.Password) + "\n")
			b.WriteString("    sni: " + yamlStr(n.SB.Domain) + "\n")
			if n.SB.ObfsPassword != "" {
				b.WriteString("    obfs: salamander\n")
				b.WriteString("    obfs-password: " + yamlStr(n.SB.ObfsPassword) + "\n")
			}
		case xray.ProtocolShadowsocks2022:
			key, err := xray.UserSSKey(n.User.SSKey, cfg.Method)
			if err != nil {
				return nil, fmt.Errorf("node %d: %w", n.ID, err)
			}
			b.WriteString("    type: ss\n")
			b.WriteString("    server: " + yamlStr(server) + "\n")
			b.WriteString("    port: " + strconv.Itoa(n.Port) + "\n")
			b.WriteString("    cipher: " + cfg.Method + "\n")
			b.WriteString("    password: " + yamlStr(key) + "\n")
			b.WriteString("    udp: true\n")
		default:
			return nil, fmt.Errorf("node %d: unsupported protocol %q", n.ID, n.Protocol)
		}
	}
	b.WriteString("proxy-groups:\n  - name: \"PROXY\"\n    type: select\n    proxies:\n")
	if len(names) == 0 {
		b.WriteString("      - DIRECT\n")
	}
	for _, name := range names {
		b.WriteString("      - " + yamlStr(name) + "\n")
	}
	b.WriteString("rules:\n")
	for _, cidr := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		b.WriteString("  - IP-CIDR," + cidr + ",DIRECT,no-resolve\n")
	}
	// Block WebRTC STUN/TURN ports to prevent public IP disclosure via WebRTC leak tests.
	for _, port := range []string{"3478", "5349", "19302", "19303", "19304", "19305", "19306", "19307", "19308", "19309"} {
		b.WriteString("  - DST-PORT," + port + ",REJECT\n")
	}
	if opts.BlockAds {
		b.WriteString("  - GEOSITE,category-ads-all,REJECT\n")
	}
	if code := strings.ToUpper(strings.TrimSpace(opts.DirectGeoIP)); len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' {
		b.WriteString("  - GEOIP," + code + ",DIRECT\n")
	}
	b.WriteString("  - MATCH,PROXY\n")
	return []byte(b.String()), nil
}

// renderXray builds an Xray client config (first outbound = active proxy) for routers: Keenetic/XKeen, OpenWrt/Nikki.
func renderXray(nodes []Node, opts RenderOptions) ([]byte, error) {
	names := NodeNames(nodes)
	outbounds := make([]map[string]any, 0, len(nodes)+1)
	for i, n := range nodes {
		cfg := n.Config
		host := n.Host
		if host == "" {
			host = cfg.Domain
		}
		tag := names[i]
		tlsHost := cfg.Domain
		if cfg.CDNHost != "" {
			tlsHost = cfg.CDNHost
		}
		tlsSettings := map[string]any{"serverName": tlsHost, "fingerprint": "chrome"}
		reality := func() map[string]any {
			return map[string]any{
				"show": false, "serverName": cfg.SNI, "fingerprint": "chrome",
				"publicKey": cfg.PublicKey, "shortId": shortID(cfg.ShortIDs), "spiderX": "/",
			}
		}
		var out map[string]any
		switch n.Protocol {
		case xray.ProtocolVLESSReality, xray.ProtocolVLESSXHTTPReality, xray.ProtocolVLESSXHTTPTLS, xray.ProtocolVLESSWSTLS:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			user := map[string]any{"id": n.User.UUID, "encryption": "none"}
			stream := map[string]any{}
			switch n.Protocol {
			case xray.ProtocolVLESSReality:
				flow := cfg.Flow
				if flow == "" {
					flow = xray.DefaultFlow
				}
				user["flow"] = flow
				stream = map[string]any{"network": "raw", "security": "reality", "realitySettings": reality()}
			case xray.ProtocolVLESSXHTTPReality:
				stream = map[string]any{
					"network": "xhttp", "security": "reality", "realitySettings": reality(),
					"xhttpSettings": map[string]any{"path": pathOr(cfg.Path, xray.DefaultXHTTPPath), "mode": modeOr(cfg.Mode)},
				}
			case xray.ProtocolVLESSXHTTPTLS:
				stream = map[string]any{
					"network": "xhttp", "security": "tls", "tlsSettings": tlsSettings,
					"xhttpSettings": map[string]any{"path": pathOr(cfg.Path, xray.DefaultXHTTPPath), "host": tlsHost, "mode": modeOr(cfg.Mode)},
				}
			case xray.ProtocolVLESSWSTLS:
				stream = map[string]any{
					"network": "ws", "security": "tls", "tlsSettings": tlsSettings,
					"wsSettings": map[string]any{"path": pathOr(cfg.Path, xray.DefaultWSPath), "headers": map[string]any{"Host": tlsHost}},
				}
			}
			out = map[string]any{
				"tag": tag, "protocol": "vless",
				"settings":       map[string]any{"vnext": []map[string]any{{"address": host, "port": n.Port, "users": []map[string]any{user}}}},
				"streamSettings": stream,
			}
		case xray.ProtocolTrojanGRPCTLS:
			if n.User.Password == "" {
				return nil, fmt.Errorf("node %d: user has no password", n.ID)
			}
			service := cfg.ServiceName
			if service == "" {
				service = "trojan"
			}
			out = map[string]any{
				"tag": tag, "protocol": "trojan",
				"settings": map[string]any{"servers": []map[string]any{{"address": host, "port": n.Port, "password": n.User.Password}}},
				"streamSettings": map[string]any{
					"network": "grpc", "security": "tls", "tlsSettings": tlsSettings,
					"grpcSettings": map[string]any{"serviceName": service},
				},
			}
		case xray.ProtocolVMessWSTLS:
			if n.User.UUID == "" {
				return nil, fmt.Errorf("node %d: user has no uuid", n.ID)
			}
			out = map[string]any{
				"tag": tag, "protocol": "vmess",
				"settings": map[string]any{"vnext": []map[string]any{{
					"address": host, "port": n.Port,
					"users": []map[string]any{{"id": n.User.UUID, "alterId": 0, "security": "auto"}},
				}}},
				"streamSettings": map[string]any{
					"network": "ws", "security": "tls", "tlsSettings": tlsSettings,
					"wsSettings": map[string]any{"path": pathOr(cfg.Path, xray.DefaultWSPath), "headers": map[string]any{"Host": cfg.Domain}},
				},
			}
		case xray.ProtocolShadowsocks2022:
			key, err := xray.UserSSKey(n.User.SSKey, cfg.Method)
			if err != nil {
				return nil, fmt.Errorf("node %d: %w", n.ID, err)
			}
			out = map[string]any{
				"tag": tag, "protocol": "shadowsocks",
				"settings": map[string]any{"servers": []map[string]any{{"address": host, "port": n.Port, "method": cfg.Method, "password": key}}},
			}
		case singbox.ProtocolTUICV5, singbox.ProtocolHysteria2, singbox.ProtocolNaive, mtg.ProtocolMTProto, mita.ProtocolMieru:
			// Xray-core has no TUIC/Hysteria2/NaiveProxy/MTProto/Mieru server; these nodes exist only in URI/client profiles.
			continue
		default:
			return nil, fmt.Errorf("node %d: unsupported protocol %q", n.ID, n.Protocol)
		}
		outbounds = append(outbounds, out)
	}
	outbounds = append(outbounds, map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}})
	outbounds = append(outbounds, map[string]any{"tag": "block", "protocol": "blackhole", "settings": map[string]any{}})
	rules := []map[string]any{{
		"type": "field", "outboundTag": "direct",
		"ip": []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"},
	}, {
		// Block WebRTC STUN/TURN UDP traffic to prevent public IP disclosure via WebRTC leaks.
		"type": "field", "outboundTag": "block", "network": "udp", "port": "3478,5349,19302-19309",
	}}
	domainStrategy := "AsIs"
	if opts.BlockAds {
		rules = append(rules, map[string]any{
			"type": "field", "outboundTag": "block", "domain": []string{"geosite:category-ads-all"},
		})
	}
	if code := strings.ToLower(strings.TrimSpace(opts.DirectGeoIP)); len(code) == 2 && code[0] >= 'a' && code[0] <= 'z' && code[1] >= 'a' && code[1] <= 'z' {
		rules = append(rules, map[string]any{
			"type": "field", "outboundTag": "direct", "ip": []string{"geoip:" + code},
		})
		domainStrategy = "IPIfNonMatch"
	}
	config := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []map[string]any{
			{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": true}},
			{"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": map[string]any{}},
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": domainStrategy,
			"rules":          rules,
		},
	}
	body, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}
