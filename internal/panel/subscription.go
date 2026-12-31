package panel

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"

	"nori/internal/awg"
	"nori/internal/mita"
	"nori/internal/models"
	"nori/internal/mtg"
	"nori/internal/singbox"
	"nori/internal/sub"
	"nori/internal/xray"
)

const SettingServerAddress = "server_address"

var (
	ErrSubNotFound = errors.New("subscription not found")
	ErrSubInactive = errors.New("subscription is not active")
)

type SubscriptionSettings struct {
	ServerAddress string `json:"server_address"`
	CountryCode   string `json:"country_code"`
	CountryFlag   string `json:"country_flag"`
}

func validateServerAddress(addr string) error {
	if addr == "" {
		return nil
	}
	if strings.ContainsAny(addr, " \t\r\n/\\") || strings.Contains(addr, "://") {
		return errors.New("укажите только домен или IP без схемы и пути")
	}
	if strings.Contains(addr, ":") && net.ParseIP(addr) == nil {
		return errors.New("укажите домен или IP без порта")
	}
	return nil
}

func (s *Service) serverAddressLocked() string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingServerAddress).Scan(&v)
	return strings.TrimSpace(v)
}

func (s *Service) SubscriptionSettings() SubscriptionSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := s.serverCountryLocked()
	return SubscriptionSettings{
		ServerAddress: s.serverAddressLocked(),
		CountryCode:   code,
		CountryFlag:   flagEmoji(code),
	}
}

// SaveServerCountry sets the country code used for the flag prefix in subscription node names.
// An empty code clears the override and triggers automatic detection from the public IP.
func (s *Service) SaveServerCountry(code string) error {
	code = strings.ToLower(strings.TrimSpace(code))
	if code != "" && !geoCodeRe.MatchString(code) {
		return errors.New("код страны должен состоять из двух латинских букв (например, fi)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if code == "" {
		if _, err := s.db.Exec(`DELETE FROM settings WHERE key = ?`, SettingServerCountry); err != nil {
			return err
		}
		go s.EnsureServerCountry(context.Background())
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingServerCountry, code)
	return err
}

func (s *Service) SaveSubscriptionSettings(addr string) error {
	addr = strings.TrimSpace(addr)
	if err := validateServerAddress(addr); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingServerAddress, addr)
	return err
}

// subscriptionNodesLocked builds client nodes for enabled inbounds of a user.
// Host priority: inbound TLS domain, subscription server address, request host.
func (s *Service) subscriptionNodesLocked(u models.User, fallbackHost string) ([]sub.Node, error) {
	inbounds, err := s.enabledInboundsLocked()
	if err != nil {
		return nil, err
	}
	serverAddr := s.serverAddressLocked()
	entryHost := s.entryHostLocked()
	var nodes []sub.Node
	for _, ib := range inbounds {
		// Embedded AmneziaWG inbounds are exposed as .conf/Mihomo links in UserLinks, not as subscription nodes.
		if awg.ValidProtocol(ib.Protocol) {
			continue
		}
		// MASQUE inbounds are exposed as ready-made sing-box client JSON configs in UserLinks.
		if ib.Protocol == singbox.ProtocolMASQUE {
			continue
		}
		if mita.ValidProtocol(ib.Protocol) {
			mc, err := mita.DecodeConfig(ib.Config)
			if err != nil {
				continue
			}
			host := entryHost
			if host == "" {
				host = serverAddr
			}
			if host == "" {
				host = fallbackHost
			}
			if host == "" {
				continue
			}
			nodes = append(nodes, sub.Node{
				ID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Host: host, Port: ib.Port, Mita: mc, User: u,
			})
			continue
		}
		if mtg.ValidProtocol(ib.Protocol) {
			mc, err := mtg.DecodeConfig(ib.Config)
			if err != nil {
				continue
			}
			// The FakeTLS domain is only a disguise; Telegram clients connect to the server address itself.
			host := entryHost
			if host == "" {
				host = serverAddr
			}
			if host == "" {
				host = fallbackHost
			}
			if host == "" {
				continue
			}
			nodes = append(nodes, sub.Node{
				ID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Host: host, Port: ib.Port, MTG: mc, User: u,
			})
			continue
		}
		if singbox.ValidProtocol(ib.Protocol) {
			sc, err := singbox.DecodeConfig(ib.Config)
			if err != nil {
				continue
			}
			host := entryHost
			if host == "" {
				host = serverAddr
				if sc.Domain != "" {
					host = sc.Domain
				}
			}
			if host == "" {
				host = fallbackHost
			}
			if host == "" {
				continue
			}
			nodes = append(nodes, sub.Node{
				ID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Host: host, Port: ib.Port, SB: sc, User: u,
			})
			continue
		}
		cfg, err := xray.DecodeInboundConfig(ib.Config)
		if err != nil {
			continue
		}
		host := entryHost
		port := ib.Port
		if cfg.CDNHost != "" {
			// CDN mode: clients connect to the CDN edge hostname/port, origin stays on VPS.
			host = cfg.CDNHost
			port = cfg.CDNPort
			if port == 0 {
				port = 443
			}
		}
		if host == "" {
			host = serverAddr
			if cfg.Domain != "" {
				host = cfg.Domain
			}
		}
		if host == "" {
			host = fallbackHost
		}
		if host == "" {
			continue
		}
		nodes = append(nodes, sub.Node{
			ID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Host: host, Port: port, Config: cfg, User: u,
		})
	}
	// Prefix subscription node names with the flag of the country where this server is deployed,
	// so clients like Happ and Hiddify show it in the node list.
	if flag := flagEmoji(s.serverCountryLocked()); flag != "" {
		for i := range nodes {
			if !strings.HasPrefix(nodes[i].Name, flag) {
				nodes[i].Name = flag + " " + nodes[i].Name
			}
		}
	}
	return nodes, nil
}

// Subscription renders the subscription payload for a user token.
func (s *Service) Subscription(token, format, fallbackHost string) (*sub.Result, *models.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE token = ?`, strings.TrimSpace(token)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrSubNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if !xray.ActiveUser(u, time.Now()) {
		return nil, &u, ErrSubInactive
	}
	nodes, err := s.subscriptionNodesLocked(u, fallbackHost)
	if err != nil {
		return nil, nil, err
	}
	res, err := sub.RenderWithOptions(format, nodes, sub.RenderOptions{
		DirectGeoIP: s.effectiveDirectGeoIPLocked(),
		BlockAds:    s.blockAdsLocked(),
	})
	if err != nil {
		return nil, nil, err
	}
	return res, &u, nil
}

type UserLinkView struct {
	NodeID   int64  `json:"node_id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	URI      string `json:"uri"`
	QR       string `json:"qr"`
	Mihomo   string `json:"mihomo,omitempty"`
}

type UserLinksView struct {
	UserID           int64          `json:"user_id"`
	UserName         string         `json:"user_name"`
	Active           bool           `json:"active"`
	SubscriptionPath string         `json:"subscription_path"`
	SubscriptionURL  string         `json:"subscription_url"`
	SubscriptionQR   string         `json:"subscription_qr,omitempty"`
	Links            []UserLinkView `json:"links"`
}

// DownloadFile is a ready-to-send config attachment.
type DownloadFile struct {
	Filename    string
	ContentType string
	Data        []byte
}

func sanitizeDownloadName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer("/", "_", "\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_", "\r", "", "\n", "", "\t", "-").Replace(s)
	s = strings.Join(strings.Fields(s), "-")
	if s == "" {
		return "config"
	}
	return s
}

// UserConfigFile returns a downloadable config attachment for a user's inbound link.
// format "mihomo" (or "yaml") selects the Mihomo YAML snippet; otherwise AmneziaWG is
// served as .conf and MASQUE as .json.
func (s *Service) UserConfigFile(id, nodeID int64, fallbackHost, format string) (*DownloadFile, error) {
	view, err := s.UserLinks(id, fallbackHost, "")
	if err != nil {
		return nil, err
	}
	for _, l := range view.Links {
		if l.NodeID != nodeID {
			continue
		}
		base := sanitizeDownloadName(view.UserName + "-" + l.Name)
		f := strings.ToLower(strings.TrimSpace(format))
		if f == "mihomo" || f == "yaml" {
			if l.Mihomo == "" {
				return nil, errors.New("Mihomo-конфиг недоступен для этого узла")
			}
			return &DownloadFile{Filename: base + ".yaml", ContentType: "application/octet-stream", Data: []byte(l.Mihomo)}, nil
		}
		switch l.Protocol {
		case awg.ProtocolAmneziaWG, awg.ProtocolAmneziaWG31:
			return &DownloadFile{Filename: base + ".conf", ContentType: "application/octet-stream", Data: []byte(l.URI)}, nil
		case singbox.ProtocolMASQUE:
			return &DownloadFile{Filename: base + ".json", ContentType: "application/json;charset=utf-8", Data: []byte(l.URI)}, nil
		default:
			return nil, errors.New("скачивание конфига доступно для AmneziaWG, MASQUE и Mihomo")
		}
	}
	return nil, ErrNotFound
}

// UserLinks returns share URIs, QR codes and the subscription URL for a user.
func (s *Service) UserLinks(id int64, fallbackHost, origin string) (*UserLinksView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.loadUserLocked(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	nodes, err := s.subscriptionNodesLocked(*u, fallbackHost)
	if err != nil {
		return nil, err
	}
	links, err := sub.Links(nodes)
	if err != nil {
		return nil, err
	}
	view := &UserLinksView{
		UserID: u.ID, UserName: u.Name, Active: xray.ActiveUser(*u, time.Now()),
		SubscriptionPath: "/sub/" + u.Token,
		Links:            make([]UserLinkView, 0, len(links)),
	}
	if origin != "" {
		view.SubscriptionURL = strings.TrimRight(origin, "/") + view.SubscriptionPath
	}
	if view.SubscriptionURL != "" {
		if qr, qrErr := sub.QRDataURL(view.SubscriptionURL); qrErr == nil {
			view.SubscriptionQR = qr
		}
	}
	for _, l := range links {
		qr, err := sub.QRDataURL(l.URI)
		if err != nil {
			return nil, err
		}
		view.Links = append(view.Links, UserLinkView{
			NodeID: l.NodeID, Name: l.Name, Protocol: l.Protocol, Host: l.Host, Port: l.Port, URI: l.URI, QR: qr,
		})
	}
	// Embedded AmneziaWG inbounds are exposed as .conf files (+ QR and a Mihomo wireguard snippet).
	inbounds, err := s.enabledInboundsLocked()
	if err != nil {
		return nil, err
	}
	serverAddr := s.serverAddressLocked()
	entryHost := s.entryHostLocked()
	secret, secretErr := base64.StdEncoding.DecodeString(u.SSKey)
	for _, ib := range inbounds {
		if !awg.ValidProtocol(ib.Protocol) || secretErr != nil || len(secret) < 32 {
			continue
		}
		cfg, err := awg.DecodeConfig(ib.Config)
		if err != nil {
			continue
		}
		host := entryHost
		if host == "" {
			host = serverAddr
		}
		if host == "" {
			host = fallbackHost
		}
		if host == "" {
			continue
		}
		clientIP, err := awg.ClientIP(cfg.Address, u.ID)
		if err != nil {
			continue
		}
		priv, _, psk, err := awg.DerivePeerKeys(secret[:32], ib.ID, u.ID)
		if err != nil {
			continue
		}
		conf, err := awg.ClientConfig(cfg, host, ib.Port, clientIP, priv, psk)
		if err != nil {
			continue
		}
		mihomo, err := awg.MihomoYAML(ib.Name, host, ib.Port, cfg, clientIP, priv, psk)
		if err != nil {
			continue
		}
		qr, err := sub.QRDataURL(conf)
		if err != nil {
			return nil, err
		}
		view.Links = append(view.Links, UserLinkView{
			NodeID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Host: host, Port: ib.Port,
			URI: conf, QR: qr, Mihomo: mihomo,
		})
	}
	// MASQUE client JSON configs (sing-box 1.15+ endpoint masque-client).
	for _, ib := range inbounds {
		if ib.Protocol != singbox.ProtocolMASQUE {
			continue
		}
		sc, err := singbox.DecodeConfig(ib.Config)
		if err != nil {
			continue
		}
		host := entryHost
		if host == "" {
			host = sc.Domain
			if host == "" {
				host = serverAddr
			}
		}
		if host == "" {
			host = fallbackHost
		}
		if host == "" || u.Password == "" {
			continue
		}
		clientJSON, err := singbox.ClientConfig(sc, host, ib.Port, singbox.Email(*u), u.Password)
		if err != nil {
			continue
		}
		qr, err := sub.QRDataURL(string(clientJSON))
		if err != nil {
			return nil, err
		}
		view.Links = append(view.Links, UserLinkView{
			NodeID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Host: host, Port: ib.Port,
			URI: string(clientJSON), QR: qr,
		})
	}
	return view, nil
}
