package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"nori/internal/awg"
	"nori/internal/mita"
	"nori/internal/models"
	"nori/internal/mtg"
	"nori/internal/singbox"
	"nori/internal/xray"
)

var ErrNotFound = errors.New("запись не найдена")

type InboundInput struct {
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	Port       int    `json:"port"`
	Enabled    *bool  `json:"enabled,omitempty"`
	UpMbps     int    `json:"up_mbps,omitempty"`
	DownMbps   int    `json:"down_mbps,omitempty"`
	Congestion string `json:"congestion,omitempty"`
	Transport  string `json:"transport,omitempty"` // mieru: both | tcp | udp
	Address    string `json:"address,omitempty"`   // AmneziaWG server CIDR (optional; auto-assigned)
	CDNHost    string `json:"cdn_host,omitempty"`
	CDNPort    int    `json:"cdn_port,omitempty"`
	xray.InboundOptions
}

type InboundUpdate struct {
	Name    *string `json:"name,omitempty"`
	Port    *int    `json:"port,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}

type InboundView struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Protocol    string    `json:"protocol"`
	Port        int       `json:"port"`
	Enabled     bool      `json:"enabled"`
	Flow        string    `json:"flow,omitempty"`
	SNI         string    `json:"sni,omitempty"`
	Dest        string    `json:"dest,omitempty"`
	Path        string    `json:"path,omitempty"`
	Domain      string    `json:"domain,omitempty"`
	Method      string    `json:"method,omitempty"`
	ServiceName string    `json:"service_name,omitempty"`
	UpMbps      int       `json:"up_mbps,omitempty"`
	DownMbps    int       `json:"down_mbps,omitempty"`
	Congestion  string    `json:"congestion,omitempty"`
	Transport   string    `json:"transport,omitempty"`
	Address     string    `json:"address,omitempty"`
	CDNHost     string    `json:"cdn_host,omitempty"`
	CDNPort     int       `json:"cdn_port,omitempty"`
	TrafficUp   int64     `json:"traffic_up"`
	TrafficDown int64     `json:"traffic_down"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func ToInboundView(ib models.Inbound) InboundView {
	v := InboundView{
		ID: ib.ID, Name: ib.Name, Protocol: ib.Protocol, Port: ib.Port, Enabled: ib.Enabled,
		TrafficUp: ib.TrafficUp, TrafficDown: ib.TrafficDown,
		CreatedAt: ib.CreatedAt, UpdatedAt: ib.UpdatedAt,
	}
	if mtg.ValidProtocol(ib.Protocol) {
		mc, _ := mtg.DecodeConfig(ib.Config)
		v.Domain = mc.Domain
		return v
	}
	if awg.ValidProtocol(ib.Protocol) {
		ac, _ := awg.DecodeConfig(ib.Config)
		v.Address = ac.Address
		return v
	}
	if mita.ValidProtocol(ib.Protocol) {
		mc, _ := mita.DecodeConfig(ib.Config)
		v.Transport = mc.Transport
		if v.Transport == "" {
			v.Transport = mita.TransportBoth
		}
		return v
	}
	if singbox.ValidProtocol(ib.Protocol) {
		sc, _ := singbox.DecodeConfig(ib.Config)
		v.Domain = sc.Domain
		v.Address = sc.Address
		v.UpMbps, v.DownMbps, v.Congestion = sc.UpMbps, sc.DownMbps, sc.Congestion
		return v
	}
	cfg, _ := xray.DecodeInboundConfig(ib.Config)
	v.Flow, v.SNI, v.Dest, v.Path, v.Domain, v.Method, v.ServiceName = cfg.Flow, cfg.SNI, cfg.Dest, cfg.Path, cfg.Domain, cfg.Method, cfg.ServiceName
	v.CDNHost, v.CDNPort = cfg.CDNHost, cfg.CDNPort
	return v
}

func (s *Service) ListInbounds() ([]InboundView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadInboundsLocked()
	if err != nil {
		return nil, err
	}
	out := make([]InboundView, 0, len(all))
	for _, ib := range all {
		out = append(out, ToInboundView(ib))
	}
	return out, nil
}

func (s *Service) certDomainExistsLocked(domain string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM certificates WHERE domain = ?`, domain).Scan(&n)
	return n > 0
}

// checkPortFreeLocked rejects a port already used by another inbound across all cores,
// and ports occupied by the panel itself when panel HTTPS is enabled.
func (s *Service) checkPortFreeLocked(port int, exceptID int64) error {
	if domain, _, _, err := s.PanelTLS(); err == nil && domain != "" && (port == 443 || port == 80) {
		return fmt.Errorf("порт %d занят HTTPS-панелью/HTTP-редиректом (домен %s); выберите другой порт, например 8443", port, domain)
	}
	all, err := s.loadInboundsLocked()
	if err != nil {
		return err
	}
	for _, ib := range all {
		if ib.ID != exceptID && ib.Port == port {
			return fmt.Errorf("port %d already used by inbound %q", port, ib.Name)
		}
	}
	return nil
}

func (s *Service) CreateInbound(ctx context.Context, in InboundInput) (*InboundView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New("укажите название")
	}
	isSB := singbox.ValidProtocol(in.Protocol)
	isMTG := mtg.ValidProtocol(in.Protocol)
	isMita := mita.ValidProtocol(in.Protocol)
	isAWG := awg.ValidProtocol(in.Protocol)
	if !xray.ValidProtocol(in.Protocol) && !isSB && !isMTG && !isMita && !isAWG {
		return nil, fmt.Errorf("неизвестный протокол %q", in.Protocol)
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, errors.New("порт должен быть от 1 до 65535")
	}
	if err := s.checkPortFreeLocked(in.Port, 0); err != nil {
		return nil, err
	}
	var raw, domain string
	if isAWG {
		address := strings.TrimSpace(in.Address)
		if address == "" {
			existing, lerr := s.loadInboundsLocked()
			if lerr != nil {
				return nil, lerr
			}
			var used []string
			for _, ib := range existing {
				if awg.ValidProtocol(ib.Protocol) {
					if ac, derr := awg.DecodeConfig(ib.Config); derr == nil {
						used = append(used, ac.Address)
					}
				}
			}
			next, nerr := awg.NextSubnet(used)
			if nerr != nil {
				return nil, nerr
			}
			address = next
		}
		ac, err := awg.BuildInboundConfig(in.Protocol, awg.InboundOptions{Address: address})
		if err != nil {
			return nil, err
		}
		if raw, err = awg.EncodeConfig(ac); err != nil {
			return nil, err
		}
	} else if isMita {
		if !s.cores.Installed("mita") {
			return nil, ErrMitaMissing
		}
		mc, err := mita.BuildInboundConfig(mita.InboundOptions{Transport: in.Transport})
		if err != nil {
			return nil, err
		}
		if raw, err = mita.EncodeConfig(mc); err != nil {
			return nil, err
		}
	} else if isMTG {
		if !s.cores.Installed("mtg") {
			return nil, ErrMTGMissing
		}
		mc, err := mtg.BuildInboundConfig(mtg.InboundOptions{Domain: in.Domain})
		if err != nil {
			return nil, err
		}
		if raw, err = mtg.EncodeConfig(mc); err != nil {
			return nil, err
		}
	} else if isSB {
		if !s.cores.Installed("sing-box") {
			return nil, ErrSingBoxMissing
		}
		if in.Protocol == singbox.ProtocolMASQUE && !singboxVersionSupportsMASQUE(s.cores.Version("sing-box")) {
			return nil, errors.New("для MASQUE нужен sing-box 1.15+ (обновите ядро: nori core install sing-box)")
		}
		address := strings.TrimSpace(in.Address)
		if in.Protocol == singbox.ProtocolMASQUE && address == "" {
			existing, lerr := s.loadInboundsLocked()
			if lerr != nil {
				return nil, lerr
			}
			var used []string
			for _, ib := range existing {
				if ib.Protocol == singbox.ProtocolMASQUE {
					if sc0, derr := singbox.DecodeConfig(ib.Config); derr == nil {
						used = append(used, sc0.Address)
					}
				}
			}
			next, nerr := singbox.NextMASQUESubnet(used)
			if nerr != nil {
				return nil, nerr
			}
			address = next
		}
		sc, err := singbox.BuildInboundConfig(in.Protocol, singbox.InboundOptions{
			Domain: in.Domain, UpMbps: in.UpMbps, DownMbps: in.DownMbps, Congestion: in.Congestion,
			Address: address,
		})
		if err != nil {
			return nil, err
		}
		if raw, err = singbox.EncodeConfig(sc); err != nil {
			return nil, err
		}
		domain = sc.Domain
	} else {
		if !s.cores.Installed("xray") {
			return nil, ErrCoreMissing
		}
		opts := in.InboundOptions
		if in.CDNHost != "" {
			opts.CDNHost = in.CDNHost
		}
		if in.CDNPort != 0 {
			opts.CDNPort = in.CDNPort
		}
		cfg, err := xray.BuildInboundConfig(in.Protocol, opts)
		if err != nil {
			return nil, err
		}
		if raw, err = xray.EncodeInboundConfig(cfg); err != nil {
			return nil, err
		}
		domain = cfg.Domain
	}
	if (isSB || xray.UsesCertificate(in.Protocol)) && !s.certDomainExistsLocked(domain) {
		return nil, fmt.Errorf("для домена %q не выпущен сертификат", domain)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	now := ts(time.Now())
	res, err := s.db.Exec(`INSERT INTO inbounds(name, protocol, port, enabled, config, created_at, updated_at) VALUES(?,?,?,?,?,?,?)`,
		name, in.Protocol, in.Port, boolInt(enabled), raw, now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := s.applyXrayLocked(ctx); err != nil {
		_, _ = s.db.Exec(`DELETE FROM inbounds WHERE id = ?`, id)
		return nil, err
	}
	ib, err := s.loadInboundLocked(id)
	if err != nil {
		return nil, err
	}
	syncInboundFirewall(*ib)
	v := ToInboundView(*ib)
	return &v, nil
}

func (s *Service) UpdateInbound(ctx context.Context, id int64, upd InboundUpdate) (*InboundView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadInboundLocked(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	next := *old
	if upd.Name != nil {
		name := strings.TrimSpace(*upd.Name)
		if name == "" {
			return nil, errors.New("укажите название")
		}
		next.Name = name
	}
	if upd.Port != nil {
		if *upd.Port < 1 || *upd.Port > 65535 {
			return nil, errors.New("порт должен быть от 1 до 65535")
		}
		if *upd.Port != old.Port {
			if err := s.checkPortFreeLocked(*upd.Port, id); err != nil {
				return nil, err
			}
		}
		next.Port = *upd.Port
	}
	if upd.Enabled != nil {
		next.Enabled = *upd.Enabled
	}
	_, err = s.db.Exec(`UPDATE inbounds SET name = ?, port = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		next.Name, next.Port, boolInt(next.Enabled), ts(time.Now()), id)
	if err != nil {
		return nil, err
	}
	if err := s.applyXrayLocked(ctx); err != nil {
		_ = s.restoreInboundLocked(old)
		_ = s.applyXrayLocked(ctx) // best effort to restore the running state
		return nil, err
	}
	ib, err := s.loadInboundLocked(id)
	if err != nil {
		return nil, err
	}
	if old.Port != next.Port {
		oldTCPUDP := *old
		oldTCPUDP.Enabled = false
		syncInboundFirewall(oldTCPUDP)
	}
	syncInboundFirewall(*ib)
	v := ToInboundView(*ib)
	return &v, nil
}

func (s *Service) DeleteInbound(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadInboundLocked(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM inbounds WHERE id = ?`, id); err != nil {
		return err
	}
	if err := s.applyXrayLocked(ctx); err != nil {
		_ = s.insertInboundLocked(old)
		_ = s.applyXrayLocked(ctx)
		return err
	}
	closed := *old
	closed.Enabled = false
	syncInboundFirewall(closed)
	return nil
}

func (s *Service) restoreInboundLocked(old *models.Inbound) error {
	_, err := s.db.Exec(`UPDATE inbounds SET name = ?, protocol = ?, port = ?, enabled = ?, config = ?, traffic_up = ?, traffic_down = ?, created_at = ?, updated_at = ? WHERE id = ?`,
		old.Name, old.Protocol, old.Port, boolInt(old.Enabled), old.Config, old.TrafficUp, old.TrafficDown, ts(old.CreatedAt), ts(old.UpdatedAt), old.ID)
	return err
}

func (s *Service) insertInboundLocked(old *models.Inbound) error {
	_, err := s.db.Exec(`INSERT INTO inbounds(id, name, protocol, port, enabled, config, traffic_up, traffic_down, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		old.ID, old.Name, old.Protocol, old.Port, boolInt(old.Enabled), old.Config, old.TrafficUp, old.TrafficDown, ts(old.CreatedAt), ts(old.UpdatedAt))
	return err
}
