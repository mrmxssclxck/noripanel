package panel

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"nori/internal/awg"
	"nori/internal/mita"
	"nori/internal/mtg"
	"nori/internal/singbox"
	"nori/internal/xray"
)

// Network functions are variables so tests can stub them.
var (
	dialTCP = func(addr string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, timeout)
	}
	dialTLS = func(addr, serverName string, timeout time.Duration) (net.Conn, error) {
		d := &net.Dialer{Timeout: timeout}
		return tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
	}
	lookupHost = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
)

type CheckResult struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	OK        bool      `json:"ok"`
	Detail    string    `json:"detail"`
	CheckedAt time.Time `json:"checked_at"`
}

func (s *Service) CheckHistory(limit int) ([]CheckResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, kind, target, ok, detail, checked_at FROM check_results ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CheckResult{}
	for rows.Next() {
		var r CheckResult
		var ok int
		var checked string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Target, &ok, &r.Detail, &checked); err != nil {
			return nil, err
		}
		r.OK = ok != 0
		r.CheckedAt, _ = time.Parse(time.RFC3339, checked)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClearChecks removes all stored check history.
func (s *Service) ClearChecks() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM check_results`)
	return err
}

func shortErr(err error) string {
	msg := err.Error()
	if len(msg) > 220 {
		msg = msg[:220] + "…"
	}
	return msg
}

// RunChecks tests enabled inbounds: TCP reachability, TLS certificate chain, REALITY SNI,
// and DNS resolution for sing-box UDP protocols. Results are stored in check_results.
func (s *Service) RunChecks(ctx context.Context) ([]CheckResult, error) {
	s.mu.Lock()
	inbounds, err := s.enabledInboundsLocked()
	serverAddr := s.serverAddressLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	results := make([]CheckResult, 0)
	add := func(kind, target string, ok bool, detail string) {
		results = append(results, CheckResult{Kind: kind, Target: target, OK: ok, Detail: detail, CheckedAt: now})
	}

	for _, ib := range inbounds {
		if ctx.Err() != nil {
			break
		}
		if singbox.ValidProtocol(ib.Protocol) {
			sc, err := singbox.DecodeConfig(ib.Config)
			if err != nil {
				continue
			}
			if ib.Protocol == singbox.ProtocolNaive || ib.Protocol == singbox.ProtocolMASQUE {
				// NaiveProxy and MASQUE expose TLS on TCP (MASQUE also serves HTTP/3 on UDP).
				host := serverAddr
				if sc.Domain != "" {
					host = sc.Domain
				}
				if host == "" {
					add("port", ib.Name, false, "не задан адрес сервера для подписок (вкладка «Пользователи»)")
					continue
				}
				target := net.JoinHostPort(host, strconv.Itoa(ib.Port))
				conn, derr := dialTCP(target, 5*time.Second)
				if derr != nil {
					add("port", target, false, shortErr(derr))
					continue
				}
				conn.Close()
				add("port", target, true, "TCP-порт доступен")
				tconn, terr := dialTLS(target, sc.Domain, 7*time.Second)
				if terr != nil {
					add("tls", sc.Domain, false, shortErr(terr))
				} else {
					tconn.Close()
					add("tls", sc.Domain, true, "TLS-соединение установлено")
				}
				continue
			}
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, lerr := lookupHost(lctx, sc.Domain)
			cancel()
			if lerr != nil {
				add("dns", sc.Domain, false, shortErr(lerr))
			} else {
				add("dns", sc.Domain, true, fmt.Sprintf("%s → UDP-порт %d (проверьте, что UDP открыт в файрволе); A/AAAA: %s", sc.Domain, ib.Port, strings.Join(ips, ", ")))
			}
			continue
		}

		if awg.ValidProtocol(ib.Protocol) {
			if serverAddr == "" {
				add("port", ib.Name, false, "не задан адрес сервера для подписок (вкладка «Пользователи»)")
				continue
			}
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, lerr := lookupHost(lctx, serverAddr)
			cancel()
			if lerr != nil {
				add("dns", serverAddr, false, shortErr(lerr))
			} else {
				add("dns", serverAddr, true, fmt.Sprintf("%s → UDP-порт %d (проверьте, что UDP открыт в файрволе); A/AAAA: %s", serverAddr, ib.Port, strings.Join(ips, ", ")))
			}
			continue
		}
		if mita.ValidProtocol(ib.Protocol) {
			if serverAddr == "" {
				add("port", ib.Name, false, "не задан адрес сервера для подписок (вкладка «Пользователи»)")
				continue
			}
			mc, _ := mita.DecodeConfig(ib.Config)
			protos := mita.TransportProtocols(mc.Transport)
			tcp := false
			for _, p := range protos {
				if p == "TCP" {
					tcp = true
				}
			}
			target := net.JoinHostPort(serverAddr, strconv.Itoa(ib.Port))
			if !tcp {
				lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				ips, lerr := lookupHost(lctx, serverAddr)
				cancel()
				if lerr != nil {
					add("dns", serverAddr, false, shortErr(lerr))
				} else {
					add("dns", serverAddr, true, fmt.Sprintf("%s → UDP-порт %d (проверьте, что UDP открыт в файрволе); A/AAAA: %s", serverAddr, ib.Port, strings.Join(ips, ", ")))
				}
				continue
			}
			conn, derr := dialTCP(target, 5*time.Second)
			if derr != nil {
				add("port", target, false, shortErr(derr))
			} else {
				conn.Close()
				add("port", target, true, "TCP-порт доступен; для UDP проверьте файрвол отдельно")
			}
			continue
		}
		if mtg.ValidProtocol(ib.Protocol) {
			// The FakeTLS domain is a disguise, not the server address; check the real server port.
			if serverAddr == "" {
				add("port", ib.Name, false, "не задан адрес сервера для подписок (вкладка «Пользователи»)")
				continue
			}
			target := net.JoinHostPort(serverAddr, strconv.Itoa(ib.Port))
			conn, derr := dialTCP(target, 5*time.Second)
			if derr != nil {
				add("port", target, false, shortErr(derr))
			} else {
				conn.Close()
				add("port", target, true, "TCP-порт доступен")
			}
			continue
		}

		cfg, err := xray.DecodeInboundConfig(ib.Config)
		if err != nil {
			continue
		}
		host := serverAddr
		if cfg.Domain != "" {
			host = cfg.Domain
		}
		if host == "" {
			add("port", ib.Name, false, "не задан адрес сервера для подписок (вкладка «Пользователи»)")
			continue
		}
		target := net.JoinHostPort(host, strconv.Itoa(ib.Port))
		conn, derr := dialTCP(target, 5*time.Second)
		portOK := derr == nil
		if portOK {
			conn.Close()
			add("port", target, true, "TCP-порт доступен")
		} else {
			add("port", target, false, shortErr(derr))
		}

		if xray.UsesCertificate(ib.Protocol) && portOK {
			tconn, terr := dialTLS(target, cfg.Domain, 7*time.Second)
			if terr != nil {
				add("tls", cfg.Domain, false, shortErr(terr))
			} else {
				detail := "TLS-соединение установлено"
				if tc, ok := tconn.(*tls.Conn); ok {
					if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
						detail = fmt.Sprintf("сертификат валиден до %s", certs[0].NotAfter.Format("2006-01-02"))
					}
				}
				tconn.Close()
				add("tls", cfg.Domain, true, detail)
			}
		}

		if ib.Protocol == xray.ProtocolVLESSReality || ib.Protocol == xray.ProtocolVLESSXHTTPReality {
			sni := cfg.SNI
			dest := cfg.Dest
			if dest == "" {
				dest = sni + ":443"
			}
			sconn, serr := dialTLS(dest, sni, 7*time.Second)
			if serr != nil {
				add("reality-sni", sni, false, shortErr(serr))
			} else {
				sconn.Close()
				add("reality-sni", sni, true, "SNI доступен для маскировки")
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	nowStr := ts(now)
	for i := range results {
		detail := results[i].Detail
		if len(detail) > 500 {
			detail = detail[:500]
		}
		res, err := s.db.Exec(`INSERT INTO check_results(kind, target, ok, detail, checked_at) VALUES(?,?,?,?,?)`,
			results[i].Kind, results[i].Target, boolInt(results[i].OK), detail, nowStr)
		if err != nil {
			return nil, err
		}
		results[i].ID, _ = res.LastInsertId()
	}
	return results, nil
}
