package panel

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"nori/internal/awg"
	"nori/internal/singbox"
)

// CascadePortStatus is the probe result for one relayed inbound port.
type CascadePortStatus struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"` // "tcp" or "udp"
	Checked   bool   `json:"checked"`  // UDP ports cannot be probed over TCP
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
}

// CascadeStatus is the live state of the RU entry relay shown on the dashboard.
type CascadeStatus struct {
	Configured     bool                `json:"configured"`
	EntryHost      string              `json:"entry_host"`
	EntrySSHPort   int                 `json:"entry_ssh_port"`
	TargetHost     string              `json:"target_host"`
	SSH            bool                `json:"ssh"`
	Active         bool                `json:"active"`
	SSHConnections int                 `json:"ssh_connections"`
	AgentListening bool                `json:"agent_listening"`
	AgentAddr      string              `json:"agent_addr"`
	Ports          []CascadePortStatus `json:"ports"`
	CheckedAt      string              `json:"checked_at"`
}

func udpOnlyProtocol(protocol string) bool {
	switch protocol {
	case singbox.ProtocolHysteria2, singbox.ProtocolTUICV5, singbox.ProtocolMASQUE,
		awg.ProtocolAmneziaWG, awg.ProtocolAmneziaWG31:
		return true
	}
	return false
}

// CascadeStatus probes the configured RU entry node and reports whether the tunnel works.
func (s *Service) CascadeStatus(ctx context.Context) CascadeStatus {
	s.mu.Lock()
	cs := s.cascadeSettingsLocked()
	inbounds, _ := s.enabledInboundsLocked()
	s.mu.Unlock()

	out := CascadeStatus{
		Configured:   cs.EntryHost != "",
		EntryHost:    cs.EntryHost,
		EntrySSHPort: cs.EntrySSHPort,
		TargetHost:   cs.TargetHost,
		SSH:          cs.SSH,
		AgentAddr:    relayAgentAddr,
		Ports:        []CascadePortStatus{},
		CheckedAt:    time.Now().Format(time.RFC3339),
	}
	if !out.Configured {
		return out
	}

	udpPorts := map[int]bool{}
	for _, ib := range inbounds {
		if ib.Port > 0 && udpOnlyProtocol(ib.Protocol) {
			udpPorts[ib.Port] = true
		}
	}

	// Only TCP ports are reported: they can be probed end-to-end through the RU relay,
	// while UDP ports cannot be reliably verified over TCP.
	ports := make([]CascadePortStatus, 0, len(cs.Ports))
	for _, p := range cs.Ports {
		if udpPorts[p] {
			continue
		}
		ports = append(ports, CascadePortStatus{Port: p, Protocol: "tcp"})
	}

	var wg sync.WaitGroup
	for i := range ports {
		if ports[i].Protocol != "tcp" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start := time.Now()
			d := net.Dialer{Timeout: 1500 * time.Millisecond}
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(cs.EntryHost, strconv.Itoa(ports[idx].Port)))
			ports[idx].Checked = true
			if err == nil {
				_ = conn.Close()
				ports[idx].OK = true
				ports[idx].LatencyMS = time.Since(start).Milliseconds()
			}
		}(i)
	}
	wg.Wait()
	out.Ports = ports

	tcpOK := false
	tcpChecked := false
	for _, p := range out.Ports {
		if p.Protocol == "tcp" && p.Checked {
			tcpChecked = true
			if p.OK {
				tcpOK = true
			}
		}
	}

	resolved := resolveHostIPs(ctx, cs.EntryHost)
	out.SSHConnections = countSSHConnections(resolved, cs.SSHPort)
	if cs.SSH {
		d := net.Dialer{Timeout: 300 * time.Millisecond}
		if conn, err := d.DialContext(ctx, "tcp", relayAgentAddr); err == nil {
			_ = conn.Close()
			out.AgentListening = true
		}
	}

	switch {
	case tcpChecked:
		out.Active = tcpOK
	case cs.SSH:
		out.Active = out.SSHConnections > 0 && out.AgentListening
	default:
		out.Active = out.SSHConnections > 0
	}
	return out
}

func resolveHostIPs(ctx context.Context, host string) []string {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(lookupCtx, host)
	if err != nil {
		return nil
	}
	return addrs
}

// countSSHConnections counts established TCP connections to localPort from any of remoteIPs
// using /proc/net/tcp and /proc/net/tcp6 (returns 0 on platforms without procfs).
func countSSHConnections(remoteIPs []string, localPort int) int {
	if len(remoteIPs) == 0 || localPort <= 0 {
		return 0
	}
	want := map[string]bool{}
	for _, ip := range remoteIPs {
		if parsed := net.ParseIP(ip); parsed != nil {
			want[parsed.String()] = true
		}
	}
	if len(want) == 0 {
		return 0
	}
	count := 0
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "01" { // 01 = ESTABLISHED
				continue
			}
			_, lport, ok := parseProcAddr(fields[1])
			if !ok || lport != localPort {
				continue
			}
			rip, _, ok := parseProcAddr(fields[2])
			if ok && want[rip] {
				count++
			}
		}
	}
	return count
}

// parseProcAddr parses a /proc/net/tcp address ("0100007F:1F90") into an IP string and port.
func parseProcAddr(s string) (string, int, bool) {
	addr, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw, err := hexDecode(addr)
	if err != nil {
		return "", 0, false
	}
	switch len(raw) {
	case 4:
		// /proc stores IPv4 in host (little-endian) order.
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), int(port), true
	case 16:
		// IPv6 is stored as four little-endian 32-bit words.
		ip := make(net.IP, 16)
		for i := 0; i < 4; i++ {
			ip[i*4+0] = raw[i*4+3]
			ip[i*4+1] = raw[i*4+2]
			ip[i*4+2] = raw[i*4+1]
			ip[i*4+3] = raw[i*4+0]
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), int(port), true
		}
		return ip.String(), int(port), true
	}
	return "", 0, false
}

func hexDecode(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, strconv.ErrSyntax
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}
