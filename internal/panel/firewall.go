package panel

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"time"

	"nori/internal/awg"
	"nori/internal/mita"
	"nori/internal/models"
	"nori/internal/mtg"
	"nori/internal/singbox"
)

// inboundFirewallTransports returns which transport protocols the inbound listens on.
func inboundFirewallTransports(ib models.Inbound) (tcp, udp bool) {
	switch {
	case awg.ValidProtocol(ib.Protocol):
		return false, true
	case mita.ValidProtocol(ib.Protocol):
		if mc, err := mita.DecodeConfig(ib.Config); err == nil {
			switch mc.Transport {
			case "tcp":
				return true, false
			case "udp":
				return false, true
			}
		}
		return true, true
	case mtg.ValidProtocol(ib.Protocol):
		return true, false
	case singbox.ValidProtocol(ib.Protocol):
		switch ib.Protocol {
		case singbox.ProtocolTUICV5, singbox.ProtocolHysteria2:
			return false, true
		case singbox.ProtocolNaive:
			return true, false
		default: // MASQUE: HTTP/2 over TCP + HTTP/3 over UDP
			return true, true
		}
	default: // Xray
		if ib.Protocol == "shadowsocks-2022" {
			return true, true
		}
		return true, false
	}
}

func runUFW(args ...string) {
	path, err := exec.LookPath("ufw")
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// allow/delete are non-interactive; failures are non-fatal for panel operations.
	_ = exec.CommandContext(ctx, path, args...).Run()
}

func ufwComment(inboundID int64) string {
	return fmt.Sprintf("nori-inbound-%d", inboundID)
}

func openInboundFirewall(inboundID int64, port int, tcp, udp bool) {
	if port < 1 || port > 65535 {
		return
	}
	comment := ufwComment(inboundID)
	if tcp {
		runUFW("allow", strconv.Itoa(port)+"/tcp", "comment", comment)
	}
	if udp {
		runUFW("allow", strconv.Itoa(port)+"/udp", "comment", comment)
	}
}

func closeInboundFirewall(inboundID int64, port int, tcp, udp bool) {
	if port < 1 || port > 65535 {
		return
	}
	// Never remove rules for SSH or the panel listeners (80/443).
	if port == 22 || port == 80 || port == 443 {
		return
	}
	comment := ufwComment(inboundID)
	deleteRule := func(proto string) {
		spec := strconv.Itoa(port) + "/" + proto
		// First remove the rule tagged for this inbound; then remove any leftover allow rule
		// for the port (for example rules created manually or before tagging was added).
		runUFW("delete", "allow", spec, "comment", comment)
		runUFW("delete", "allow", spec)
	}
	if tcp {
		deleteRule("tcp")
	}
	if udp {
		deleteRule("udp")
	}
}

// reconcileInboundFirewall ensures UFW rules match the current set of inbounds (runs on startup).
func (s *Service) reconcileInboundFirewall() {
	s.mu.Lock()
	list, err := s.loadInboundsLocked()
	s.mu.Unlock()
	if err != nil {
		return
	}
	for _, ib := range list {
		syncInboundFirewall(ib)
	}
}

// syncInboundFirewall opens UFW rules for an enabled inbound and removes them for a disabled one.
func syncInboundFirewall(ib models.Inbound) {
	tcp, udp := inboundFirewallTransports(ib)
	if ib.Enabled {
		openInboundFirewall(ib.ID, ib.Port, tcp, udp)
	} else {
		closeInboundFirewall(ib.ID, ib.Port, tcp, udp)
	}
}
