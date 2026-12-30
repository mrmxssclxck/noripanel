package mita

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestBuildInboundConfig(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", TransportBoth},
		{"BOTH", TransportBoth},
		{"TCP", TransportTCP},
		{"udp", TransportUDP},
	} {
		cfg, err := BuildInboundConfig(InboundOptions{Transport: tc.in})
		if err != nil {
			t.Fatalf("BuildInboundConfig(%q): %v", tc.in, err)
		}
		if cfg.Transport != tc.want {
			t.Errorf("transport(%q) = %q, want %q", tc.in, cfg.Transport, tc.want)
		}
	}
	if _, err := BuildInboundConfig(InboundOptions{Transport: "sctp"}); err == nil {
		t.Error("unknown transport must fail")
	}
	if got := strings.Join(TransportProtocols("both"), ","); got != "TCP,UDP" {
		t.Errorf("protocols(both) = %q", got)
	}
	if got := strings.Join(TransportProtocols("udp"), ","); got != "UDP" {
		t.Errorf("protocols(udp) = %q", got)
	}
}

func TestRenderServerConfig(t *testing.T) {
	raw, err := RenderServerConfig([]Binding{
		{Port: 8964, Config: InboundConfig{Transport: TransportBoth}},
		{Port: 8965, Config: InboundConfig{Transport: TransportUDP}},
	}, []ServerUser{{Name: "u1", Password: "secret"}})
	if err != nil {
		t.Fatalf("RenderServerConfig: %v", err)
	}
	var cfg ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, raw)
	}
	if len(cfg.PortBindings) != 3 {
		t.Fatalf("portBindings = %+v, want 3", cfg.PortBindings)
	}
	seen := map[PortBinding]bool{}
	for _, b := range cfg.PortBindings {
		seen[b] = true
	}
	for _, b := range []PortBinding{{8964, "TCP"}, {8964, "UDP"}, {8965, "UDP"}} {
		if !seen[b] {
			t.Errorf("missing binding %+v in %+v", b, cfg.PortBindings)
		}
	}
	if len(cfg.Users) != 1 || cfg.Users[0].Name != "u1" || cfg.Users[0].Password != "secret" {
		t.Errorf("users = %+v", cfg.Users)
	}
	if cfg.LoggingLevel != "INFO" || cfg.DNS.DualStack != "PREFER_IPv4" || cfg.Mtu != 1400 {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if _, err := RenderServerConfig(nil, nil); err == nil {
		t.Error("no inbounds must fail")
	}
	if _, err := RenderServerConfig([]Binding{{Port: 0, Config: InboundConfig{}}}, nil); err == nil {
		t.Error("invalid port must fail")
	}
	if _, err := RenderServerConfig([]Binding{{Port: 8964, Config: InboundConfig{}}}, []ServerUser{{Name: "u1"}}); err == nil {
		t.Error("user without password must fail")
	}
}

func TestLink(t *testing.T) {
	link, err := Link("203.0.113.5", 8964, "u7", "p@ss word", "both")
	if err != nil {
		t.Fatalf("Link: %v", err)
	}
	if !strings.HasPrefix(link, "mierus://") {
		t.Fatalf("link = %q", link)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "mierus" || u.Hostname() != "203.0.113.5" || u.User.Username() != "u7" {
		t.Errorf("unexpected url parts: %+v", u)
	}
	if pw, _ := u.User.Password(); pw != "p@ss word" {
		t.Errorf("password = %q", pw)
	}
	q := u.Query()
	if q.Get("profile") != "default" {
		t.Errorf("profile = %q", q.Get("profile"))
	}
	if ports := q["port"]; len(ports) != 2 || ports[0] != "8964" || ports[1] != "8964" {
		t.Errorf("ports = %v", ports)
	}
	if protos := q["protocol"]; len(protos) != 2 || protos[0] != "TCP" || protos[1] != "UDP" {
		t.Errorf("protocols = %v", protos)
	}
	tcpLink, err := Link("vpn.example.com", 8964, "u1", "pw", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	u2, _ := url.Parse(tcpLink)
	if len(u2.Query()["port"]) != 1 || u2.Query()["protocol"][0] != "TCP" {
		t.Errorf("tcp link = %q", tcpLink)
	}
	v6, err := Link("2001:db8::1", 8964, "u1", "pw", "udp")
	if err != nil {
		t.Fatal(err)
	}
	u6, err := url.Parse(v6)
	if err != nil || u6.Hostname() != "2001:db8::1" {
		t.Errorf("ipv6 link = %q (%v)", v6, err)
	}
	if _, err := Link("", 8964, "u1", "pw", "both"); err == nil {
		t.Error("empty host must fail")
	}
	if _, err := Link("host", 8964, "u1", "", "both"); err == nil {
		t.Error("empty password must fail")
	}
}
