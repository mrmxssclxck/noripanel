package panel

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"nori/internal/awg"
	"nori/internal/db"
	"nori/internal/mita"
	"nori/internal/mtg"
	"nori/internal/singbox"
	"nori/internal/sub"
	"nori/internal/xray"
)

// TestMain lets the test binary double as a fake xray executable:
// "run -test -config ..." and "run -config ..." both exit 0 immediately.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "run" || os.Args[1] == "check") {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func newTestService(t *testing.T) (*Service, *sql.DB) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "nori.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	dir := t.TempDir()
	p := New(d, filepath.Join(dir, "bin"), filepath.Join(dir, "config"), filepath.Join(dir, "logs"))
	t.Cleanup(p.Close)
	return p, d
}

func installFakeXray(t *testing.T, p *Service) {
	t.Helper()
	installFakeCore(t, p, "xray")
}

func installFakeCore(t *testing.T, p *Service, name string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dst := p.Manager().Path(name)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestMTProtoInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)

	if _, err := p.CreateInbound(ctx, InboundInput{Name: "tg", Protocol: mtg.ProtocolMTProto, Port: 1443}); !errors.Is(err, ErrMTGMissing) {
		t.Fatalf("without mtg core: got %v, want ErrMTGMissing", err)
	}
	installFakeCore(t, p, "mtg")
	ib, err := p.CreateInbound(ctx, InboundInput{Name: "tg", Protocol: mtg.ProtocolMTProto, Port: 1443, InboundOptions: xray.InboundOptions{Domain: "example.com"}})
	if err != nil {
		t.Fatalf("create mtproto: %v", err)
	}
	if ib.Domain != "example.com" || ib.Protocol != mtg.ProtocolMTProto {
		t.Errorf("unexpected view: %+v", ib)
	}
	raw, err := os.ReadFile(filepath.Join(p.configDir, "mtg", "1.toml"))
	if err != nil {
		t.Fatalf("mtg config was not written: %v", err)
	}
	body := string(raw)
	if !strings.Contains(body, `bind-to = "0.0.0.0:1443"`) || !strings.Contains(body, `secret = "ee`) {
		t.Errorf("unexpected mtg config:\n%s", body)
	}
	// Extract the secret back and verify its FakeTLS domain.
	cfg, err := mtg.DecodeConfig(readInboundConfig(t, p, ib.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := mtg.ValidateSecret(cfg.Secret, "example.com"); err != nil {
		t.Errorf("stored secret: %v", err)
	}
	if !strings.Contains(body, cfg.Secret) {
		t.Error("rendered config must use the stored secret")
	}
	if _, ok := p.mtgProcs[ib.ID]; !ok {
		t.Error("mtg process was not started for enabled inbound")
	}

	// Port conflicts are rejected across cores.
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "dup", Protocol: mtg.ProtocolMTProto, Port: 1443}); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("duplicate port across cores: got %v", err)
	}

	// Subscriptions: mtproto nodes render a tg://proxy link with the configured server address.
	if err := p.SaveSubscriptionSettings("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(u.ID, "vpn.example", "https://panel.example")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	if len(links.Links) != 1 {
		t.Fatalf("links = %+v", links.Links)
	}
	secretB64, _ := mtg.SecretBase64(cfg.Secret)
	wantLink := "tg://proxy?port=1443&secret=" + secretB64 + "&server=203.0.113.5"
	if links.Links[0].URI != wantLink {
		t.Errorf("mtproto link = %q, want %q", links.Links[0].URI, wantLink)
	}
	// Clash and sing-box profiles must still render (mtproto is omitted, not an error).
	var token string
	if err := p.db.QueryRow(`SELECT token FROM users WHERE id = ?`, u.ID).Scan(&token); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{sub.FormatClash, sub.FormatSingBox, sub.FormatXray} {
		if _, _, err := p.Subscription(token, format, "vpn.example"); err != nil {
			t.Errorf("subscription %s with mtproto node: %v", format, err)
		}
	}

	// Disabling the inbound stops its mtg process.
	disabled := false
	if _, err := p.UpdateInbound(ctx, ib.ID, InboundUpdate{Enabled: &disabled}); err != nil {
		t.Fatalf("disable mtproto: %v", err)
	}
	if _, ok := p.mtgProcs[ib.ID]; ok {
		t.Error("mtg process must be stopped for a disabled inbound")
	}
}

type fakeAWGRuntime struct {
	mu      sync.Mutex
	ifaces  map[int64]awg.Interface
	stats   map[int64]map[string]awg.PeerStats
	removed []int64
}

func newFakeAWGRuntime() *fakeAWGRuntime {
	return &fakeAWGRuntime{ifaces: map[int64]awg.Interface{}, stats: map[int64]map[string]awg.PeerStats{}}
}

func (f *fakeAWGRuntime) Apply(i awg.Interface) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copyIface := i
	copyIface.Peers = append([]awg.Peer(nil), i.Peers...)
	f.ifaces[i.ID] = copyIface
	return nil
}

func (f *fakeAWGRuntime) Remove(id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ifaces, id)
	f.removed = append(f.removed, id)
	return nil
}

func (f *fakeAWGRuntime) Stats() (map[int64]map[string]awg.PeerStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[int64]map[string]awg.PeerStats{}
	for id, peers := range f.stats {
		m := map[string]awg.PeerStats{}
		for k, v := range peers {
			m[k] = v
		}
		out[id] = m
	}
	return out, nil
}

func (f *fakeAWGRuntime) Close() {}

func (f *fakeAWGRuntime) setStats(id int64, peers map[string]awg.PeerStats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats[id] = peers
}

func (f *fakeAWGRuntime) iface(id int64) (awg.Interface, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i, ok := f.ifaces[id]
	return i, ok
}

func TestMASQUEInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "hy.example.com", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	installFakeSingBox(t, p)
	versionFile := p.Manager().Path("sing-box") + ".version"
	if err := os.WriteFile(versionFile, []byte("v1.14.12\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "MASQUE", Protocol: singbox.ProtocolMASQUE, Port: 24443, InboundOptions: xray.InboundOptions{Domain: "hy.example.com"}}); err == nil || !strings.Contains(err.Error(), "1.15") {
		t.Fatalf("old sing-box must be rejected for MASQUE: got %v", err)
	}
	if err := os.WriteFile(versionFile, []byte("v1.15.0-beta.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ib, err := p.CreateInbound(ctx, InboundInput{Name: "MASQUE", Protocol: singbox.ProtocolMASQUE, Port: 24443, InboundOptions: xray.InboundOptions{Domain: "hy.example.com"}})
	if err != nil {
		t.Fatalf("create masque: %v", err)
	}
	if ib.Address != "10.77.1.1/24" || ib.Domain != "hy.example.com" {
		t.Errorf("unexpected masque view: %+v", ib)
	}
	ib2, err := p.CreateInbound(ctx, InboundInput{Name: "MASQUE 2", Protocol: singbox.ProtocolMASQUE, Port: 24444, InboundOptions: xray.InboundOptions{Domain: "hy.example.com"}})
	if err != nil {
		t.Fatalf("create second masque: %v", err)
	}
	if ib2.Address != "10.77.2.1/24" {
		t.Errorf("second masque address = %q", ib2.Address)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	full, err := p.loadUserLocked(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p.singBoxCfgPath())
	if err != nil {
		t.Fatalf("sing-box config: %v", err)
	}
	var sbCfg struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &sbCfg); err != nil {
		t.Fatal(err)
	}
	if len(sbCfg.Inbounds) != 0 || len(sbCfg.Endpoints) != 2 {
		t.Fatalf("sing-box config inbounds=%d endpoints=%d", len(sbCfg.Inbounds), len(sbCfg.Endpoints))
	}
	sbText := string(raw)
	for _, want := range []string{`"type": "masque-server"`, `"username": "u1"`, `"10.77.1.1/24"`, `"10.77.2.1/24"`, `"tag": "user-u1"`, `"outbound": "user-u1"`} {
		if !strings.Contains(sbText, want) {
			t.Errorf("sing-box config missing %q:\n%s", want, sbText)
		}
	}

	// User links contain ready-to-use MASQUE client JSON with QR.
	if err := p.SaveSubscriptionSettings("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(u.ID, "vpn.example", "https://panel.example")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	if len(links.Links) != 2 {
		t.Fatalf("links = %+v", links.Links)
	}
	l := links.Links[0]
	if l.Protocol != singbox.ProtocolMASQUE || l.Host != "hy.example.com" || l.Port != 24443 || !strings.HasPrefix(l.QR, "data:image/png;base64,") {
		t.Errorf("unexpected masque link: %+v", l)
	}
	var clientCfg struct {
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(l.URI), &clientCfg); err != nil || len(clientCfg.Endpoints) != 1 {
		t.Fatalf("masque link is not valid client JSON: %v\n%s", err, l.URI)
	}
	ep := clientCfg.Endpoints[0]
	if ep["type"] != "masque-client" || ep["server"] != "hy.example.com" || ep["username"] != "u1" || ep["password"] != full.Password {
		t.Errorf("unexpected masque client endpoint: %v", ep)
	}
	// MASQUE is not part of standard subscription profiles.
	for _, format := range []string{sub.FormatClash, sub.FormatSingBox, sub.FormatXray, sub.FormatLinks} {
		res, _, err := p.Subscription(full.Token, format, "vpn.example")
		if err != nil {
			t.Errorf("subscription %s with masque node: %v", format, err)
			continue
		}
		if strings.Contains(string(res.Body), "masque") {
			t.Errorf("subscription %s must not include MASQUE: %s", format, res.Body)
		}
	}
	if err := p.DeleteInbound(ctx, ib2.ID); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(p.singBoxCfgPath())
	if strings.Contains(string(raw), "10.77.2.1/24") {
		t.Error("deleted masque endpoint still present in config")
	}
	if err := p.DeleteInbound(ctx, ib.ID); err != nil {
		t.Fatal(err)
	}
	if st := p.Supervisor().Status("sing-box"); st.Running {
		t.Error("sing-box must be stopped when no enabled sing-box inbounds remain")
	}
}

func TestAmneziaWGInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	fake := newFakeAWGRuntime()
	p.awgRT = fake

	ib, err := p.CreateInbound(ctx, InboundInput{Name: "AWG", Protocol: awg.ProtocolAmneziaWG, Port: 51820})
	if err != nil {
		t.Fatalf("create awg: %v", err)
	}
	if ib.Address != "10.66.1.1/24" {
		t.Errorf("auto address = %q, want 10.66.1.1/24", ib.Address)
	}
	cfg, err := awg.DecodeConfig(readInboundConfig(t, p, ib.ID))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Address != "10.66.1.1/24" || awg.Is31(cfg) || awg.ValidateKey(cfg.PrivateKey) != nil || awg.ValidateKey(cfg.PublicKey) != nil {
		t.Errorf("unexpected awg config: %+v", cfg)
	}
	iface, ok := fake.iface(ib.ID)
	if !ok || iface.ListenPort != 51820 || iface.Address != "10.66.1.1/24" || len(iface.Peers) != 0 || iface.Name != "nori00001" {
		t.Fatalf("runtime iface = %+v ok=%v", iface, ok)
	}

	// A second inbound (3.1) gets the next free subnet and a default-disabled config.
	ib31, err := p.CreateInbound(ctx, InboundInput{Name: "AWG 3.1", Protocol: awg.ProtocolAmneziaWG31, Port: 51821})
	if err != nil {
		t.Fatalf("create awg 3.1: %v", err)
	}
	if ib31.Address != "10.66.2.1/24" {
		t.Errorf("second inbound address = %q", ib31.Address)
	}
	cfg31, _ := awg.DecodeConfig(readInboundConfig(t, p, ib31.ID))
	if !awg.Is31(cfg31) || cfg31.S3 == 0 || cfg31.I1 == "" || cfg31.HeaderProtectionKey == "" {
		t.Errorf("3.1 config missing extensions: %+v", cfg31)
	}

	u, err := p.CreateUser(ctx, UserInput{Name: "alice", TrafficLimit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	full, err := p.loadUserLocked(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := base64.StdEncoding.DecodeString(full.SSKey)
	_, wantPub, wantPSK, err := awg.DerivePeerKeys(secret, ib.ID, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	iface, _ = fake.iface(ib.ID)
	if len(iface.Peers) != 1 {
		t.Fatalf("peers after user create = %+v", iface.Peers)
	}
	peer := iface.Peers[0]
	if peer.PublicKey != wantPub || peer.PresharedKey != wantPSK || peer.AllowedIP != "10.66.1.2/32" {
		t.Errorf("unexpected peer: %+v", peer)
	}

	// Links: .conf + QR + Mihomo snippet, endpoint from subscription server address.
	if err := p.SaveSubscriptionSettings("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(u.ID, "vpn.example", "https://panel.example")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	if len(links.Links) != 2 {
		t.Fatalf("expected 2 AWG links, got %+v", links.Links)
	}
	l := links.Links[0]
	if l.Protocol != awg.ProtocolAmneziaWG || !strings.Contains(l.URI, "[Interface]") || !strings.Contains(l.URI, "Endpoint = 203.0.113.5:51820") ||
		!strings.Contains(l.URI, "PrivateKey = ") || !strings.HasPrefix(l.QR, "data:image/png;base64,") || !strings.Contains(l.Mihomo, "type: wireguard") || !strings.Contains(l.Mihomo, "amnezia-wg-option:") {
		t.Errorf("unexpected AWG link: %+v", l)
	}
	if links.Links[1].Protocol != awg.ProtocolAmneziaWG31 || !strings.Contains(links.Links[1].URI, "S3 = ") || !strings.Contains(links.Links[1].URI, "RandomTrailers = on") {
		t.Errorf("unexpected AWG 3.1 link: %+v", links.Links[1])
	}
	// Downloadable config attachments use proper extensions and binary content type
	// so browsers do not rewrite .conf to .txt.
	for _, link := range links.Links {
		df, err := p.UserConfigFile(u.ID, link.NodeID, "vpn.example", "")
		if err != nil {
			t.Fatalf("UserConfigFile AWG: %v", err)
		}
		if !strings.HasSuffix(df.Filename, ".conf") || df.ContentType != "application/octet-stream" || string(df.Data) != link.URI {
			t.Errorf("AWG download = %q type=%q len=%d", df.Filename, df.ContentType, len(df.Data))
		}
	}
	if df, err := p.UserConfigFile(u.ID, l.NodeID, "vpn.example", "mihomo"); err != nil || !strings.HasSuffix(df.Filename, ".yaml") || string(df.Data) != l.Mihomo {
		t.Errorf("Mihomo download = %+v, err=%v", df, err)
	}

	// Traffic accounting from per-peer cumulative counters.
	fake.setStats(ib.ID, map[string]awg.PeerStats{wantPub: {Rx: 100, Tx: 250}})
	if err := p.CollectOnce(ctx); err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	after, _ := p.loadUserLocked(u.ID)
	if after.TrafficUsed != 350 {
		t.Errorf("traffic_used = %d, want 350", after.TrafficUsed)
	}
	if err := p.CollectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ = p.loadUserLocked(u.ID)
	if after.TrafficUsed != 350 {
		t.Errorf("duplicate traffic counted: %d", after.TrafficUsed)
	}
	// More traffic pushes the user over the limit -> peer removed from the live interface.
	fake.setStats(ib.ID, map[string]awg.PeerStats{wantPub: {Rx: 500, Tx: 800}})
	if err := p.CollectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ = p.loadUserLocked(u.ID)
	if after.TrafficUsed != 350+950 {
		t.Errorf("traffic_used after second sample = %d, want 1300", after.TrafficUsed)
	}
	iface, _ = fake.iface(ib.ID)
	if len(iface.Peers) != 0 {
		t.Errorf("over-limit user peer must be removed, got %+v", iface.Peers)
	}

	// Disabling inbounds removes their runtime interfaces.
	disabled := false
	if _, err := p.UpdateInbound(ctx, ib.ID, InboundUpdate{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fake.iface(ib.ID); ok {
		t.Error("disabled AWG inbound must be removed from runtime")
	}
	if err := p.DeleteInbound(ctx, ib31.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := fake.iface(ib31.ID); ok {
		t.Error("deleted AWG inbound must be removed from runtime")
	}
}

func TestNaiveInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "cdn.example.com", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	installFakeSingBox(t, p)
	ib, err := p.CreateInbound(ctx, InboundInput{Name: "Naive", Protocol: singbox.ProtocolNaive, Port: 20443, InboundOptions: xray.InboundOptions{Domain: "cdn.example.com"}})
	if err != nil {
		t.Fatalf("create naive: %v", err)
	}
	if ib.Domain != "cdn.example.com" {
		t.Errorf("unexpected naive view: %+v", ib)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p.singBoxCfgPath())
	if err != nil {
		t.Fatalf("sing-box config: %v", err)
	}
	for _, want := range []string{`"type": "naive"`, `"username": "u1"`, `"alpn"`, `"server_name": "cdn.example.com"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("sing-box config missing %q:\n%s", want, raw)
		}
	}
	if err := p.SaveSubscriptionSettings("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(u.ID, "vpn.example", "https://panel.example")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	if len(links.Links) != 1 || !strings.HasPrefix(links.Links[0].URI, "naive+https://u1:") || !strings.Contains(links.Links[0].URI, "@cdn.example.com:20443#") {
		t.Fatalf("unexpected naive link: %+v", links.Links)
	}
	var token string
	if err := p.db.QueryRow(`SELECT token FROM users WHERE id = ?`, u.ID).Scan(&token); err != nil {
		t.Fatal(err)
	}
	sbSub, _, err := p.Subscription(token, sub.FormatSingBox, "vpn.example")
	if err != nil || !strings.Contains(string(sbSub.Body), `"type": "naive"`) || !strings.Contains(string(sbSub.Body), `"username": "u1"`) {
		t.Errorf("sing-box subscription with naive: err=%v body=%s", err, sbSubBody(sbSub))
	}
	for _, format := range []string{sub.FormatClash, sub.FormatXray, sub.FormatLinks} {
		if _, _, err := p.Subscription(token, format, "vpn.example"); err != nil {
			t.Errorf("subscription %s with naive node: %v", format, err)
		}
	}
	if err := p.DeleteInbound(ctx, ib.ID); err != nil {
		t.Fatal(err)
	}
	if st := p.Supervisor().Status("sing-box"); st.Running {
		t.Error("sing-box must be stopped when no enabled sing-box inbounds remain")
	}
}

func TestMieruInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)

	if _, err := p.CreateInbound(ctx, InboundInput{Name: "mieru", Protocol: mita.ProtocolMieru, Port: 8964}); !errors.Is(err, ErrMitaMissing) {
		t.Fatalf("without mita core: got %v, want ErrMitaMissing", err)
	}
	installFakeCore(t, p, "mita")
	ib, err := p.CreateInbound(ctx, InboundInput{Name: "mieru", Protocol: mita.ProtocolMieru, Port: 8964})
	if err != nil {
		t.Fatalf("create mieru: %v", err)
	}
	if ib.Transport != mita.TransportBoth {
		t.Errorf("transport = %q, want both", ib.Transport)
	}
	cfgPath := filepath.Join(p.configDir, "mita", "config.json")
	readMita := func() mita.ServerConfig {
		t.Helper()
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read mita config: %v", err)
		}
		var cfg mita.ServerConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("mita config JSON: %v\n%s", err, raw)
		}
		return cfg
	}
	cfg := readMita()
	if len(cfg.PortBindings) != 2 {
		t.Fatalf("portBindings = %+v, want TCP+UDP on 8964", cfg.PortBindings)
	}
	if len(cfg.Users) != 0 {
		t.Errorf("users before creating panel users = %+v", cfg.Users)
	}

	// A second inbound adds its binding to the same shared config.
	ib2, err := p.CreateInbound(ctx, InboundInput{Name: "mieru-udp", Protocol: mita.ProtocolMieru, Port: 8965, Transport: mita.TransportUDP})
	if err != nil {
		t.Fatalf("create udp mieru: %v", err)
	}
	if ib2.Transport != mita.TransportUDP {
		t.Errorf("transport = %q, want udp", ib2.Transport)
	}
	cfg = readMita()
	if len(cfg.PortBindings) != 3 {
		t.Errorf("portBindings = %+v, want 3", cfg.PortBindings)
	}

	// Creating a user writes it into the mita config and the link uses mierus://.
	alice, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	cfg = readMita()
	if len(cfg.Users) != 1 || cfg.Users[0].Name != mita.UserName(alice.ID) {
		t.Fatalf("users = %+v, want panel user %s", cfg.Users, mita.UserName(alice.ID))
	}
	if err := p.SaveSubscriptionSettings("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(alice.ID, "vpn.example", "https://panel.example")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	if len(links.Links) != 2 {
		t.Fatalf("links = %+v", links.Links)
	}
	var mieruLink string
	for _, l := range links.Links {
		if l.Protocol == mita.ProtocolMieru && l.Port == 8964 {
			mieruLink = l.URI
		}
	}
	if !strings.HasPrefix(mieruLink, "mierus://"+mita.UserName(alice.ID)+":") || !strings.Contains(mieruLink, "@203.0.113.5?") {
		t.Errorf("mieru link = %q", mieruLink)
	}
	if strings.Count(mieruLink, "port=8964") != 2 || !strings.Contains(mieruLink, "protocol=TCP") || !strings.Contains(mieruLink, "protocol=UDP") {
		t.Errorf("mieru link transport params = %q", mieruLink)
	}

	// Clash/sing-box/Xray profiles still render with mieru nodes present.
	var token string
	if err := p.db.QueryRow(`SELECT token FROM users WHERE id = ?`, alice.ID).Scan(&token); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{sub.FormatClash, sub.FormatSingBox, sub.FormatXray} {
		if _, _, err := p.Subscription(token, format, "vpn.example"); err != nil {
			t.Errorf("subscription %s with mieru node: %v", format, err)
		}
	}

	// Over-limit users are excluded from the rendered mita config on the next apply.
	if _, err := p.db.Exec(`UPDATE users SET traffic_limit = 1, traffic_used = 1 WHERE id = ?`, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateUser(ctx, UserInput{Name: "bob"}); err != nil {
		t.Fatal(err)
	}
	cfg = readMita()
	if len(cfg.Users) != 1 || cfg.Users[0].Name == mita.UserName(alice.ID) {
		t.Errorf("users after limit = %+v, want only bob", cfg.Users)
	}

	// Disabling all mieru inbounds leaves no enabled mieru inbounds.
	disabled := false
	for _, id := range []int64{ib.ID, ib2.ID} {
		if _, err := p.UpdateInbound(ctx, id, InboundUpdate{Enabled: &disabled}); err != nil {
			t.Fatalf("disable mieru: %v", err)
		}
	}
	if p.hasEnabledMitaInboundsLocked() {
		t.Error("no mieru inbounds should remain enabled")
	}
}

func TestCDNInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "origin.example.com", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	ib, err := p.CreateInbound(ctx, InboundInput{
		Name: "CDN", Protocol: xray.ProtocolVLESSWSTLS, Port: 8443,
		InboundOptions: xray.InboundOptions{Domain: "origin.example.com", Path: "/cdn"},
		CDNHost:        "cdn.example.com", CDNPort: 443,
	})
	if err != nil {
		t.Fatalf("create cdn inbound: %v", err)
	}
	if ib.CDNHost != "cdn.example.com" || ib.CDNPort != 443 || ib.Domain != "origin.example.com" {
		t.Errorf("unexpected cdn view: %+v", ib)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(u.ID, "127.0.0.1", "https://panel.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(links.Links) != 1 {
		t.Fatalf("links = %+v", links.Links)
	}
	l := links.Links[0]
	if l.Host != "cdn.example.com" || l.Port != 443 {
		t.Errorf("cdn link host/port = %s:%d, want cdn.example.com:443", l.Host, l.Port)
	}
	if !strings.Contains(l.URI, "@cdn.example.com:443?") || !strings.Contains(l.URI, "sni=cdn.example.com") || !strings.Contains(l.URI, "host=cdn.example.com") {
		t.Errorf("cdn URI = %q", l.URI)
	}
	if strings.Contains(l.URI, "origin.example.com") {
		t.Errorf("cdn URI must not expose origin host: %q", l.URI)
	}
	// Origin config still uses the origin domain certificate.
	cfg := readXrayConfig(t, p)
	if !strings.Contains(cfg, `/etc/nori/certs`) && !strings.Contains(cfg, "origin.example.com") {
		t.Errorf("xray config must keep origin domain:\n%s", cfg)
	}
	// Validation: CDN host must not contain a scheme.
	if _, err := p.CreateInbound(ctx, InboundInput{
		Name: "badcdn", Protocol: xray.ProtocolVLESSWSTLS, Port: 8444,
		InboundOptions: xray.InboundOptions{Domain: "origin.example.com"},
		CDNHost:        "https://cdn.example.com",
	}); err == nil {
		t.Error("CDN host with scheme must fail")
	}
}

func TestCascadeEntryHost(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	installFakeSingBox(t, p)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "finland.example", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "Reality", Protocol: xray.ProtocolVLESSReality, Port: 8443}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "WS", Protocol: xray.ProtocolVLESSWSTLS, Port: 2053, InboundOptions: xray.InboundOptions{Domain: "finland.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveSubscriptionSettings("finland.example"); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "http://bad", SSH: true}); err == nil {
		t.Error("entry host with scheme must fail")
	}
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "ru.example", SSH: true, SSHUser: "root", SSHPort: 22, SSHKey: "/root/.ssh/id_ed25519_relay"}); err != nil {
		t.Fatal(err)
	}
	cs := p.CascadeSettings()
	if cs.EntryHost != "ru.example" || cs.TargetHost != "finland.example" || len(cs.Ports) != 2 || cs.Ports[0] != 2053 || cs.Ports[1] != 8443 || !cs.SSH {
		t.Errorf("unexpected cascade settings: %+v", cs)
	}
	if !strings.Contains(cs.RelayCmd, "nori relay --ssh root@finland.example --ssh-key /root/.ssh/id_ed25519_relay --ports 2053,8443") {
		t.Errorf("relay command = %q", cs.RelayCmd)
	}
	if !strings.Contains(cs.SetupCmd, "ssh-keygen") || !strings.Contains(cs.SetupCmd, "ssh-copy-id") {
		t.Errorf("setup command = %q", cs.SetupCmd)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	links, err := p.UserLinks(u.ID, "127.0.0.1", "https://panel.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links.Links {
		if l.Host != "ru.example" {
			t.Errorf("link %s host = %q, want ru.example", l.Name, l.Host)
		}
	}
	full, _ := p.loadUserLocked(u.ID)
	subRes, _, err := p.Subscription(full.Token, sub.FormatLinks, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	body := string(subRes.Body)
	if strings.Contains(body, "@finland.example:") || strings.Contains(body, "@finland.example?") {
		t.Errorf("subscription must use entry host, got:\n%s", body)
	}
	if strings.Count(body, "@ru.example:") != 2 {
		t.Errorf("subscription must contain two ru.example links, got:\n%s", body)
	}
	if !strings.Contains(body, "sni=finland.example") || !strings.Contains(body, "sni=www.microsoft.com") {
		t.Errorf("SNI must stay unchanged with entry host:\n%s", body)
	}
	// Clearing entry host restores the original hosts.
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "", SSH: true, SSHUser: "root", SSHPort: 22, SSHKey: "/root/.ssh/id_ed25519_relay"}); err != nil {
		t.Fatal(err)
	}
	subRes, _, _ = p.Subscription(full.Token, sub.FormatLinks, "127.0.0.1")
	if strings.Contains(string(subRes.Body), "@ru.example:") {
		t.Error("entry host must be removed after clearing")
	}
}

func TestCascadeForcesDirectGeoIPRussia(t *testing.T) {
	ctx := context.Background()
	p, d := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "Reality", Protocol: xray.ProtocolVLESSReality, Port: 8443}); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveSubscriptionSettings("finland.example"); err != nil {
		t.Fatal(err)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	full, err := p.loadUserLocked(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingDirectGeoIP, "de"); err != nil {
		t.Fatal(err)
	}

	// Without cascade the admin routing setting applies to client profiles.
	res, _, err := p.Subscription(full.Token, sub.FormatClash, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if body := string(res.Body); !strings.Contains(body, "GEOIP,DE,DIRECT") || !strings.Contains(body, "MATCH,PROXY") {
		t.Errorf("without cascade routing setting not used:\n%s", body)
	}

	// With cascade, Russian traffic is always direct and the rest still matches PROXY.
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "ru.example", SSH: true, SSHUser: "root", SSHPort: 22, SSHKey: "/root/.ssh/id_ed25519_relay"}); err != nil {
		t.Fatal(err)
	}
	res, _, err = p.Subscription(full.Token, sub.FormatClash, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	body := string(res.Body)
	if !strings.Contains(body, "GEOIP,RU,DIRECT") || strings.Contains(body, "GEOIP,DE") || !strings.Contains(body, "MATCH,PROXY") {
		t.Errorf("clash profile with cascade must route RU direct via proxy otherwise:\n%s", body)
	}
	res, _, err = p.Subscription(full.Token, sub.FormatXray, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	body = string(res.Body)
	if !strings.Contains(body, `"geoip:ru"`) || strings.Contains(body, `"geoip:de"`) {
		t.Errorf("xray profile with cascade must route geoip:ru direct:\n%s", body)
	}
}

func TestSubscriptionCountryFlag(t *testing.T) {
	if got := flagEmoji("fi"); got != "🇫🇮" {
		t.Fatalf("flagEmoji(fi) = %q", got)
	}
	if got := flagEmoji("r1"); got != "" {
		t.Fatalf("flagEmoji(r1) = %q, want empty", got)
	}
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "Reality", Protocol: xray.ProtocolVLESSReality, Port: 8443}); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveSubscriptionSettings("finland.example"); err != nil {
		t.Fatal(err)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	full, _ := p.loadUserLocked(u.ID)

	// Without a detected country the node name stays as configured.
	res, _, err := p.Subscription(full.Token, sub.FormatClash, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Body), "🇫🇮") {
		t.Errorf("unexpected flag without country setting:\n%s", res.Body)
	}

	if err := p.SaveServerCountry("x1"); err == nil {
		t.Error("invalid country code must fail")
	}
	if err := p.SaveServerCountry("FI"); err != nil {
		t.Fatal(err)
	}
	if got := p.SubscriptionSettings(); got.CountryCode != "fi" || got.CountryFlag != "🇫🇮" {
		t.Errorf("subscription settings country = %+v", got)
	}
	for _, format := range []string{sub.FormatClash, sub.FormatSingBox, sub.FormatXray} {
		res, _, err := p.Subscription(full.Token, format, "127.0.0.1")
		if err != nil {
			t.Fatalf("subscription %s: %v", format, err)
		}
		if !strings.Contains(string(res.Body), "🇫🇮 Reality") {
			t.Errorf("%s subscription missing flag prefix:\n%s", format, res.Body)
		}
	}
	res, _, err = p.Subscription(full.Token, sub.FormatV2Ray, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(res.Body))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(decoded), "%F0%9F%87%AB%F0%9F%87%AE%20Reality") {
		t.Errorf("v2ray link missing flag prefix: %s", decoded)
	}
	links, err := p.UserLinks(u.ID, "127.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(links.Links) == 0 || links.Links[0].Name != "🇫🇮 Reality" {
		t.Errorf("UserLinks names = %+v", links.Links)
	}
	// Manual override replaces the flag in subscriptions.
	if err := p.SaveServerCountry("de"); err != nil {
		t.Fatal(err)
	}
	res, _, err = p.Subscription(full.Token, sub.FormatClash, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Body), "🇩🇪 Reality") || strings.Contains(string(res.Body), "🇫🇮") {
		t.Errorf("country override not applied:\n%s", res.Body)
	}
}

func TestCascadeStatus(t *testing.T) {
	if ip, port, ok := parseProcAddr("0100007F:1F90"); !ok || ip != "127.0.0.1" || port != 8080 {
		t.Errorf("parseProcAddr IPv4 = %q %d %v", ip, port, ok)
	}
	if ip, port, ok := parseProcAddr("00000000000000000000000001000000:0016"); !ok || ip != "::1" || port != 22 {
		t.Errorf("parseProcAddr IPv6 = %q %d %v", ip, port, ok)
	}

	ctx := context.Background()
	p, _ := newTestService(t)
	if st := p.CascadeStatus(ctx); st.Configured || st.Active {
		t.Errorf("unconfigured cascade status = %+v", st)
	}

	installFakeXray(t, p)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "Reality", Protocol: xray.ProtocolVLESSReality, Port: port}); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "127.0.0.1", SSH: true, SSHUser: "root", SSHPort: 22, SSHKey: "/root/.ssh/id_ed25519_relay"}); err != nil {
		t.Fatal(err)
	}
	st := p.CascadeStatus(ctx)
	if !st.Configured || st.EntryHost != "127.0.0.1" || len(st.Ports) != 1 {
		t.Fatalf("cascade status = %+v", st)
	}
	if !st.Ports[0].Checked || !st.Ports[0].OK || !st.Active {
		t.Errorf("expected reachable relay port and active cascade: %+v", st)
	}
	_ = ln.Close()
	if st := p.CascadeStatus(ctx); st.Active {
		t.Errorf("cascade must be inactive when relay port is closed: %+v", st)
	}
}

func TestPanelPortsReservedWhenHTTPSEnabled(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "panel.example.com", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	// Before enabling panel HTTPS, port 443 is usable by inbounds.
	ib, err := p.CreateInbound(ctx, InboundInput{Name: "r443", Protocol: xray.ProtocolVLESSReality, Port: 443})
	if err != nil {
		t.Fatalf("443 before panel https: %v", err)
	}
	if err := p.SetPanelTLS("panel.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "r443b", Protocol: xray.ProtocolVLESSReality, Port: 443}); err == nil || !strings.Contains(err.Error(), "HTTPS-панелью") {
		t.Errorf("443 after panel https: got %v, want reserved-port error", err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "r80", Protocol: xray.ProtocolVLESSReality, Port: 80}); err == nil || !strings.Contains(err.Error(), "HTTPS-панелью") {
		t.Errorf("80 after panel https: got %v, want reserved-port error", err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "xhttp", Protocol: xray.ProtocolVLESSXHTTPReality, Port: 2053}); err != nil {
		t.Errorf("2053 must be allowed: %v", err)
	}
	if err := p.DeleteInbound(ctx, ib.ID); err != nil {
		t.Fatal(err)
	}
}

func readInboundConfig(t *testing.T, p *Service, id int64) string {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	ib, err := p.loadInboundLocked(id)
	if err != nil {
		t.Fatalf("load inbound: %v", err)
	}
	return ib.Config
}

func readXrayConfig(t *testing.T, p *Service) string {
	t.Helper()
	b, err := os.ReadFile(p.xrayCfgPath)
	if err != nil {
		t.Fatalf("read xray config: %v", err)
	}
	return string(b)
}

func TestInboundLifecycleWithFakeXray(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)

	// Errors before core-dependent mutations.
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "x", Protocol: xray.ProtocolVLESSReality, Port: 443}); !errors.Is(err, ErrCoreMissing) {
		t.Fatalf("without core: got %v, want ErrCoreMissing", err)
	}
	installFakeXray(t, p)

	if _, err := p.IssueCert(ctx, CertInput{Domain: "example.com", SelfSigned: true}); err != nil {
		t.Fatalf("issue cert: %v", err)
	}

	reality, err := p.CreateInbound(ctx, InboundInput{Name: "reality", Protocol: xray.ProtocolVLESSReality, Port: 443})
	if err != nil {
		t.Fatalf("create reality: %v", err)
	}
	if reality.ID != 1 || reality.SNI != xray.DefaultSNI || reality.Flow != xray.DefaultFlow {
		t.Errorf("unexpected reality view: %+v", reality)
	}
	xhttp, err := p.CreateInbound(ctx, InboundInput{Name: "xhttp", Protocol: xray.ProtocolVLESSXHTTPReality, Port: 8443})
	if err != nil {
		t.Fatalf("create xhttp: %v", err)
	}
	if xhttp.Path != xray.DefaultXHTTPPath {
		t.Errorf("xhttp path = %q", xhttp.Path)
	}
	wsIB, err := p.CreateInbound(ctx, InboundInput{Name: "ws", Protocol: xray.ProtocolVLESSWSTLS, Port: 9443, InboundOptions: xray.InboundOptions{Domain: "example.com"}})
	if err != nil {
		t.Fatalf("create ws: %v", err)
	}
	if wsIB.Domain != "example.com" || wsIB.Path != xray.DefaultWSPath {
		t.Errorf("unexpected ws view: %+v", wsIB)
	}
	ssIB, err := p.CreateInbound(ctx, InboundInput{Name: "ss", Protocol: xray.ProtocolShadowsocks2022, Port: 8388})
	if err != nil {
		t.Fatalf("create ss: %v", err)
	}
	if ssIB.Method != xray.MethodSS2022AES128 {
		t.Errorf("ss method = %q", ssIB.Method)
	}

	cfg := readXrayConfig(t, p)
	for _, tag := range []string{"inbound-1", "inbound-2", "inbound-3", "inbound-4", "127.0.0.1"} {
		if !strings.Contains(cfg, tag) {
			t.Errorf("config is missing %q", tag)
		}
	}
	if strings.Contains(cfg, `"clients": null`) {
		t.Error("clients must be empty arrays, not null")
	}

	// Validation errors must not leave rows behind.
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "", Protocol: xray.ProtocolVLESSReality, Port: 443}); err == nil {
		t.Error("empty name must fail")
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "bad", Protocol: "nope", Port: 443}); err == nil {
		t.Error("unknown protocol must fail")
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "dup", Protocol: xray.ProtocolVLESSReality, Port: 443}); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("duplicate port: got %v", err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "nocert", Protocol: xray.ProtocolVLESSWSTLS, Port: 10443, InboundOptions: xray.InboundOptions{Domain: "missing.example"}}); err == nil {
		t.Error("ws-tls without certificate must fail")
	}
	if list, _ := p.ListInbounds(); len(list) != 4 {
		t.Errorf("inbounds after failed creates = %d, want 4", len(list))
	}

	// Disable / enable.
	disabled := false
	if _, err := p.UpdateInbound(ctx, 1, InboundUpdate{Enabled: &disabled}); err != nil {
		t.Fatalf("disable inbound: %v", err)
	}
	if strings.Contains(readXrayConfig(t, p), `"tag": "inbound-1"`) {
		t.Error("disabled inbound must be absent from the config")
	}
	enabled := true
	if _, err := p.UpdateInbound(ctx, 1, InboundUpdate{Enabled: &enabled}); err != nil {
		t.Fatalf("enable inbound: %v", err)
	}
	if !strings.Contains(readXrayConfig(t, p), `"tag": "inbound-1"`) {
		t.Error("enabled inbound must be present in the config")
	}

	// Port conflict on update rolls back.
	port := 8443
	if _, err := p.UpdateInbound(ctx, 1, InboundUpdate{Port: &port}); err == nil {
		t.Error("port conflict on update must fail")
	}
	list, _ := p.ListInbounds()
	if list[0].Port != 443 {
		t.Errorf("port was not rolled back: %+v", list[0])
	}

	// Deleting the last inbound works and leaves only the API inbound.
	for _, id := range []int64{4, 3, 2, 1} {
		if err := p.DeleteInbound(ctx, id); err != nil {
			t.Fatalf("delete inbound %d: %v", id, err)
		}
	}
	if cfg := readXrayConfig(t, p); strings.Contains(cfg, `"tag": "inbound-`) {
		t.Errorf("config still contains inbound entries: %s", cfg)
	}
	if err := p.DeleteInbound(ctx, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing inbound: got %v, want ErrNotFound", err)
	}
}

func TestUserLifecycleWithFakeXray(t *testing.T) {
	ctx := context.Background()
	p, d := newTestService(t)

	// User CRUD works even without the Xray core installed.
	alice, err := p.CreateUser(ctx, UserInput{Name: "alice", TrafficLimit: 1 << 30})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if alice.ID != 1 || !alice.Active || alice.TrafficLimit != 1<<30 {
		t.Errorf("unexpected user: %+v", alice)
	}
	if _, err := p.CreateUser(ctx, UserInput{Name: "  "}); err == nil {
		t.Error("empty name must fail")
	}
	if _, err := p.CreateUser(ctx, UserInput{Name: "bad", TrafficLimit: -1}); err == nil {
		t.Error("negative limit must fail")
	}

	installFakeXray(t, p)
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "reality", Protocol: xray.ProtocolVLESSReality, Port: 443}); err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	bob, err := p.CreateUser(ctx, UserInput{Name: "bob", ExpireAt: &past})
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}
	if bob.Active {
		t.Error("expired user must not be active")
	}

	// Secrets must exist and be unique.
	u1, _ := p.loadUserLocked(alice.ID)
	if u1.UUID == "" || u1.Token == "" || u1.Password == "" || u1.SSKey == "" {
		t.Errorf("missing generated secrets: %+v", u1)
	}
	if _, err := xray.UserSSKey(u1.SSKey, xray.MethodSS2022AES256); err != nil {
		t.Errorf("ss key invalid: %v", err)
	}

	// Enable bob by clearing expiry: config must include u2.
	removeExpiry := true
	if _, err := p.UpdateUser(ctx, bob.ID, UserUpdate{RemoveExpiry: removeExpiry}); err != nil {
		t.Fatalf("clear expiry: %v", err)
	}
	if cfg := readXrayConfig(t, p); !strings.Contains(cfg, `"email": "u2"`) {
		t.Error("enabled user u2 must appear in the config")
	}

	// Expire alice: config must drop u1.
	if _, err := p.UpdateUser(ctx, alice.ID, UserUpdate{ExpireAt: &past}); err != nil {
		t.Fatalf("expire alice: %v", err)
	}
	if cfg := readXrayConfig(t, p); strings.Contains(cfg, `"email": "u1"`) {
		t.Error("expired user u1 must be absent from the config")
	}

	// Re-enable alice via Enabled=false then true; check user list views.
	disable := false
	if v, err := p.UpdateUser(ctx, alice.ID, UserUpdate{Enabled: &disable}); err != nil || v.Active || v.Enabled {
		t.Fatalf("disable alice: v=%+v err=%v", v, err)
	}
	enable := true
	if v, err := p.UpdateUser(ctx, alice.ID, UserUpdate{Enabled: &enable, ExpireAt: &past}); err != nil || v.Active {
		t.Fatalf("enable alice (still expired): v=%+v err=%v", v, err)
	}

	// Delete user: traffic logs cascade, row is gone.
	now := ts(time.Now())
	if _, err := d.Exec(`INSERT INTO traffic_logs(user_id, up, down, recorded_at) VALUES(?, 1, 2, ?)`, bob.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatalf("delete bob: %v", err)
	}
	var logs int
	_ = d.QueryRow(`SELECT COUNT(*) FROM traffic_logs WHERE user_id = ?`, bob.ID).Scan(&logs)
	if logs != 0 {
		t.Errorf("traffic logs were not cascaded: %d", logs)
	}
	if err := p.DeleteUser(ctx, bob.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing user: got %v, want ErrNotFound", err)
	}
}

func TestCertsUsedByInbound(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)

	cert, err := p.IssueCert(ctx, CertInput{Domain: "example.com", SelfSigned: true})
	if err != nil {
		t.Fatalf("issue cert: %v", err)
	}
	if !cert.SelfSigned || cert.NeedsRenewal || cert.ExpiresAt == nil {
		t.Errorf("unexpected cert view: %+v", cert)
	}
	if _, err := p.IssueCert(ctx, CertInput{Domain: "bad domain", SelfSigned: true}); err == nil {
		t.Error("invalid domain must fail")
	}

	ib, err := p.CreateInbound(ctx, InboundInput{Name: "ws", Protocol: xray.ProtocolVLESSWSTLS, Port: 9443, InboundOptions: xray.InboundOptions{Domain: "example.com"}})
	if err != nil {
		t.Fatalf("create ws inbound: %v", err)
	}
	if err := p.DeleteCert(cert.ID); err == nil {
		t.Error("certificate used by inbound must not be deletable")
	}
	// Re-issuing replaces the row instead of duplicating it.
	if _, err := p.IssueCert(ctx, CertInput{Domain: "example.com", SelfSigned: true}); err != nil {
		t.Fatalf("re-issue: %v", err)
	}
	if list, _ := p.ListCerts(); len(list) != 1 {
		t.Errorf("certs = %d, want 1", len(list))
	}
	if n, err := p.RenewCerts(ctx); err != nil || n != 0 {
		t.Errorf("renew fresh certs: n=%d err=%v", n, err)
	}
	if err := p.DeleteInbound(ctx, ib.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteCert(cert.ID); err != nil {
		t.Errorf("delete unused cert: %v", err)
	}
	if _, err := os.Stat(cert.CertPath); !os.IsNotExist(err) {
		t.Errorf("cert file still exists: %v", err)
	}
}

func installFakeSingBox(t *testing.T, p *Service) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dst := p.Manager().Path("sing-box")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestSingBoxInboundsWithFakeCore(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	// Without sing-box binary, TUIC inbounds must be rejected with a clear error.
	if _, err := p.IssueCert(ctx, CertInput{Domain: "hy.example.com", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "TUIC", Protocol: singbox.ProtocolTUICV5, Port: 18443, InboundOptions: xray.InboundOptions{Domain: "hy.example.com"}}); !errors.Is(err, ErrSingBoxMissing) {
		t.Fatalf("without sing-box core: got %v, want ErrSingBoxMissing", err)
	}
	installFakeSingBox(t, p)
	tuic, err := p.CreateInbound(ctx, InboundInput{Name: "TUIC", Protocol: singbox.ProtocolTUICV5, Port: 18443, InboundOptions: xray.InboundOptions{Domain: "hy.example.com"}, Congestion: "cubic"})
	if err != nil {
		t.Fatalf("create tuic: %v", err)
	}
	if tuic.Congestion != "cubic" || tuic.Domain != "hy.example.com" {
		t.Errorf("unexpected tuic view: %+v", tuic)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice", TrafficLimit: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	hy, err := p.CreateInbound(ctx, InboundInput{Name: "Hy2", Protocol: singbox.ProtocolHysteria2, Port: 19443, InboundOptions: xray.InboundOptions{Domain: "hy.example.com"}, UpMbps: 100, DownMbps: 200})
	if err != nil {
		t.Fatalf("create hysteria2: %v", err)
	}
	if hy.UpMbps != 100 || hy.DownMbps != 200 || hy.Domain != "hy.example.com" {
		t.Errorf("unexpected hysteria2 view: %+v", hy)
	}
	sbRaw, err := os.ReadFile(p.singBoxCfgPath())
	if err != nil {
		t.Fatalf("sing-box config: %v", err)
	}
	var sbCfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(sbRaw, &sbCfg); err != nil || len(sbCfg.Inbounds) != 2 {
		t.Fatalf("sing-box config inbounds=%d err=%v", len(sbCfg.Inbounds), err)
	}
	sbText := string(sbRaw)
	for _, want := range []string{`"type": "tuic"`, `"type": "hysteria2"`, `"salamander"`, `"tag": "user-u1"`, `"outbound": "user-u1"`, `"clash_api"`} {
		if !strings.Contains(sbText, want) {
			t.Errorf("sing-box config is missing %q: %s", want, sbText)
		}
	}
	xrayRaw, _ := os.ReadFile(p.xrayCfgPath)
	if strings.Contains(string(xrayRaw), "tuic") || strings.Contains(string(xrayRaw), "hysteria2") {
		t.Error("xray config must not contain sing-box protocols")
	}
	full, _ := p.loadUserLocked(u.ID)
	res, _, err := p.Subscription(full.Token, sub.FormatLinks, "panel.local")
	if err != nil {
		t.Fatal(err)
	}
	if body := string(res.Body); !strings.Contains(body, "tuic://") || !strings.Contains(body, "hysteria2://") {
		t.Errorf("subscription links missing sing-box protocols: %s", body)
	}
	sbSub, _, err := p.Subscription(full.Token, sub.FormatSingBox, "panel.local")
	if err != nil || !strings.Contains(string(sbSub.Body), `"type": "tuic"`) || !strings.Contains(string(sbSub.Body), `"type": "hysteria2"`) {
		t.Errorf("sing-box subscription: err=%v body=%s", err, sbSubBody(sbSub))
	}
	if err := p.DeleteInbound(ctx, hy.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteInbound(ctx, tuic.ID); err != nil {
		t.Fatal(err)
	}
	if st := p.Supervisor().Status("sing-box"); st.Running {
		t.Error("sing-box must be stopped when no enabled sing-box inbounds remain")
	}
}

func sbSubBody(r *sub.Result) string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func int64Ptr(v int64) *int64 { return &v }

func TestSubscriptionAndLinks(t *testing.T) {
	ctx := context.Background()
	p, db := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "ws.example.com", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "Reality", Protocol: xray.ProtocolVLESSReality, Port: 443}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "WS", Protocol: xray.ProtocolVLESSWSTLS, Port: 9443, InboundOptions: xray.InboundOptions{Domain: "ws.example.com"}}); err != nil {
		t.Fatal(err)
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice", TrafficLimit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SaveSubscriptionSettings("https://bad.example"); err == nil {
		t.Error("scheme in server address must be rejected")
	}
	if err := p.SaveSubscriptionSettings("host:443"); err == nil {
		t.Error("port in server address must be rejected")
	}
	if err := p.SaveSubscriptionSettings("203.0.113.5"); err != nil {
		t.Fatalf("save server address: %v", err)
	}
	if got := p.SubscriptionSettings().ServerAddress; got != "203.0.113.5" {
		t.Errorf("server address = %q", got)
	}
	full, err := p.loadUserLocked(u.ID)
	if err != nil {
		t.Fatal(err)
	}

	links, err := p.UserLinks(u.ID, "panel.local", "https://panel.example")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	if links.SubscriptionURL != "https://panel.example/sub/"+full.Token || links.SubscriptionPath != "/sub/"+full.Token {
		t.Errorf("subscription url = %q", links.SubscriptionURL)
	}
	if !links.Active || len(links.Links) != 2 {
		t.Fatalf("unexpected links view: %+v", links)
	}
	byName := map[string]UserLinkView{}
	for _, l := range links.Links {
		if !strings.HasPrefix(l.QR, "data:image/png;base64,") || !strings.HasPrefix(l.URI, "vless://") {
			t.Errorf("bad link: %+v", l)
		}
		byName[l.Name] = l
	}
	if byName["Reality"].Host != "203.0.113.5" || byName["WS"].Host != "ws.example.com" {
		t.Errorf("unexpected hosts: reality=%q ws=%q", byName["Reality"].Host, byName["WS"].Host)
	}

	res, su, err := p.Subscription(full.Token, sub.FormatLinks, "panel.local")
	if err != nil || su.ID != u.ID {
		t.Fatalf("links subscription: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(res.Body)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "@203.0.113.5:443") || !strings.Contains(lines[1], "@ws.example.com:9443") {
		t.Errorf("links payload = %q", string(res.Body))
	}
	res, _, err = p.Subscription(full.Token, sub.FormatV2Ray, "panel.local")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(res.Body))
	if err != nil || len(strings.Split(strings.TrimSpace(string(decoded)), "\n")) != 2 {
		t.Errorf("v2ray payload invalid: %v %q", err, string(res.Body))
	}
	res, _, err = p.Subscription(full.Token, sub.FormatSingBox, "panel.local")
	if err != nil || !strings.Contains(string(res.Body), `"outbounds"`) {
		t.Errorf("sing-box payload: %v %s", err, string(res.Body))
	}
	if _, _, err := p.Subscription("no-such-token", sub.FormatV2Ray, "panel.local"); !errors.Is(err, ErrSubNotFound) {
		t.Errorf("unknown token: got %v, want ErrSubNotFound", err)
	}

	// Without a configured server address, non-TLS inbounds fall back to the request host.
	if err := p.SaveSubscriptionSettings(""); err != nil {
		t.Fatal(err)
	}
	res, _, err = p.Subscription(full.Token, sub.FormatLinks, "panel.local")
	if err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(string(res.Body)), "\n")
	if !strings.Contains(lines[0], "@panel.local:443") {
		t.Errorf("fallback host not used: %q", lines[0])
	}

	// Disabled user -> ErrSubInactive with the user for Subscription-Userinfo.
	disable := false
	if _, err := p.UpdateUser(ctx, u.ID, UserUpdate{Enabled: &disable}); err != nil {
		t.Fatal(err)
	}
	_, su, err = p.Subscription(full.Token, sub.FormatV2Ray, "panel.local")
	if !errors.Is(err, ErrSubInactive) || su == nil {
		t.Errorf("inactive subscription: user=%v err=%v", su != nil, err)
	}

	// Reset traffic restores access for a user above the limit.
	enable := true
	if _, err := p.UpdateUser(ctx, u.ID, UserUpdate{Enabled: &enable, TrafficLimit: int64Ptr(100)}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET traffic_used = 150 WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	v, err := p.ResetUserTraffic(ctx, u.ID)
	if err != nil {
		t.Fatalf("ResetUserTraffic: %v", err)
	}
	if v.TrafficUsed != 0 || !v.Active {
		t.Errorf("after reset: %+v", v)
	}
	if _, err := p.ResetUserTraffic(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("reset missing user: got %v, want ErrNotFound", err)
	}
	if _, err := p.UserLinks(999, "panel.local", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("links missing user: got %v, want ErrNotFound", err)
	}
}

func TestMonthlyTrafficReset(t *testing.T) {
	p, db := newTestService(t)
	ctx := context.Background()
	u, err := p.CreateUser(ctx, UserInput{Name: "monthly", ResetMonthly: true, TrafficLimit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	prevNow := time.Now()
	prev := time.Date(prevNow.Year(), prevNow.Month(), 1, 0, 0, 0, 0, prevNow.Location()).AddDate(0, -1, 0)
	if _, err := db.Exec(`UPDATE users SET traffic_used = 500, traffic_reset_at = ? WHERE id = ?`, ts(prev), u.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := p.resetMonthlyLocked(now); err != nil {
		t.Fatal(err)
	}
	got, _ := p.loadUserLocked(u.ID)
	if got.TrafficUsed != 0 {
		t.Errorf("traffic_used = %d, want 0 after monthly reset", got.TrafficUsed)
	}
	if got.TrafficResetAt == nil || got.TrafficResetAt.Year() != now.Year() || got.TrafficResetAt.Month() != now.Month() {
		t.Errorf("traffic_reset_at = %v", got.TrafficResetAt)
	}
	// Same month: no reset.
	if _, err := db.Exec(`UPDATE users SET traffic_used = 42 WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.resetMonthlyLocked(now); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.loadUserLocked(u.ID); got.TrafficUsed != 42 {
		t.Errorf("traffic reset within the same month: %d", got.TrafficUsed)
	}
	// ResetMonthly=false users are never reset.
	u2, err := p.CreateUser(ctx, UserInput{Name: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET traffic_used = 77, traffic_reset_at = ? WHERE id = ?`, ts(prev), u2.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.resetMonthlyLocked(now); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.loadUserLocked(u2.ID); got.TrafficUsed != 77 {
		t.Errorf("non-monthly user traffic changed: %d", got.TrafficUsed)
	}
}

func TestPanelTLS(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)

	domain, _, _, err := p.PanelTLS()
	if err != nil || domain != "" {
		t.Fatalf("default panel TLS: domain=%q err=%v", domain, err)
	}
	if err := p.SetPanelTLS("example.com"); err == nil {
		t.Error("enabling HTTPS without a stored certificate must fail")
	}
	cert, err := p.IssueCert(ctx, CertInput{Domain: "example.com", SelfSigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetPanelTLS("example.com"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	domain, certPath, keyPath, err := p.PanelTLS()
	if err != nil || domain != "example.com" || certPath != cert.CertPath || keyPath != cert.KeyPath {
		t.Errorf("PanelTLS = (%q, %q, %q, %v)", domain, certPath, keyPath, err)
	}
	if err := p.SetPanelTLS(""); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if domain, _, _, err := p.PanelTLS(); err != nil || domain != "" {
		t.Errorf("after disable: domain=%q err=%v", domain, err)
	}
	// The panel certificate may also be deleted once HTTPS is disabled.
	if err := p.SetPanelTLS("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := p.SetPanelTLS(""); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteCert(cert.ID); err != nil {
		t.Errorf("delete cert: %v", err)
	}
}

func TestParseStatName(t *testing.T) {
	cases := []struct {
		name      string
		kind      string
		id        int64
		direction string
		ok        bool
	}{
		{"user>>>u12>>>traffic>>>uplink", "user", 12, "uplink", true},
		{"user>>>u3>>>traffic>>>downlink", "user", 3, "downlink", true},
		{"inbound>>>inbound-7>>>traffic>>>uplink", "inbound", 7, "uplink", true},
		{"user>>>u0>>>traffic>>>uplink", "", 0, "", false},
		{"user>>>x1>>>traffic>>>uplink", "", 0, "", false},
		{"inbound>>>api>>>traffic>>>uplink", "", 0, "", false},
		{"user>>>u1>>>traffic>>>other", "user", 1, "other", true},
		{"garbage", "", 0, "", false},
	}
	for _, tc := range cases {
		kind, id, dir, ok := parseStatName(tc.name)
		if kind != tc.kind || id != tc.id || dir != tc.direction || ok != tc.ok {
			t.Errorf("parseStatName(%q) = (%q,%d,%q,%v), want (%q,%d,%q,%v)", tc.name, kind, id, dir, ok, tc.kind, tc.id, tc.direction, tc.ok)
		}
	}
}

func TestListCores(t *testing.T) {
	p, _ := newTestService(t)
	cores := p.ListCores()
	if len(cores) != 4 {
		t.Fatalf("cores = %d, want 4", len(cores))
	}
	if cores[0].Name != "xray" || cores[0].Installed {
		t.Errorf("unexpected xray core view: %+v", cores[0])
	}
	if st := p.XrayStatus(); st.Installed || st.Running {
		t.Errorf("unexpected xray status: %+v", st)
	}
}

func TestConfigIsValidJSONWithUsers(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.CreateUser(ctx, UserInput{Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "ss", Protocol: xray.ProtocolShadowsocks2022, Port: 8388}); err != nil {
		t.Fatal(err)
	}
	raw := readXrayConfig(t, p)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("config is not valid JSON: %v", err)
	}
	if !strings.Contains(raw, `"email": "u1"`) {
		t.Error("user u1 is missing in the SS-2022 clients")
	}
	if strings.Contains(raw, "private_key") {
		t.Errorf("stored config should use xray field names, not internal ones")
	}
}

func TestGroupsAndAssignment(t *testing.T) {
	p, _ := newTestService(t)
	ctx := context.Background()
	if _, err := p.CreateGroup(" ", ""); err == nil {
		t.Error("empty group name must fail")
	}
	g1, err := p.CreateGroup("Family", "родные")
	if err != nil || g1.ID == 0 || g1.Name != "Family" || g1.Description != "родные" {
		t.Fatalf("CreateGroup: %+v err=%v", g1, err)
	}
	if _, err := p.CreateGroup("Family", ""); err == nil {
		t.Error("duplicate group name must fail")
	}
	u, err := p.CreateUser(ctx, UserInput{Name: "alice", GroupID: &g1.ID})
	if err != nil {
		t.Fatalf("create user with group: %v", err)
	}
	if u.GroupID == nil || *u.GroupID != g1.ID {
		t.Errorf("user group = %v, want %d", u.GroupID, g1.ID)
	}
	groups, err := p.ListGroups()
	if err != nil || len(groups) != 1 || groups[0].Users != 1 {
		t.Errorf("ListGroups = %+v err=%v", groups, err)
	}
	bad := int64(999)
	if _, err := p.CreateUser(ctx, UserInput{Name: "bob", GroupID: &bad}); err == nil {
		t.Error("unknown group on create must fail")
	}
	g2, err := p.CreateGroup("Work", "")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := p.UpdateUser(ctx, u.ID, UserUpdate{GroupID: &g2.ID}); err != nil || v.GroupID == nil || *v.GroupID != g2.ID {
		t.Errorf("update group: %+v err=%v", v, err)
	}
	if _, err := p.UpdateUser(ctx, u.ID, UserUpdate{GroupID: &bad}); err == nil {
		t.Error("update to unknown group must fail")
	}
	if v, err := p.UpdateUser(ctx, u.ID, UserUpdate{RemoveGroup: true}); err != nil || v.GroupID != nil {
		t.Errorf("remove group: %+v err=%v", v, err)
	}
	// Deleting a group ungroups its users (ON DELETE SET NULL).
	if _, err := p.UpdateUser(ctx, u.ID, UserUpdate{GroupID: &g1.ID}); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteGroup(g1.ID); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	loaded, err := p.loadUserLocked(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.GroupID != nil {
		t.Errorf("user group must be NULL after group deletion, got %v", *loaded.GroupID)
	}
	if err := p.DeleteGroup(g1.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing group: got %v, want ErrNotFound", err)
	}
}

func TestRunChecks(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	installFakeXray(t, p)
	if _, err := p.IssueCert(ctx, CertInput{Domain: "check.example", SelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveSubscriptionSettings("203.0.113.50"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "ws", Protocol: xray.ProtocolVLESSWSTLS, Port: 9443, InboundOptions: xray.InboundOptions{Domain: "check.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "reality", Protocol: xray.ProtocolVLESSReality, Port: 443}); err != nil {
		t.Fatal(err)
	}

	origTCP, origTLS, origDNS := dialTCP, dialTLS, lookupHost
	defer func() { dialTCP, dialTLS, lookupHost = origTCP, origTLS, origDNS }()
	var tcpTargets, tlsTargets []string
	dialTCP = func(addr string, timeout time.Duration) (net.Conn, error) {
		tcpTargets = append(tcpTargets, addr)
		if strings.HasPrefix(addr, "203.0.113.50:443") {
			return nil, errors.New("i/o timeout")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	dialTLS = func(addr, serverName string, timeout time.Duration) (net.Conn, error) {
		tlsTargets = append(tlsTargets, addr+"|"+serverName)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	lookupHost = func(ctx context.Context, host string) ([]string, error) { return []string{"203.0.113.50"}, nil }

	results, err := p.RunChecks(ctx)
	if err != nil {
		t.Fatalf("RunChecks: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4 (%+v)", len(results), results)
	}
	find := func(kind, target string) *CheckResult {
		for i := range results {
			if results[i].Kind == kind && results[i].Target == target {
				return &results[i]
			}
		}
		return nil
	}
	if r := find("port", "203.0.113.50:443"); r == nil || r.OK || !strings.Contains(r.Detail, "timeout") {
		t.Errorf("reality port check should fail: %+v", r)
	}
	if r := find("port", "check.example:9443"); r == nil || !r.OK {
		t.Errorf("ws port check should succeed: %+v", r)
	}
	if r := find("tls", "check.example"); r == nil || !r.OK {
		t.Errorf("tls check should succeed: %+v", r)
	}
	if r := find("reality-sni", xray.DefaultSNI); r == nil || !r.OK {
		t.Errorf("reality sni check should succeed: %+v", r)
	}
	if len(tlsTargets) != 2 {
		t.Errorf("tls dials = %v, want TLS + REALITY SNI", tlsTargets)
	}

	history, err := p.CheckHistory(10)
	if err != nil || len(history) != 4 {
		t.Fatalf("CheckHistory = %d, err=%v", len(history), err)
	}
	for _, h := range history {
		if h.ID == 0 || h.CheckedAt.IsZero() {
			t.Errorf("history entry not persisted correctly: %+v", h)
		}
	}
	if err := p.ClearChecks(); err != nil {
		t.Fatalf("ClearChecks: %v", err)
	}
	if history, err := p.CheckHistory(10); err != nil || len(history) != 0 {
		t.Fatalf("history after clear = %d, err=%v", len(history), err)
	}
}

func TestRoutingSettingsGeo(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	if err := p.SaveRoutingSettings(ctx, RoutingSettings{BlockPrivateIPs: true, DirectGeoIP: "r1"}); err == nil {
		t.Error("invalid geo code must fail")
	}
	installFakeXray(t, p)
	if _, err := p.CreateInbound(ctx, InboundInput{Name: "reality", Protocol: xray.ProtocolVLESSReality, Port: 443}); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveRoutingSettings(ctx, RoutingSettings{BlockPrivateIPs: true, BlockAds: true}); err == nil || !strings.Contains(err.Error(), "geoip.dat") {
		t.Errorf("ads without geo files: got %v, want missing geo files error", err)
	}
	for _, f := range []string{"geoip.dat", "geosite.dat"} {
		if err := os.WriteFile(filepath.Join(p.Manager().BinDir, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.SaveRoutingSettings(ctx, RoutingSettings{BlockPrivateIPs: true, BlockAds: true, DirectGeoIP: "RU"}); err != nil {
		t.Fatalf("save routing: %v", err)
	}
	got := p.GetRoutingSettings()
	if !got.BlockPrivateIPs || !got.BlockAds || got.DirectGeoIP != "ru" {
		t.Errorf("routing settings = %+v", got)
	}
	cfg := readXrayConfig(t, p)
	if !strings.Contains(cfg, "geosite:category-ads-all") || !strings.Contains(cfg, `"geoip:ru"`) {
		t.Errorf("xray config missing geo rules")
	}
	if err := p.SaveRoutingSettings(ctx, RoutingSettings{BlockPrivateIPs: true}); err != nil {
		t.Fatal(err)
	}
	if cfg := readXrayConfig(t, p); strings.Contains(cfg, "geosite:") || strings.Contains(cfg, "geoip:") {
		t.Error("geo rules must be removed after disabling")
	}
}

func TestEnforceDeviceLimits(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestService(t)
	u, err := p.CreateUser(ctx, UserInput{Name: "limited", DeviceLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p.activeUsers[u.ID] = true
	// Within the limit: nothing happens.
	if err := p.enforceDeviceLimitsLocked(ctx, nil, map[int64][]xray.OnlineIP{u.ID: {{IP: "1.1.1.1"}}}, now); err != nil {
		t.Fatal(err)
	}
	if !p.activeUsers[u.ID] || len(p.deviceKicks) != 0 {
		t.Errorf("kick within limit: active=%v kicks=%v", p.activeUsers[u.ID], p.deviceKicks)
	}
	c, err := xray.NewClient("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// No stats client -> enforcement is skipped.
	if err := p.enforceDeviceLimitsLocked(ctx, nil, map[int64][]xray.OnlineIP{u.ID: {{IP: "1.1.1.1"}, {IP: "2.2.2.2"}}}, now); err != nil {
		t.Fatal(err)
	}
	if len(p.deviceKicks) != 0 {
		t.Error("enforce must be a no-op without a stats client")
	}
	// Exceeding device_limit with a client: user is deactivated and cooldown recorded.
	if err := p.enforceDeviceLimitsLocked(ctx, c, map[int64][]xray.OnlineIP{u.ID: {{IP: "1.1.1.1"}, {IP: "2.2.2.2"}}}, now); err != nil {
		t.Fatal(err)
	}
	if p.activeUsers[u.ID] {
		t.Error("user must be deactivated after exceeding device_limit")
	}
	if kickedAt, ok := p.deviceKicks[u.ID]; !ok || !kickedAt.Equal(now) {
		t.Errorf("device kick not recorded: %v", p.deviceKicks)
	}
	// Cooldown persists, then expires.
	_ = p.enforceDeviceLimitsLocked(ctx, c, nil, now.Add(time.Minute))
	if _, ok := p.deviceKicks[u.ID]; !ok {
		t.Error("kick must persist during cooldown")
	}
	_ = p.enforceDeviceLimitsLocked(ctx, c, nil, now.Add(6*time.Minute))
	if _, ok := p.deviceKicks[u.ID]; ok {
		t.Error("kick must expire after cooldown")
	}
}

func TestCascadeProvisionHelpers(t *testing.T) {
	priv, pub, err := generateRelayKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(priv), "OPENSSH PRIVATE KEY") || !strings.HasPrefix(string(pub), "ssh-ed25519 ") {
		t.Errorf("generated key = %q / %q", priv[:min(len(priv), 40)], pub)
	}
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := appendAuthorizedKey(path, string(pub)); err != nil {
		t.Fatal(err)
	}
	if err := appendAuthorizedKey(path, string(pub)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "ssh-ed25519 ") != 1 {
		t.Errorf("authorized_keys must contain key once: %q", data)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("authorized_keys mode = %o, want 600", st.Mode().Perm())
	}
	p, _ := newTestService(t)
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "ru.example", EntrySSHUser: "ubuntu", EntrySSHPort: 2222, SSH: true, SSHUser: "root", SSHPort: 22, SSHKey: "/root/.ssh/id_ed25519_relay"}); err != nil {
		t.Fatal(err)
	}
	if cs := p.CascadeSettings(); cs.EntrySSHPort != 2222 || cs.EntrySSHUser != "ubuntu" {
		t.Errorf("entry ssh = %s:%d, want ubuntu:2222", cs.EntrySSHUser, cs.EntrySSHPort)
	}
	if err := p.SaveCascadeSettings(CascadeInput{EntryHost: "ru.example", EntrySSHPort: 70000, SSH: true}); err == nil {
		t.Error("invalid entry ssh port must fail")
	}
}

func TestPanelSlug(t *testing.T) {
	p, _ := newTestService(t)
	slug := p.PanelSlug()
	if !validPanelSlug(slug) || len(slug) < 16 {
		t.Fatalf("generated panel slug = %q", slug)
	}
	if again := p.PanelSlug(); again != slug {
		t.Errorf("panel slug must be persistent: %q != %q", again, slug)
	}
	if _, err := p.SetPanelSlug("short"); err == nil {
		t.Error("too short panel slug must be rejected")
	}
	if _, err := p.SetPanelSlug("bad/slug"); err == nil {
		t.Error("panel slug with slash must be rejected")
	}
	custom, err := p.SetPanelSlug("my-secret_code123")
	if err != nil || custom != "my-secret_code123" || p.PanelSlug() != custom {
		t.Fatalf("set panel slug = %q, err=%v", custom, err)
	}
	rotated, err := p.RotatePanelSlug()
	if err != nil || !validPanelSlug(rotated) || rotated == custom {
		t.Fatalf("rotated panel slug = %q, err=%v", rotated, err)
	}
	if p.PanelSlug() != rotated {
		t.Error("rotated slug must persist")
	}
}
