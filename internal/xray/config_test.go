package xray

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nori/internal/models"
)

func testUserSSKey() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func mustEncodeConfig(t *testing.T, protocol string, opts InboundOptions) string {
	t.Helper()
	cfg, err := BuildInboundConfig(protocol, opts)
	if err != nil {
		t.Fatalf("BuildInboundConfig(%s): %v", protocol, err)
	}
	raw, err := EncodeInboundConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type parsedConfig struct {
	API struct {
		Tag      string   `json:"tag"`
		Services []string `json:"services"`
	} `json:"api"`
	Inbounds []struct {
		Tag            string         `json:"tag"`
		Listen         string         `json:"listen"`
		Port           int            `json:"port"`
		Protocol       string         `json:"protocol"`
		Settings       map[string]any `json:"settings"`
		StreamSettings map[string]any `json:"streamSettings"`
	} `json:"inbounds"`
	Outbounds []map[string]any `json:"outbounds"`
	Routing   struct {
		Rules []map[string]any `json:"rules"`
	} `json:"routing"`
	Stats  map[string]any `json:"stats"`
	Policy struct {
		Levels map[string]map[string]bool `json:"levels"`
		System map[string]bool            `json:"system"`
	} `json:"policy"`
}

func TestBuildConfigAllProtocols(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Hour)
	users := []models.User{
		{ID: 1, Name: "active", UUID: "11111111-1111-4111-8111-111111111111", SSKey: testUserSSKey(), Enabled: true},
		{ID: 2, Name: "disabled", UUID: "22222222-2222-4222-8222-222222222222", SSKey: testUserSSKey(), Enabled: false},
		{ID: 3, Name: "expired", UUID: "33333333-3333-4333-8333-333333333333", SSKey: testUserSSKey(), Enabled: true, ExpireAt: &expired},
		{ID: 4, Name: "limited", UUID: "44444444-4444-4444-8444-444444444444", SSKey: testUserSSKey(), Enabled: true, TrafficLimit: 100, TrafficUsed: 100},
		{ID: 5, Name: "under-limit", UUID: "55555555-5555-4555-8555-555555555555", SSKey: testUserSSKey(), Enabled: true, TrafficLimit: 100, TrafficUsed: 99},
	}
	inbounds := []models.Inbound{
		{ID: 10, Name: "reality", Protocol: ProtocolVLESSReality, Port: 443, Enabled: true, Config: mustEncodeConfig(t, ProtocolVLESSReality, InboundOptions{SNI: "www.example.com"})},
		{ID: 11, Name: "xhttp", Protocol: ProtocolVLESSXHTTPReality, Port: 8443, Enabled: true, Config: mustEncodeConfig(t, ProtocolVLESSXHTTPReality, InboundOptions{SNI: "www.example.com", Path: "/xh"})},
		{ID: 12, Name: "ws", Protocol: ProtocolVLESSWSTLS, Port: 9443, Enabled: true, Config: mustEncodeConfig(t, ProtocolVLESSWSTLS, InboundOptions{Domain: "example.com"})},
		{ID: 13, Name: "ss", Protocol: ProtocolShadowsocks2022, Port: 8388, Enabled: true, Config: mustEncodeConfig(t, ProtocolShadowsocks2022, InboundOptions{})},
		{ID: 14, Name: "off", Protocol: ProtocolShadowsocks2022, Port: 8389, Enabled: false, Config: mustEncodeConfig(t, ProtocolShadowsocks2022, InboundOptions{})},
		{ID: 15, Name: "cdn", Protocol: ProtocolVLESSXHTTPTLS, Port: 10443, Enabled: true, Config: mustEncodeConfig(t, ProtocolVLESSXHTTPTLS, InboundOptions{Domain: "example.com", Path: "/cdn"})},
	}
	certs := map[string]CertFiles{"example.com": {CertPath: "/etc/nori/certs/example.com/cert.pem", KeyPath: "/etc/nori/certs/example.com/key.pem"}}

	raw, err := BuildConfig(BuildInput{Inbounds: inbounds, Users: users, Certs: certs, Now: now})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var pc parsedConfig
	if err := json.Unmarshal(raw, &pc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if pc.API.Tag != "api" || pc.Stats == nil {
		t.Error("api/stats section is missing")
	}
	if len(pc.Routing.Rules) == 0 || pc.Routing.Rules[0]["outboundTag"] != "api" {
		t.Errorf("api routing rule is missing: %v", pc.Routing.Rules)
	}
	if !pc.Policy.Levels["0"]["statsUserUplink"] || !pc.Policy.System["statsInboundDownlink"] {
		t.Error("stats policy flags are missing")
	}
	if len(pc.Inbounds) != 6 { // api + 5 enabled
		t.Fatalf("inbounds = %d, want 6", len(pc.Inbounds))
	}
	apiInbound := pc.Inbounds[0]
	if apiInbound.Tag != "api" || apiInbound.Protocol != "dokodemo-door" || apiInbound.Port != 10085 || apiInbound.Listen != "127.0.0.1" {
		t.Errorf("unexpected api inbound: %+v", apiInbound)
	}

	byTag := map[string]int{}
	for i, ib := range pc.Inbounds {
		byTag[ib.Tag] = i
	}
	for _, tag := range []string{"inbound-10", "inbound-11", "inbound-12", "inbound-13", "inbound-15"} {
		if _, ok := byTag[tag]; !ok {
			t.Errorf("missing inbound %s", tag)
		}
	}
	if _, ok := byTag["inbound-14"]; ok {
		t.Error("disabled inbound must be omitted")
	}

	activeEmails := func(settings map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		clients, _ := settings["clients"].([]any)
		for _, c := range clients {
			cm, _ := c.(map[string]any)
			email, _ := cm["email"].(string)
			out[email] = cm
		}
		return out
	}

	// VLESS + REALITY
	reality := pc.Inbounds[byTag["inbound-10"]]
	if reality.Protocol != "vless" || reality.Settings["decryption"] != "none" {
		t.Errorf("unexpected reality settings: %+v", reality.Settings)
	}
	rc := activeEmails(reality.Settings)
	if len(rc) != 2 || rc["u1"] == nil || rc["u5"] == nil || rc["u2"] != nil || rc["u3"] != nil || rc["u4"] != nil {
		t.Errorf("unexpected reality clients: %v", rc)
	}
	if rc["u1"]["flow"] != DefaultFlow || rc["u1"]["id"] != users[0].UUID {
		t.Errorf("unexpected reality client: %v", rc["u1"])
	}
	if reality.StreamSettings["network"] != "raw" || reality.StreamSettings["security"] != "reality" {
		t.Errorf("unexpected reality stream: %v", reality.StreamSettings)
	}
	rs, _ := reality.StreamSettings["realitySettings"].(map[string]any)
	if rs["target"] != "www.example.com:443" || rs["privateKey"] == "" {
		t.Errorf("unexpected realitySettings: %v", rs)
	}
	if sn, _ := rs["serverNames"].([]any); len(sn) != 1 || sn[0] != "www.example.com" {
		t.Errorf("unexpected serverNames: %v", rs["serverNames"])
	}

	// VLESS + XHTTP + REALITY
	xhttp := pc.Inbounds[byTag["inbound-11"]]
	if xhttp.StreamSettings["network"] != "xhttp" || xhttp.StreamSettings["security"] != "reality" {
		t.Errorf("unexpected xhttp stream: %v", xhttp.StreamSettings)
	}
	xs, _ := xhttp.StreamSettings["xhttpSettings"].(map[string]any)
	if xs["path"] != "/xh" {
		t.Errorf("xhttp path = %v, want /xh", xs["path"])
	}
	if c := activeEmails(xhttp.Settings); c["u1"]["flow"] != "" {
		t.Errorf("xhttp clients must have empty flow, got %v", c["u1"]["flow"])
	}

	// VLESS + WS + TLS
	ws := pc.Inbounds[byTag["inbound-12"]]
	if ws.StreamSettings["network"] != "ws" || ws.StreamSettings["security"] != "tls" {
		t.Errorf("unexpected ws stream: %v", ws.StreamSettings)
	}
	ts, _ := ws.StreamSettings["tlsSettings"].(map[string]any)
	certsAny, _ := ts["certificates"].([]any)
	if len(certsAny) != 1 {
		t.Fatalf("tls certificates = %v", ts["certificates"])
	}
	cert0, _ := certsAny[0].(map[string]any)
	if cert0["certificateFile"] != "/etc/nori/certs/example.com/cert.pem" || cert0["keyFile"] != "/etc/nori/certs/example.com/key.pem" {
		t.Errorf("unexpected tls certificate paths: %v", cert0)
	}
	wsSet, _ := ws.StreamSettings["wsSettings"].(map[string]any)
	if wsSet["path"] != DefaultWSPath {
		t.Errorf("ws path = %v", wsSet["path"])
	}

	// Shadowsocks 2022
	ss := pc.Inbounds[byTag["inbound-13"]]
	if ss.Protocol != "shadowsocks" {
		t.Errorf("ss protocol = %q", ss.Protocol)
	}
	if ss.Settings["method"] != MethodSS2022AES128 || ss.Settings["network"] != "tcp,udp" || ss.Settings["password"] == "" {
		t.Errorf("unexpected ss settings: %v", ss.Settings)
	}
	ssClients := activeEmails(ss.Settings)
	if len(ssClients) != 2 {
		t.Fatalf("ss clients = %v, want 2", ssClients)
	}
	expectedKey, _ := UserSSKey(testUserSSKey(), MethodSS2022AES128)
	if ssClients["u1"]["password"] != expectedKey {
		t.Errorf("ss client key = %v, want %v", ssClients["u1"]["password"], expectedKey)
	}
	if _, hasMethod := ssClients["u1"]["method"]; hasMethod {
		t.Error("ss multi-user client must not set method")
	}
	if ss.StreamSettings != nil {
		t.Errorf("ss inbound must not have streamSettings: %v", ss.StreamSettings)
	}

	// VLESS + XHTTP + TLS (CDN mode)
	cdn := pc.Inbounds[byTag["inbound-15"]]
	if cdn.Protocol != "vless" || cdn.StreamSettings["network"] != "xhttp" || cdn.StreamSettings["security"] != "tls" {
		t.Errorf("unexpected cdn stream: %+v", cdn.StreamSettings)
	}
	cxx, _ := cdn.StreamSettings["xhttpSettings"].(map[string]any)
	if cxx["path"] != "/cdn" || cxx["host"] != "example.com" || cxx["mode"] != "auto" {
		t.Errorf("unexpected cdn xhttpSettings: %v", cxx)
	}
	ctls, _ := cdn.StreamSettings["tlsSettings"].(map[string]any)
	if ctls["serverName"] != "example.com" {
		t.Errorf("unexpected cdn tlsSettings: %v", ctls)
	}
	if cdnClients := activeEmails(cdn.Settings); len(cdnClients) != 2 || cdnClients["u1"]["flow"] != nil {
		t.Errorf("unexpected cdn clients: %v", cdnClients)
	}
}

func TestBuildConfigCascade(t *testing.T) {
	reality := mustEncodeConfig(t, ProtocolVLESSReality, InboundOptions{})
	in := BuildInput{
		Inbounds: []models.Inbound{{ID: 1, Protocol: ProtocolVLESSReality, Port: 443, Enabled: true, Config: reality}},
		Cascade:  &Cascade{LocalAddr: "127.0.0.1:10808"},
	}
	type parsedOutbound struct {
		Tag      string `json:"tag"`
		Protocol string `json:"protocol"`
		Settings struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
		} `json:"settings"`
	}
	type parsedCascade struct {
		Outbounds []parsedOutbound `json:"outbounds"`
		Routing   struct {
			Rules     []map[string]any `json:"rules"`
			Balancers []map[string]any `json:"balancers"`
		} `json:"routing"`
		Observatory map[string]any `json:"observatory"`
	}

	raw, err := BuildConfig(in)
	if err != nil {
		t.Fatalf("strict cascade: %v", err)
	}
	var pc parsedCascade
	if err := json.Unmarshal(raw, &pc); err != nil {
		t.Fatal(err)
	}
	if len(pc.Outbounds) != 2 {
		t.Fatalf("outbounds = %d, want 2 (direct + ssh-exit)", len(pc.Outbounds))
	}
	var sshOut *parsedOutbound
	for i := range pc.Outbounds {
		if pc.Outbounds[i].Tag == CascadeOutboundTag {
			sshOut = &pc.Outbounds[i]
		}
	}
	if sshOut == nil || sshOut.Protocol != "socks" {
		t.Fatalf("ssh-exit outbound missing: %+v", pc.Outbounds)
	}
	if sshOut.Settings.Address != "127.0.0.1" || sshOut.Settings.Port != 10808 {
		t.Errorf("unexpected socks settings: %+v", sshOut.Settings)
	}
	if len(pc.Routing.Rules) != 2 || pc.Routing.Rules[1]["outboundTag"] != CascadeOutboundTag {
		t.Errorf("strict routing rule mismatch: %v", pc.Routing.Rules)
	}
	if len(pc.Routing.Balancers) != 0 || pc.Observatory != nil {
		t.Errorf("strict mode must not add balancer/observatory: %v %v", pc.Routing.Balancers, pc.Observatory)
	}

	// Fallback mode: balancer + observatory.
	in.Cascade.Fallback = true
	raw, err = BuildConfig(in)
	if err != nil {
		t.Fatalf("fallback cascade: %v", err)
	}
	pc = parsedCascade{}
	if err := json.Unmarshal(raw, &pc); err != nil {
		t.Fatal(err)
	}
	if len(pc.Routing.Balancers) != 1 || pc.Routing.Balancers[0]["tag"] != CascadeBalancerTag || pc.Routing.Balancers[0]["fallbackTag"] != "direct" {
		t.Errorf("fallback balancer mismatch: %v", pc.Routing.Balancers)
	}
	if len(pc.Routing.Rules) != 2 || pc.Routing.Rules[1]["balancerTag"] != CascadeBalancerTag {
		t.Errorf("fallback routing rule mismatch: %v", pc.Routing.Rules)
	}
	subjects, _ := pc.Observatory["subjectSelector"].([]any)
	if len(subjects) != 1 || subjects[0] != CascadeOutboundTag || pc.Observatory["probeURL"] == nil {
		t.Errorf("unexpected observatory: %v", pc.Observatory)
	}

	// No enabled inbounds: outbound exists, but no cascade rule is added.
	in.Inbounds[0].Enabled = false
	raw, err = BuildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	pc = parsedCascade{}
	_ = json.Unmarshal(raw, &pc)
	if len(pc.Routing.Rules) != 1 {
		t.Errorf("rules without inbounds = %v, want only the api rule", pc.Routing.Rules)
	}

	// Invalid local address.
	in.Cascade.LocalAddr = "not-an-address"
	if _, err := BuildConfig(in); err == nil {
		t.Error("invalid cascade local addr must fail")
	}
}

func TestBuildConfigErrors(t *testing.T) {
	reality := mustEncodeConfig(t, ProtocolVLESSReality, InboundOptions{})
	ws := mustEncodeConfig(t, ProtocolVLESSWSTLS, InboundOptions{Domain: "example.com"})

	if _, err := BuildConfig(BuildInput{Inbounds: []models.Inbound{
		{ID: 1, Protocol: ProtocolVLESSReality, Port: 443, Enabled: true, Config: reality},
		{ID: 2, Protocol: ProtocolVLESSReality, Port: 443, Enabled: true, Config: reality},
	}}); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("duplicate port: got %v, want already used error", err)
	}

	if _, err := BuildConfig(BuildInput{Inbounds: []models.Inbound{
		{ID: 3, Protocol: ProtocolVLESSWSTLS, Port: 443, Enabled: true, Config: ws},
	}}); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("missing certificate: got %v, want no certificate error", err)
	}

	if _, err := BuildConfig(BuildInput{Inbounds: []models.Inbound{
		{ID: 4, Protocol: ProtocolVLESSReality, Port: 10085, Enabled: true, Config: reality},
	}}); err == nil {
		t.Error("port conflict with the stats API must fail")
	}
}

func TestBuildConfigTrojanVmessAndAntiSSRF(t *testing.T) {
	trojan := mustEncodeConfig(t, ProtocolTrojanGRPCTLS, InboundOptions{Domain: "example.com"})
	vmess := mustEncodeConfig(t, ProtocolVMessWSTLS, InboundOptions{Domain: "example.com", Path: "/vm"})
	users := []models.User{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", Password: "pw-1", Enabled: true}}
	certs := map[string]CertFiles{"example.com": {CertPath: "/c.pem", KeyPath: "/k.pem"}}
	in := BuildInput{
		Inbounds: []models.Inbound{
			{ID: 1, Protocol: ProtocolTrojanGRPCTLS, Port: 443, Enabled: true, Config: trojan},
			{ID: 2, Protocol: ProtocolVMessWSTLS, Port: 444, Enabled: true, Config: vmess},
		},
		Users: users, Certs: certs, BlockPrivateIPs: true,
	}
	raw, err := BuildConfig(in)
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	body := string(raw)
	for _, want := range []string{
		`"protocol": "trojan"`, `"password": "pw-1"`, `"network": "grpc"`, `"serviceName": "trojan"`,
		`"protocol": "vmess"`, `"path": "/vm"`, `"id": "11111111-1111-4111-8111-111111111111"`,
		`"outboundTag": "block"`, `"protocol": "blackhole"`, `"169.254.0.0/16"`, `"fc00::/7"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("config missing %q", want)
		}
	}
	// The private-IP rule must come before the cascade rule so cascade traffic cannot bypass anti-SSRF.
	in.Cascade = &Cascade{LocalAddr: "127.0.0.1:10808"}
	in.BlockPrivateIPs = false
	raw, err = BuildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"outboundTag": "block"`) {
		t.Error("block rule must be absent when BlockPrivateIPs is off")
	}
	in.BlockPrivateIPs = true
	raw, err = BuildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	iBlock := strings.Index(string(raw), `"outboundTag": "block"`)
	iCascade := strings.Index(string(raw), `"outboundTag": "ssh-exit"`)
	if iBlock == -1 || iCascade == -1 || iBlock > iCascade {
		t.Errorf("block rule must precede cascade rule: block=%d cascade=%d", iBlock, iCascade)
	}
}

func TestBuildConfigGeoRouting(t *testing.T) {
	reality := mustEncodeConfig(t, ProtocolVLESSReality, InboundOptions{})
	in := BuildInput{
		Inbounds: []models.Inbound{{ID: 1, Protocol: ProtocolVLESSReality, Port: 443, Enabled: true, Config: reality}},
		BlockAds: true, DirectGeoIP: "RU",
	}
	raw, err := BuildConfig(in)
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	body := string(raw)
	for _, want := range []string{`"geosite:category-ads-all"`, `"outboundTag": "block"`, `"geoip:ru"`, `"outboundTag": "direct"`, `"protocol": "blackhole"`, `"domainStrategy": "IPIfNonMatch"`} {
		if !strings.Contains(body, want) {
			t.Errorf("config missing %q", want)
		}
	}
	iAds := strings.Index(body, "geosite:category-ads-all")
	iGeo := strings.Index(body, "geoip:ru")
	if iAds == -1 || iGeo == -1 || iAds > iGeo {
		t.Errorf("ads rule must precede geoip-direct rule (ads=%d geo=%d)", iAds, iGeo)
	}
	// Only ads blocking (without private-IP blocking) still needs the blackhole outbound.
	in.BlockAds, in.BlockPrivateIPs, in.DirectGeoIP = true, false, ""
	raw, err = BuildConfig(in)
	if err != nil || !strings.Contains(string(raw), `"protocol": "blackhole"`) {
		t.Errorf("blackhole outbound required for ads blocking: %v", err)
	}
	in.BlockAds, in.DirectGeoIP = false, ""
	raw, _ = BuildConfig(in)
	if strings.Contains(string(raw), "geosite:") || strings.Contains(string(raw), "geoip:") || strings.Contains(string(raw), "domainStrategy") {
		t.Error("geo rules and domainStrategy must be absent when disabled")
	}
	in.DirectGeoIP = "r1"
	if _, err := BuildConfig(in); err == nil {
		t.Error("invalid country code must fail")
	}
}
