package sub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"net/url"
	"strings"
	"testing"

	"nori/internal/models"
	"nori/internal/singbox"
	"nori/internal/xray"
)

func testSSKey() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func testNodes(t *testing.T) []Node {
	t.Helper()
	u := models.User{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", SSKey: testSSKey()}
	build := func(protocol string, opts xray.InboundOptions) xray.InboundConfig {
		cfg, err := xray.BuildInboundConfig(protocol, opts)
		if err != nil {
			t.Fatalf("BuildInboundConfig(%s): %v", protocol, err)
		}
		return cfg
	}
	reality := build(xray.ProtocolVLESSReality, xray.InboundOptions{})
	return []Node{
		{ID: 1, Name: "Reality", Protocol: xray.ProtocolVLESSReality, Host: "203.0.113.5", Port: 443, Config: reality, User: u},
		{ID: 2, Name: "XHTTP Reality", Protocol: xray.ProtocolVLESSXHTTPReality, Host: "203.0.113.5", Port: 8443, User: u,
			Config: build(xray.ProtocolVLESSXHTTPReality, xray.InboundOptions{Path: "/xh"})},
		{ID: 3, Name: "CDN XHTTP", Protocol: xray.ProtocolVLESSXHTTPTLS, Host: "cdn.example.com", Port: 443, User: u,
			Config: build(xray.ProtocolVLESSXHTTPTLS, xray.InboundOptions{Domain: "cdn.example.com", Path: "/cdn"})},
		{ID: 4, Name: "WS TLS", Protocol: xray.ProtocolVLESSWSTLS, Host: "ws.example.com", Port: 443, User: u,
			Config: build(xray.ProtocolVLESSWSTLS, xray.InboundOptions{Domain: "ws.example.com", Path: "/ws"})},
		{ID: 5, Name: "SS 2022", Protocol: xray.ProtocolShadowsocks2022, Host: "203.0.113.5", Port: 8388, User: u,
			Config: build(xray.ProtocolShadowsocks2022, xray.InboundOptions{})},
	}
}

func TestDetectFormat(t *testing.T) {
	cases := map[string]string{
		"v2rayNG/1.8.5":       FormatV2Ray,
		"Shadowrocket/2.2.0":  FormatV2Ray,
		"sing-box 1.12.0":     FormatSingBox,
		"HiddifyNext/2.5.7":   FormatSingBox,
		"NekoBox/1.3.0":       FormatSingBox,
		"clash.meta/1.18":     FormatClash,
		"mihomo/1.19.0":       FormatClash,
		"ClashForWindows/0.2": FormatClash,
		"":                    FormatV2Ray,
		"curl/8.0":            FormatV2Ray,
	}
	for ua, want := range cases {
		if got := DetectFormat(ua); got != want {
			t.Errorf("DetectFormat(%q) = %q, want %q", ua, got, want)
		}
	}
}

func TestLinksAllProtocols(t *testing.T) {
	nodes := testNodes(t)
	links, err := Links(nodes)
	if err != nil {
		t.Fatalf("Links: %v", err)
	}
	if len(links) != 5 {
		t.Fatalf("links = %d, want 5", len(links))
	}
	parse := func(i int) (*url.URL, url.Values) {
		u, err := url.Parse(links[i].URI)
		if err != nil {
			t.Fatalf("parse link %d (%q): %v", i, links[i].URI, err)
		}
		return u, u.Query()
	}

	// 1) VLESS + REALITY
	u, q := parse(0)
	if u.Scheme != "vless" || u.User.Username() != nodes[0].User.UUID || u.Host != "203.0.113.5:443" {
		t.Errorf("reality URI mismatch: %s", links[0].URI)
	}
	if q.Get("security") != "reality" || q.Get("type") != "tcp" || q.Get("flow") != xray.DefaultFlow || q.Get("sni") != xray.DefaultSNI {
		t.Errorf("reality query mismatch: %v", q)
	}
	if q.Get("pbk") != nodes[0].Config.PublicKey || q.Get("sid") == "" || q.Get("encryption") != "none" {
		t.Errorf("reality keys mismatch: %v", q)
	}

	// 2) VLESS + XHTTP + REALITY
	u, q = parse(1)
	if u.Host != "203.0.113.5:8443" || q.Get("type") != "xhttp" || q.Get("path") != "/xh" || q.Get("mode") != "auto" || q.Get("security") != "reality" {
		t.Errorf("xhttp-reality link mismatch: %s", links[1].URI)
	}
	if q.Get("flow") != "" {
		t.Errorf("xhttp-reality must not have flow: %v", q)
	}

	// 3) VLESS + XHTTP + TLS (CDN)
	u, q = parse(2)
	if u.Host != "cdn.example.com:443" || q.Get("security") != "tls" || q.Get("type") != "xhttp" || q.Get("path") != "/cdn" || q.Get("mode") != "auto" {
		t.Errorf("xhttp-tls link mismatch: %s", links[2].URI)
	}
	if q.Get("sni") != "cdn.example.com" || q.Get("host") != "cdn.example.com" {
		t.Errorf("xhttp-tls sni/host mismatch: %v", q)
	}

	// 4) VLESS + WS + TLS
	u, q = parse(3)
	if u.Host != "ws.example.com:443" || q.Get("security") != "tls" || q.Get("type") != "ws" || q.Get("path") != "/ws" || q.Get("host") != "ws.example.com" {
		t.Errorf("ws-tls link mismatch: %s", links[3].URI)
	}

	// 5) Shadowsocks 2022
	if !strings.HasPrefix(links[4].URI, "ss://") {
		t.Fatalf("ss link: %s", links[4].URI)
	}
	body := strings.TrimPrefix(links[4].URI, "ss://")
	auth, rest, ok := strings.Cut(body, "@")
	if !ok || !strings.HasPrefix(rest, "203.0.113.5:8388#") {
		t.Fatalf("ss link structure: %s", links[4].URI)
	}
	decoded, err := base64.StdEncoding.DecodeString(auth)
	if err != nil {
		t.Fatalf("ss auth base64: %v", err)
	}
	wantKey, _ := xray.UserSSKey(testSSKey(), xray.MethodSS2022AES128)
	if string(decoded) != xray.MethodSS2022AES128+":"+wantKey {
		t.Errorf("ss auth = %q", string(decoded))
	}

	if links[0].Name != "Reality" || links[0].NodeID != 1 || links[0].Protocol != xray.ProtocolVLESSReality {
		t.Errorf("unexpected link metadata: %+v", links[0])
	}
}

func TestNodeNamesUnique(t *testing.T) {
	names := NodeNames([]Node{
		{ID: 1, Name: "same"}, {ID: 2, Name: "same"}, {ID: 3, Name: "  "}, {ID: 4, Name: "other"},
	})
	want := []string{"same", "same #2", "node-3", "other"}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("names[%d] = %q, want %q", i, names[i], want[i])
		}
	}
}

func TestRenderV2RayAndLinks(t *testing.T) {
	nodes := testNodes(t)
	res, err := Render(FormatV2Ray, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if res.ContentType != "text/plain; charset=utf-8" {
		t.Errorf("content type = %q", res.ContentType)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(res.Body))
	if err != nil {
		t.Fatalf("base64 body: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 5 {
		t.Fatalf("v2ray lines = %d, want 5", len(lines))
	}
	if !strings.HasPrefix(lines[0], "vless://") || !strings.HasPrefix(lines[4], "ss://") {
		t.Errorf("unexpected lines: %v", lines)
	}

	plain, err := Render(FormatLinks, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Split(strings.TrimSpace(string(plain.Body)), "\n")) != 5 {
		t.Errorf("links output mismatch: %q", string(plain.Body))
	}
}

func TestRenderClientRoutingOptions(t *testing.T) {
	u := models.User{ID: 3, UUID: "33333333-3333-4333-8333-333333333333", Password: "pw-3", SSKey: "AAAAAAAAAAAAAAAAAAAAAA=="}
	nodes := []Node{{
		ID: 20, Name: "TUIC", Protocol: singbox.ProtocolTUICV5, Host: "hy.example.com", Port: 18443, User: u,
		SB: singbox.InboundConfig{Domain: "hy.example.com", Congestion: "bbr"},
	}}
	res, err := RenderWithOptions(FormatClash, nodes, RenderOptions{DirectGeoIP: "ru", BlockAds: true})
	if err != nil {
		t.Fatal(err)
	}
	body := string(res.Body)
	if !strings.Contains(body, "GEOSITE,category-ads-all,REJECT") || !strings.Contains(body, "GEOIP,RU,DIRECT") {
		t.Errorf("clash rules missing geo routing:\n%s", body)
	}
	iAds := strings.Index(body, "GEOSITE,category-ads-all,REJECT")
	iGeo := strings.Index(body, "GEOIP,RU,DIRECT")
	if iAds == -1 || iGeo == -1 || iAds > iGeo {
		t.Errorf("ads rule must precede geoip direct rule")
	}
	xres, err := RenderWithOptions(FormatXray, []Node{{
		ID: 1, Name: "R", Protocol: xray.ProtocolVLESSReality, Host: "vpn.example.com", Port: 443, User: u,
		Config: xray.InboundConfig{SNI: "www.microsoft.com", PublicKey: "pk", ShortIDs: []string{"aa"}},
	}}, RenderOptions{DirectGeoIP: "ru", BlockAds: true})
	if err != nil {
		t.Fatal(err)
	}
	xbody := string(xres.Body)
	for _, want := range []string{`"protocol": "blackhole"`, `"geosite:category-ads-all"`, `"geoip:ru"`, `"domainStrategy": "IPIfNonMatch"`, `"protocol": "vless"`} {
		if !strings.Contains(xbody, want) {
			t.Errorf("xray profile missing %q", want)
		}
	}
	if strings.Index(xbody, `"protocol": "vless"`) > strings.Index(xbody, `"protocol": "blackhole"`) {
		t.Error("first xray outbound must remain the proxy node")
	}
}

func TestRenderSingBox(t *testing.T) {
	nodes := testNodes(t)
	res, err := Render(FormatSingBox, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if res.ContentType != "application/json; charset=utf-8" {
		t.Errorf("content type = %q", res.ContentType)
	}
	var parsed struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(res.Body, &parsed); err != nil {
		t.Fatalf("sing-box JSON invalid: %v\n%s", err, res.Body)
	}
	// XHTTP nodes are not representable in sing-box 1.14 and must be omitted.
	if len(parsed.Outbounds) != 3 {
		t.Fatalf("sing-box outbounds = %d, want 3 (reality, ws-tls, ss)", len(parsed.Outbounds))
	}
	byTag := map[string]map[string]any{}
	for _, o := range parsed.Outbounds {
		tag, _ := o["tag"].(string)
		byTag[tag] = o
	}
	reality := byTag["Reality"]
	if reality == nil || reality["type"] != "vless" || reality["flow"] != xray.DefaultFlow || reality["server"] != "203.0.113.5" || reality["server_port"] != float64(443) {
		t.Fatalf("unexpected sing-box reality outbound: %v", reality)
	}
	tlsMap, _ := reality["tls"].(map[string]any)
	rm, _ := tlsMap["reality"].(map[string]any)
	if rm["public_key"] != nodes[0].Config.PublicKey || rm["short_id"] == "" || tlsMap["server_name"] != xray.DefaultSNI {
		t.Errorf("unexpected sing-box reality tls: %v", tlsMap)
	}
	ws := byTag["WS TLS"]
	tr, _ := ws["transport"].(map[string]any)
	hdrs, _ := tr["headers"].(map[string]any)
	if tr["type"] != "ws" || tr["path"] != "/ws" || hdrs["Host"] != "ws.example.com" {
		t.Errorf("unexpected sing-box ws transport: %v", ws)
	}
	ss := byTag["SS 2022"]
	wantKey, _ := xray.UserSSKey(testSSKey(), xray.MethodSS2022AES128)
	if ss["type"] != "shadowsocks" || ss["method"] != xray.MethodSS2022AES128 || ss["password"] != wantKey {
		t.Errorf("unexpected sing-box ss outbound: %v", ss)
	}
	if _, hasXHTTP := byTag["CDN XHTTP"]; hasXHTTP {
		t.Error("sing-box profile must not contain XHTTP nodes")
	}
}

func TestRenderClash(t *testing.T) {
	nodes := testNodes(t)
	res, err := Render(FormatClash, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if res.ContentType != "text/yaml; charset=utf-8" {
		t.Errorf("content type = %q", res.ContentType)
	}
	body := string(res.Body)
	for _, want := range []string{
		"proxies:", "name: \"Reality\"", "type: vless", "client-fingerprint: chrome",
		"reality-opts:", "public-key:", "short-id:", "flow: \"xtls-rprx-vision\"",
		"network: xhttp", "xhttp-opts:", "path: \"/cdn\"", "host: \"cdn.example.com\"", "mode: auto",
		"network: ws", "ws-opts:", "Host: \"ws.example.com\"",
		"type: ss", "cipher: 2022-blake3-aes-128-gcm",
		"proxy-groups:", "name: \"PROXY\"", "MATCH,PROXY",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("clash YAML is missing %q\n%s", want, body)
		}
	}
}

func TestRenderErrorsAndHelpers(t *testing.T) {
	if _, err := Render("unknown", testNodes(t)); err == nil {
		t.Error("unknown format must fail")
	}
	nodes := testNodes(t)
	bad := nodes[0]
	bad.User.UUID = ""
	if _, err := NodeURI(bad); err == nil {
		t.Error("missing uuid must fail")
	}
	badSS := nodes[4]
	badSS.User.SSKey = "short"
	if _, err := NodeURI(badSS); err == nil {
		t.Error("bad ss key must fail")
	}

	qr, err := QRDataURL("vless://example")
	if err != nil {
		t.Fatalf("QRDataURL: %v", err)
	}
	if !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("qr prefix: %q", qr[:min(len(qr), 40)])
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(qr, "data:image/png;base64,"))
	if err != nil || len(raw) < 8 || string(raw[:4]) != "\x89PNG" {
		t.Errorf("qr is not a PNG: err=%v", err)
	}
	if img, err := png.Decode(bytes.NewReader(raw)); err != nil {
		t.Errorf("decode qr png: %v", err)
	} else if img.Bounds().Dx() < 320 || img.Bounds().Dy() < 320 {
		t.Errorf("qr image too small: %v", img.Bounds())
	}
	dense, err := QRDataURL(strings.Repeat("[Interface]\nPrivateKey = abc\n", 25))
	if err != nil {
		t.Fatalf("dense QRDataURL: %v", err)
	}
	denseRaw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dense, "data:image/png;base64,"))
	if err != nil {
		t.Fatalf("dense qr base64: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(denseRaw))
	if err != nil {
		t.Fatalf("dense qr png: %v", err)
	}
	b := img.Bounds()
	quiet := 0
	for x := 0; x < b.Dx(); x++ {
		r, g, bl, _ := img.At(x, b.Dy()/2).RGBA()
		if r == 0 && g == 0 && bl == 0 {
			quiet = x
			break
		}
	}
	if quiet < 16 {
		t.Errorf("dense QR quiet zone = %d px, want at least 4 modules (>=16px)", quiet)
	}
	if b.Dx() > 900 {
		t.Errorf("dense QR too large: %d px", b.Dx())
	}

	exp := models.User{TrafficUsed: 123, TrafficLimit: 456}
	if got := UserinfoHeader(exp); got != "upload=0; download=123; total=456" {
		t.Errorf("userinfo without expiry = %q", got)
	}
	if !ValidFormat(FormatClash) || ValidFormat("nope") {
		t.Error("ValidFormat mismatch")
	}
}

func TestTrojanVMessAndXrayFormat(t *testing.T) {
	u := models.User{ID: 2, UUID: "22222222-2222-4222-8222-222222222222", Password: "trojan-secret-pw", SSKey: testSSKey()}
	mk := func(proto string, opts xray.InboundOptions) xray.InboundConfig {
		cfg, err := xray.BuildInboundConfig(proto, opts)
		if err != nil {
			t.Fatalf("BuildInboundConfig(%s): %v", proto, err)
		}
		return cfg
	}
	nodes := []Node{
		{ID: 10, Name: "Trojan", Protocol: xray.ProtocolTrojanGRPCTLS, Host: "t.example.com", Port: 443, User: u,
			Config: mk(xray.ProtocolTrojanGRPCTLS, xray.InboundOptions{Domain: "t.example.com"})},
		{ID: 11, Name: "VMess", Protocol: xray.ProtocolVMessWSTLS, Host: "v.example.com", Port: 443, User: u,
			Config: mk(xray.ProtocolVMessWSTLS, xray.InboundOptions{Domain: "v.example.com", Path: "/vm"})},
	}
	links, err := Links(nodes)
	if err != nil {
		t.Fatal(err)
	}
	tu, err := url.Parse(links[0].URI)
	if err != nil || tu.Scheme != "trojan" || tu.Host != "t.example.com:443" || tu.Query().Get("type") != "grpc" || tu.Query().Get("serviceName") != "trojan" || tu.Query().Get("security") != "tls" {
		t.Errorf("trojan URI mismatch: %s (%v)", links[0].URI, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(links[1].URI, "vmess://"))
	if err != nil {
		t.Fatalf("vmess base64: %v", err)
	}
	var vm map[string]string
	if err := json.Unmarshal(raw, &vm); err != nil || vm["add"] != "v.example.com" || vm["net"] != "ws" || vm["path"] != "/vm" || vm["id"] != u.UUID || vm["tls"] != "tls" {
		t.Errorf("vmess payload mismatch: %v %v", vm, err)
	}

	sb, err := Render(FormatSingBox, nodes)
	if err != nil {
		t.Fatal(err)
	}
	var sbParsed struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sb.Body, &sbParsed); err != nil || len(sbParsed.Outbounds) != 2 {
		t.Fatalf("sing-box trojan/vmess: %v %s", err, sb.Body)
	}
	if sbParsed.Outbounds[0]["type"] != "trojan" || sbParsed.Outbounds[0]["password"] != u.Password {
		t.Errorf("sing-box trojan outbound: %v", sbParsed.Outbounds[0])
	}
	tr, _ := sbParsed.Outbounds[0]["transport"].(map[string]any)
	if tr["type"] != "grpc" || tr["service_name"] != "trojan" {
		t.Errorf("sing-box trojan transport: %v", tr)
	}
	if sbParsed.Outbounds[1]["type"] != "vmess" || sbParsed.Outbounds[1]["uuid"] != u.UUID {
		t.Errorf("sing-box vmess outbound: %v", sbParsed.Outbounds[1])
	}

	clash, err := Render(FormatClash, nodes)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type: trojan", "grpc-service-name: \"trojan\"", "type: vmess", "path: \"/vm\"", "alterId: 0"} {
		if !strings.Contains(string(clash.Body), want) {
			t.Errorf("clash output missing %q", want)
		}
	}

	xr, err := Render(FormatXray, nodes)
	if err != nil {
		t.Fatal(err)
	}
	var xrParsed struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []struct {
			Tag      string         `json:"tag"`
			Protocol string         `json:"protocol"`
			Settings map[string]any `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(xr.Body, &xrParsed); err != nil {
		t.Fatalf("xray profile JSON: %v", err)
	}
	if len(xrParsed.Inbounds) != 2 || len(xrParsed.Outbounds) != 4 {
		t.Fatalf("xray profile shape: inbounds=%d outbounds=%d", len(xrParsed.Inbounds), len(xrParsed.Outbounds))
	}
	if xrParsed.Outbounds[0].Protocol != "trojan" || xrParsed.Outbounds[1].Protocol != "vmess" || xrParsed.Outbounds[2].Tag != "direct" || xrParsed.Outbounds[3].Tag != "block" {
		t.Errorf("xray profile outbounds: %+v", xrParsed.Outbounds)
	}
	if !strings.Contains(string(xr.Body), `"3478,5349,19302-19309"`) {
		t.Errorf("xray profile missing WebRTC STUN block rule")
	}
	servers, _ := xrParsed.Outbounds[0].Settings["servers"].([]any)
	srv, _ := servers[0].(map[string]any)
	if srv["password"] != u.Password || srv["address"] != "t.example.com" {
		t.Errorf("xray trojan server: %v", srv)
	}
	if !ValidFormat(FormatXray) {
		t.Error("xray format must be valid")
	}
}

func TestTUICHysteria2Formats(t *testing.T) {
	u := models.User{ID: 3, UUID: "33333333-3333-4333-8333-333333333333", Password: "pw-3"}
	nodes := []Node{
		{ID: 20, Name: "TUIC", Protocol: singbox.ProtocolTUICV5, Host: "hy.example.com", Port: 18443, User: u, SB: singbox.InboundConfig{Domain: "hy.example.com", Congestion: "bbr"}},
		{ID: 21, Name: "Hy2", Protocol: singbox.ProtocolHysteria2, Host: "hy.example.com", Port: 19443, User: u, SB: singbox.InboundConfig{Domain: "hy.example.com", ObfsPassword: "obfspw"}},
	}
	links, err := Links(nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(links[0].URI, "tuic://") || !strings.Contains(links[0].URI, "congestion_control=bbr") || !strings.Contains(links[0].URI, "sni=hy.example.com") {
		t.Errorf("tuic URI: %s", links[0].URI)
	}
	if !strings.HasPrefix(links[1].URI, "hysteria2://") || !strings.Contains(links[1].URI, "obfs=salamander") || !strings.Contains(links[1].URI, "obfs-password=obfspw") || !strings.Contains(links[1].URI, "sni=hy.example.com") {
		t.Errorf("hysteria2 URI: %s", links[1].URI)
	}
	sb, err := Render(FormatSingBox, nodes)
	if err != nil {
		t.Fatal(err)
	}
	body := string(sb.Body)
	for _, want := range []string{`"type": "tuic"`, `"uuid": "33333333-3333-4333-8333-333333333333"`, `"password": "pw-3"`, `"type": "hysteria2"`, `"type": "salamander"`, `"password": "obfspw"`, `"alpn"`} {
		if !strings.Contains(body, want) {
			t.Errorf("sing-box output missing %q\n%s", want, body)
		}
	}
	clash, err := Render(FormatClash, nodes)
	if err != nil {
		t.Fatal(err)
	}
	cb := string(clash.Body)
	for _, want := range []string{"type: tuic", "congestion-controller: bbr", "type: hysteria2", "obfs: salamander", "obfs-password: \"obfspw\""} {
		if !strings.Contains(cb, want) {
			t.Errorf("clash output missing %q\n%s", want, cb)
		}
	}
	for _, want := range []string{"DST-PORT,3478,REJECT", "DST-PORT,5349,REJECT", "DST-PORT,19302,REJECT", "DST-PORT,19309,REJECT"} {
		if !strings.Contains(cb, want) {
			t.Errorf("clash output missing WebRTC block rule %q", want)
		}
	}
	// Xray client profile cannot express TUIC/Hysteria2: they are omitted, direct remains.
	xr, err := Render(FormatXray, nodes)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(xr.Body, &parsed); err != nil || len(parsed.Outbounds) != 2 || parsed.Outbounds[0].Tag != "direct" || parsed.Outbounds[1].Tag != "block" {
		t.Errorf("xray profile should contain only direct + block for sing-box-only nodes: %s", xr.Body)
	}
}
