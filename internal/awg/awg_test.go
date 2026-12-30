package awg

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestBuildInboundConfig(t *testing.T) {
	classic, err := BuildInboundConfig(ProtocolAmneziaWG, InboundOptions{})
	if err != nil {
		t.Fatalf("classic: %v", err)
	}
	if err := ValidateKey(classic.PrivateKey); err != nil {
		t.Errorf("private key: %v", err)
	}
	if err := ValidateKey(classic.PublicKey); err != nil {
		t.Errorf("public key: %v", err)
	}
	if classic.Address != "10.66.1.1/24" || classic.MTU != DefaultMTU {
		t.Errorf("defaults: %+v", classic)
	}
	if classic.Jc < 4 || classic.Jc > 12 || classic.Jmin < 40 || classic.Jmin > 80 || classic.Jmax <= classic.Jmin {
		t.Errorf("junk params out of range: %+v", classic)
	}
	if classic.H1 == classic.H2 || classic.H3 == 0 || classic.H4 <= 4 {
		t.Errorf("headers not distinct/valid: %d %d %d %d", classic.H1, classic.H2, classic.H3, classic.H4)
	}
	if Is31(classic) {
		t.Error("classic config must not be detected as 3.1")
	}
	v31, err := BuildInboundConfig(ProtocolAmneziaWG31, InboundOptions{Address: "10.66.7.1/24", MTU: 1300})
	if err != nil {
		t.Fatalf("3.1: %v", err)
	}
	if v31.Address != "10.66.7.1/24" || v31.MTU != 1300 {
		t.Errorf("custom opts ignored: %+v", v31)
	}
	if !Is31(v31) || v31.S3 == 0 || v31.S4 == 0 || v31.I1 == "" || v31.I5 == "" || v31.HeaderProtectionKey == "" || v31.ContentPaddingAddition == "" || !v31.RandomTrailers {
		t.Errorf("3.1 extensions missing: %+v", v31)
	}
	if err := ValidateKey(v31.HeaderProtectionKey); err != nil {
		t.Errorf("header protection key: %v", err)
	}
	if _, err := BuildInboundConfig("nope", InboundOptions{}); err == nil {
		t.Error("unknown protocol must fail")
	}
	for _, addr := range []string{"bad", "10.66.1.1/16", "10.66.1.1/32", "fd00::1/64"} {
		if _, err := BuildInboundConfig(ProtocolAmneziaWG, InboundOptions{Address: addr}); err == nil {
			t.Errorf("address %q must fail", addr)
		}
	}
	if _, err := BuildInboundConfig(ProtocolAmneziaWG, InboundOptions{MTU: 900}); err == nil {
		t.Error("too small mtu must fail")
	}
}

func TestSubnetsAndClientIP(t *testing.T) {
	sub, err := NextSubnet([]string{"10.66.1.1/24", "10.66.2.1/24", "garbage"})
	if err != nil || sub != "10.66.3.1/24" {
		t.Errorf("NextSubnet = %q, %v", sub, err)
	}
	for id, want := range map[int64]string{1: "10.66.7.2", 2: "10.66.7.3", 253: "10.66.7.254", 254: "10.66.7.2"} {
		got, err := ClientIP("10.66.7.1/24", id)
		if err != nil || got != want {
			t.Errorf("ClientIP(%d) = %q, %v; want %q", id, got, err, want)
		}
	}
	if _, err := ClientIP("bad", 1); err == nil {
		t.Error("bad address must fail")
	}
	netw, err := SubnetCIDR("10.66.7.1/24")
	if err != nil || netw != "10.66.7.0/24" {
		t.Errorf("SubnetCIDR = %q, %v", netw, err)
	}
}

func TestDerivePeerKeys(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	priv1, pub1, psk1, err := DerivePeerKeys(secret, 5, 7)
	if err != nil {
		t.Fatal(err)
	}
	priv2, pub2, psk2, err := DerivePeerKeys(secret, 5, 7)
	if err != nil {
		t.Fatal(err)
	}
	if priv1 != priv2 || pub1 != pub2 || psk1 != psk2 {
		t.Error("peer keys must be deterministic")
	}
	if err := ValidateKey(priv1); err != nil {
		t.Errorf("priv: %v", err)
	}
	if err := ValidateKey(pub1); err != nil {
		t.Errorf("pub: %v", err)
	}
	if err := ValidateKey(psk1); err != nil {
		t.Errorf("psk: %v", err)
	}
	// The derived public key must match the private key.
	raw, _ := base64.StdEncoding.DecodeString(priv1)
	pub, err := publicKey(raw)
	if err != nil || base64.StdEncoding.EncodeToString(pub) != pub1 {
		t.Errorf("public key mismatch: %v", err)
	}
	_, pubOther, pskOther, _ := DerivePeerKeys(secret, 5, 8)
	if pubOther == pub1 || pskOther == psk1 {
		t.Error("different users must get different keys")
	}
	_, pubOtherInbound, _, _ := DerivePeerKeys(secret, 6, 7)
	if pubOtherInbound == pub1 {
		t.Error("different inbounds must get different keys")
	}
	if _, _, _, err := DerivePeerKeys([]byte("short"), 1, 1); err == nil {
		t.Error("short secret must fail")
	}
}

func TestClientConfigAndMihomo(t *testing.T) {
	classic, err := BuildInboundConfig(ProtocolAmneziaWG, InboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	priv, _, psk, err := DerivePeerKeys(secret, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := ClientConfig(classic, "vpn.example.com", 51820, "10.66.1.2", priv, psk)
	if err != nil {
		t.Fatalf("ClientConfig: %v", err)
	}
	for _, want := range []string{
		"[Interface]", "PrivateKey = " + priv, "Address = 10.66.1.2/32", "MTU = 1420",
		"Jc = ", "Jmin = ", "Jmax = ", "S1 = ", "S2 = ",
		"H1 = ", "H4 = ",
		"[Peer]", "PublicKey = " + classic.PublicKey, "PresharedKey = " + psk,
		"Endpoint = vpn.example.com:51820", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("classic conf missing %q:\n%s", want, conf)
		}
	}
	for _, notWant := range []string{"S3 = ", "I1 = ", "HeaderProtectionKey", "ContentPaddingAddition", "RandomTrailers"} {
		if strings.Contains(conf, notWant) {
			t.Errorf("classic conf must not contain %q:\n%s", notWant, conf)
		}
	}

	v31, err := BuildInboundConfig(ProtocolAmneziaWG31, InboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	conf31, err := ClientConfig(v31, "2001:db8::1", 51820, "10.66.1.2", priv, psk)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"S3 = ", "S4 = ", "I1 = <r ", "I5 = <r ", "HeaderProtectionKey = " + v31.HeaderProtectionKey,
		"ContentPaddingAddition = " + v31.ContentPaddingAddition, "RandomTrailers = on", "Endpoint = [2001:db8::1]:51820",
	} {
		if !strings.Contains(conf31, want) {
			t.Errorf("3.1 conf missing %q:\n%s", want, conf31)
		}
	}
	if _, err := ClientConfig(classic, "host", 0, "10.66.1.2", priv, psk); err == nil {
		t.Error("invalid port must fail")
	}
	if _, err := ClientConfig(classic, "host", 51820, "not-an-ip", priv, psk); err == nil {
		t.Error("invalid client ip must fail")
	}

	mihomo, err := MihomoYAML("AWG node", "vpn.example.com", 51820, classic, "10.66.1.2", priv, psk)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type: wireguard", `server: "vpn.example.com"`, "port: 51820", `ip: "10.66.1.2"`,
		"private-key: ", `public-key: "` + classic.PublicKey + `"`, "preshared-key: ", "amnezia-wg-option:",
		"jc: ", "jmin: ", "jmax: ", "s1: ", "s2: ", "h1: ", "h4: ",
	} {
		if !strings.Contains(mihomo, want) {
			t.Errorf("mihomo YAML missing %q:\n%s", want, mihomo)
		}
	}
}

func TestParsePeerStats(t *testing.T) {
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(32 - i)
	}
	hexKey := hex.EncodeToString(pub)
	out := "private_key=00\nlisten_port=51820\npublic_key=" + hexKey + "\n" +
		"rx_bytes=1200\ntx_bytes=3400\nlast_handshake_time_sec=0\n" +
		"public_key=" + hexKey + "\nrx_bytes=1300\ntx_bytes=3500\n" +
		"public_key=zz\nrx_bytes=1\n"
	stats := parsePeerStats(out)
	key := base64.StdEncoding.EncodeToString(pub)
	st, ok := stats[key]
	if !ok || st.Rx != 1300 || st.Tx != 3500 {
		t.Errorf("stats = %+v", stats)
	}
}
