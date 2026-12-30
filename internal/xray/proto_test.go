package xray

import (
	"bytes"
	"testing"

	"nori/internal/models"
)

func TestQueryStatsRequestEncoding(t *testing.T) {
	var req []byte
	req = pbAppendString(req, 1, "user>>>")
	req = pbAppendBool(req, 2, true)
	want := append([]byte{0x0a, 0x07}, []byte("user>>>")...)
	want = append(want, 0x10, 0x01)
	if !bytes.Equal(req, want) {
		t.Errorf("QueryStatsRequest = %x, want %x", req, want)
	}

	var empty []byte
	empty = pbAppendString(empty, 1, "")
	empty = pbAppendBool(empty, 2, true)
	if !bytes.Equal(empty, []byte{0x10, 0x01}) {
		t.Errorf("empty pattern request = %x, want 1001", empty)
	}
}

func TestParseStatsResponse(t *testing.T) {
	var st1 []byte
	st1 = pbAppendString(st1, 1, "user>>>u1>>>traffic>>>uplink")
	st1 = pbAppendTag(st1, 2, wireVarint)
	st1 = pbAppendVarint(st1, 123)
	var st2 []byte
	st2 = pbAppendString(st2, 1, "inbound>>>inbound-7>>>traffic>>>downlink")
	st2 = pbAppendTag(st2, 2, wireVarint)
	st2 = pbAppendVarint(st2, 300000)
	var resp []byte
	resp = pbAppendMessage(resp, 1, st1)
	resp = pbAppendMessage(resp, 1, st2)

	fields, err := pbParse(resp)
	if err != nil {
		t.Fatalf("pbParse: %v", err)
	}
	if len(fields) != 2 {
		t.Fatalf("fields = %d, want 2", len(fields))
	}
	s1, err := parseStat(fields[0].bytes)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Name != "user>>>u1>>>traffic>>>uplink" || s1.Value != 123 {
		t.Errorf("stat1 = %+v", s1)
	}
	s2, err := parseStat(fields[1].bytes)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Name != "inbound>>>inbound-7>>>traffic>>>downlink" || s2.Value != 300000 {
		t.Errorf("stat2 = %+v", s2)
	}
}

func TestEncodeAddUserOp(t *testing.T) {
	ib := models.Inbound{ID: 7, Protocol: ProtocolVLESSReality, Config: `{"sni":"x","flow":"xtls-rprx-vision","private_key":"k"}`}
	u := models.User{ID: 3, UUID: "11111111-1111-4111-8111-111111111111"}
	op, err := encodeAddUserOp(ib, u)
	if err != nil {
		t.Fatal(err)
	}
	// AddUserOperation { user = 1 }
	opFields, err := pbParse(op)
	if err != nil || len(opFields) != 1 || opFields[0].num != 1 || opFields[0].wire != wireBytes {
		t.Fatalf("op fields: %+v err=%v", opFields, err)
	}
	// User { email = 2, account = 3 }
	userFields, err := pbParse(opFields[0].bytes)
	if err != nil {
		t.Fatal(err)
	}
	var email string
	var accBytes []byte
	for _, f := range userFields {
		switch f.num {
		case 2:
			email = string(f.bytes)
		case 3:
			accBytes = f.bytes
		}
	}
	if email != "u3" {
		t.Errorf("email = %q, want u3", email)
	}
	// TypedMessage { type = 1, value = 2 }
	accFields, err := pbParse(accBytes)
	if err != nil || len(accFields) != 2 {
		t.Fatalf("account typed message: %+v err=%v", accFields, err)
	}
	if string(accFields[0].bytes) != "xray.proxy.vless.Account" {
		t.Errorf("account type = %q", accFields[0].bytes)
	}
	// vless Account { id = 1, flow = 2 }
	vlessFields, err := pbParse(accFields[1].bytes)
	if err != nil || len(vlessFields) != 2 {
		t.Fatalf("vless account: %+v err=%v", vlessFields, err)
	}
	if string(vlessFields[0].bytes) != u.UUID || string(vlessFields[1].bytes) != DefaultFlow {
		t.Errorf("vless account fields: %q %q", vlessFields[0].bytes, vlessFields[1].bytes)
	}

	// Shadowsocks 2022 account uses shadowsocks_2022.Account{key=1}.
	ssIB := models.Inbound{ID: 8, Protocol: ProtocolShadowsocks2022, Config: `{"method":"2022-blake3-aes-128-gcm","password":"x"}`}
	ssUser := models.User{ID: 4, SSKey: testUserSSKey()}
	op2, err := encodeAddUserOp(ssIB, ssUser)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(op2, []byte("xray.proxy.shadowsocks_2022.Account")) {
		t.Error("ss account type is missing")
	}
	if !bytes.Contains(op2, []byte("u4")) {
		t.Error("ss user email is missing")
	}

	if _, err := encodeAddUserOp(models.Inbound{ID: 9, Protocol: "nope", Config: "{}"}, u); err == nil {
		t.Error("unknown protocol must fail")
	}
	if rm := encodeRemoveUserOp("u3"); len(rm) == 0 || rm[0] != 0x0a {
		t.Errorf("remove user op = %x", rm)
	}
}

func TestParseUserStats(t *testing.T) {
	var ip1 []byte
	ip1 = pbAppendString(ip1, 1, "203.0.113.7")
	ip1 = pbAppendTag(ip1, 2, wireVarint)
	ip1 = pbAppendVarint(ip1, 1700000000)
	var u1 []byte
	u1 = pbAppendString(u1, 1, "u5")
	u1 = pbAppendMessage(u1, 2, ip1)
	u2 := pbAppendString(nil, 1, "u9")
	var resp []byte
	resp = pbAppendMessage(resp, 1, u1)
	resp = pbAppendMessage(resp, 1, u2)
	resp = pbAppendMessage(resp, 1, pbAppendString(nil, 1, "garbage"))
	m, err := parseUserStats(resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(m[5]) != 1 || m[5][0].IP != "203.0.113.7" || m[5][0].LastSeen != 1700000000 {
		t.Errorf("m[5] = %+v", m[5])
	}
	if len(m[9]) != 0 {
		t.Errorf("m[9] = %v, want empty ips", m[9])
	}
	if _, ok := m[0]; ok {
		t.Error("garbage email must be ignored")
	}
}
