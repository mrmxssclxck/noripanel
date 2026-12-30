package secret

import (
	"regexp"
	"testing"
)

func TestGenerators(t *testing.T) {
	b, err := Bytes(32)
	if err != nil || len(b) != 32 {
		t.Fatalf("Bytes: len=%d err=%v", len(b), err)
	}
	h, err := Hex(4)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(h) {
		t.Errorf("Hex = %q, err=%v", h, err)
	}
	p, err := Password(16)
	if err != nil || len(p) != 16 || !regexp.MustCompile(`^[A-Za-z0-9]{16}$`).MatchString(p) {
		t.Errorf("Password = %q, err=%v", p, err)
	}
	tok, err := Token(24)
	if err != nil || len(tok) < 30 {
		t.Errorf("Token = %q, err=%v", tok, err)
	}
	u, err := UUID()
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(u) {
		t.Errorf("UUID = %q, err=%v", u, err)
	}
	other, _ := Password(16)
	if other == p {
		t.Error("two generated passwords must differ")
	}
}
