package main

import (
	"net/http/httptest"
	"testing"
)

func TestParseSSHTarget(t *testing.T) {
	cases := []struct {
		in        string
		user      string
		host      string
		port      int
		wantError bool
	}{
		{"root@203.0.113.5", "root", "203.0.113.5", 22, false},
		{"deploy@exit.example.com:2222", "deploy", "exit.example.com", 2222, false},
		{"203.0.113.5:2200", "root", "203.0.113.5", 2200, false},
		{"[2001:db8::1]:2222", "root", "2001:db8::1", 2222, false},
		{"@host", "", "", 0, true},
		{"root@", "", "", 0, true},
		{"root@host:0", "", "", 0, true},
		{"root@host:abc", "", "", 0, true},
		{"", "", "", 0, true},
	}
	for _, tc := range cases {
		user, host, port, err := parseSSHTarget(tc.in)
		if tc.wantError {
			if err == nil {
				t.Errorf("parseSSHTarget(%q): expected error, got %s@%s:%d", tc.in, user, host, port)
			}
			continue
		}
		if err != nil || user != tc.user || host != tc.host || port != tc.port {
			t.Errorf("parseSSHTarget(%q) = (%q,%q,%d,%v), want (%q,%q,%d)", tc.in, user, host, port, err, tc.user, tc.host, tc.port)
		}
	}
}

func TestHTTPSRedirectURL(t *testing.T) {
	cases := []struct{ listen, host, uri, want string }{
		{"0.0.0.0:443", "panel.example.com", "/login?x=1", "https://panel.example.com/login?x=1"},
		{"0.0.0.0:8443", "panel.example.com", "/api/status", "https://panel.example.com:8443/api/status"},
		{"0.0.0.0:8443", "panel.example.com:8080", "/", "https://panel.example.com:8443/"},
		{"0.0.0.0:443", "[2001:db8::1]:8080", "/", "https://[2001:db8::1]/"},
		{"0.0.0.0:8443", "[2001:db8::1]", "/a", "https://[2001:db8::1]:8443/a"},
		{"127.0.0.1:9443", "192.0.2.10:8080", "/sub?t=1", "https://192.0.2.10:9443/sub?t=1"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("GET", "http://"+tc.host+tc.uri, nil)
		if got := httpsRedirectURL(tc.listen, r); got != tc.want {
			t.Errorf("httpsRedirectURL(%q, host=%q uri=%q) = %q, want %q", tc.listen, tc.host, tc.uri, got, tc.want)
		}
	}
}
