package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSBSamplerAttributesTrafficByUser(t *testing.T) {
	step := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		switch step {
		case 0:
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []map[string]any{
				{"id": "c1", "upload": 100, "download": 200, "chains": []string{"user-u1"}},
				{"id": "c2", "upload": 10, "download": 20, "chains": []string{"direct", "user-u2"}},
				{"id": "c3", "upload": 5, "download": 5, "chains": []string{"direct"}},
			}})
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []map[string]any{
				{"id": "c1", "upload": 150, "download": 300, "chains": []string{"user-u1"}},
				{"id": "c4", "upload": 7, "download": 8, "chains": []string{"user-u2"}},
			}})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []map[string]any{
				{"id": "c1", "upload": 160, "download": 310, "chains": []string{"user-u1"}},
				{"id": "c4", "upload": 10, "download": 20, "chains": []string{"user-u2"}},
			}})
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	ctx := context.Background()
	s := newSBSampler()

	_ = s.sample(ctx, addr, "")
	step = 1
	_ = s.sample(ctx, addr, "")
	up, down := s.drain()
	if up[1] != 50 || down[1] != 100 {
		t.Errorf("u1 deltas = up %d down %d, want 50/100", up[1], down[1])
	}
	if _, has := up[2]; has {
		t.Errorf("first snapshot of u2 connections must not add traffic: %v %v", up, down)
	}
	if _, has := up[0]; has {
		t.Errorf("connections without a user outbound must be ignored: %v", up)
	}

	step = 2
	_ = s.sample(ctx, addr, "")
	up, down = s.drain()
	if up[1] != 10 || down[1] != 10 || up[2] != 3 || down[2] != 12 {
		t.Errorf("second sample: up=%v down=%v, want u1 10/10 u2 3/12", up, down)
	}
	up, down = s.drain()
	if len(up) != 0 || len(down) != 0 {
		t.Error("drain must reset pending deltas")
	}
	if err := s.sample(ctx, "127.0.0.1:1", ""); err == nil {
		t.Error("unreachable controller must return an error")
	}

	if id, ok := sbUserFromChains([]string{"direct", "user-u42"}); !ok || id != 42 {
		t.Errorf("sbUserFromChains = %d, %v", id, ok)
	}
	if _, ok := sbUserFromChains([]string{"direct"}); ok {
		t.Error("chain without user tag must not match")
	}
}
