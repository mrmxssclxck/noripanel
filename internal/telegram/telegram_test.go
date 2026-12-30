package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestErrorDoesNotLeakBotToken(t *testing.T) {
	client := NewWithBase("SECRET-BOT-TOKEN", "http://127.0.0.1:1", &http.Client{Timeout: 2 * time.Second})
	err := client.SendMessage(context.Background(), "42", "hello")
	if err == nil {
		t.Fatal("expected network error")
	}
	if strings.Contains(err.Error(), "SECRET-BOT-TOKEN") {
		t.Errorf("bot token leaked in error: %v", err)
	}
}

func TestSendMessageAndGetUpdates(t *testing.T) {
	var sentChat, sentText string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/botTESTTOKEN/") {
			http.NotFound(w, r)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/botTESTTOKEN/") {
		case "sendMessage":
			var req struct {
				ChatID string `json:"chat_id"`
				Text   string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentChat, sentText = req.ChatID, req.Text
			if req.Text == "forbidden" {
				_, _ = w.Write([]byte(`{"ok":false,"description":"Forbidden: bot was blocked by the user"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
		case "getUpdates":
			_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":7,"message":{"chat":{"id":42},"text":"/status"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewWithBase("TESTTOKEN", srv.URL, srv.Client())
	ctx := context.Background()
	if err := c.SendMessage(ctx, "42", "hello"); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if sentChat != "42" || sentText != "hello" {
		t.Errorf("sent chat=%q text=%q", sentChat, sentText)
	}
	if err := c.SendMessage(ctx, "42", "forbidden"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Errorf("api error must be returned: %v", err)
	}
	updates, err := c.GetUpdates(ctx, 0, 1)
	if err != nil || len(updates) != 1 || updates[0].UpdateID != 7 || updates[0].Message == nil || updates[0].Message.Text != "/status" || updates[0].Message.Chat.ID != 42 {
		t.Errorf("unexpected updates: %+v err=%v", updates, err)
	}
	// Long messages are truncated to the Telegram limit.
	long := strings.Repeat("x", 5000)
	if err := c.SendMessage(ctx, "42", long); err != nil {
		t.Fatal(err)
	}
	if len([]rune(sentText)) > 4001 {
		t.Errorf("message was not truncated: %d runes", len([]rune(sentText)))
	}
}
