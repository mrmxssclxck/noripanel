package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	token   string
	apiBase string
	http    *http.Client
}

func New(token string) *Client {
	return &Client{token: token, apiBase: "https://api.telegram.org", http: &http.Client{Timeout: 35 * time.Second}}
}

// NewWithBase is used in tests to point the client at a fake Bot API server.
func NewWithBase(token, apiBase string, httpClient *http.Client) *Client {
	c := New(token)
	c.apiBase = apiBase
	if httpClient != nil {
		c.http = httpClient
	}
	return c
}

type Message struct {
	Chat struct {
		ID int64 `json:"id"`
	} `json:"chat"`
	Text string `json:"text"`
}

type Update struct {
	UpdateID int64    `json:"update_id"`
	Message  *Message `json:"message"`
}

type apiResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	Description string          `json:"description"`
}

func (c *Client) call(ctx context.Context, method string, payload any) (json.RawMessage, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(c.apiBase, "/") + "/bot" + c.token + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		// Never leak the bot token embedded in the request URL through error messages/logs.
		msg := strings.ReplaceAll(err.Error(), c.token, "***")
		if c.token != "" {
			msg = strings.ReplaceAll(msg, url.QueryEscape(c.token), "***")
		}
		return nil, fmt.Errorf("telegram api request failed: %s", msg)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var parsed apiResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("telegram api: %s (invalid response)", resp.Status)
	}
	if !parsed.OK {
		return nil, fmt.Errorf("telegram api: %s", parsed.Description)
	}
	return parsed.Result, nil
}

func (c *Client) SendMessage(ctx context.Context, chatID, text string) error {
	if runes := []rune(text); len(runes) > 4000 {
		text = string(runes[:4000]) + "…"
	}
	_, err := c.call(ctx, "sendMessage", map[string]any{"chat_id": chatID, "text": text})
	return err
}

func (c *Client) GetUpdates(ctx context.Context, offset int64, timeoutSec int) ([]Update, error) {
	raw, err := c.call(ctx, "getUpdates", map[string]any{"offset": offset, "timeout": timeoutSec})
	if err != nil {
		return nil, err
	}
	var updates []Update
	if err := json.Unmarshal(raw, &updates); err != nil {
		return nil, err
	}
	return updates, nil
}
