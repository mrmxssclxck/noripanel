package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"nori/internal/config"
	"nori/internal/telegram"
)

const SettingTelegram = "telegram"

type TelegramConfig struct {
	Enabled bool     `json:"enabled"`
	Token   string   `json:"token"`
	ChatIDs []string `json:"chat_ids"`
}

func (s *Service) telegramSettings() TelegramConfig {
	var raw string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, SettingTelegram).Scan(&raw)
	var c TelegramConfig
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	c.Token = strings.TrimSpace(c.Token)
	ids := make([]string, 0, len(c.ChatIDs))
	for _, id := range c.ChatIDs {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	c.ChatIDs = ids
	return c
}

func (s *Service) TelegramSettings() TelegramConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.telegramSettings()
}

func (s *Service) SaveTelegramSettings(c TelegramConfig) error {
	c.Token = strings.TrimSpace(c.Token)
	ids := make([]string, 0, len(c.ChatIDs))
	for _, id := range c.ChatIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := strconv.ParseInt(id, 10, 64); err != nil {
			return fmt.Errorf("некорректный chat_id %q", id)
		}
		ids = append(ids, id)
	}
	c.ChatIDs = ids
	if c.Enabled && (c.Token == "" || len(ids) == 0) {
		return errors.New("для включения бота укажите токен и хотя бы один chat_id")
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, SettingTelegram, string(b))
	return err
}

// TelegramTest sends a test message to all configured chats.
func (s *Service) TelegramTest(ctx context.Context) error {
	cfg := s.telegramSettings()
	if cfg.Token == "" || len(cfg.ChatIDs) == 0 {
		return errors.New("токен и chat_id не заданы")
	}
	c := telegram.New(cfg.Token)
	var errs []string
	for _, id := range cfg.ChatIDs {
		if err := c.SendMessage(ctx, id, "NoriPanel: тестовое сообщение — бот на связи."); err != nil {
			errs = append(errs, id+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// Notify sends an asynchronous Telegram notification when the bot is enabled.
func (s *Service) Notify(text string) {
	if s.db == nil {
		return
	}
	cfg := s.telegramSettings()
	if !cfg.Enabled || cfg.Token == "" || len(cfg.ChatIDs) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c := telegram.New(cfg.Token)
		for _, id := range cfg.ChatIDs {
			_ = c.SendMessage(ctx, id, text)
		}
	}()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Service) telegramLoop(ctx context.Context) {
	var offset int64
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		cfg := s.telegramSettings()
		if !cfg.Enabled || cfg.Token == "" || len(cfg.ChatIDs) == 0 {
			if !sleepCtx(ctx, 10*time.Second) {
				return
			}
			continue
		}
		c := telegram.New(cfg.Token)
		updates, err := c.GetUpdates(ctx, offset, 20)
		if err != nil {
			if !sleepCtx(ctx, 5*time.Second) {
				return
			}
			continue
		}
		allowed := map[string]bool{}
		for _, id := range cfg.ChatIDs {
			allowed[id] = true
		}
		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if u.Message == nil {
				continue
			}
			chatID := strconv.FormatInt(u.Message.Chat.ID, 10)
			if !allowed[chatID] {
				continue
			}
			if reply := s.handleTelegramCommand(ctx, strings.TrimSpace(u.Message.Text)); reply != "" {
				_ = c.SendMessage(ctx, chatID, reply)
			}
		}
	}
}

func (s *Service) handleTelegramCommand(ctx context.Context, text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	cmd := strings.SplitN(fields[0], "@", 2)[0]
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch cmd {
	case "/start", "/help":
		return "NoriPanel\n/status — состояние Xray\n/users — список пользователей\n/new <имя> [лимит ГиБ] — создать пользователя\n/sub <id|имя> — ссылка подписки и URI нод\n/restart — проверить конфиг и перезапустить Xray"
	case "/status":
		st := s.XrayStatus()
		return fmt.Sprintf("NoriPanel %s\nXray: установлен=%v, запущен=%v, pid=%d, перезапусков=%d\nАктивных пользователей в Xray: %d\nОшибка: %s",
			config.Version, st.Installed, st.Running, st.PID, st.Restarts, st.ActiveUsers, st.LastError)
	case "/users":
		users, err := s.ListUsers()
		if err != nil {
			return "Ошибка: " + err.Error()
		}
		if len(users) == 0 {
			return "Пользователей нет"
		}
		var b strings.Builder
		for _, u := range users {
			state := "выключен"
			if u.Active {
				state = "активен"
			} else if u.Enabled {
				state = "неактивен"
			}
			fmt.Fprintf(&b, "%d. %s — %s, трафик %d/%d байт\n", u.ID, u.Name, state, u.TrafficUsed, u.TrafficLimit)
		}
		return strings.TrimSpace(b.String())
	case "/new":
		if len(fields) < 2 {
			return "Использование: /new <имя> [лимит ГиБ]"
		}
		in := UserInput{Name: fields[1]}
		if len(fields) >= 3 {
			gb, err := strconv.ParseFloat(strings.ReplaceAll(fields[2], ",", "."), 64)
			if err != nil || gb < 0 {
				return "Некорректный лимит трафика"
			}
			in.TrafficLimit = int64(gb * (1 << 30))
		}
		u, err := s.CreateUser(cctx, in)
		if err != nil {
			return "Ошибка: " + err.Error()
		}
		return fmt.Sprintf("Пользователь создан: #%d %s (active=%v)", u.ID, u.Name, u.Active)
	case "/sub":
		if len(fields) < 2 {
			return "Использование: /sub <id|имя>"
		}
		var id int64
		if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			id = v
		} else {
			users, err := s.ListUsers()
			if err != nil {
				return "Ошибка: " + err.Error()
			}
			for _, u := range users {
				if strings.EqualFold(u.Name, fields[1]) {
					id = u.ID
					break
				}
			}
			if id == 0 {
				return "Пользователь не найден"
			}
		}
		view, err := s.UserLinks(id, "", "")
		if err != nil {
			return "Ошибка: " + err.Error()
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Пользователь: %s (активен: %v)\nПодписка: %s\n", view.UserName, view.Active, view.SubscriptionPath)
		for _, l := range view.Links {
			fmt.Fprintf(&b, "%s: %s\n", l.Name, l.URI)
		}
		return strings.TrimSpace(b.String())
	case "/restart":
		if err := s.SyncXray(cctx); err != nil {
			return "Ошибка: " + err.Error()
		}
		return "Конфиг проверен, Xray перезапущен."
	default:
		return "Неизвестная команда. /help"
	}
}

// dailySummary builds a short daily traffic report.
func (s *Service) dailySummary() string {
	users, err := s.ListUsers()
	if err != nil {
		return ""
	}
	active := 0
	var used int64
	for _, u := range users {
		if u.Active {
			active++
		}
		used += u.TrafficUsed
	}
	return fmt.Sprintf("NoriPanel: сводка за день\nПользователей: %d (активных: %d)\nСуммарный трафик: %.2f ГиБ", len(users), active, float64(used)/(1<<30))
}
