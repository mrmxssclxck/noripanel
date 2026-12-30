package panel

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"time"

	"nori/internal/models"
	"nori/internal/secret"
	"nori/internal/xray"
)

type UserInput struct {
	Name         string     `json:"name"`
	ExpireAt     *time.Time `json:"expire_at,omitempty"`
	TrafficLimit int64      `json:"traffic_limit"`
	ResetMonthly bool       `json:"reset_monthly"`
	DeviceLimit  int        `json:"device_limit"`
	GroupID      *int64     `json:"group_id,omitempty"`
}

type UserUpdate struct {
	Name         *string    `json:"name,omitempty"`
	Enabled      *bool      `json:"enabled,omitempty"`
	ExpireAt     *time.Time `json:"expire_at,omitempty"`
	RemoveExpiry bool       `json:"remove_expiry,omitempty"`
	TrafficLimit *int64     `json:"traffic_limit,omitempty"`
	ResetMonthly *bool      `json:"reset_monthly,omitempty"`
	DeviceLimit  *int       `json:"device_limit,omitempty"`
	GroupID      *int64     `json:"group_id,omitempty"`
	RemoveGroup  bool       `json:"remove_group,omitempty"`
}

type UserView struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	Enabled      bool       `json:"enabled"`
	Active       bool       `json:"active"`
	ExpireAt     *time.Time `json:"expire_at"`
	TrafficLimit int64      `json:"traffic_limit"`
	TrafficUsed  int64      `json:"traffic_used"`
	ResetMonthly bool       `json:"reset_monthly"`
	DeviceLimit  int        `json:"device_limit"`
	GroupID      *int64     `json:"group_id"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func ToUserView(u models.User, now time.Time) UserView {
	return UserView{
		ID: u.ID, Name: u.Name, Enabled: u.Enabled, Active: xray.ActiveUser(u, now),
		ExpireAt: u.ExpireAt, TrafficLimit: u.TrafficLimit, TrafficUsed: u.TrafficUsed,
		ResetMonthly: u.ResetMonthly, DeviceLimit: u.DeviceLimit, GroupID: u.GroupID,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}
}

func (s *Service) ListUsers() ([]UserView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsersLocked()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]UserView, 0, len(users))
	for _, u := range users {
		out = append(out, ToUserView(u, now))
	}
	return out, nil
}

func (s *Service) CreateUser(ctx context.Context, in UserInput) (*UserView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New("укажите имя пользователя")
	}
	if in.TrafficLimit < 0 {
		return nil, errors.New("лимит трафика не может быть отрицательным")
	}
	if in.DeviceLimit < 0 {
		return nil, errors.New("лимит устройств не может быть отрицательным")
	}
	if in.GroupID != nil && !s.groupExistsLocked(*in.GroupID) {
		return nil, errors.New("группа не найдена")
	}
	uuid, err := secret.UUID()
	if err != nil {
		return nil, err
	}
	token, err := secret.Token(24)
	if err != nil {
		return nil, err
	}
	password, err := secret.Password(24)
	if err != nil {
		return nil, err
	}
	ssBytes, err := secret.Bytes(32)
	if err != nil {
		return nil, err
	}
	ssKey := base64.StdEncoding.EncodeToString(ssBytes)
	var expire any
	if in.ExpireAt != nil {
		expire = ts(*in.ExpireAt)
	}
	now := time.Now()
	res, err := s.db.Exec(`INSERT INTO users(name, uuid, token, password, ss_key, group_id, expire_at, traffic_limit, traffic_used, reset_monthly, device_limit, enabled, traffic_reset_at, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,0,?,?,1,?,?,?)`,
		name, uuid, token, password, ssKey, in.GroupID, expire, in.TrafficLimit, boolInt(in.ResetMonthly), in.DeviceLimit, ts(now), ts(now), ts(now))
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	u, err := s.loadUserLocked(id)
	if err != nil {
		_, _ = s.db.Exec(`DELETE FROM users WHERE id = ?`, id)
		return nil, err
	}
	if err := s.reconcileUserLocked(ctx, *u, now); err != nil {
		_, _ = s.db.Exec(`DELETE FROM users WHERE id = ?`, id)
		_ = s.removeUserRuntimeLocked(ctx, *u)
		return nil, err
	}
	v := ToUserView(*u, now)
	return &v, nil
}

func (s *Service) UpdateUser(ctx context.Context, id int64, upd UserUpdate) (*UserView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadUserLocked(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	next := *old
	if upd.Name != nil {
		name := strings.TrimSpace(*upd.Name)
		if name == "" {
			return nil, errors.New("укажите имя пользователя")
		}
		next.Name = name
	}
	if upd.Enabled != nil {
		next.Enabled = *upd.Enabled
	}
	if upd.RemoveExpiry {
		next.ExpireAt = nil
	} else if upd.ExpireAt != nil {
		t := *upd.ExpireAt
		next.ExpireAt = &t
	}
	if upd.TrafficLimit != nil {
		if *upd.TrafficLimit < 0 {
			return nil, errors.New("лимит трафика не может быть отрицательным")
		}
		next.TrafficLimit = *upd.TrafficLimit
	}
	if upd.ResetMonthly != nil {
		next.ResetMonthly = *upd.ResetMonthly
	}
	if upd.DeviceLimit != nil {
		if *upd.DeviceLimit < 0 {
			return nil, errors.New("лимит устройств не может быть отрицательным")
		}
		next.DeviceLimit = *upd.DeviceLimit
	}
	if upd.RemoveGroup {
		next.GroupID = nil
	} else if upd.GroupID != nil {
		if !s.groupExistsLocked(*upd.GroupID) {
			return nil, errors.New("группа не найдена")
		}
		g := *upd.GroupID
		next.GroupID = &g
	}
	now := time.Now()
	var expire any
	if next.ExpireAt != nil {
		expire = ts(*next.ExpireAt)
	}
	_, err = s.db.Exec(`UPDATE users SET name = ?, enabled = ?, group_id = ?, expire_at = ?, traffic_limit = ?, reset_monthly = ?, device_limit = ?, updated_at = ? WHERE id = ?`,
		next.Name, boolInt(next.Enabled), next.GroupID, expire, next.TrafficLimit, boolInt(next.ResetMonthly), next.DeviceLimit, ts(now), id)
	if err != nil {
		return nil, err
	}
	if err := s.reconcileUserLocked(ctx, next, now); err != nil {
		_ = s.restoreUserLocked(*old)
		_ = s.reconcileUserLocked(ctx, *old, now)
		return nil, err
	}
	u, err := s.loadUserLocked(id)
	if err != nil {
		return nil, err
	}
	v := ToUserView(*u, time.Now())
	return &v, nil
}

func (s *Service) DeleteUser(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadUserLocked(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, id); err != nil {
		return err
	}
	now := time.Now()
	if err := s.removeUserRuntimeLocked(ctx, *old); err != nil {
		_ = s.restoreUserLocked(*old)
		return err
	}
	if _, err := os.Stat(s.cores.Path("xray")); err == nil {
		if err := s.writeXrayConfigLocked(ctx, now); err != nil {
			_ = s.restoreUserLocked(*old)
			_ = s.reconcileUserLocked(ctx, *old, now)
			return err
		}
	}
	return nil
}

// ResetUserTraffic zeroes the used traffic counter and re-evaluates the user's access.
func (s *Service) ResetUserTraffic(ctx context.Context, id int64) (*UserView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadUserLocked(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	now := time.Now()
	if _, err := s.db.Exec(`UPDATE users SET traffic_used = 0, traffic_reset_at = ?, updated_at = ? WHERE id = ?`, ts(now), ts(now), id); err != nil {
		return nil, err
	}
	updated := *old
	updated.TrafficUsed = 0
	updated.TrafficResetAt = &now
	updated.UpdatedAt = now
	if err := s.reconcileUserLocked(ctx, updated, now); err != nil {
		_ = s.restoreUserTrafficLocked(id, old)
		return nil, err
	}
	u, err := s.loadUserLocked(id)
	if err != nil {
		return nil, err
	}
	v := ToUserView(*u, now)
	return &v, nil
}

func (s *Service) restoreUserTrafficLocked(id int64, old *models.User) error {
	var resetAt any
	if old.TrafficResetAt != nil {
		resetAt = ts(*old.TrafficResetAt)
	}
	_, err := s.db.Exec(`UPDATE users SET traffic_used = ?, traffic_reset_at = ?, updated_at = ? WHERE id = ?`, old.TrafficUsed, resetAt, ts(old.UpdatedAt), id)
	return err
}

func (s *Service) restoreUserLocked(old models.User) error {
	var expire any
	if old.ExpireAt != nil {
		expire = ts(*old.ExpireAt)
	}
	var resetAt any
	if old.TrafficResetAt != nil {
		resetAt = ts(*old.TrafficResetAt)
	}
	_, err := s.db.Exec(`INSERT INTO users(id, name, uuid, token, group_id, expire_at, traffic_limit, traffic_used, reset_monthly, device_limit, enabled, password, ss_key, traffic_reset_at, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		old.ID, old.Name, old.UUID, old.Token, old.GroupID, expire, old.TrafficLimit, old.TrafficUsed, boolInt(old.ResetMonthly), old.DeviceLimit, boolInt(old.Enabled), old.Password, old.SSKey, resetAt, ts(old.CreatedAt), ts(old.UpdatedAt))
	return err
}
