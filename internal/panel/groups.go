package panel

import (
	"errors"
	"strings"
	"time"
)

type Group struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Users       int       `json:"users"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *Service) groupExistsLocked(id int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM user_groups WHERE id = ?`, id).Scan(&n)
	return n > 0
}

func (s *Service) ListGroups() ([]Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listGroupsLocked()
}

func (s *Service) listGroupsLocked() ([]Group, error) {
	rows, err := s.db.Query(
		`SELECT g.id, g.name, g.description, g.created_at, (SELECT COUNT(*) FROM users u WHERE u.group_id = g.id)
		 FROM user_groups g ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Group, 0)
	for rows.Next() {
		var g Group
		var created string
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &created, &g.Users); err != nil {
			return nil, err
		}
		g.CreatedAt, _ = time.Parse(time.RFC3339, created)
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Service) CreateGroup(name, description string) (*Group, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	if name == "" {
		return nil, errors.New("укажите название группы")
	}
	if len(name) > 64 {
		return nil, errors.New("название группы слишком длинное")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	res, err := s.db.Exec(`INSERT INTO user_groups(name, description, created_at) VALUES(?,?,?)`, name, description, ts(now))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, errors.New("группа с таким названием уже существует")
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Group{ID: id, Name: name, Description: description, CreatedAt: now}, nil
}

// DeleteGroup removes the group; users keep existing and become ungrouped (group_id -> NULL).
func (s *Service) DeleteGroup(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM user_groups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
