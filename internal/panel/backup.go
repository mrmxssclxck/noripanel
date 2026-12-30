package panel

import (
	"errors"

	"nori/internal/backup"
)

// CreateBackup archives /etc/nori (database, certificates, keys, configs) into an AES-256-GCM encrypted blob.
func (s *Service) CreateBackup(password string) ([]byte, error) {
	if len(password) < 8 {
		return nil, errors.New("пароль резервной копии должен быть не короче 8 символов")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return backup.Encrypt(s.configDir, password)
}
