package panel

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

const (
	SettingEntryHost      = "entry_host"
	settingCascadeSSH     = "cascade_ssh"
	settingCascadeSSHUser = "cascade_ssh_user"
	settingCascadeSSHPort = "cascade_ssh_port"
	settingCascadeSSHKey  = "cascade_ssh_key"
	settingEntrySSHUser   = "cascade_entry_ssh_user"
	settingEntrySSHPort   = "cascade_entry_ssh_port"

	defaultCascadeSSHUser = "root"
	defaultCascadeSSHPort = 22
	defaultEntrySSHUser   = "root"
	defaultEntrySSHPort   = 22
	defaultCascadeSSHKey  = "/root/.ssh/id_ed25519_relay"
	relayAgentAddr        = "127.0.0.1:19090"
)

// CascadeInput is the editable cascade configuration (RU entry node -> this panel via SSH).
type CascadeInput struct {
	EntryHost    string `json:"entry_host"`
	EntrySSHUser string `json:"entry_ssh_user"`
	EntrySSHPort int    `json:"entry_ssh_port"`
	Password     string `json:"password,omitempty"` // one-time SSH password for the RU server, never stored
	SSH          bool   `json:"ssh"`
	SSHUser      string `json:"ssh_user"`
	SSHPort      int    `json:"ssh_port"`
	SSHKey       string `json:"ssh_key"`
}

// CascadeSettings describes the RU entry VPS relay that forwards traffic to this panel.
type CascadeSettings struct {
	EntryHost    string `json:"entry_host"`
	EntrySSHUser string `json:"entry_ssh_user"`
	EntrySSHPort int    `json:"entry_ssh_port"`
	TargetHost   string `json:"target_host"`
	Ports        []int  `json:"ports"`
	SSH          bool   `json:"ssh"`
	SSHUser      string `json:"ssh_user"`
	SSHPort      int    `json:"ssh_port"`
	SSHKey       string `json:"ssh_key"`
	AgentAddr    string `json:"agent_addr"`
	RelayCmd     string `json:"relay_cmd,omitempty"`
	SetupCmd     string `json:"setup_cmd,omitempty"`
}

func (s *Service) settingLocked(key string) string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	return strings.TrimSpace(v)
}

func (s *Service) entryHostLocked() string { return s.settingLocked(SettingEntryHost) }

func parseBoolSetting(v string, def bool) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return def
	}
	return v != "0" && v != "false" && v != "off" && v != "no"
}

func validateEntryHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if strings.ContainsAny(host, " \t\r\n/\\") || strings.Contains(host, "://") {
		return errors.New("укажите только домен или IP входного узла без схемы и пути")
	}
	return nil
}

// CascadeSettings returns the entry host, SSH tunnel settings and the relay command for the RU relay server.
func (s *Service) CascadeSettings() CascadeSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cascadeSettingsLocked()
}

func (s *Service) cascadeSettingsLocked() CascadeSettings {
	sshUser := s.settingLocked(settingCascadeSSHUser)
	if sshUser == "" {
		sshUser = defaultCascadeSSHUser
	}
	sshPort := defaultCascadeSSHPort
	if raw := s.settingLocked(settingCascadeSSHPort); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 65535 {
			sshPort = n
		}
	}
	entrySSHUser := s.settingLocked(settingEntrySSHUser)
	if entrySSHUser == "" {
		entrySSHUser = defaultEntrySSHUser
	}
	entrySSHPort := defaultEntrySSHPort
	if raw := s.settingLocked(settingEntrySSHPort); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 65535 {
			entrySSHPort = n
		}
	}
	sshKey := s.settingLocked(settingCascadeSSHKey)
	if sshKey == "" {
		sshKey = defaultCascadeSSHKey
	}
	out := CascadeSettings{
		EntryHost:    s.entryHostLocked(),
		EntrySSHUser: entrySSHUser,
		EntrySSHPort: entrySSHPort,
		TargetHost:   s.serverAddressLocked(),
		Ports:        []int{},
		SSH:          parseBoolSetting(s.settingLocked(settingCascadeSSH), true),
		SSHUser:      sshUser,
		SSHPort:      sshPort,
		SSHKey:       sshKey,
		AgentAddr:    relayAgentAddr,
	}
	seen := map[int]bool{}
	all, err := s.enabledInboundsLocked()
	if err == nil {
		for _, ib := range all {
			if ib.Port > 0 && !seen[ib.Port] {
				seen[ib.Port] = true
				out.Ports = append(out.Ports, ib.Port)
			}
		}
	}
	sort.Ints(out.Ports)
	if out.TargetHost != "" && len(out.Ports) > 0 {
		parts := make([]string, len(out.Ports))
		for i, p := range out.Ports {
			parts[i] = strconv.Itoa(p)
		}
		portsArg := "--ports " + strings.Join(parts, ",")
		if out.SSH {
			target := out.TargetHost
			if out.SSHPort != 0 && out.SSHPort != 22 {
				target = target + ":" + strconv.Itoa(out.SSHPort)
			}
			out.RelayCmd = "nori relay --ssh " + out.SSHUser + "@" + target + " --ssh-key " + out.SSHKey + " " + portsArg
			out.SetupCmd = "ssh-keygen -t ed25519 -f " + out.SSHKey + " -N \"\" && ssh-copy-id -i " + out.SSHKey + ".pub " +
				out.SSHUser + "@" + target
		} else {
			out.RelayCmd = "nori relay --target " + out.TargetHost + " " + portsArg
		}
	}
	return out
}

// SaveCascadeSettings stores the entry host and SSH relay settings.
func (s *Service) SaveCascadeSettings(in CascadeInput) error {
	in.EntryHost = strings.TrimSpace(in.EntryHost)
	if err := validateEntryHost(in.EntryHost); err != nil {
		return err
	}
	in.SSHUser = strings.TrimSpace(in.SSHUser)
	if in.SSHUser == "" {
		in.SSHUser = defaultCascadeSSHUser
	}
	if strings.ContainsAny(in.SSHUser, " \t\r\n@/\\") {
		return errors.New("некорректное имя пользователя SSH")
	}
	in.EntrySSHUser = strings.TrimSpace(in.EntrySSHUser)
	if in.EntrySSHUser == "" {
		in.EntrySSHUser = defaultEntrySSHUser
	}
	if strings.ContainsAny(in.EntrySSHUser, " \t\r\n@/\\") {
		return errors.New("некорректное имя пользователя SSH на RU-сервере")
	}
	if in.SSHPort == 0 {
		in.SSHPort = defaultCascadeSSHPort
	}
	if in.SSHPort < 1 || in.SSHPort > 65535 {
		return errors.New("порт SSH должен быть от 1 до 65535")
	}
	if in.EntrySSHPort == 0 {
		in.EntrySSHPort = defaultEntrySSHPort
	}
	if in.EntrySSHPort < 1 || in.EntrySSHPort > 65535 {
		return errors.New("порт SSH входного узла должен быть от 1 до 65535")
	}
	in.SSHKey = strings.TrimSpace(in.SSHKey)
	if in.SSHKey == "" {
		in.SSHKey = defaultCascadeSSHKey
	}
	if strings.ContainsAny(in.SSHKey, " \t\r\n") {
		return errors.New("путь к SSH-ключу не должен содержать пробелы")
	}
	if in.SSH && in.EntryHost != "" && in.SSHKey == "" {
		return errors.New("укажите путь к SSH-ключу для туннеля")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	set := func(key, value string) error {
		_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
		return err
	}
	if err := set(SettingEntryHost, in.EntryHost); err != nil {
		return err
	}
	if err := set(settingCascadeSSH, boolSetting(in.SSH)); err != nil {
		return err
	}
	if err := set(settingCascadeSSHUser, in.SSHUser); err != nil {
		return err
	}
	if err := set(settingCascadeSSHPort, strconv.Itoa(in.SSHPort)); err != nil {
		return err
	}
	if err := set(settingEntrySSHUser, in.EntrySSHUser); err != nil {
		return err
	}
	if err := set(settingEntrySSHPort, strconv.Itoa(in.EntrySSHPort)); err != nil {
		return err
	}
	return set(settingCascadeSSHKey, in.SSHKey)
}

func boolSetting(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
