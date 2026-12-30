package models

import "time"

type Admin struct {
	ID                 int64
	Username           string
	PasswordHash       string
	MustChangePassword bool
	TOTPSecret         string
	TOTPEnabled        bool
	BackupCodes        []string
	SessionVersion     int
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

type Setting struct {
	Key   string
	Value string
}

type User struct {
	ID             int64
	Name           string
	UUID           string
	Token          string
	Password       string
	SSKey          string
	GroupID        *int64
	ExpireAt       *time.Time
	TrafficLimit   int64
	TrafficUsed    int64
	ResetMonthly   bool
	TrafficResetAt *time.Time
	DeviceLimit    int
	Enabled        bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type UserGroup struct {
	ID          int64
	Name        string
	Description string
	CreatedAt   time.Time
}

type Inbound struct {
	ID          int64
	Name        string
	Protocol    string
	Port        int
	Enabled     bool
	Config      string
	TrafficUp   int64
	TrafficDown int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type TrafficLog struct {
	ID         int64
	UserID     int64
	InboundID  int64
	Up         int64
	Down       int64
	RecordedAt time.Time
}

type Certificate struct {
	ID         int64
	Domain     string
	Email      string
	CertPath   string
	KeyPath    string
	ExpiresAt  *time.Time
	SelfSigned bool
	CreatedAt  time.Time
}

type Node struct {
	ID        int64
	Name      string
	Address   string
	Port      int
	Protocol  string
	Config    string
	Enabled   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}
