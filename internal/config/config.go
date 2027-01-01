package config

import (
	"os"
	"path/filepath"
)

// Version is overridden at release build time via -ldflags "-X nori/internal/config.Version=<tag>".
var Version = "0.1.0"

const DefaultListen = "127.0.0.1:8080"

// Dir returns the directory for configs, keys and the database.
func Dir() string {
	if v := os.Getenv("NORI_CONFIG_DIR"); v != "" {
		return v
	}
	return "/etc/nori"
}

func DBPath() string {
	return filepath.Join(Dir(), "nori.db")
}

func BinDir() string {
	if v := os.Getenv("NORI_BIN_DIR"); v != "" {
		return v
	}
	return "/var/lib/nori/bin"
}

// LogDir keeps core process logs next to BinDir (/var/lib/nori/logs by default).
func LogDir() string {
	if v := os.Getenv("NORI_LOG_DIR"); v != "" {
		return v
	}
	return filepath.Join(filepath.Dir(BinDir()), "logs")
}

func CertsDir() string {
	return filepath.Join(Dir(), "certs")
}

func XrayConfigPath() string {
	return filepath.Join(Dir(), "xray", "config.json")
}
