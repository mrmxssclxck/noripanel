//go:build linux

package sys

import (
	"errors"
	"os/exec"
	"strconv"
	"strings"
)

func ServiceStatus() string {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "systemd недоступен"
	}
	out, _ := exec.Command("systemctl", "is-active", "nori").CombinedOutput()
	status := strings.TrimSpace(string(out))
	if status == "" {
		return "неизвестно"
	}
	return status
}

func Journal(lines int) (string, error) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return "", errors.New("journalctl не найден")
	}
	out, err := exec.Command("journalctl", "-u", "nori", "-n", strconv.Itoa(lines), "--no-pager").CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", err
	}
	return string(out), nil
}
