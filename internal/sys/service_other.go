//go:build !linux

package sys

import (
	"errors"
	"runtime"
)

func ServiceStatus() string {
	return "недоступно на " + runtime.GOOS
}

func Journal(int) (string, error) {
	return "", errors.New("журнал systemd доступен только на Linux")
}
