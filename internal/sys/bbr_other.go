//go:build !linux

package sys

import "errors"

type BBRState struct {
	Congestion string
	Qdisc      string
	Enabled    bool
}

var errBBRUnsupported = errors.New("BBR доступен только на Linux")

func BBRStatus() (BBRState, error) {
	return BBRState{}, errBBRUnsupported
}

func EnableBBR() error {
	return errBBRUnsupported
}

func DisableBBR() error {
	return errBBRUnsupported
}
