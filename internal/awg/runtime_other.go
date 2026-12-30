//go:build !linux

package awg

import "errors"

// ErrUnsupported is returned when the embedded AmneziaWG runtime is used outside Linux.
var ErrUnsupported = errors.New("встроенный AmneziaWG поддерживается только на Linux (userspace TUN)")

type stubRuntime struct{}

// NewRuntime returns a stub runtime on non-Linux platforms.
func NewRuntime() Runtime { return stubRuntime{} }

func (stubRuntime) Apply(Interface) error { return ErrUnsupported }
func (stubRuntime) Remove(int64) error    { return nil }
func (stubRuntime) Stats() (map[int64]map[string]PeerStats, error) {
	return map[int64]map[string]PeerStats{}, nil
}
func (stubRuntime) Close() {}
