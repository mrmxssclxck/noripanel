//go:build !linux

package sys

import "os"

func hostname() (string, error) { return os.Hostname() }

// CollectMetrics returns only basic host information on non-Linux systems.
func CollectMetrics() Metrics {
	return baseMetrics()
}
