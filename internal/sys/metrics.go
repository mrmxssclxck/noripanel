package sys

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

// Metrics is a snapshot of host resource usage.
type Metrics struct {
	Hostname      string  `json:"hostname"`
	OS            string  `json:"os"`
	CPUCores      int     `json:"cpu_cores"`
	CPUPercent    float64 `json:"cpu_percent"`
	Load1         float64 `json:"load1"`
	MemTotal      uint64  `json:"mem_total"`
	MemUsed       uint64  `json:"mem_used"`
	DiskTotal     uint64  `json:"disk_total"`
	DiskUsed      uint64  `json:"disk_used"`
	NetRxRate     uint64  `json:"net_rx_rate"` // bytes/sec
	NetTxRate     uint64  `json:"net_tx_rate"` // bytes/sec
	UptimeSeconds uint64  `json:"uptime_seconds"`
}

func baseMetrics() Metrics {
	host, _ := hostname()
	return Metrics{Hostname: host, OS: runtime.GOOS + "/" + runtime.GOARCH, CPUCores: runtime.NumCPU()}
}

// parseCPUStat parses a /proc/stat "cpu ..." line into idle and total jiffies.
func parseCPUStat(line string) (idle, total uint64, err error) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, fmt.Errorf("unexpected /proc/stat line %q", line)
	}
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return 0, 0, err
		}
		total += v
		// fields: user nice system idle iowait irq softirq steal ...
		if i == 4 || i == 5 {
			idle += v
		}
	}
	return idle, total, nil
}

// parseMeminfo extracts MemTotal and MemAvailable (in bytes) from /proc/meminfo.
func parseMeminfo(data string) (total, available uint64) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			available = v * 1024
		}
	}
	if available == 0 && total > 0 {
		available = total / 4
	}
	return total, available
}

// parseProcNetDev sums rx/tx bytes over all non-loopback interfaces.
func parseProcNetDev(data string) (rx, tx uint64) {
	lines := strings.Split(data, "\n")
	for _, line := range lines {
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface = strings.TrimSpace(iface)
		if iface == "" || iface == "lo" || strings.Contains(iface, "|") {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(fields[0], 10, 64)
		t, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 == nil {
			rx += r
		}
		if err2 == nil {
			tx += t
		}
	}
	return rx, tx
}
