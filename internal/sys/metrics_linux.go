//go:build linux

package sys

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func hostname() (string, error) { return os.Hostname() }

// CollectMetrics reads CPU, memory, disk, network and uptime from /proc and statfs.
func CollectMetrics() Metrics {
	m := baseMetrics()

	// CPU usage over a 200ms sample.
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		line, _, _ := strings.Cut(string(b), "\n")
		if idle1, total1, err := parseCPUStat(line); err == nil {
			time.Sleep(200 * time.Millisecond)
			if b2, err := os.ReadFile("/proc/stat"); err == nil {
				line2, _, _ := strings.Cut(string(b2), "\n")
				if idle2, total2, err := parseCPUStat(line2); err == nil && total2 > total1 {
					dt := float64(total2 - total1)
					di := float64(idle2 - idle1)
					m.CPUPercent = (1 - di/dt) * 100
					if m.CPUPercent < 0 {
						m.CPUPercent = 0
					}
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			m.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		total, avail := parseMeminfo(string(b))
		m.MemTotal = total
		if total >= avail {
			m.MemUsed = total - avail
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		m.DiskTotal = st.Blocks * uint64(st.Bsize)
		m.DiskUsed = (st.Blocks - st.Bavail) * uint64(st.Bsize)
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				m.UptimeSeconds = uint64(f)
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		rx1, tx1 := parseProcNetDev(string(b))
		start := time.Now()
		time.Sleep(200 * time.Millisecond)
		if b2, err := os.ReadFile("/proc/net/dev"); err == nil {
			rx2, tx2 := parseProcNetDev(string(b2))
			elapsed := time.Since(start).Seconds()
			if elapsed > 0 && rx2 >= rx1 && tx2 >= tx1 {
				m.NetRxRate = uint64(float64(rx2-rx1) / elapsed)
				m.NetTxRate = uint64(float64(tx2-tx1) / elapsed)
			}
		}
	}
	return m
}
