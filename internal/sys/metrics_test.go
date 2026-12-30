package sys

import "testing"

func TestParseCPUStat(t *testing.T) {
	idle, total, err := parseCPUStat("cpu  100 0 50 800 20 0 0 0 0 0")
	if err != nil {
		t.Fatal(err)
	}
	if idle != 820 || total != 970 {
		t.Errorf("idle=%d total=%d, want 820/970", idle, total)
	}
	if _, _, err := parseCPUStat("cpu0 1 2 3"); err == nil {
		t.Error("wrong line must fail")
	}
	if _, _, err := parseCPUStat("garbage"); err == nil {
		t.Error("garbage line must fail")
	}
}

func TestParseMeminfo(t *testing.T) {
	total, avail := parseMeminfo("MemTotal:       2000000 kB\nMemFree:  100000 kB\nMemAvailable:    500000 kB\n")
	if total != 2000000*1024 || avail != 500000*1024 {
		t.Errorf("total=%d avail=%d", total, avail)
	}
	total, avail = parseMeminfo("MemTotal: 1000 kB\nMemFree: 100 kB\n")
	if total != 1000*1024 || avail != total/4 {
		t.Errorf("fallback avail: total=%d avail=%d", total, avail)
	}
}

func TestParseProcNetDev(t *testing.T) {
	data := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0
  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
  eth1: 300 3 0 0 0 0 0 0 400 4 0 0 0 0 0 0
`
	rx, tx := parseProcNetDev(data)
	if rx != 1300 || tx != 2400 {
		t.Errorf("rx=%d tx=%d, want 1300/2400 (lo must be skipped)", rx, tx)
	}
}

func TestCollectMetricsBasic(t *testing.T) {
	m := CollectMetrics()
	if m.CPUPercent < 0 || m.CPUPercent > 100 {
		t.Errorf("cpu percent out of range: %v", m.CPUPercent)
	}
	if m.Hostname == "" || m.CPUCores == 0 || m.OS == "" {
		t.Errorf("basic metrics missing: %+v", m)
	}
}
