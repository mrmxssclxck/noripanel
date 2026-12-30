//go:build linux

package sys

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const bbrConfPath = "/etc/sysctl.d/99-nori-bbr.conf"

const bbrConf = "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n"

type BBRState struct {
	Congestion string
	Qdisc      string
	Enabled    bool
}

func BBRStatus() (BBRState, error) {
	cc, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		return BBRState{}, fmt.Errorf("чтение tcp_congestion_control: %w", err)
	}
	qd, err := os.ReadFile("/proc/sys/net/core/default_qdisc")
	if err != nil {
		return BBRState{}, fmt.Errorf("чтение default_qdisc: %w", err)
	}
	ccs, qds := strings.TrimSpace(string(cc)), strings.TrimSpace(string(qd))
	return BBRState{Congestion: ccs, Qdisc: qds, Enabled: ccs == "bbr"}, nil
}

func EnableBBR() error {
	if err := requireRoot(); err != nil {
		return err
	}
	_ = exec.Command("modprobe", "tcp_bbr").Run()
	if err := os.WriteFile(bbrConfPath, []byte(bbrConf), 0o644); err != nil {
		return err
	}
	return applySysctl(bbrConfPath)
}

func DisableBBR() error {
	if err := requireRoot(); err != nil {
		return err
	}
	_ = os.Remove(bbrConfPath)
	if err := sysctlSet("net.ipv4.tcp_congestion_control", "cubic"); err != nil {
		return err
	}
	return sysctlSet("net.core.default_qdisc", "fq_codel")
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("требуются права root")
	}
	return nil
}

func applySysctl(path string) error {
	out, err := exec.Command("sysctl", "-p", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sysctl -p %s: %w: %s", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sysctlSet(key, value string) error {
	out, err := exec.Command("sysctl", "-w", key+"="+value).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sysctl -w %s=%s: %w: %s", key, value, err, strings.TrimSpace(string(out)))
	}
	return nil
}
