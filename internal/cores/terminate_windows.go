//go:build windows

package cores

import "os"

func terminateProcess(p *os.Process) error {
	return p.Kill()
}
