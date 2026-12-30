package cores

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type ProcStatus struct {
	Name      string    `json:"name"`
	Running   bool      `json:"running"`
	PID       int       `json:"pid"`
	Restarts  int       `json:"restarts"`
	StartedAt time.Time `json:"started_at,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

type proc struct {
	name     string
	bin      string
	args     []string
	env      []string
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once

	// guarded by Supervisor.mu
	running   bool
	pid       int
	restarts  int
	startedAt time.Time
	lastError string
	cmd       *exec.Cmd
}

// Supervisor keeps core processes alive and restarts them after crashes.
type Supervisor struct {
	mu             sync.Mutex
	procs          map[string]*proc
	env            map[string][]string
	logDir         string
	initialBackoff time.Duration
	maxBackoff     time.Duration
	logSize        int64
}

func NewSupervisor(logDir string) *Supervisor {
	return &Supervisor{
		procs:          map[string]*proc{},
		env:            map[string][]string{},
		logDir:         logDir,
		initialBackoff: 2 * time.Second,
		maxBackoff:     30 * time.Second,
		logSize:        5 << 20,
	}
}

func (s *Supervisor) SetBackoff(initial, max time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initialBackoff = initial
	s.maxBackoff = max
}

// SetEnv sets extra environment variables ("KEY=value") for the named process.
func (s *Supervisor) SetEnv(name string, env []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.env[name] = append([]string(nil), env...)
}

// Run starts (or replaces) a supervised process.
func (s *Supervisor) Run(name, bin string, args ...string) error {
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("core binary %s: %w", name, err)
	}
	if err := os.MkdirAll(s.logDir, 0o750); err != nil {
		return err
	}
	_ = s.Stop(name)
	s.mu.Lock()
	env := append([]string(nil), s.env[name]...)
	s.mu.Unlock()
	p := &proc{
		name: name, bin: bin, args: args, env: env,
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	s.mu.Lock()
	s.procs[name] = p
	s.mu.Unlock()
	go s.loop(p)
	return nil
}

func (s *Supervisor) loop(p *proc) {
	defer close(p.done)
	backoff := s.initialBackoff
	maxBackoff := s.maxBackoff
	if backoff <= 0 {
		backoff = time.Second
	}
	if maxBackoff < backoff {
		maxBackoff = backoff
	}
	logPath := filepath.Join(s.logDir, p.name+".log")
	for {
		select {
		case <-p.stop:
			return
		default:
		}
		rotateLog(logPath, s.logSize)
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			s.setError(p, err)
			if !sleepStop(p, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		cmd := exec.Command(p.bin, p.args...)
		if len(p.env) > 0 {
			cmd.Env = append(os.Environ(), p.env...)
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		started := time.Now()
		if err := cmd.Start(); err != nil {
			logFile.Close()
			s.setError(p, fmt.Errorf("start: %w", err))
			if !sleepStop(p, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		s.mu.Lock()
		p.running = true
		p.pid = cmd.Process.Pid
		p.startedAt = started
		p.cmd = cmd
		s.mu.Unlock()

		waitErr := cmd.Wait()
		logFile.Close()

		s.mu.Lock()
		p.running = false
		p.pid = 0
		p.cmd = nil
		if waitErr != nil {
			p.lastError = waitErr.Error()
		}
		s.mu.Unlock()

		select {
		case <-p.stop:
			return
		default:
		}
		if waitErr == nil {
			s.setError(p, fmt.Errorf("exited"))
		}
		if time.Since(started) > time.Minute {
			backoff = s.initialBackoff
		}
		s.mu.Lock()
		p.restarts++
		s.mu.Unlock()
		if !sleepStop(p, backoff) {
			return
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (s *Supervisor) setError(p *proc, err error) {
	s.mu.Lock()
	p.lastError = err.Error()
	s.mu.Unlock()
}

func sleepStop(p *proc, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-p.stop:
		return false
	case <-t.C:
		return true
	}
}

func rotateLog(path string, limit int64) {
	if limit <= 0 {
		return
	}
	st, err := os.Stat(path)
	if err != nil || st.Size() <= limit {
		return
	}
	old := path + ".1"
	_ = os.Remove(old)
	_ = os.Rename(path, old)
}

// Stop terminates the process and disables automatic restarts.
func (s *Supervisor) Stop(name string) error {
	s.mu.Lock()
	p, ok := s.procs[name]
	if ok {
		delete(s.procs, name)
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	p.stopOnce.Do(func() { close(p.stop) })
	s.mu.Lock()
	cmd := p.cmd
	s.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = terminateProcess(cmd.Process)
	}
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		s.mu.Lock()
		cmd = p.cmd
		s.mu.Unlock()
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-p.done
	}
	return nil
}

func (s *Supervisor) StopAll() {
	s.mu.Lock()
	names := make([]string, 0, len(s.procs))
	for name := range s.procs {
		names = append(names, name)
	}
	s.mu.Unlock()
	for _, name := range names {
		_ = s.Stop(name)
	}
}

func (s *Supervisor) Status(name string) ProcStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.procs[name]
	if !ok {
		return ProcStatus{Name: name}
	}
	return ProcStatus{
		Name: p.name, Running: p.running, PID: p.pid, Restarts: p.restarts,
		StartedAt: p.startedAt, LastError: p.lastError,
	}
}

func (s *Supervisor) StatusAll() []ProcStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ProcStatus, 0, len(s.procs))
	for _, p := range s.procs {
		out = append(out, ProcStatus{
			Name: p.name, Running: p.running, PID: p.pid, Restarts: p.restarts,
			StartedAt: p.startedAt, LastError: p.lastError,
		})
	}
	return out
}

// Tail returns up to lines last lines of the core log.
func (s *Supervisor) Tail(name string, lines int) (string, error) {
	if lines <= 0 {
		lines = 50
	}
	path := filepath.Join(s.logDir, name+".log")
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	const maxTailBytes = 64 << 10
	offset := int64(0)
	if st.Size() > maxTailBytes {
		offset = st.Size() - maxTailBytes
	}
	if _, err := f.Seek(offset, 0); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTailBytes))
	if err != nil {
		return "", err
	}
	all := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n") + "\n", nil
}
