package relay

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHConfig enables forwarding ports through an SSH tunnel to the exit VPS.
// TCP ports are forwarded with SSH direct-tcpip; UDP datagrams are sent to the exit UDP agent.
type SSHConfig struct {
	User           string
	Host           string
	Port           int
	KeyPath        string
	Password       string
	KnownHostsPath string
	AgentAddr      string // exit-side UDP agent reachable from exit SSH server (default 127.0.0.1:19090)
}

type sshTransport struct {
	cfg SSHConfig

	mu     sync.RWMutex
	client *ssh.Client
	stop   chan struct{}
	once   sync.Once
}

// HostKeyCallback verifies host keys against knownHostsPath and trusts (appends) unknown keys on first use.
func HostKeyCallback(knownHostsPath string) (ssh.HostKeyCallback, error) {
	return hostKeyCallback(knownHostsPath)
}

func hostKeyCallback(knownHostsPath string) (ssh.HostKeyCallback, error) {
	if err := os.MkdirAll(filepath.Dir(knownHostsPath), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(knownHostsPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(knownHostsPath, nil, 0o600); err != nil {
			return nil, err
		}
	}
	base, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("known_hosts %s: %w", knownHostsPath, err)
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := base(hostname, remote, key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) == 0 {
			line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
			f, ferr := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if ferr != nil {
				return ferr
			}
			_, werr := fmt.Fprintln(f, line)
			cerr := f.Close()
			if werr != nil {
				return werr
			}
			return cerr
		}
		return err
	}, nil
}

func newSSHTransport(cfg SSHConfig) (*sshTransport, error) {
	if cfg.User == "" || cfg.Host == "" {
		return nil, errors.New("relay ssh: user and host are required")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("relay ssh: invalid port %d", cfg.Port)
	}
	if cfg.AgentAddr == "" {
		cfg.AgentAddr = DefaultAgentAddr
	}
	if cfg.KnownHostsPath == "" {
		cfg.KnownHostsPath = "/root/.ssh/known_hosts"
	}
	var auth []ssh.AuthMethod
	if cfg.KeyPath != "" {
		b, err := os.ReadFile(cfg.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("relay ssh key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("relay ssh key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		auth = append(auth, ssh.Password(cfg.Password))
	}
	if len(auth) == 0 {
		return nil, errors.New("relay ssh: specify --ssh-key or NORI_RELAY_SSH_PASSWORD")
	}
	hk, err := hostKeyCallback(cfg.KnownHostsPath)
	if err != nil {
		return nil, err
	}
	t := &sshTransport{cfg: cfg, stop: make(chan struct{})}
	client, err := t.dial(auth, hk)
	if err != nil {
		return nil, err
	}
	t.client = client
	go t.keepalive(auth, hk)
	return t, nil
}

func (t *sshTransport) dial(auth []ssh.AuthMethod, hk ssh.HostKeyCallback) (*ssh.Client, error) {
	addr := net.JoinHostPort(t.cfg.Host, fmt.Sprintf("%d", t.cfg.Port))
	cfg := &ssh.ClientConfig{
		User:            t.cfg.User,
		Auth:            auth,
		HostKeyCallback: hk,
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("relay ssh dial %s: %w", addr, err)
	}
	return client, nil
}

func (t *sshTransport) keepalive(auth []ssh.AuthMethod, hk ssh.HostKeyCallback) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-ticker.C:
			t.mu.RLock()
			c := t.client
			t.mu.RUnlock()
			if c != nil {
				if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err == nil {
					continue
				}
				_ = c.Close()
			}
			t.mu.Lock()
			if t.client == c {
				t.client = nil
			}
			t.mu.Unlock()
		}
	}
}

func (t *sshTransport) getClient() (*ssh.Client, error) {
	t.mu.RLock()
	c := t.client
	t.mu.RUnlock()
	if c != nil {
		return c, nil
	}
	// Reconnect on demand using a fresh key/password auth setup.
	var auth []ssh.AuthMethod
	if t.cfg.KeyPath != "" {
		b, err := os.ReadFile(t.cfg.KeyPath)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if t.cfg.Password != "" {
		auth = append(auth, ssh.Password(t.cfg.Password))
	}
	hk, err := hostKeyCallback(t.cfg.KnownHostsPath)
	if err != nil {
		return nil, err
	}
	c, err = t.dial(auth, hk)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.client == nil {
		t.client = c
	} else {
		_ = c.Close()
		c = t.client
	}
	t.mu.Unlock()
	return c, nil
}

func (t *sshTransport) dialPort(port int) (net.Conn, error) {
	c, err := t.getClient()
	if err != nil {
		return nil, err
	}
	return c.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)))
}

func (t *sshTransport) dialAgent() (net.Conn, error) {
	c, err := t.getClient()
	if err != nil {
		return nil, err
	}
	return c.Dial("tcp", t.cfg.AgentAddr)
}

func (t *sshTransport) Close() {
	t.once.Do(func() { close(t.stop) })
	t.mu.Lock()
	c := t.client
	t.client = nil
	t.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

var _ io.Closer = (*Agent)(nil)
