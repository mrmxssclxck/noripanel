package sshtunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Config struct {
	Host           string
	Port           int
	User           string
	KeyPath        string
	KnownHostsPath string
	LocalAddr      string // local SOCKS5 listener, e.g. 127.0.0.1:10808

	DialTimeout    time.Duration
	KeepAlive      time.Duration
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

type Status struct {
	Running     bool       `json:"running"`
	Connected   bool       `json:"connected"`
	ListenAddr  string     `json:"listen_addr"`
	Exit        string     `json:"exit"`
	ConnectedAt *time.Time `json:"connected_at,omitempty"`
	Reconnects  int        `json:"reconnects"`
	LastError   string     `json:"last_error,omitempty"`
}

// Tunnel maintains an SSH connection to the Exit node and exposes a local SOCKS5 proxy
// that forwards CONNECT requests through SSH direct-tcpip channels.
type Tunnel struct {
	cfg Config

	mu          sync.Mutex
	ln          net.Listener
	client      *ssh.Client
	status      Status
	started     bool
	stopOnce    sync.Once
	stop        chan struct{}
	loopDone    chan struct{}
	acceptDone  chan struct{}
	dialSSHHook func(cfg Config) (*ssh.Client, error)
}

func New(cfg Config) *Tunnel {
	return &Tunnel{cfg: cfg, stop: make(chan struct{})}
}

func (c Config) addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (t *Tunnel) Start() error {
	if t.cfg.Host == "" || t.cfg.User == "" || t.cfg.Port <= 0 || t.cfg.Port > 65535 {
		return errors.New("ssh tunnel: host, user and port are required")
	}
	if t.cfg.LocalAddr == "" {
		t.cfg.LocalAddr = "127.0.0.1:10808"
	}
	if host, _, err := net.SplitHostPort(t.cfg.LocalAddr); err != nil || !isLoopbackHost(host) {
		return fmt.Errorf("ssh tunnel: local SOCKS5 listener must bind to loopback, got %q", t.cfg.LocalAddr)
	}
	ln, err := net.Listen("tcp", t.cfg.LocalAddr)
	if err != nil {
		return fmt.Errorf("ssh tunnel: listen %s: %w", t.cfg.LocalAddr, err)
	}
	t.mu.Lock()
	t.ln = ln
	t.started = true
	t.status.Running = true
	t.status.ListenAddr = ln.Addr().String()
	t.status.Exit = t.cfg.User + "@" + t.cfg.addr()
	t.loopDone = make(chan struct{})
	t.acceptDone = make(chan struct{})
	t.mu.Unlock()

	go func() {
		defer close(t.acceptDone)
		_ = ServeSOCKS5(ln, t.dialTarget)
	}()
	go t.loop()
	return nil
}

func (t *Tunnel) Stop() {
	t.stopOnce.Do(func() { close(t.stop) })
	t.mu.Lock()
	ln := t.ln
	client := t.client
	t.client = nil
	started := t.started
	t.started = false
	t.status.Running = false
	t.status.Connected = false
	loopDone := t.loopDone
	acceptDone := t.acceptDone
	t.mu.Unlock()

	if client != nil {
		_ = client.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if started {
		<-loopDone
		if acceptDone != nil {
			<-acceptDone
		}
	}
	t.mu.Lock()
	t.status.ListenAddr = ""
	t.mu.Unlock()
}

func (t *Tunnel) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.status
	if st.ConnectedAt != nil {
		cp := *st.ConnectedAt
		st.ConnectedAt = &cp
	}
	return st
}

func (t *Tunnel) setError(err error) {
	t.mu.Lock()
	t.status.LastError = err.Error()
	t.mu.Unlock()
}

func (t *Tunnel) setConnected(c *ssh.Client, reconnect bool) {
	now := time.Now()
	t.mu.Lock()
	t.client = c
	t.status.Connected = true
	t.status.ConnectedAt = &now
	t.status.LastError = ""
	if reconnect {
		t.status.Reconnects++
	}
	t.mu.Unlock()
}

func (t *Tunnel) setDisconnected() {
	t.mu.Lock()
	t.client = nil
	t.status.Connected = false
	t.mu.Unlock()
}

func (t *Tunnel) currentClient() *ssh.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.client
}

func (t *Tunnel) dialTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	c := t.currentClient()
	if c == nil {
		return nil, errors.New("ssh tunnel is not connected")
	}
	return c.DialContext(ctx, network, addr)
}

func (t *Tunnel) sleep(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-t.stop:
		return false
	case <-timer.C:
		return true
	}
}

func (t *Tunnel) loop() {
	defer close(t.loopDone)
	initial := t.cfg.InitialBackoff
	if initial <= 0 {
		initial = time.Second
	}
	maxBackoff := t.cfg.MaxBackoff
	if maxBackoff < initial {
		maxBackoff = 30 * time.Second
	}
	backoff := initial
	first := true
	for {
		select {
		case <-t.stop:
			return
		default:
		}
		client, err := t.dial()
		if err != nil {
			t.setError(err)
			if !t.sleep(backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = initial
		t.setConnected(client, !first)
		first = false
		t.sessionLoop(client)
		_ = client.Close()
		t.setDisconnected()
		if !t.sleep(backoff) {
			return
		}
	}
}

// sessionLoop keeps the SSH session alive until it breaks, keepalive fails or Stop is called.
func (t *Tunnel) sessionLoop(c *ssh.Client) {
	done := make(chan struct{})
	go func() {
		_ = c.Wait()
		close(done)
	}()
	interval := t.cfg.KeepAlive
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-done:
			return
		case <-ticker.C:
			ch := make(chan error, 1)
			go func() {
				_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
				ch <- err
			}()
			select {
			case err := <-ch:
				if err != nil {
					return
				}
			case <-time.After(10 * time.Second):
				t.setError(errors.New("ssh keepalive timeout"))
				return
			case <-done:
				return
			case <-t.stop:
				return
			}
		}
	}
}

func (t *Tunnel) dial() (*ssh.Client, error) {
	if t.dialSSHHook != nil {
		return t.dialSSHHook(t.cfg)
	}
	signer, err := LoadSigner(t.cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	hk, err := hostKeyCallback(t.cfg.KnownHostsPath)
	if err != nil {
		return nil, err
	}
	timeout := t.cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cfg := &ssh.ClientConfig{
		User:            t.cfg.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hk,
		Timeout:         timeout,
	}
	addr := t.cfg.addr()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-t.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// hostKeyCallback verifies host keys against known_hosts and trusts (and records) a host on first use.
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
			// First connection to this host: trust on first use and persist the key.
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
