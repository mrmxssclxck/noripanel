package sshtunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func startEchoServer(t *testing.T) (host string, port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, func() { _ = ln.Close() }
}

func serveTestSSHConn(raw net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		_ = raw.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "direct-tcpip" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		var payload struct {
			DestAddr   string
			DestPort   uint32
			OriginAddr string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(newCh.ExtraData(), &payload); err != nil {
			_ = newCh.Reject(ssh.Prohibited, "bad payload")
			continue
		}
		target, err := net.Dial("tcp", net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort))))
		if err != nil {
			_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			_ = target.Close()
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			_, _ = io.Copy(ch, target)
			_ = ch.Close()
		}()
		go func() {
			_, _ = io.Copy(target, ch)
			_ = target.Close()
		}()
	}
}

func startTestSSHServer(t *testing.T) (host string, port int, closeFn func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSSHConn(c, srvCfg)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, func() { _ = ln.Close() }
}

func socks5Connect(t *testing.T, proxyAddr, targetHost string, targetPort int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[0] != 5 || resp[1] != 0 {
		t.Fatalf("socks greeting reply = %v err=%v", resp, err)
	}
	req := []byte{5, 1, 0, 3, byte(len(targetHost))}
	req = append(req, targetHost...)
	req = binary.BigEndian.AppendUint16(req, uint16(targetPort))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("socks connect reply = %v err=%v", reply, err)
	}
	return c
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestEnsureKeyAndFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh", "id_ed25519")
	pub, created, err := EnsureKey(path)
	if err != nil || !created {
		t.Fatalf("EnsureKey: created=%v err=%v", created, err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Errorf("public key = %q", pub)
	}
	if runtime.GOOS == "linux" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Errorf("key permissions = %o, want 0600", perm)
		}
	}
	pub2, created, err := EnsureKey(path)
	if err != nil || created || pub2 != pub {
		t.Errorf("second EnsureKey: created=%v same=%v err=%v", created, pub2 == pub, err)
	}
	if ReadPublicKey(path) != strings.TrimSpace(pub) {
		t.Errorf("ReadPublicKey mismatch")
	}
	if fp := Fingerprint(pub); !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("fingerprint = %q", fp)
	}
	if _, err := LoadSigner(path); err != nil {
		t.Errorf("LoadSigner: %v", err)
	}
	if _, _, err := EnsureKey(t.TempDir()); err == nil {
		t.Error("EnsureKey pointing at a directory must fail")
	}
}

func TestSOCKS5Direct(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		_ = ServeSOCKS5(ln, func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		})
	}()

	c := socks5Connect(t, ln.Addr().String(), echoHost, echoPort)
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q err=%v", buf, err)
	}

	// Unsupported command (BIND) must be rejected with code 0x07.
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	_, _ = io.ReadFull(raw, greet)
	_, _ = raw.Write([]byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(raw, rep); err != nil || rep[1] != 7 {
		t.Errorf("BIND reply = %v err=%v", rep, err)
	}
}

func TestTunnelRelaysThroughSSH(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()
	sshHost, sshPort, stopSSH := startTestSSHServer(t)
	defer stopSSH()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if _, _, err := EnsureKey(keyPath); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	tun := New(Config{
		Host: sshHost, Port: sshPort, User: "exit", KeyPath: keyPath, KnownHostsPath: knownHosts,
		LocalAddr: "127.0.0.1:0", InitialBackoff: 50 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
		KeepAlive: 100 * time.Millisecond,
	})
	if err := tun.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer tun.Stop()

	if !waitFor(t, 5*time.Second, func() bool { return tun.Status().Connected }) {
		t.Fatalf("tunnel did not connect: %+v", tun.Status())
	}
	st := tun.Status()
	if !st.Running || st.ListenAddr == "" || !strings.HasPrefix(st.Exit, "exit@127.0.0.1:") {
		t.Errorf("unexpected status: %+v", st)
	}

	c := socks5Connect(t, st.ListenAddr, echoHost, echoPort)
	defer c.Close()
	if _, err := c.Write([]byte("hello through ssh")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hello through ssh"))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello through ssh" {
		t.Fatalf("echo through tunnel = %q err=%v", buf, err)
	}

	// Host key must be remembered in known_hosts (trust on first use).
	kh, err := os.ReadFile(knownHosts)
	if err != nil || len(strings.TrimSpace(string(kh))) == 0 {
		t.Errorf("known_hosts was not written: %q err=%v", string(kh), err)
	}

	// A second tunnel to the same host must verify against the stored key.
	tun2 := New(Config{
		Host: sshHost, Port: sshPort, User: "exit", KeyPath: keyPath, KnownHostsPath: knownHosts,
		LocalAddr: "127.0.0.1:0", InitialBackoff: 50 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
	})
	if err := tun2.Start(); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	if !waitFor(t, 5*time.Second, func() bool { return tun2.Status().Connected }) {
		t.Errorf("second tunnel did not connect: %+v", tun2.Status())
	}
	tun2.Stop()

	tun.Stop()
	st = tun.Status()
	if st.Running || st.Connected {
		t.Errorf("tunnel must be stopped: %+v", st)
	}
	// Stop must be idempotent.
	tun.Stop()
}

func TestTunnelRecordsDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	tun := New(Config{
		Host: "127.0.0.1", Port: port, User: "exit",
		KeyPath: filepath.Join(t.TempDir(), "missing_key"), KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		LocalAddr: "127.0.0.1:0", InitialBackoff: 30 * time.Millisecond, MaxBackoff: 60 * time.Millisecond,
	})
	if err := tun.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !waitFor(t, 3*time.Second, func() bool { return tun.Status().LastError != "" }) {
		t.Errorf("expected a dial/read error to be recorded: %+v", tun.Status())
	}
	if tun.Status().Connected {
		t.Error("tunnel must not be connected")
	}
	start := time.Now()
	tun.Stop()
	if time.Since(start) > 2*time.Second {
		t.Errorf("Stop took too long: %v", time.Since(start))
	}
	if tun.Status().Running {
		t.Error("tunnel must not be running after Stop")
	}
}

func TestTunnelRejectsInvalidConfig(t *testing.T) {
	tun := New(Config{LocalAddr: "127.0.0.1:0"})
	if err := tun.Start(); err == nil {
		t.Error("Start without host/user/port must fail")
	}
}
